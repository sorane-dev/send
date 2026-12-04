// SPDX-License-Identifier: MIT OR Apache-2.0
//! Zero-extra-dependency Azure Blob Storage `ObjectStore` adapter supporting Container SAS Tokens
//! and SharedKey HMAC-SHA256. Byte-compatible with `worker/azure-blob-store.ts`.

use crate::cosmos_kv::format_rfc1123_date;
use async_trait::async_trait;
use base64ct::{Base64, Encoding};
use hmac::{Hmac, KeyInit, Mac};
use reqwest::Client;
use send_relay_core::kvs::ObjectStore;
use send_relay_core::store::StoreError;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

const AZURE_BLOB_VERSION: &str = "2023-11-03";

#[derive(Clone)]
pub struct AzureBlobStoreConfig {
    pub endpoint: String,
    pub container: String,
    pub account_name: Option<String>,
    pub account_key: Option<String>,
    pub sas_token: Option<String>,
}

impl AzureBlobStoreConfig {
    pub fn from_env() -> Option<Self> {
        let account_name = std::env::var("AZURE_STORAGE_ACCOUNT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let endpoint = std::env::var("AZURE_STORAGE_ENDPOINT")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                account_name
                    .as_ref()
                    .map(|a| format!("https://{}.blob.core.windows.net", a.trim()))
            })?;
        let account_key = std::env::var("AZURE_STORAGE_ACCOUNT_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let sas_token = std::env::var("AZURE_STORAGE_SAS_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        if sas_token.is_none() && (account_name.is_none() || account_key.is_none()) {
            return None;
        }
        let container = std::env::var("AZURE_STORAGE_CONTAINER")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "send-blobs".into());
        Some(Self {
            endpoint: endpoint.trim_end_matches('/').to_owned(),
            container: container.trim().to_owned(),
            account_name: account_name.map(|s| s.trim().to_owned()),
            account_key: account_key.map(|s| s.trim().to_owned()),
            sas_token: sas_token.map(|s| s.trim().trim_start_matches('?').to_owned()),
        })
    }
}

pub struct AzureBlobObjectStore {
    client: Client,
    origin: String,
    base_path: String,
    container: String,
    account_name: Option<String>,
    account_key: Option<String>,
    sas_token: Option<String>,
}

fn now_epoch_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn encode_blob_path(key: &str) -> String {
    key.trim_start_matches('/')
        .split('/')
        .map(|seg| {
            let mut out = String::with_capacity(seg.len());
            for &b in seg.as_bytes() {
                if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                    out.push(b as char);
                } else {
                    use std::fmt::Write as _;
                    let _ = write!(out, "%{b:02X}");
                }
            }
            out
        })
        .collect::<Vec<_>>()
        .join("/")
}

fn sign_shared_key(
    account: &str,
    key_b64: &str,
    method: &str,
    canonical_resource: &str,
    xms_headers: &BTreeMap<String, String>,
    content_length: &str,
    content_type: &str,
) -> Result<String, StoreError> {
    let xms = xms_headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}"))
        .collect::<Vec<_>>()
        .join("\n");
    let sts = format!(
        "{}\n\n\n{}\n\n{}\n\n\n\n\n\n\n{}\n{}",
        method.to_ascii_uppercase(),
        content_length,
        content_type,
        xms,
        canonical_resource
    );
    let key_bytes = Base64::decode_vec(key_b64.trim())
        .map_err(|e| StoreError::Internal(format!("invalid AZURE_STORAGE_ACCOUNT_KEY: {e}")))?;
    let mut mac = HmacSha256::new_from_slice(&key_bytes)
        .map_err(|_| StoreError::Internal("Azure HMAC error".into()))?;
    mac.update(sts.as_bytes());
    let sig = Base64::encode_string(&mac.finalize().into_bytes());
    Ok(format!("SharedKey {account}:{sig}"))
}

impl AzureBlobObjectStore {
    pub fn new(config: AzureBlobStoreConfig) -> Result<Self, StoreError> {
        let parsed = Url::parse(&config.endpoint)
            .map_err(|e| StoreError::Internal(format!("invalid AZURE_STORAGE_ENDPOINT: {e}")))?;
        let origin = parsed.origin().ascii_serialization();
        let base_path = parsed.path().trim_end_matches('/').to_owned();
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            client,
            origin,
            base_path,
            container: config.container,
            account_name: config.account_name,
            account_key: config.account_key,
            sas_token: config
                .sas_token
                .map(|s| s.trim().trim_start_matches('?').to_owned())
                .filter(|s| !s.is_empty()),
        })
    }

    fn resolve_url_and_resource(&self, key: &str) -> (String, String) {
        let path = format!(
            "{}/{}/{}",
            self.base_path,
            encode_blob_path(&self.container),
            encode_blob_path(key)
        );
        let url = match self.sas_token {
            Some(ref sas) if !sas.is_empty() => format!("{}{path}?{sas}", self.origin),
            _ => format!("{}{path}", self.origin),
        };
        let account = self.account_name.as_deref().unwrap_or("");
        let has_account_prefix = !account.is_empty()
            && (self.base_path == format!("/{account}")
                || self.base_path.starts_with(&format!("/{account}/")));
        let canonical = if has_account_prefix {
            path
        } else {
            format!("/{account}{path}")
        };
        (url, canonical)
    }
}

#[async_trait]
impl ObjectStore for AzureBlobObjectStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError> {
        let (url, canonical) = self.resolve_url_and_resource(key);
        let date = format_rfc1123_date(now_epoch_sec());
        let mut xms = BTreeMap::new();
        xms.insert("x-ms-blob-type".into(), "BlockBlob".into());
        xms.insert("x-ms-date".into(), date.clone());
        xms.insert("x-ms-version".into(), AZURE_BLOB_VERSION.into());
        let len_str = if bytes.is_empty() {
            String::new()
        } else {
            bytes.len().to_string()
        };
        let mut req = self
            .client
            .put(&url)
            .header("x-ms-blob-type", "BlockBlob")
            .header("x-ms-date", &date)
            .header("x-ms-version", AZURE_BLOB_VERSION)
            .header("content-type", "application/octet-stream")
            .header("content-length", bytes.len().to_string())
            .body(bytes);
        if self.sas_token.is_none()
            && let (Some(acc), Some(key_b64)) = (&self.account_name, &self.account_key)
        {
            let auth = sign_shared_key(
                acc,
                key_b64,
                "PUT",
                &canonical,
                &xms,
                &len_str,
                "application/octet-stream",
            )?;
            req = req.header("authorization", auth);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Azure Blob PUT failed: {e}")))?;
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Azure Blob PUT failed ({st}): {text}"
            )));
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let (url, canonical) = self.resolve_url_and_resource(key);
        let date = format_rfc1123_date(now_epoch_sec());
        let mut xms = BTreeMap::new();
        xms.insert("x-ms-date".into(), date.clone());
        xms.insert("x-ms-version".into(), AZURE_BLOB_VERSION.into());
        let mut req = self
            .client
            .get(&url)
            .header("x-ms-date", &date)
            .header("x-ms-version", AZURE_BLOB_VERSION);
        if self.sas_token.is_none()
            && let (Some(acc), Some(key_b64)) = (&self.account_name, &self.account_key)
        {
            let auth = sign_shared_key(acc, key_b64, "GET", &canonical, &xms, "", "")?;
            req = req.header("authorization", auth);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Azure Blob GET failed: {e}")))?;
        if res.status().as_u16() == 404 {
            return Ok(None);
        }
        if !res.status().is_success() {
            let st = res.status();
            let text = res.text().await.unwrap_or_default();
            return Err(StoreError::Internal(format!(
                "Azure Blob GET failed ({st}): {text}"
            )));
        }
        let data = res
            .bytes()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Some(data.to_vec()))
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        let (url, canonical) = self.resolve_url_and_resource(key);
        let date = format_rfc1123_date(now_epoch_sec());
        let mut xms = BTreeMap::new();
        xms.insert("x-ms-date".into(), date.clone());
        xms.insert("x-ms-version".into(), AZURE_BLOB_VERSION.into());
        let mut req = self
            .client
            .delete(&url)
            .header("x-ms-date", &date)
            .header("x-ms-version", AZURE_BLOB_VERSION);
        if self.sas_token.is_none()
            && let (Some(acc), Some(key_b64)) = (&self.account_name, &self.account_key)
        {
            let auth = sign_shared_key(acc, key_b64, "DELETE", &canonical, &xms, "", "")?;
            req = req.header("authorization", auth);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(format!("Azure Blob DELETE failed: {e}")))?;
        if res.status().as_u16() == 404 {
            return Ok(false);
        }
        if res.status().is_success() {
            return Ok(true);
        }
        let st = res.status();
        let text = res.text().await.unwrap_or_default();
        Err(StoreError::Internal(format!(
            "Azure Blob DELETE failed ({st}): {text}"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Bytes,
        extract::{Path, State},
        http::{HeaderMap, StatusCode},
        routing::put,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    type MockBlobs = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    #[tokio::test]
    async fn azure_blob_object_store_put_get_delete_with_shared_key() {
        let blobs: MockBlobs = Arc::new(Mutex::new(HashMap::new()));
        let app = Router::new()
            .route(
                "/send-blobs/{*key}",
                put(
                    |State(st): State<MockBlobs>,
                     Path(key): Path<String>,
                     headers: HeaderMap,
                     body: Bytes| async move {
                        let auth = headers
                            .get("authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("");
                        if !auth.starts_with("SharedKey devacct:") {
                            return StatusCode::FORBIDDEN;
                        }
                        if headers.get("x-ms-blob-type").and_then(|v| v.to_str().ok())
                            != Some("BlockBlob")
                        {
                            return StatusCode::BAD_REQUEST;
                        }
                        st.lock().unwrap().insert(key, body.to_vec());
                        StatusCode::CREATED
                    },
                )
                .get(
                    |State(st): State<MockBlobs>, Path(key): Path<String>| async move {
                        match st.lock().unwrap().get(&key).cloned() {
                            Some(data) => (StatusCode::OK, data),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    },
                )
                .delete(
                    |State(st): State<MockBlobs>, Path(key): Path<String>| async move {
                        if st.lock().unwrap().remove(&key).is_some() {
                            StatusCode::ACCEPTED
                        } else {
                            StatusCode::NOT_FOUND
                        }
                    },
                ),
            )
            .with_state(blobs);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = AzureBlobObjectStore::new(AzureBlobStoreConfig {
            endpoint: format!("http://{addr}"),
            container: "send-blobs".into(),
            account_name: Some("devacct".into()),
            account_key: Some(Base64::encode_string(b"0123456789abcdef0123456789abcdef")),
            sas_token: None,
        })
        .unwrap();

        store
            .put("envelopes/bucket1/env1", b"cipher-bytes".to_vec())
            .await
            .unwrap();
        assert_eq!(
            store
                .get("envelopes/bucket1/env1")
                .await
                .unwrap()
                .as_deref(),
            Some(b"cipher-bytes".as_slice())
        );
        assert!(store.delete("envelopes/bucket1/env1").await.unwrap());
        assert!(!store.delete("envelopes/bucket1/env1").await.unwrap());
        assert_eq!(store.get("envelopes/bucket1/env1").await.unwrap(), None);

        // Also exercise Container SAS token mode (no SharedKey Authorization header)
        let sas_store = AzureBlobObjectStore::new(AzureBlobStoreConfig {
            endpoint: format!("http://{addr}"),
            container: "send-blobs".into(),
            account_name: None,
            account_key: None,
            sas_token: Some("?sv=2023-11-03&sig=test".into()),
        })
        .unwrap();
        let (sas_url, _) = sas_store.resolve_url_and_resource("envelopes/b/e");
        assert!(sas_url.ends_with("/send-blobs/envelopes/b/e?sv=2023-11-03&sig=test"));
        assert!(
            sas_store
                .get("envelopes/b/missing")
                .await
                .unwrap()
                .is_none()
        );
    }
}
