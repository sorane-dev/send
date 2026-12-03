// SPDX-License-Identifier: MIT OR Apache-2.0
//! S3/GCS-compatible `ObjectStore` implementation backed by `send_crypto::sigv4::presign_s3_url`.

use async_trait::async_trait;
use reqwest::Client;
use send_crypto::sigv4::{S3PresignConfig, presign_s3_url};
use send_relay_core::kvs::ObjectStore;
use send_relay_core::store::StoreError;
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub struct S3ObjectStore {
    config: S3PresignConfig,
    client: Client,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

impl S3ObjectStore {
    pub fn new(config: S3PresignConfig) -> Result<Self, StoreError> {
        let client = Client::builder()
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self { config, client })
    }
}

#[async_trait]
impl ObjectStore for S3ObjectStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError> {
        let mut extra = BTreeMap::new();
        extra.insert("content-type".into(), "application/octet-stream".into());
        let signed = presign_s3_url(
            &self.config,
            "PUT",
            key,
            120,
            &BTreeMap::new(),
            &extra,
            now_ms(),
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut req = self.client.put(&signed.url).body(bytes);
        for (k, v) in &signed.signed_headers {
            req = req.header(k, v);
        }
        let res = req
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "S3ObjectStore PUT failed ({})",
                res.status()
            )));
        }
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        let signed = presign_s3_url(
            &self.config,
            "GET",
            key,
            120,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now_ms(),
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let res = self
            .client
            .get(&signed.url)
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if res.status().as_u16() == 404 {
            return Ok(None);
        }
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "S3ObjectStore GET failed ({})",
                res.status()
            )));
        }
        let bytes = res
            .bytes()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Some(bytes.to_vec()))
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        let signed = presign_s3_url(
            &self.config,
            "DELETE",
            key,
            120,
            &BTreeMap::new(),
            &BTreeMap::new(),
            now_ms(),
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let res = self
            .client
            .delete(&signed.url)
            .send()
            .await
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if res.status().as_u16() == 404 {
            return Ok(false);
        }
        if !res.status().is_success() {
            return Err(StoreError::Internal(format!(
                "S3ObjectStore DELETE failed ({})",
                res.status()
            )));
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Router,
        body::Bytes,
        extract::{Path, State},
        http::StatusCode,
        routing::put,
    };
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::net::TcpListener;

    type MockObjects = Arc<Mutex<HashMap<String, Vec<u8>>>>;

    #[tokio::test]
    async fn s3_object_store_put_get_delete_against_mock_server() {
        let objects: MockObjects = Arc::new(Mutex::new(HashMap::new()));
        let app = Router::new()
            .route(
                "/test-bucket/{*key}",
                put(
                    |State(st): State<MockObjects>, Path(key): Path<String>, body: Bytes| async move {
                        st.lock().unwrap().insert(key, body.to_vec());
                        StatusCode::OK
                    },
                )
                .get(
                    |State(st): State<MockObjects>, Path(key): Path<String>| async move {
                        match st.lock().unwrap().get(&key).cloned() {
                            Some(data) => (StatusCode::OK, data),
                            None => (StatusCode::NOT_FOUND, Vec::new()),
                        }
                    },
                )
                .delete(
                    |State(st): State<MockObjects>, Path(key): Path<String>| async move {
                        if st.lock().unwrap().remove(&key).is_some() {
                            StatusCode::NO_CONTENT
                        } else {
                            StatusCode::NOT_FOUND
                        }
                    },
                ),
            )
            .with_state(objects);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let store = S3ObjectStore::new(S3PresignConfig {
            endpoint: format!("http://{addr}"),
            bucket: "test-bucket".into(),
            region: "us-east-1".into(),
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            force_path_style: true,
        })
        .unwrap();

        assert_eq!(store.get("envelopes/b1/e1").await.unwrap(), None);
        store
            .put("envelopes/b1/e1", b"offloaded-ciphertext".to_vec())
            .await
            .unwrap();
        assert_eq!(
            store.get("envelopes/b1/e1").await.unwrap().as_deref(),
            Some(b"offloaded-ciphertext".as_slice())
        );
        assert!(store.delete("envelopes/b1/e1").await.unwrap());
        assert!(!store.delete("envelopes/b1/e1").await.unwrap());
    }
}
