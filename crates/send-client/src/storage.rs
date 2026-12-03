// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use base64ct::Base64;
use reqwest::Method;
use send_crypto::chunked::DEFAULT_BLOB_CHUNK_SIZE;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Read, time::Duration};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageBucket {
    pub id: String,
    pub label: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub force_path_style: bool,
    pub max_file_bytes: u64,
    pub active: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct StorageBuckets {
    pub buckets: Vec<StorageBucket>,
    pub default_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct StorageBucketRegistration {
    pub label: String,
    pub endpoint: String,
    pub bucket: String,
    pub region: String,
    pub force_path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
}

pub struct FileUpload<'a, R> {
    pub filename: &'a str,
    pub mime_type: &'a str,
    pub size: u64,
    pub source: R,
    pub storage_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct UploadReservation {
    upload_id: String,
    part_grant: Option<String>,
}

#[derive(Deserialize)]
struct SignedPart {
    upload_url: String,
    part_grant: Option<String>,
    #[serde(default)]
    required_headers: HashMap<String, String>,
}

impl SendClient {
    async fn storage_request<T: DeserializeOwned>(
        &self,
        signer: &Es256SigningKeyPair,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<T, ClientError> {
        let headers = self.auth_headers(signer).await?;
        let mut request = self
            .http
            .request(method, format!("{}/{path}", self.relay_base))
            .headers(headers);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await?;
        let status = response.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        Ok(response.json().await?)
    }

    pub async fn storage_buckets(
        &self,
        identity: &IdentityBundle,
    ) -> Result<StorageBuckets, ClientError> {
        self.storage_request(&identity.signing, Method::GET, "storage/buckets", None)
            .await
    }

    pub async fn register_storage_bucket(
        &self,
        identity: &IdentityBundle,
        input: &StorageBucketRegistration,
    ) -> Result<StorageBucket, ClientError> {
        #[derive(Deserialize)]
        struct Registered {
            bucket: StorageBucket,
        }
        let response: Registered = self
            .storage_request(
                &identity.signing,
                Method::POST,
                "storage/buckets",
                Some(serde_json::to_value(input)?),
            )
            .await?;
        Ok(response.bucket)
    }

    pub async fn set_default_storage_bucket(
        &self,
        identity: &IdentityBundle,
        id: Option<&str>,
    ) -> Result<(), ClientError> {
        let _: Value = self
            .storage_request(
                &identity.signing,
                Method::PATCH,
                "storage/buckets",
                Some(json!({"storage_id": id})),
            )
            .await?;
        Ok(())
    }

    pub async fn disable_storage_bucket(
        &self,
        identity: &IdentityBundle,
        id: &str,
    ) -> Result<(), ClientError> {
        let _: Value = self
            .storage_request(
                &identity.signing,
                Method::DELETE,
                "storage/buckets",
                Some(json!({"storage_id": id})),
            )
            .await?;
        Ok(())
    }

    /// Transfers a known-size source in one pass and sends the envelope through the same relay.
    pub async fn send_file(
        &self,
        sender: &IdentityBundle,
        recipient: &KeyHash,
        upload: FileUpload<'_, impl Read>,
    ) -> Result<SendResult, ClientError> {
        let FileUpload {
            filename,
            mime_type,
            size,
            mut source,
            storage_id,
        } = upload;
        if size > 10_000_000_000 {
            return Err(ChunkCryptoError::InvalidLayout.into());
        }
        let manifest = self.get_manifest(recipient).await?;
        if let Some(first) = manifest.relays.iter().min_by_key(|relay| relay.priority)
            && first.url.trim_end_matches('/') != self.relay_base
        {
            return Err(ClientError::Malformed(
                "select the recipient relay before sending a file".into(),
            ));
        }
        let doc_id = format!("doc_{}", random_hex(12));
        let blob_id = random_hex(32);
        let chunk_size = DEFAULT_BLOB_CHUNK_SIZE as u64;
        let count = size.div_ceil(chunk_size).max(1);
        let storage = &self.blob_http;
        let mut input = json!({
            "blob_id": blob_id, "total_size_bytes": size + count * 16,
            "part_size_bytes": chunk_size + 16, "recipients": [recipient]
        });
        if let Some(id) = storage_id {
            input["storage_id"] = json!(id);
        }
        let reservation: UploadReservation = self
            .storage_request(
                &sender.signing,
                Method::POST,
                "blobs/multipart/initiate",
                Some(input),
            )
            .await?;
        let upload_id = &reservation.upload_id;
        let mut grant = reservation.part_grant;

        let transfer = async {
            let mut encryptor = ChunkEncryptor::new(&doc_id, chunk_size);
            let mut completed = Vec::new();
            let mut plain = vec![0; size.min(chunk_size) as usize];
            let mut remaining = size;
            for part in 1..=count {
                let len = remaining.min(chunk_size) as usize;
                source.read_exact(&mut plain[..len])?;
                remaining -= len as u64;
                let ciphertext = encryptor.encrypt_chunk(&plain[..len], part == count)?;
                let checksum = Base64::encode_string(&Sha256::digest(&ciphertext));
                let sign_body = json!({
                    "blob_id": blob_id, "upload_id": upload_id, "part_number": part,
                    "part_size_bytes": ciphertext.len(), "sha256_base64": checksum,
                });
                let etag = self
                    .put_part(&sender.signing, storage, &sign_body, ciphertext, &mut grant)
                    .await?;
                completed.push(json!({"part_number": part, "etag": etag}));
            }
            if source.read(&mut [0])? != 0 {
                return Err(ClientError::Malformed("attachment size changed".into()));
            }
            let mut reference = encryptor.finish(filename.into(), mime_type.into());
            reference.cipher_sha256 = Some(reference.blob_id.0);
            reference.blob_id = blob_id.parse()?;
            let completion =
                json!({"blob_id": blob_id, "upload_id": upload_id, "parts": completed});
            for attempt in 0..3 {
                let result = self
                    .storage_request::<Value>(
                        &sender.signing,
                        Method::POST,
                        "blobs/multipart/complete",
                        Some(completion.clone()),
                    )
                    .await;
                match result {
                    Ok(_) => break,
                    Err(ClientError::RelayStatus { status: 502, .. } | ClientError::Http(_))
                        if attempt < 2 =>
                    {
                        tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
                    }
                    Err(error) => return Err(error),
                }
            }
            Ok(reference)
        }
        .await;

        let reference = match transfer {
            Ok(reference) => reference,
            Err(error) => {
                let _ = self
                    .storage_request::<Value>(
                        &sender.signing,
                        Method::POST,
                        "blobs/multipart/abort",
                        Some(json!({"blob_id": blob_id, "upload_id": upload_id})),
                    )
                    .await;
                return Err(error);
            }
        };
        let payload = DeliveryPayload {
            kind: "document".into(),
            filename: Some(filename.into()),
            body: DeliveryBody::Blob {
                blob_ref: Box::new(reference),
            },
            expires_at: None,
            act: None,
        };
        let (envelope_id, envelope) = seal_delivery_envelope(
            &sender.signing,
            &manifest,
            &doc_id,
            "application/json",
            &payload,
            None,
            now_sec(),
        )?;
        let response = self
            .http
            .post(format!("{}/submit", self.relay_base))
            .headers(self.auth_headers(&sender.signing).await?)
            .header(CONTENT_TYPE, "application/cose")
            .header("x-delivery-recipient-bucket", recipient.to_string())
            .body(envelope)
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Err(ClientError::RelayStatus {
                status: status.as_u16(),
                body: response.text().await.unwrap_or_default(),
            });
        }
        let body: Value = response.json().await?;
        let submission_receipt = body
            .get("submission_receipt")
            .filter(|value| !value.is_null())
            .cloned()
            .map(serde_json::from_value)
            .transpose()?;
        Ok(SendResult {
            envelope_id,
            submission_receipt,
        })
    }

    async fn put_part(
        &self,
        sender: &Es256SigningKeyPair,
        storage: &reqwest::Client,
        sign_body: &Value,
        ciphertext: Vec<u8>,
        grant: &mut Option<String>,
    ) -> Result<String, ClientError> {
        for attempt in 0..3 {
            let mut signed = None;
            if let Some(token) = grant.as_ref() {
                let mut body = sign_body.clone();
                body["part_grant"] = json!(token);
                let response = self
                    .http
                    .post(format!("{}/blobs/multipart/presign-part", self.relay_base))
                    .json(&body)
                    .send()
                    .await?;
                if response.status().is_success() {
                    signed = Some(response.json().await?);
                } else if response.status().as_u16() == 401 {
                    *grant = None;
                } else {
                    return Err(ClientError::RelayStatus {
                        status: response.status().as_u16(),
                        body: response.text().await.unwrap_or_default(),
                    });
                }
            }
            let signed: SignedPart = match signed {
                Some(signed) => signed,
                None => {
                    self.storage_request(
                        sender,
                        Method::POST,
                        "blobs/multipart/presign-part",
                        Some(sign_body.clone()),
                    )
                    .await?
                }
            };
            if signed.part_grant.is_some() {
                *grant = signed.part_grant;
            }
            let mut request = storage.put(signed.upload_url).body(ciphertext.clone());
            for (key, value) in signed.required_headers {
                request = request.header(key, value);
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => {
                    return response
                        .headers()
                        .get("etag")
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_owned)
                        .ok_or_else(|| {
                            ClientError::Malformed("storage response missing ETag".into())
                        });
                }
                Ok(response) => {
                    let status = response.status().as_u16();
                    if attempt == 2 || (status != 403 && status != 429 && status < 500) {
                        return Err(ClientError::RelayStatus {
                            status,
                            body: String::new(),
                        });
                    }
                }
                Err(error) if attempt == 2 => return Err(error.into()),
                Err(_) => {}
            }
            tokio::time::sleep(Duration::from_millis(200 << attempt)).await;
        }
        unreachable!("part upload returns at the final attempt")
    }
}
