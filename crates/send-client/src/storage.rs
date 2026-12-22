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
    async fn storage_request<T: DeserializeOwned, S: CoseSigner + ?Sized>(
        &self,
        signer: &S,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, ClientError> {
        let headers = self.auth_headers(signer).await?;
        let mut request = self
            .http
            .request(method, format!("{}/{path}", self.relay_base))
            .headers(headers);
        if let Some(body) = body {
            request = request.json(body);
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
        let body = serde_json::to_value(input)?;
        let response: Registered = self
            .storage_request(
                &identity.signing,
                Method::POST,
                "storage/buckets",
                Some(&body),
            )
            .await?;
        Ok(response.bucket)
    }

    pub async fn set_default_storage_bucket(
        &self,
        identity: &IdentityBundle,
        id: Option<&str>,
    ) -> Result<(), ClientError> {
        let body = json!({"storage_id": id});
        let _: Value = self
            .storage_request(
                &identity.signing,
                Method::PATCH,
                "storage/buckets",
                Some(&body),
            )
            .await?;
        Ok(())
    }

    pub async fn disable_storage_bucket(
        &self,
        identity: &IdentityBundle,
        id: &str,
    ) -> Result<(), ClientError> {
        let body = json!({"storage_id": id});
        let _: Value = self
            .storage_request(
                &identity.signing,
                Method::DELETE,
                "storage/buckets",
                Some(&body),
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
        let initiate_res: Result<UploadReservation, ClientError> = self
            .storage_request(
                &sender.signing,
                Method::POST,
                "blobs/multipart/initiate",
                Some(&input),
            )
            .await;

        let reference = match initiate_res {
            Ok(reservation) => {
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
                            .storage_request::<Value, _>(
                                &sender.signing,
                                Method::POST,
                                "blobs/multipart/complete",
                                Some(&completion),
                            )
                            .await;
                        match result {
                            Ok(_) => break,
                            Err(
                                ClientError::RelayStatus { status: 502, .. } | ClientError::Http(_),
                            ) if attempt < 2 => {
                                tokio::time::sleep(Duration::from_millis(250 << attempt)).await;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    Ok(reference)
                }
                .await;

                match transfer {
                    Ok(reference) => reference,
                    Err(error) => {
                        let abort_body = json!({"blob_id": blob_id, "upload_id": upload_id});
                        let _ = self
                            .storage_request::<Value, _>(
                                &sender.signing,
                                Method::POST,
                                "blobs/multipart/abort",
                                Some(&abort_body),
                            )
                            .await;
                        return Err(error);
                    }
                }
            }
            // Fall back to direct encrypted PUT /blobs/{sha256} when relay has no S3 multipart
            // configured (e.g. local SQLite relay or Cloudflare Workers R2 direct storage).
            Err(ClientError::RelayStatus {
                status: 404 | 501, ..
            }) if storage_id.is_none() && size <= 25 * 1024 * 1024 => {
                let mut encryptor = ChunkEncryptor::new(&doc_id, chunk_size);
                let mut ciphertext_all = Vec::with_capacity((size + count * 16) as usize);
                let mut plain = vec![0; size.min(chunk_size) as usize];
                let mut remaining = size;
                for part in 1..=count {
                    let len = remaining.min(chunk_size) as usize;
                    source.read_exact(&mut plain[..len])?;
                    remaining -= len as u64;
                    let chunk = encryptor.encrypt_chunk(&plain[..len], part == count)?;
                    ciphertext_all.extend_from_slice(&chunk);
                }
                if source.read(&mut [0])? != 0 {
                    return Err(ClientError::Malformed("attachment size changed".into()));
                }
                let reference = encryptor.finish(filename.into(), mime_type.into());
                let put_url = format!("{}/blobs/{}", self.relay_base, reference.blob_id);
                let headers = self.auth_headers(&sender.signing).await?;
                let resp = self
                    .http
                    .put(&put_url)
                    .headers(headers)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header("x-delivery-recipients", recipient.to_string())
                    .body(ciphertext_all)
                    .send()
                    .await?;
                let status = resp.status();
                if !status.is_success() {
                    return Err(ClientError::RelayStatus {
                        status: status.as_u16(),
                        body: resp.text().await.unwrap_or_default(),
                    });
                }
                reference
            }
            Err(error) => return Err(error),
        };
        let plain_sha256_hex = reference.plain_sha256.0.to_hex();
        let payload = DeliveryPayload {
            kind: "document".into(),
            filename: Some(filename.into()),
            body: DeliveryBody::Blob {
                blob_ref: Box::new(reference),
            },
            call_id: None,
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
            doc_sha256: Some(plain_sha256_hex),
            submission_receipt,
        })
    }

    async fn put_part<S: CoseSigner + ?Sized>(
        &self,
        sender: &S,
        storage: &reqwest::Client,
        sign_body: &Value,
        ciphertext: Vec<u8>,
        grant: &mut Option<String>,
    ) -> Result<String, ClientError> {
        // Convert once into a template RequestBuilder holding a refcounted in-memory Body so
        // retries perform O(1) zero-copy clones instead of copying the 5 MiB chunk per attempt.
        let template = storage.put("http://placeholder.invalid").body(ciphertext);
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
                        Some(sign_body),
                    )
                    .await?
                }
            };
            if signed.part_grant.is_some() {
                *grant = signed.part_grant;
            }
            let use_ssrf = self.validate_presigned_url(&signed.upload_url)?;
            let mut request = template
                .try_clone()
                .ok_or_else(|| ClientError::Malformed("in-memory part body not cloneable".into()))?
                .build()?;
            *request.url_mut() = reqwest::Url::parse(&signed.upload_url)
                .map_err(|e| ClientError::Malformed(format!("invalid upload_url: {e}")))?;
            for (key, value) in signed.required_headers {
                let name = HeaderName::from_bytes(key.as_bytes())
                    .map_err(|e| ClientError::Malformed(e.to_string()))?;
                let val = HeaderValue::from_str(&value)
                    .map_err(|e| ClientError::Malformed(e.to_string()))?;
                request.headers_mut().insert(name, val);
            }
            let exec_client = if use_ssrf { &self.ssrf_http } else { storage };
            match exec_client.execute(request).await {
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

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::{Body, Bytes, to_bytes};
    use axum::extract::{Request, State};
    use axum::http::{StatusCode, header};
    use axum::response::{IntoResponse, Response};
    use axum::{Json, Router};
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct Fixture {
        manifest: Option<Value>,
        profile: Option<Value>,
        default_id: Option<String>,
        reservation: Option<Value>,
        parts: BTreeMap<u64, Bytes>,
        failed_put: Option<Bytes>,
        renewed_grant: bool,
        completed: usize,
        aborted: usize,
        envelope: Vec<u8>,
    }

    async fn handle(State(state): State<Arc<Mutex<Fixture>>>, request: Request) -> Response {
        let (head, body) = request.into_parts();
        let data = to_bytes(body, 8 * 1024 * 1024).await.unwrap();
        let body = serde_json::from_slice::<Value>(&data).unwrap_or(Value::Null);
        let path = head.uri.path();
        let authorized = head.headers.contains_key("x-delivery-sig");
        let host = head.headers[header::HOST].to_str().unwrap();
        let mut state = state.lock().unwrap();
        let result = match path.trim_start_matches("/api/delivery/v1") {
            "/challenge" => json!({"nonce": "fixture-challenge"}),
            "/storage/buckets" => {
                assert!(authorized);
                match head.method {
                    Method::POST => {
                        assert_eq!(body["access_key_id"], "fixture-access");
                        let profile = json!({
                            "id": "fixture-bucket", "label": body["label"], "endpoint": body["endpoint"],
                            "bucket": body["bucket"], "region": body["region"], "forcePathStyle": true,
                            "maxFileBytes": 5_000_000_000u64, "active": true,
                        });
                        state.profile = Some(profile.clone());
                        json!({"bucket": profile})
                    }
                    Method::PATCH => {
                        state.default_id = body["storage_id"].as_str().map(str::to_owned);
                        json!({"ok": true})
                    }
                    Method::DELETE => {
                        assert_eq!(body["storage_id"], "fixture-bucket");
                        state.profile.as_mut().unwrap()["active"] = json!(false);
                        json!({"ok": true})
                    }
                    Method::GET => json!({
                        "buckets": state.profile.iter().collect::<Vec<_>>(),
                        "default_id": state.default_id,
                    }),
                    _ => return StatusCode::METHOD_NOT_ALLOWED.into_response(),
                }
            }
            "/blobs/multipart/initiate" => {
                assert!(authorized);
                assert_eq!(body["storage_id"], "fixture-bucket");
                state.reservation = Some(body);
                json!({"upload_id": "fixture-upload", "part_grant": "expired-grant"})
            }
            "/blobs/multipart/presign-part" => {
                assert_eq!(
                    body["blob_id"],
                    state.reservation.as_ref().unwrap()["blob_id"]
                );
                assert_eq!(body["upload_id"], "fixture-upload");
                let part = body["part_number"].as_u64().unwrap();
                let grant = body["part_grant"].as_str();
                if grant == Some("expired-grant") {
                    assert!(!authorized);
                    return StatusCode::UNAUTHORIZED.into_response();
                }
                if grant == Some("fresh-grant") {
                    assert!(!authorized);
                    state.renewed_grant = true;
                } else {
                    assert!(authorized);
                }
                json!({
                    "upload_url": format!("http://{host}/parts/{part}"),
                    "required_headers": {"x-fixture-checksum": body["sha256_base64"]},
                    "part_grant": "fresh-grant",
                })
            }
            "/parts/1" | "/parts/2" => {
                assert!(!authorized);
                assert_eq!(
                    head.headers["x-fixture-checksum"].to_str().unwrap(),
                    Base64::encode_string(&Sha256::digest(&data))
                );
                let part = path.rsplit('/').next().unwrap().parse().unwrap();
                if part == 1 {
                    if let Some(first) = state.failed_put.as_ref() {
                        assert_eq!(*first, data);
                    } else {
                        state.failed_put = Some(data);
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                }
                state.parts.insert(part, data);
                return (StatusCode::OK, [("etag", "\"fixture-etag\"")], "").into_response();
            }
            "/blobs/multipart/complete" => {
                assert!(authorized);
                assert_eq!(body["parts"].as_array().unwrap().len(), 2);
                assert_eq!(body["parts"][1]["part_number"], 2);
                assert_eq!(body["parts"][1]["etag"], "\"fixture-etag\"");
                state.completed += 1;
                if state.completed == 1 {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                json!({"ok": true})
            }
            "/blobs/multipart/abort" => {
                assert!(authorized);
                assert_eq!(body["upload_id"], "fixture-upload");
                state.aborted += 1;
                json!({"ok": true})
            }
            "/submit" => {
                assert!(authorized);
                assert_eq!(state.completed, 2);
                state.envelope = data.to_vec();
                json!({"ok": true})
            }
            "/object" => {
                assert!(!authorized);
                return Body::from(
                    state
                        .parts
                        .values()
                        .flat_map(|part| part.iter().copied())
                        .collect::<Vec<_>>(),
                )
                .into_response();
            }
            path if path.ends_with("/presign-download") => {
                assert!(authorized);
                assert!(
                    path.contains(
                        state.reservation.as_ref().unwrap()["blob_id"]
                            .as_str()
                            .unwrap()
                    )
                );
                json!({"download_url": format!("http://{host}/object")})
            }
            path if path.starts_with("/manifests/") => {
                if head.method == Method::PUT {
                    state.manifest = Some(body);
                    json!({"ok": true})
                } else {
                    state.manifest.clone().unwrap()
                }
            }
            _ => return StatusCode::NOT_FOUND.into_response(),
        };
        Json(result).into_response()
    }

    #[tokio::test]
    async fn storage_round_trip_refreshes_grant_retries_the_same_bytes_and_aborts_bad_input() {
        let state = Arc::new(Mutex::new(Fixture::default()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = SendClient::new(format!(
            "http://{}/api/delivery/v1",
            listener.local_addr().unwrap()
        ));
        let app = Router::new().fallback(handle).with_state(state.clone());
        let relay = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let sender = IdentityBundle::generate().unwrap();
        let recipient = IdentityBundle::generate().unwrap();
        let recipient_key = recipient.key_hash().unwrap();
        client.publish_manifest(&recipient, 1).await.unwrap();
        let profile = client
            .register_storage_bucket(
                &sender,
                &StorageBucketRegistration {
                    label: "Test bucket".into(),
                    endpoint: "https://fixture.example".into(),
                    bucket: "attachments".into(),
                    region: "auto".into(),
                    force_path_style: true,
                    access_key_id: "fixture-access".into(),
                    secret_access_key: "fixture-secret".into(),
                },
            )
            .await
            .unwrap();
        assert_eq!(profile.id, "fixture-bucket");
        client
            .set_default_storage_bucket(&sender, Some(&profile.id))
            .await
            .unwrap();
        assert_eq!(
            client
                .storage_buckets(&sender)
                .await
                .unwrap()
                .default_id
                .as_deref(),
            Some("fixture-bucket")
        );

        let mut plain = vec![0x17; DEFAULT_BLOB_CHUNK_SIZE];
        plain.extend_from_slice(b"second part");
        let sent = client
            .send_file(
                &sender,
                &recipient_key,
                FileUpload {
                    filename: "data.bin",
                    mime_type: "application/octet-stream",
                    size: plain.len() as u64,
                    source: plain.as_slice(),
                    storage_id: Some(&profile.id),
                },
            )
            .await
            .unwrap();
        let envelope = state.lock().unwrap().envelope.clone();
        let opened = open_delivery_envelope(
            &envelope,
            &[&recipient.encryption],
            recipient.signing.did(),
            None,
            now_sec(),
        )
        .unwrap();
        assert_eq!(opened.envelope_id, sent.envelope_id);
        let DeliveryBody::Blob { blob_ref } = opened.payload.body else {
            panic!("missing blob")
        };
        assert_eq!(blob_ref.chunk_count, Some(2));
        assert!(blob_ref.cipher_sha256.is_some());
        assert_ne!(blob_ref.cipher_sha256, Some(blob_ref.blob_id.0));
        let mut downloaded = Vec::new();
        client
            .download_blob_to_writer(
                &recipient,
                &blob_ref,
                &opened.doc_id,
                None,
                TrustLevel::SelfAsserted,
                &mut downloaded,
            )
            .await
            .unwrap();
        assert_eq!(downloaded, plain);

        let error = client
            .send_file(
                &sender,
                &recipient_key,
                FileUpload {
                    filename: "truncated.bin",
                    mime_type: "application/octet-stream",
                    size: 2,
                    source: &b"x"[..],
                    storage_id: Some(&profile.id),
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(error, ClientError::Io(_)));
        client
            .set_default_storage_bucket(&sender, None)
            .await
            .unwrap();
        client
            .disable_storage_bucket(&sender, &profile.id)
            .await
            .unwrap();
        let buckets = client.storage_buckets(&sender).await.unwrap();
        assert!(buckets.default_id.is_none());
        assert!(!buckets.buckets[0].active);
        let state = state.lock().unwrap();
        assert_eq!(state.aborted, 1);
        assert!(state.renewed_grant);
        relay.abort();
    }
}
