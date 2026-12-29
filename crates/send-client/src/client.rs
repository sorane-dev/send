// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub struct SendClient {
    pub(crate) http: reqwest::Client,
    pub(crate) ssrf_http: reqwest::Client,
    pub(crate) blob_http: reqwest::Client,
    pub(crate) relay_base: String,
}

pub(crate) fn now_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

pub(crate) fn random_hex(bytes_len: usize) -> String {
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

    pub(crate) async fn auth_headers<S: CoseSigner + ?Sized>(
        &self,
        kp: &S,
    ) -> Result<HeaderMap, ClientError> {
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
