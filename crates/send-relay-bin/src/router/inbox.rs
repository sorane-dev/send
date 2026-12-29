// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) fn notification_endpoint(
    raw: &str,
    trusted_hosts: &HashSet<String>,
) -> Option<url::Url> {
    let url = validate_notification_url(raw).ok()?;
    let host = url.host_str()?.trim_end_matches('.');
    if url.port().is_some() || !trusted_hosts.contains(host) {
        return None;
    }
    Some(url)
}

pub(super) static WEBHOOK_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);

pub(super) async fn dispatch_webhook_notifications(
    state: &AppState,
    _opts: &RouterOptions,
    recipient_bucket: &KeyHash,
    event_type: &str,
    envelope_ids: &[EnvelopeId],
    timestamp_ms: u64,
) {
    let Ok(subs) = state.store.list_subscriptions(recipient_bucket).await else {
        return;
    };
    let webhooks: Vec<NotificationSubscription> = subs
        .into_iter()
        .filter(|s| s.channel == NotificationChannel::Webhook)
        .collect();
    if webhooks.is_empty() {
        return;
    }
    let payload_bytes = match serde_json::to_vec(&serde_json::json!({
        "specversion": "1.0",
        "id": format!("evt_{}", random_hex(12)),
        "source": state.relay_public_url,
        "type": event_type,
        "time": now_iso(timestamp_ms),
        "datacontenttype": "application/json",
        "data": {
            "recipient_bucket": recipient_bucket,
            "envelope_ids": envelope_ids,
            "timestamp_ms": timestamp_ms,
        }
    })) {
        Ok(b) => b,
        Err(_) => return,
    };
    for sub in webhooks {
        let Some(endpoint) = notification_endpoint(&sub.endpoint, &state.notification_hosts) else {
            continue;
        };
        let Ok(permit) = WEBHOOK_PERMITS.try_acquire() else {
            break;
        };
        let body = payload_bytes.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(client) = pinned_https_client(endpoint.as_str()).await else {
                return;
            };
            let mut req = client
                .post(endpoint)
                .header("content-type", "application/cloudevents+json");
            if let Some(secret) = sub.webhook_secret.as_deref() {
                let sig = sign_webhook_hmac_hex(secret, &body);
                let header_val = format!("sha256={sig}");
                req = req
                    .header("x-sorane-signature-256", &header_val)
                    .header("x-delivery-signature-256", header_val);
            }
            let _ = req.body(body).send().await;
        });
    }
}

#[derive(Deserialize)]
pub(super) struct SubmitQuery {
    #[serde(default)]
    recipient_bucket: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct SubmitJsonItem {
    envelope_id: EnvelopeId,
    envelope: String,
}

#[derive(Deserialize)]
pub(super) struct SubmitJsonReq {
    recipient_bucket: KeyHash,
    items: Vec<SubmitJsonItem>,
}

pub(super) async fn post_submit(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Query(query): Query<SubmitQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let sender_auth =
        if headers.contains_key("x-delivery-did") || headers.contains_key(header::AUTHORIZATION) {
            match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
                Ok(auth) => {
                    if let Err(r) = auth.require_scope(&[DelegationScope::EnvelopeSend]) {
                        return r;
                    }
                    Some(auth)
                }
                Err(r) => return r,
            }
        } else {
            None
        };
    let sender_bucket = sender_auth.as_ref().map(|a| a.bucket);

    let ctype = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();

    let (recipient_bucket, items): (KeyHash, Vec<(EnvelopeId, Vec<u8>)>) =
        if ctype == "application/cose" {
            let bucket_raw = headers
                .get("x-delivery-recipient-bucket")
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .or_else(|| {
                    query
                        .recipient_bucket
                        .as_deref()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                });
            let Some(bucket_hdr) = bucket_raw else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
            };
            let Ok(bucket) = bucket_hdr.parse::<KeyHash>() else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
            };
            if body.is_empty() {
                return err_json(StatusCode::BAD_REQUEST, "invalid_envelope");
            }
            if body.len() > MAX_COSE_BINARY_BYTES {
                return err_json(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
            }
            let hash: [u8; 32] = Sha256::digest(&body).into();
            (
                bucket,
                vec![(EnvelopeId(Digest32::from_bytes(hash)), body.to_vec())],
            )
        } else {
            let Ok(req) = serde_json::from_slice::<SubmitJsonReq>(&body) else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_json");
            };
            if req.items.is_empty() || req.items.len() > 50 {
                return err_json(StatusCode::BAD_REQUEST, "invalid_items");
            }
            let mut parsed = Vec::with_capacity(req.items.len());
            for item in req.items {
                let Some(b64) = item
                    .envelope
                    .strip_prefix("sdd1:")
                    .or_else(|| item.envelope.strip_prefix("spot1:"))
                else {
                    return err_json(StatusCode::BAD_REQUEST, "invalid_envelope");
                };
                let Ok(raw) = Base64UrlUnpadded::decode_vec(b64) else {
                    return err_json(StatusCode::BAD_REQUEST, "invalid_envelope");
                };
                if raw.len() > MAX_COSE_BINARY_BYTES {
                    return err_json(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
                }
                let actual_hash: [u8; 32] = Sha256::digest(&raw).into();
                if actual_hash != *item.envelope_id.0.as_bytes() {
                    return err_json(StatusCode::BAD_REQUEST, "envelope_hash_mismatch");
                }
                parsed.push((item.envelope_id, raw));
            }
            (req.recipient_bucket, parsed)
        };

    if !opts.allow_public_submit && sender_bucket.is_none() {
        return err_json(StatusCode::FORBIDDEN, "public_submit_disabled");
    }
    let recipient_bucket_str = recipient_bucket.to_string();
    if let Some(ref allowed) = opts.allowed_recipient_buckets
        && !allowed.contains(&recipient_bucket_str)
    {
        return err_json(StatusCode::FORBIDDEN, "recipient_not_allowed");
    }
    if let Some(resp) =
        check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &recipient_bucket_str)
    {
        return resp;
    }
    if let Some(sb) = sender_bucket {
        let sb_str = sb.to_string();
        if let Some(resp) = check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &sb_str)
        {
            return resp;
        }
    }

    if let Err(resp) = enforce_intake_policy(
        &state,
        &opts,
        &recipient_bucket,
        &headers,
        sender_auth.as_ref(),
        "POST:/api/delivery/v1/submit",
        Some(&items),
    )
    .await
    {
        return resp;
    }

    let ms = now_ms();
    let item_ids: Vec<EnvelopeId> = items.iter().map(|(id, _)| *id).collect();
    let mut pending = Vec::with_capacity(items.len());
    let mut acknowledged = Vec::new();
    for item in items {
        match state
            .store
            .list_receipts(&item.0, Some(recipient_bucket))
            .await
        {
            Ok(records)
                if records
                    .iter()
                    .any(|record| record.delivery_receipt.is_some()) =>
            {
                acknowledged.push(item.0);
            }
            Ok(_) => pending.push(item),
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }
    let (accepted, mut duplicates) = if pending.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        match state.store.count_inbox(&recipient_bucket).await {
            Ok(cnt) if cnt >= MAX_ENVELOPES_PER_BUCKET => {
                return err_json(StatusCode::TOO_MANY_REQUESTS, "inbox_quota_exceeded");
            }
            Ok(_) => {}
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
        match state
            .store
            .put_envelopes(&recipient_bucket, pending, ms)
            .await
        {
            Ok(v) => v,
            Err(StoreError::InboxQuotaExceeded) => {
                return err_json(StatusCode::TOO_MANY_REQUESTS, "inbox_quota_exceeded");
            }
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    };
    let peer_addr = peer.map(|Extension(ConnectInfo(a))| a);
    let actor_str = sender_bucket
        .map(|b| b.to_string())
        .or_else(|| Some(recipient_bucket_str.clone()));
    for eid in &accepted {
        record_access_audit_rust(
            &opts,
            &headers,
            peer_addr,
            AccessAuditEventType::Submit,
            eid.to_string(),
            actor_str.clone(),
        );
    }
    opts.audit_log.record(
        CryptoAuditEvent::new(ms, "submit", "allowed", active_profile_label(&opts))
            .with_alg(did_alg_name(state.relay_key.did()))
            .with_bucket(&recipient_bucket_str),
    );
    duplicates.extend(acknowledged);

    let mut submission_receipts = Vec::with_capacity(item_ids.len());
    for eid in &item_ids {
        if let Ok(records) = state.store.list_receipts(eid, Some(recipient_bucket)).await
            && let Some(existing) = records.into_iter().next()
            && (existing.recipient_bucket != recipient_bucket
                || existing.submission_receipt.is_some())
        {
            if existing.recipient_bucket == recipient_bucket
                && sender_bucket.is_some()
                && existing.sender_bucket == sender_bucket
            {
                submission_receipts.extend(existing.submission_receipt);
            }
            continue;
        }
        let mut subject = serde_json::json!({
            "id": sender_bucket.unwrap_or(recipient_bucket),
            "envelope_id": eid,
            "recipient_bucket": recipient_bucket,
            "submitted_at": ms,
            "relay_url": state.relay_public_url,
        });
        if let Some(d) = sender_auth.as_ref().and_then(|a| a.delegated.as_ref())
            && let Some(map) = subject.as_object_mut()
        {
            map.insert("actor_key_hash".into(), serde_json::json!(d.actor_bucket));
            map.insert(
                "delegation_digest".into(),
                serde_json::json!(d.delegation_digest),
            );
        }
        let Ok(vc) = issue_receipt_credential(
            "SubmissionReceiptCredential",
            subject,
            state.relay_key.as_ref(),
            &now_iso(ms),
            None,
        ) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "receipt_issue_failed");
        };
        if state
            .store
            .upsert_receipt(
                eid,
                recipient_bucket,
                sender_bucket,
                Some(vc.clone()),
                None,
                None,
                ms,
            )
            .await
            .is_ok()
        {
            submission_receipts.push(vc);
        }
    }

    if !accepted.is_empty() {
        state.stream_hub.publish(
            &recipient_bucket,
            StreamEvent::InboxUpdated {
                recipient_bucket,
                envelope_ids: accepted.clone(),
                timestamp_ms: ms,
            },
        );
        dispatch_webhook_notifications(
            &state,
            &opts,
            &recipient_bucket,
            "dev.sorane.delivery.inbox.updated",
            &accepted,
            ms,
        )
        .await;
    }

    Json(serde_json::json!({
        "ok": true,
        "recipient_bucket": recipient_bucket,
        "accepted": accepted,
        "duplicates": duplicates,
        "submission_receipt": submission_receipts.first(),
        "submission_receipts": submission_receipts,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct InboxQuery {
    #[serde(default)]
    since: u64,
    cursor: Option<String>,
}

pub(super) async fn get_inbox(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<InboxQuery>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::InboxRead]) {
        return r;
    }
    let (did, bucket) = (auth.did, auth.bucket);
    let cursor = match q.cursor.as_deref() {
        Some(raw) => {
            let parsed = raw.split_once(':').and_then(|(time, id)| {
                Some((time.parse::<u64>().ok()?, id.parse::<EnvelopeId>().ok()?))
            });
            let Some(cursor) = parsed.filter(|(time, _)| *time <= i64::MAX as u64) else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_cursor");
            };
            Some(cursor)
        }
        None => None,
    };
    if q.since > i64::MAX as u64 {
        return err_json(StatusCode::BAD_REQUEST, "invalid_since");
    }
    let Ok(mut items) = state.store.list_inbox(&bucket, q.since, cursor).await else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let next_cursor = if items.len() > INBOX_PAGE_SIZE {
        items.truncate(INBOX_PAGE_SIZE);
        items
            .last()
            .map(|item| format!("{}:{}", item.received_at, item.envelope_id.0.to_hex()))
    } else {
        None
    };
    let formatted: Vec<_> = items
        .into_iter()
        .map(|it| {
            serde_json::json!({
                "envelope_id": it.envelope_id,
                "recipient_bucket": it.recipient_bucket,
                "envelope": format!("sdd1:{}", Base64UrlUnpadded::encode_string(&it.cose_bytes)),
                "received_at": it.received_at,
            })
        })
        .collect();
    Json(serde_json::json!({
        "recipient_did": did,
        "recipient_bucket": bucket,
        "items": formatted,
        "next_cursor": next_cursor,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct AckReq {
    envelope_ids: Vec<EnvelopeId>,
    #[serde(default)]
    blob_ids: Vec<BlobId>,
    #[serde(default)]
    recipient_receipts: HashMap<EnvelopeId, serde_json::Value>,
    #[serde(default)]
    recipient_receipt: Option<serde_json::Value>,
}

pub(super) async fn post_inbox_ack(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(mut req): Json<AckReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::InboxAck]) {
        return r;
    }
    if req.envelope_ids.len() > MAX_ACK_ITEMS || req.blob_ids.len() > MAX_ACK_ITEMS {
        return err_json(StatusCode::BAD_REQUEST, "too_many_ack_items");
    }
    let mut parsed_receipts: HashMap<EnvelopeId, DeliveryReceiptCredential> =
        HashMap::with_capacity(req.recipient_receipts.len());
    for (eid, raw_vc) in req.recipient_receipts.drain() {
        let Ok(vc) = serde_json::from_value::<DeliveryReceiptCredential>(raw_vc) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_receipt");
        };
        parsed_receipts.insert(eid, vc);
    }
    if let Some(raw_single_vc) = req.recipient_receipt.take() {
        let Ok(single_vc) = serde_json::from_value::<DeliveryReceiptCredential>(raw_single_vc)
        else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_receipt");
        };
        if let Some(eid_str) = single_vc
            .credential_subject
            .get("envelope_id")
            .and_then(|v| v.as_str())
            && let Ok(eid) = eid_str.parse::<EnvelopeId>()
        {
            parsed_receipts.entry(eid).or_insert(single_vc);
        }
    }

    let (caller_did, caller_bucket) = (auth.did.clone(), auth.bucket);
    for (eid, vc) in &parsed_receipts {
        let issuer_ok = if let Some(ref d) = auth.delegated {
            vc.issuer == d.actor_did
                && vc
                    .credential_subject
                    .get("acted_on_behalf_of")
                    .and_then(|v| v.as_str())
                    == Some(caller_did.as_str())
                && vc
                    .credential_subject
                    .get("delegation_digest")
                    .and_then(|v| v.as_str())
                    == Some(d.delegation_digest.to_hex().as_str())
        } else {
            vc.issuer == caller_did
        };
        if vc.vc_type.get(1).map(String::as_str) != Some("RecipientReceiptCredential")
            || verify_receipt_credential_with_policy(vc, None, Some(&opts.agility_policy), true)
                .is_err()
            || !issuer_ok
            || vc
                .credential_subject
                .get("envelope_id")
                .and_then(|v| v.as_str())
                != Some(&eid.0.to_hex())
        {
            return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_receipt");
        }
    }

    let ms = now_ms();
    let mut delivery_receipts = Vec::new();
    let mut sender_receipt_notify: HashMap<KeyHash, Vec<EnvelopeId>> = HashMap::new();
    let mut acknowledged = Vec::new();
    let mut seen = HashSet::new();
    for eid in &req.envelope_ids {
        if !seen.insert(*eid) {
            continue;
        }
        let Ok(records) = state.store.list_receipts(eid, Some(caller_bucket)).await else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
        };
        if let Some(issued) = records
            .into_iter()
            .find_map(|record| record.delivery_receipt)
        {
            acknowledged.push(*eid);
            delivery_receipts.push(issued);
            continue;
        }
        match state.store.has_envelope(&caller_bucket, eid).await {
            Ok(true) => {}
            Ok(false) => continue,
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
        let mut subject = serde_json::json!({
            "id": caller_bucket,
            "envelope_id": eid,
            "recipient_bucket": caller_bucket,
            "acked_at": ms,
            "relay_url": state.relay_public_url,
        });
        if let Some(ref d) = auth.delegated
            && let Some(map) = subject.as_object_mut()
        {
            map.insert(
                "acked_by_actor_key_hash".into(),
                serde_json::json!(d.actor_bucket),
            );
            map.insert(
                "delegation_digest".into(),
                serde_json::json!(d.delegation_digest),
            );
        }
        let Ok(vc) = issue_receipt_credential(
            "RelayDeliveryReceiptCredential",
            subject,
            state.relay_key.as_ref(),
            &now_iso(ms),
            None,
        ) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "receipt_signing_failed");
        };
        let rec_vc = parsed_receipts.get(eid).cloned();
        let Ok(saved) = state
            .store
            .upsert_receipt(eid, caller_bucket, None, None, Some(vc.clone()), rec_vc, ms)
            .await
        else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
        };
        let Some(issued) = saved.delivery_receipt else {
            continue;
        };
        if issued == vc
            && let Some(sb) = saved.sender_bucket
        {
            state.stream_hub.publish(
                &sb,
                StreamEvent::ReceiptIssued {
                    recipient_bucket: sb,
                    envelope_ids: vec![*eid],
                    timestamp_ms: ms,
                },
            );
            sender_receipt_notify.entry(sb).or_default().push(*eid);
        }
        delivery_receipts.push(issued);
        acknowledged.push(*eid);
    }
    if !acknowledged.is_empty() {
        let caller_str = caller_bucket.to_string();
        let bucket_holds =
            opts.compliance
                .get_active_legal_holds(ComplianceTargetKind::KeyHash, &caller_str, ms);
        let inbox_snapshot = if !bucket_holds.is_empty()
            || acknowledged.iter().any(|eid| {
                !opts
                    .compliance
                    .get_active_legal_holds(ComplianceTargetKind::EnvelopeId, &eid.to_string(), ms)
                    .is_empty()
            }) {
            state
                .store
                .list_inbox(&caller_bucket, 0, None)
                .await
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        for eid in &acknowledged {
            let eid_str = eid.to_string();
            let mut holds = opts.compliance.get_active_legal_holds(
                ComplianceTargetKind::EnvelopeId,
                &eid_str,
                ms,
            );
            holds.extend(bucket_holds.iter().cloned());
            if let Some(max_exp) = holds.iter().map(|h| h.expires_at).max()
                && let Some(env) = inbox_snapshot.iter().find(|e| e.envelope_id == *eid)
            {
                opts.compliance.preserve_evidence(
                    send_relay_core::compliance::PreservedEvidenceRecord {
                        preserve_id: random_hex(16),
                        target_kind: ComplianceTargetKind::EnvelopeId,
                        target_id: eid_str,
                        recipient_bucket: Some(caller_str.clone()),
                        payload_json: serde_json::to_string(env).unwrap_or_default(),
                        preserved_at: ms,
                        expires_at: max_exp,
                    },
                );
            }
        }
    }
    let removed = match state
        .store
        .ack_envelopes(&caller_bucket, &acknowledged)
        .await
    {
        Ok(ids) => ids.len(),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    let mut blobs_deleted = 0usize;
    if !acknowledged.is_empty() {
        for bid in &req.blob_ids {
            let bid_str = bid.to_string();
            let blob_holds =
                opts.compliance
                    .get_active_legal_holds(ComplianceTargetKind::BlobId, &bid_str, ms);
            if let Some(max_exp) = blob_holds.iter().map(|h| h.expires_at).max() {
                opts.compliance.preserve_evidence(
                    send_relay_core::compliance::PreservedEvidenceRecord {
                        preserve_id: random_hex(16),
                        target_kind: ComplianceTargetKind::BlobId,
                        target_id: bid_str,
                        recipient_bucket: Some(caller_bucket.to_string()),
                        payload_json: serde_json::json!({ "blob_id": bid }).to_string(),
                        preserved_at: ms,
                        expires_at: max_exp,
                    },
                );
                continue;
            }
            let owner_opt = state
                .store
                .get_blob_meta(bid)
                .await
                .ok()
                .flatten()
                .map(|m| m.owner);
            if let Ok(send_relay_core::store::BlobAckOutcome::Deleted) =
                state.store.ack_blob_recipient(bid, &caller_bucket).await
            {
                blobs_deleted += 1;
                if let Some(owner) = owner_opt
                    && let Ok((s3, prefix)) = resolve_s3_config(&state, &opts, &owner, None).await
                {
                    let key = s3_key_for_blob(bid, prefix.as_deref());
                    s3_delete_blob_best_effort(&opts, &s3, &key, ms).await;
                }
            }
        }
    }

    for (sb, eids) in sender_receipt_notify {
        dispatch_webhook_notifications(
            &state,
            &opts,
            &sb,
            "dev.sorane.delivery.receipt.issued",
            &eids,
            ms,
        )
        .await;
    }

    Json(serde_json::json!({
        "ok": true,
        "removed": removed,
        "blobs_deleted": blobs_deleted,
        "delivery_receipts": delivery_receipts,
    }))
    .into_response()
}

#[derive(Deserialize)]
pub(super) struct StreamQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Clone)]
pub(super) struct StreamAuthorization {
    token: Option<String>,
    deadline: tokio::time::Instant,
}

impl StreamAuthorization {
    async fn permits(&self, state: &AppState, bucket: KeyHash, send: bool) -> bool {
        if tokio::time::Instant::now() >= self.deadline {
            return false;
        }
        let Some(token) = self.token.as_deref() else {
            return true;
        };
        authenticate_headers(
            state,
            &DelegatedSessionStore,
            &HeaderMap::new(),
            Some(token),
        )
        .await
        .is_ok_and(|auth| {
            auth.bucket == bucket
                && auth.require_scope(&[DelegationScope::InboxRead]).is_ok()
                && (!send || auth.require_scope(&[DelegationScope::EnvelopeSend]).is_ok())
        })
    }
}

pub(super) async fn get_inbox_stream(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<StreamQuery>,
    ws: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let ws = ws.ok();
    let is_ws = ws.is_some()
        || headers
            .get(header::UPGRADE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.eq_ignore_ascii_case("websocket"));
    if is_ws && (q.access_token.is_some() || q.token.is_some()) {
        return err_json(StatusCode::BAD_REQUEST, "ws_query_token_forbidden");
    }
    let has_auth_attempt = headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key("x-delivery-did")
        || (!is_ws && q.access_token.is_some());

    let authorization = StreamAuthorization {
        deadline: tokio::time::Instant::now() + Duration::from_millis(CHALLENGE_TTL_MS),
        token: headers
            .get(header::AUTHORIZATION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .or(q.access_token.as_deref())
            .filter(|s| s.starts_with("sdd_sess_"))
            .map(str::to_owned),
    };

    let pre_auth = if has_auth_attempt || ws.is_none() {
        match authenticate_headers(
            &state,
            &delegated_sessions,
            &headers,
            q.access_token.as_deref(),
        )
        .await
        {
            Ok(auth) => {
                if let Err(r) = auth.require_scope(&[DelegationScope::InboxRead]) {
                    return r;
                }
                let can_send = auth
                    .delegated
                    .as_ref()
                    .is_none_or(|d| d.scopes.contains(&DelegationScope::EnvelopeSend));
                Some((auth.did, auth.bucket, can_send))
            }
            Err(r) => return r,
        }
    } else {
        None
    };

    if let Some(upgrade) = ws {
        return upgrade
            .max_frame_size(MAX_COSE_BINARY_BYTES + 32)
            .max_message_size(MAX_COSE_BINARY_BYTES + 32)
            .on_upgrade(move |socket| handle_ws(socket, state, pre_auth, authorization));
    }

    let (_, bucket, _) = pre_auth.expect("SSE requires pre-authentication");
    let Some(rx) = state.stream_hub.subscribe(bucket) else {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "stream_limit_exceeded");
    };
    let stream = futures_util::stream::unfold(
        (rx, state, authorization),
        move |(mut rx, state, authorization)| async move {
            let ev = loop {
                let next = tokio::time::timeout(Duration::from_secs(5), rx.recv()).await;
                if !authorization.permits(&state, bucket, false).await {
                    return None;
                }
                if let Ok(event) = next {
                    break event?;
                }
            };
            let outgoing: Result<Event, Infallible> = match ev {
                StreamEvent::InboxUpdated {
                    recipient_bucket,
                    envelope_ids,
                    timestamp_ms,
                } => Ok(Event::default()
                    .event("dev.sorane.delivery.inbox.updated")
                    .data(
                        serde_json::json!({
                            "recipient_bucket": recipient_bucket,
                            "envelope_ids": envelope_ids,
                            "timestamp_ms": timestamp_ms,
                        })
                        .to_string(),
                    )),
                StreamEvent::ReceiptIssued {
                    recipient_bucket,
                    envelope_ids,
                    timestamp_ms,
                } => Ok(Event::default()
                    .event("dev.sorane.delivery.receipt.issued")
                    .data(
                        serde_json::json!({
                            "recipient_bucket": recipient_bucket,
                            "envelope_ids": envelope_ids,
                            "timestamp_ms": timestamp_ms,
                        })
                        .to_string(),
                    )),
                StreamEvent::EphemeralCose(bytes) => Ok(Event::default()
                    .event("dev.sorane.delivery.ephemeral.cose")
                    .data(Base64UrlUnpadded::encode_string(&bytes))),
            };
            Some((outgoing, (rx, state, authorization)))
        },
    );
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

pub(super) async fn handle_ws(
    socket: WebSocket,
    state: AppState,
    pre_auth: Option<(DidJwk, KeyHash, bool)>,
    authorization: StreamAuthorization,
) {
    let (mut sender, mut receiver) = socket.split();
    let (b, can_send) = if let Some((_, b, can_send)) = pre_auth {
        (b, can_send)
    } else {
        let Ok(Some(Ok(WsMessage::Text(txt)))) =
            tokio::time::timeout(Duration::from_secs(5), receiver.next()).await
        else {
            return;
        };
        let Ok(auth_msg) = serde_json::from_str::<serde_json::Value>(&txt) else {
            return;
        };
        let did = auth_msg.get("did").and_then(|v| v.as_str()).unwrap_or("");
        let nonce = auth_msg.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
        let sig = auth_msg.get("sig").and_then(|v| v.as_str()).unwrap_or("");
        let Ok((_, b)) =
            verify_challenge_credentials(state.store.as_ref(), did, nonce, sig, now_ms()).await
        else {
            let _ = sender.close().await;
            return;
        };
        let _ = sender
            .send(WsMessage::Text(
                serde_json::json!({ "type": "auth_ok", "bucket": b })
                    .to_string()
                    .into(),
            ))
            .await;
        (b, true)
    };

    let Some(mut rx) = state.stream_hub.subscribe(b) else {
        return;
    };
    let mut recheck = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = recheck.tick() => {
                if !authorization.permits(&state, b, false).await { break; }
            }
            event = rx.recv() => {
                let Some(ev) = event else { break; };
                if !authorization.permits(&state, b, false).await { break; }
                let msg = match ev {
                    StreamEvent::EphemeralCose(bytes) => WsMessage::Binary(bytes.into()),
                    StreamEvent::InboxUpdated { envelope_ids, timestamp_ms, .. } => {
                        WsMessage::Text(serde_json::json!({
                            "type": "inbox_updated",
                            "envelope_ids": envelope_ids,
                            "timestamp_ms": timestamp_ms,
                        }).to_string().into())
                    }
                    StreamEvent::ReceiptIssued { envelope_ids, timestamp_ms, .. } => {
                        WsMessage::Text(serde_json::json!({
                            "type": "receipt_issued",
                            "envelope_ids": envelope_ids,
                            "timestamp_ms": timestamp_ms,
                        }).to_string().into())
                    }
                };
                if sender.send(msg).await.is_err() {
                    break;
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(WsMessage::Binary(data))) if data.len() > 32 && data.len() <= 32 + MAX_COSE_BINARY_BYTES => {
                        if !can_send || !authorization.permits(&state, b, true).await {
                            let _ = sender
                                .send(WsMessage::Text(
                                    serde_json::json!({ "type": "error", "error": "insufficient_delegation_scope" })
                                        .to_string()
                                        .into(),
                                ))
                                .await;
                            continue;
                        }
                        let mut target = [0u8; 32];
                        target.copy_from_slice(&data[..32]);
                        let target_bucket = KeyHash(Digest32::from_bytes(target));
                        if permit_unproved_intake(&state, &target_bucket).await {
                            state.stream_hub.publish(&target_bucket, StreamEvent::EphemeralCose(data[32..].to_vec()));
                        }
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

pub(super) async fn post_ephemeral(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::EnvelopeSend]) {
        return r;
    }
    let Some(bucket_hdr) = headers
        .get("x-delivery-recipient-bucket")
        .and_then(|v| v.to_str().ok())
    else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
    };
    let Ok(target_bucket) = bucket_hdr.trim().parse::<KeyHash>() else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
    };
    if body.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_envelope");
    }
    if body.len() > MAX_COSE_BINARY_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    }
    let ephemeral_bytes = body.to_vec();
    let ephemeral_env = [(
        EnvelopeId(Digest32::from_bytes(
            Sha256::digest(&ephemeral_bytes).into(),
        )),
        ephemeral_bytes.clone(),
    )];
    if let Err(response) = enforce_intake_policy(
        &state,
        &opts,
        &target_bucket,
        &headers,
        Some(&auth),
        "POST:/api/delivery/v1/inbox/ephemeral",
        Some(&ephemeral_env),
    )
    .await
    {
        return response;
    }
    let delivered = state
        .stream_hub
        .publish(&target_bucket, StreamEvent::EphemeralCose(ephemeral_bytes));
    Json(serde_json::json!({ "ok": true, "recipient_bucket": target_bucket, "delivered": delivered })).into_response()
}

#[derive(Deserialize)]
pub(super) struct CreateSubReq {
    channel: NotificationChannel,
    endpoint: String,
    #[serde(default)]
    p256dh: Option<String>,
    #[serde(default)]
    auth: Option<String>,
    #[serde(default)]
    webhook_secret: Option<String>,
    #[serde(default)]
    subscription_id: Option<String>,
}

pub(super) async fn post_subscription(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<CreateSubReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let bucket = auth.bucket;
    if notification_endpoint(&req.endpoint, &state.notification_hosts).is_none() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_notification_endpoint");
    }
    let sub_id = match req.subscription_id {
        Some(id) => {
            if !(4..=64).contains(&id.len())
                || !id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            {
                return err_json(StatusCode::BAD_REQUEST, "invalid_subscription_id");
            }
            id
        }
        None => format!("sub_{}", random_hex(12)),
    };
    if req.p256dh.as_deref().is_some_and(|s| s.len() > 512)
        || req.auth.as_deref().is_some_and(|s| s.len() > 512)
        || req.webhook_secret.as_deref().is_some_and(|s| s.len() > 512)
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_subscription_field");
    }
    let sub = NotificationSubscription {
        subscription_id: sub_id.clone(),
        recipient_bucket: bucket,
        channel: req.channel,
        endpoint: req.endpoint,
        p256dh: req.p256dh,
        auth: req.auth,
        webhook_secret: req.webhook_secret,
        created_at: now_ms(),
    };
    match state.store.put_subscription(sub.clone()).await {
        Ok(true) => Json(serde_json::json!({
            "ok": true,
            "subscription": {
                "subscription_id": sub.subscription_id,
                "recipient_bucket": sub.recipient_bucket,
                "channel": sub.channel,
                "endpoint": sub.endpoint,
                "created_at": sub.created_at,
            }
        }))
        .into_response(),
        Ok(false) => err_json(StatusCode::TOO_MANY_REQUESTS, "subscription_limit_exceeded"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

pub(super) async fn list_subscriptions(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::NotificationRead]) {
        return r;
    }
    let bucket = auth.bucket;
    let Ok(subs) = state.store.list_subscriptions(&bucket).await else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let safe: Vec<_> = subs
        .into_iter()
        .map(|s| {
            serde_json::json!({
                "subscription_id": s.subscription_id,
                "recipient_bucket": s.recipient_bucket,
                "channel": s.channel,
                "endpoint": s.endpoint,
                "created_at": s.created_at,
            })
        })
        .collect();
    Json(serde_json::json!({ "ok": true, "recipient_bucket": bucket, "subscriptions": safe }))
        .into_response()
}

#[derive(Deserialize)]
pub(super) struct DeleteSubQuery {
    #[serde(default)]
    subscription_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct DeleteSubReq {
    #[serde(default)]
    subscription_id: Option<String>,
}

pub(super) async fn delete_subscription(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Query(q): Query<DeleteSubQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let sub_id = q
        .subscription_id
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            serde_json::from_slice::<DeleteSubReq>(&body)
                .ok()
                .and_then(|r| r.subscription_id)
                .filter(|s| !s.trim().is_empty())
        });
    let Some(subscription_id) = sub_id else {
        return err_json(StatusCode::BAD_REQUEST, "missing_subscription_id");
    };
    let bucket = auth.bucket;
    match state
        .store
        .delete_subscription(&bucket, &subscription_id)
        .await
    {
        Ok(true) => Json(serde_json::json!({ "ok": true, "deleted": true })).into_response(),
        Ok(false) => err_json(StatusCode::NOT_FOUND, "subscription_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
pub(super) struct ReceiptQuery {
    recipient_bucket: Option<KeyHash>,
}

pub(super) async fn get_receipt(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(envelope_id): Path<EnvelopeId>,
    Query(query): Query<ReceiptQuery>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::InboxRead]) {
        return r;
    }
    let caller = auth.bucket;
    let records = async {
        if query.recipient_bucket.is_none() {
            let owned = state
                .store
                .list_receipts(&envelope_id, Some(caller))
                .await?;
            if !owned.is_empty() {
                return Ok(owned);
            }
        }
        state
            .store
            .list_receipts(&envelope_id, query.recipient_bucket)
            .await
    }
    .await;
    let records = match records {
        Ok(records) if records.is_empty() => {
            return err_json(StatusCode::NOT_FOUND, "receipt_not_found");
        }
        Ok(records) => records,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    let owned = records
        .iter()
        .find(|record| record.recipient_bucket == caller);
    let mut sent = records
        .iter()
        .filter(|record| record.sender_bucket == Some(caller));
    let rec = if let Some(record) = owned {
        record
    } else if let Some(record) = sent.next() {
        if sent.next().is_some() {
            return err_json(StatusCode::CONFLICT, "recipient_bucket_required");
        }
        record
    } else {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    };
    let inconsistent = rec.submission_receipt.as_ref().is_some_and(|receipt| {
        receipt
            .credential_subject
            .get("recipient_bucket")
            .and_then(|v| v.as_str())
            != Some(rec.recipient_bucket.0.to_hex().as_str())
    });
    if inconsistent || (rec.recipient_bucket != caller && rec.sender_bucket != Some(caller)) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    Json(serde_json::json!({
        "ok": true,
        "envelope_id": rec.envelope_id,
        "recipient_bucket": rec.recipient_bucket,
        "sender_bucket": rec.sender_bucket,
        "submission_receipt": rec.submission_receipt,
        "delivery_receipt": rec.delivery_receipt,
        "recipient_receipt": rec.recipient_receipt,
        "updated_at": rec.updated_at,
    }))
    .into_response()
}
