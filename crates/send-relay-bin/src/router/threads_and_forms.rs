// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) fn is_valid_thread_token(s: &str) -> bool {
    (4..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn next_thread_status(
    current: DeliveryThreadStatus,
    kind: DeliveryThreadMessageKind,
) -> DeliveryThreadStatus {
    if current == DeliveryThreadStatus::Accepted {
        return DeliveryThreadStatus::Accepted;
    }
    match kind {
        DeliveryThreadMessageKind::Submission => match current {
            DeliveryThreadStatus::NeedsClarification | DeliveryThreadStatus::Escalated => {
                DeliveryThreadStatus::Resubmitted
            }
            _ => DeliveryThreadStatus::Submitted,
        },
        DeliveryThreadMessageKind::ValidationReport => current,
        DeliveryThreadMessageKind::ClarificationRequest => DeliveryThreadStatus::NeedsClarification,
        DeliveryThreadMessageKind::Handoff => DeliveryThreadStatus::Escalated,
        DeliveryThreadMessageKind::Acceptance => DeliveryThreadStatus::Accepted,
    }
}

pub(super) fn scope_for_thread_kind(kind: DeliveryThreadMessageKind) -> DelegationScope {
    match kind {
        DeliveryThreadMessageKind::Submission => DelegationScope::ThreadPostSubmission,
        DeliveryThreadMessageKind::ValidationReport => DelegationScope::ThreadPostValidationReport,
        DeliveryThreadMessageKind::ClarificationRequest => {
            DelegationScope::ThreadPostClarificationRequest
        }
        DeliveryThreadMessageKind::Handoff => DelegationScope::ThreadPostHandoff,
        DeliveryThreadMessageKind::Acceptance => DelegationScope::ThreadPostAcceptance,
    }
}

#[derive(Deserialize)]
pub(super) struct CreateThreadRequest {
    thread_id: String,
    procedure: String,
    #[serde(default)]
    participants: Vec<String>,
    #[serde(default)]
    message_id: Option<String>,
    #[serde(default)]
    envelope: Option<String>,
}

pub(super) async fn post_create_thread(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(body): Json<CreateThreadRequest>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::ThreadPostSubmission]) {
        return r;
    }
    let thread_id = body.thread_id.trim().to_owned();
    let procedure = body.procedure.trim().to_owned();
    if !is_valid_thread_token(&thread_id) || procedure.is_empty() || procedure.len() > 128 {
        return err_json(StatusCode::BAD_REQUEST, "invalid_thread_metadata");
    }
    let mut participants = vec![auth.bucket];
    for p in body.participants {
        let Ok(kh) = p.to_ascii_lowercase().parse::<KeyHash>() else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_participant_bucket");
        };
        if !participants.contains(&kh) {
            participants.push(kh);
        }
    }
    if participants.len() > MAX_THREAD_PARTICIPANTS {
        return err_json(StatusCode::BAD_REQUEST, "too_many_participants");
    }
    for bucket in participants.iter().filter(|bucket| **bucket != auth.bucket) {
        if !permit_unproved_intake(&state, bucket).await {
            return err_json(
                StatusCode::FORBIDDEN,
                "recipient_requires_intake_authorization",
            );
        }
    }
    let ms = now_ms();
    let initial_message = if body.envelope.is_some() || body.message_id.is_some() {
        let message_id = body.message_id.unwrap_or_default().trim().to_owned();
        let envelope = body.envelope.unwrap_or_default();
        if !is_valid_thread_token(&message_id) || envelope.is_empty() || envelope.len() > 256 * 1024
        {
            return err_json(StatusCode::BAD_REQUEST, "invalid_initial_message");
        }
        Some(DeliveryThreadMessage {
            message_id,
            thread_id: thread_id.clone(),
            sender_bucket: auth.bucket,
            kind: DeliveryThreadMessageKind::Submission,
            envelope,
            created_at: ms,
        })
    } else {
        None
    };

    let record = DeliveryThreadRecord {
        thread_id,
        procedure,
        participants,
        status: DeliveryThreadStatus::Submitted,
        created_at: ms,
        updated_at: ms,
    };
    match state
        .store
        .create_thread(record.clone(), initial_message)
        .await
    {
        Ok(ThreadCreateOutcome::Created) => (
            StatusCode::CREATED,
            Json(serde_json::json!({ "ok": true, "thread": record })),
        )
            .into_response(),
        Ok(ThreadCreateOutcome::Duplicate) => {
            err_json(StatusCode::CONFLICT, "thread_already_exists")
        }
        Ok(ThreadCreateOutcome::Full) => {
            err_json(StatusCode::INSUFFICIENT_STORAGE, "thread_store_full")
        }
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
pub(super) struct PostThreadMessageRequest {
    thread_id: String,
    message_id: String,
    kind: DeliveryThreadMessageKind,
    envelope: String,
    #[serde(default)]
    invite_bucket: Option<String>,
}

pub(super) async fn post_thread_message(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(body): Json<PostThreadMessageRequest>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let thread_id = body.thread_id.trim().to_owned();
    let message_id = body.message_id.trim().to_owned();
    if !is_valid_thread_token(&thread_id)
        || !is_valid_thread_token(&message_id)
        || body.envelope.is_empty()
        || body.envelope.len() > 256 * 1024
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_thread_message");
    }
    if let Err(r) = auth.require_scope(&[scope_for_thread_kind(body.kind)]) {
        return r;
    }
    let invite_bucket = if let Some(ref raw) = body.invite_bucket {
        if body.kind != DeliveryThreadMessageKind::Handoff {
            return err_json(StatusCode::BAD_REQUEST, "invite_requires_handoff");
        }
        let Ok(kh) = raw.to_ascii_lowercase().parse::<KeyHash>() else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_invite_bucket");
        };
        Some(kh)
    } else {
        None
    };
    let existing = match state.store.get_thread(&thread_id).await {
        Ok(Some(t)) => t,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "thread_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if !existing.participants.contains(&auth.bucket) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    if let Some(bucket) = invite_bucket
        && bucket != auth.bucket
        && !permit_unproved_intake(&state, &bucket).await
    {
        return err_json(
            StatusCode::FORBIDDEN,
            "recipient_requires_intake_authorization",
        );
    }
    let next_status = next_thread_status(existing.status, body.kind);
    let msg = DeliveryThreadMessage {
        message_id,
        thread_id,
        sender_bucket: auth.bucket,
        kind: body.kind,
        envelope: body.envelope,
        created_at: now_ms(),
    };
    match state
        .store
        .append_thread_message(msg, next_status, invite_bucket)
        .await
    {
        Ok(ThreadAppendOutcome::Appended { thread, duplicate }) => (
            if duplicate {
                StatusCode::OK
            } else {
                StatusCode::CREATED
            },
            Json(serde_json::json!({ "ok": true, "duplicate": duplicate, "thread": thread })),
        )
            .into_response(),
        Ok(ThreadAppendOutcome::NotFound) => err_json(StatusCode::NOT_FOUND, "thread_not_found"),
        Ok(ThreadAppendOutcome::Forbidden) => err_json(StatusCode::FORBIDDEN, "forbidden"),
        Ok(ThreadAppendOutcome::Full) => err_json(StatusCode::INSUFFICIENT_STORAGE, "thread_full"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
pub(super) struct GetThreadQuery {
    thread_id: String,
    #[serde(default)]
    since: u64,
}

pub(super) async fn get_thread_route(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<GetThreadQuery>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::ThreadRead]) {
        return r;
    }
    let thread_id = q.thread_id.trim();
    if !is_valid_thread_token(thread_id) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_thread_id");
    }
    let thread = match state.store.get_thread(thread_id).await {
        Ok(Some(t)) => t,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "thread_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if !thread.participants.contains(&auth.bucket) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let items = match state.store.list_thread_messages(thread_id, q.since).await {
        Ok(v) => v,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    Json(serde_json::json!({ "thread": thread, "items": items })).into_response()
}

#[derive(Deserialize)]
pub(super) struct ListThreadsQuery {
    #[serde(default)]
    status: Option<DeliveryThreadStatus>,
}

pub(super) async fn get_threads_list(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<ListThreadsQuery>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::ThreadRead]) {
        return r;
    }
    let items = match state
        .store
        .list_threads_for_participant(&auth.bucket, q.status)
        .await
    {
        Ok(v) => v,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    Json(serde_json::json!({ "recipient_bucket": auth.bucket, "items": items })).into_response()
}

pub(super) async fn get_self_export(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let manifest = state.store.get_manifest(&auth.bucket).await.ok().flatten();
    let inbox = state
        .store
        .list_inbox(&auth.bucket, 0, None)
        .await
        .unwrap_or_default();
    let subs = state
        .store
        .list_subscriptions(&auth.bucket)
        .await
        .unwrap_or_default();
    let safe_subs: Vec<serde_json::Value> = subs
        .into_iter()
        .map(|mut s| {
            s.webhook_secret = None;
            serde_json::to_value(s).unwrap_or_default()
        })
        .collect();
    let pending_ids: Vec<serde_json::Value> = inbox
        .into_iter()
        .map(|e| {
            serde_json::json!({
                "envelope_id": e.envelope_id,
                "received_at": e.received_at,
            })
        })
        .collect();
    Json(serde_json::json!({
        "ok": true,
        "exported_at_ms": now_ms(),
        "did": auth.did,
        "key_hash": auth.bucket,
        "manifest": manifest,
        "pending_envelope_ids": pending_ids,
        "notification_subscriptions": safe_subs,
    }))
    .into_response()
}

pub(super) async fn delete_self(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let ms = now_ms();
    let bucket_str = auth.bucket.to_string();
    if !opts
        .compliance
        .get_active_legal_holds(ComplianceTargetKind::KeyHash, &bucket_str, ms)
        .is_empty()
    {
        return err_json(StatusCode::LOCKED, "erasure_deferred_legal_hold");
    }
    let subs = state
        .store
        .list_subscriptions(&auth.bucket)
        .await
        .unwrap_or_default();
    let mut subs_deleted = 0usize;
    for sub in subs {
        if state
            .store
            .delete_subscription(&auth.bucket, &sub.subscription_id)
            .await
            .unwrap_or(false)
        {
            subs_deleted += 1;
        }
    }
    let pending = state
        .store
        .list_inbox(&auth.bucket, 0, None)
        .await
        .unwrap_or_default();
    let eids: Vec<EnvelopeId> = pending.into_iter().map(|e| e.envelope_id).collect();
    let envelopes_deleted = if eids.is_empty() {
        0
    } else {
        state
            .store
            .ack_envelopes(&auth.bucket, &eids)
            .await
            .map(|v| v.len())
            .unwrap_or(0)
    };
    Json(serde_json::json!({
        "ok": true,
        "deleted_at_ms": ms,
        "subscriptions_deleted": subs_deleted,
        "envelopes_deleted": envelopes_deleted,
    }))
    .into_response()
}

pub(super) const ONLINE_FORM_TOKEN_MAX_BYTES: usize = 64 * 1024;
pub(super) const ONLINE_FORMS_PER_PUBLISHER: usize = 64;
pub(super) const ONLINE_FORM_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone)]
pub(super) struct PublishedOnlineForm {
    did: String,
    token: String,
    expires_at: u64,
}

#[derive(Default)]
pub(super) struct OnlineFormStore {
    by_owner: std::sync::Mutex<HashMap<String, HashMap<String, PublishedOnlineForm>>>,
}

impl OnlineFormStore {
    fn put(&self, owner: &str, digest: &str, form: PublishedOnlineForm, now: u64) -> bool {
        let mut guard = self.by_owner.lock().unwrap_or_else(|e| e.into_inner());
        let forms = guard.entry(owner.to_string()).or_default();
        forms.retain(|_, v| v.expires_at > now);
        if forms.contains_key(digest) {
            return true;
        }
        if forms.len() >= ONLINE_FORMS_PER_PUBLISHER {
            return false;
        }
        forms.insert(digest.to_string(), form);
        true
    }

    fn get(&self, owner: &str, digest: &str, now: u64) -> Option<PublishedOnlineForm> {
        let mut guard = self.by_owner.lock().unwrap_or_else(|e| e.into_inner());
        let forms = guard.get_mut(owner)?;
        if let Some(found) = forms.get(digest)
            && found.expires_at > now
        {
            return Some(found.clone());
        }
        forms.remove(digest);
        if forms.is_empty() {
            guard.remove(owner);
        }
        None
    }
}

pub(super) fn parse_online_form_id(id: &str) -> Option<(String, String)> {
    if id.len() != 86
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return None;
    }
    let decoded = base64ct::Base64UrlUnpadded::decode_vec(id).ok()?;
    if decoded.len() != 64 || base64ct::Base64UrlUnpadded::encode_string(&decoded) != id {
        return None;
    }
    Some((hex::encode(&decoded[..32]), hex::encode(&decoded[32..])))
}

pub(super) async fn get_online_form(
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(forms): Extension<Arc<OnlineFormStore>>,
    Path(id): Path<String>,
) -> Response {
    let Some((owner, digest)) = parse_online_form_id(&id) else {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    };
    if let Some(resp) = check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &owner) {
        return resp;
    }
    let Some(published) = forms.get(&owner, &digest, now_ms()) else {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    };
    Json(serde_json::json!({
        "did": published.did,
        "token": published.token,
        "expires_at": published.expires_at,
    }))
    .into_response()
}

pub(super) async fn put_online_form(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(forms): Extension<Arc<OnlineFormStore>>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: axum::body::Bytes,
) -> Response {
    let Some((owner, digest)) = parse_online_form_id(&id) else {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    };
    if let Some(resp) = check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &owner) {
        return resp;
    }
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if auth.delegated.is_some() {
        return err_json(StatusCode::FORBIDDEN, "root_auth_required");
    }
    if auth.bucket.to_string() != owner {
        return err_json(StatusCode::FORBIDDEN, "wrong_form_owner");
    }
    if body.len() > ONLINE_FORM_TOKEN_MAX_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    }
    let Ok(token) = std::str::from_utf8(&body) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    let actual_digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(token.as_bytes()));
    if actual_digest != digest {
        return err_json(StatusCode::BAD_REQUEST, "form_digest_mismatch");
    }
    let (is_portal, encoded_cose) = if let Some(rest) = token.strip_prefix("sorane-portal:") {
        (true, rest)
    } else if let Some(rest) = token.strip_prefix("sorane-spot:") {
        (false, rest)
    } else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    if encoded_cose.is_empty()
        || !encoded_cose
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    }
    let Ok(cose_bytes) = base64ct::Base64UrlUnpadded::decode_vec(encoded_cose) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    let Ok(pub_jwk) = auth.did.decode_public_jwk() else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    let Ok(verified) = verify_cose_sign1(&cose_bytes, &pub_jwk, &[]) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    let Ok(form) = serde_json::from_slice::<serde_json::Value>(&verified.payload) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_signed_form");
    };
    let Ok(Some(manifest)) = state.store.get_manifest(&auth.bucket).await else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_form_recipient");
    };
    let expected_kid = format!("{}#root", auth.did.as_str());
    let valid_manifest = manifest.subject_did.as_str() == auth.did.as_str()
        && manifest.relays.len() == 1
        && matches!(
            manifest.relays[0].provider.as_str(),
            "cloudflare" | "custom"
        );
    let valid_recipient = if is_portal {
        let has_inline_faqs = form
            .get("faqs")
            .and_then(|v| v.as_array())
            .is_some_and(|a| !a.is_empty());
        let has_valid_faq_pack_ref = form
            .get("faq_pack_ref")
            .and_then(|v| v.as_object())
            .is_some_and(|r| {
                let url_ok = r.get("url").and_then(|v| v.as_str()).is_some_and(|u| {
                    u.len() > 8 && (u.starts_with("https://") || u.starts_with("http://"))
                });
                let sha_ok = r.get("sha256").and_then(|v| v.as_str()).is_some_and(|s| {
                    s.len() == 64
                        && s.bytes()
                            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                });
                url_ok && sha_ok
            });
        verified.kid.as_deref() == Some(expected_kid.as_str())
            && form.get("schema").and_then(|v| v.as_str()) == Some("sorane.procedure.portal.v1")
            && form.get("organizer_did").and_then(|v| v.as_str()) == Some(auth.did.as_str())
            && form
                .get("procedures")
                .and_then(|v| v.as_array())
                .is_some_and(|a| !a.is_empty())
            && form.get("faqs").and_then(|v| v.as_array()).is_some()
            && (has_inline_faqs || has_valid_faq_pack_ref)
            && valid_manifest
    } else {
        let form_relay = form.get("relay").and_then(|v| v.as_str()).unwrap_or("");
        verified.kid.as_deref() == Some(expected_kid.as_str())
            && form.get("schema").and_then(|v| v.as_str()) == Some("sorane.spot.form.v2")
            && form.get("receiverDid").and_then(|v| v.as_str()) == Some(auth.did.as_str())
            && form.get("procedure").is_some_and(|v| v.is_object())
            && valid_manifest
            && manifest.relays[0].url == form_relay
    };
    if !valid_recipient {
        return err_json(StatusCode::BAD_REQUEST, "invalid_form_recipient");
    }
    let ms = now_ms();
    let now_sec = ms / 1000;
    let form_expires_ms = if is_portal {
        let Some(sec) = form.get("expires_at").and_then(|v| v.as_u64()) else {
            return err_json(StatusCode::BAD_REQUEST, "expired_form");
        };
        if sec <= now_sec {
            return err_json(StatusCode::BAD_REQUEST, "expired_form");
        }
        sec.saturating_mul(1000)
    } else {
        match form.get("expiresAt") {
            None | Some(serde_json::Value::Null) => u64::MAX,
            Some(v) => {
                let Some(sec) = v.as_u64() else {
                    return err_json(StatusCode::BAD_REQUEST, "expired_form");
                };
                if sec <= now_sec {
                    return err_json(StatusCode::BAD_REQUEST, "expired_form");
                }
                sec.saturating_mul(1000)
            }
        }
    };
    let expires_at = ms.saturating_add(ONLINE_FORM_TTL_MS).min(form_expires_ms);
    if expires_at <= ms {
        return err_json(StatusCode::BAD_REQUEST, "expired_form");
    }
    let stored = forms.put(
        &owner,
        &digest,
        PublishedOnlineForm {
            did: auth.did.to_string(),
            token: token.to_string(),
            expires_at,
        },
        ms,
    );
    if !stored {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "online_form_quota_exceeded");
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({ "id": id, "expires_at": expires_at })),
    )
        .into_response()
}

pub(super) fn static_content_type(path: &std::path::Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("html") | Some("htm") => "text/html; charset=utf-8",
        Some("js") | Some("mjs") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("json") => "application/json; charset=utf-8",
        Some("webmanifest") => "application/manifest+json; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg") | Some("jpeg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("wasm") => "application/wasm",
        Some("md") | Some("txt") => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

pub(super) async fn serve_static_site(
    Extension(opts): Extension<Arc<RouterOptions>>,
    req: HttpRequest<axum::body::Body>,
) -> Response {
    let Some(ref root) = opts.static_site_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let method = req.method().clone();
    if method != Method::GET && method != Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let raw_path = req.uri().path();
    if raw_path.starts_with("/api/")
        || raw_path.starts_with("/internal/")
        || raw_path.starts_with("/.well-known/")
    {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    }
    let rel = raw_path.trim_start_matches('/');
    if rel.contains('\0') || rel.contains('\\') {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let mut candidate = root.clone();
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        if seg == "." || seg == ".." || seg.starts_with('.') {
            return StatusCode::NOT_FOUND.into_response();
        }
        candidate.push(seg);
    }
    let Ok(canonical_root) = std::fs::canonicalize(root) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if candidate.is_dir() {
        if !raw_path.ends_with('/') {
            let mut location = format!("{raw_path}/");
            if let Some(q) = req.uri().query() {
                location.push('?');
                location.push_str(q);
            }
            if let Ok(val) = HeaderValue::from_str(&location) {
                return (StatusCode::PERMANENT_REDIRECT, [(header::LOCATION, val)]).into_response();
            }
        }
        candidate.push("index.html");
    }
    let Ok(canonical_file) = std::fs::canonicalize(&candidate) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canonical_file.starts_with(&canonical_root) || !canonical_file.is_file() {
        return StatusCode::NOT_FOUND.into_response();
    }
    let Ok(bytes) = tokio::fs::read(&canonical_file).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let content_type = static_content_type(&canonical_file);
    let mut resp = if method == Method::HEAD {
        StatusCode::OK.into_response()
    } else {
        (StatusCode::OK, bytes).into_response()
    };
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    resp
}

pub(super) const STATUS_LISTS_PER_OWNER: usize = 32;
pub(super) const STATUS_LIST_MAX_BYTES: usize = 256 * 1024;
pub(super) const STATUS_LIST_MAX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub(super) const STATUS_LIST_JWT_CT: &str = "application/statuslist+jwt";
pub(super) const STATUS_LIST_CWT_CT: &str = "application/statuslist+cwt";

#[derive(Clone)]
pub(super) struct PublishedStatusList {
    content_type: String,
    body: Vec<u8>,
    sha256: String,
    expires_at: u64,
}

#[derive(Default)]
pub(super) struct StatusListStore {
    by_owner: std::sync::Mutex<HashMap<String, HashMap<String, PublishedStatusList>>>,
}

impl StatusListStore {
    fn put(&self, owner: &str, list_id: &str, item: PublishedStatusList, now: u64) -> bool {
        let mut guard = self.by_owner.lock().unwrap_or_else(|e| e.into_inner());
        let lists = guard.entry(owner.to_string()).or_default();
        lists.retain(|_, v| v.expires_at > now);
        if !lists.contains_key(list_id) && lists.len() >= STATUS_LISTS_PER_OWNER {
            return false;
        }
        lists.insert(list_id.to_string(), item);
        true
    }

    fn get(&self, owner: &str, list_id: &str, now: u64) -> Option<PublishedStatusList> {
        let mut guard = self.by_owner.lock().unwrap_or_else(|e| e.into_inner());
        let lists = guard.get_mut(owner)?;
        if let Some(found) = lists.get(list_id)
            && found.expires_at > now
        {
            return Some(found.clone());
        }
        lists.remove(list_id);
        if lists.is_empty() {
            guard.remove(owner);
        }
        None
    }
}

pub(super) fn valid_status_list_key(owner_bucket: &str, list_id: &str) -> bool {
    owner_bucket.len() == 64
        && owner_bucket
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        && !list_id.is_empty()
        && list_id.len() <= 64
        && list_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) async fn get_status_list(
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(status_lists): Extension<Arc<StatusListStore>>,
    Path((owner_bucket, list_id)): Path<(String, String)>,
) -> Response {
    if !valid_status_list_key(&owner_bucket, &list_id) {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    }
    if let Some(resp) =
        check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &owner_bucket)
    {
        return resp;
    }
    let Some(published) = status_lists.get(&owner_bucket, &list_id, now_ms()) else {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    };
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_str(&published.content_type) {
        headers.insert(header::CONTENT_TYPE, v);
    }
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", published.sha256)) {
        headers.insert(header::ETAG, etag);
    }
    (StatusCode::OK, headers, published.body).into_response()
}

pub(super) async fn put_status_list(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(status_lists): Extension<Arc<StatusListStore>>,
    headers: HeaderMap,
    Path((owner_bucket, list_id)): Path<(String, String)>,
    body: axum::body::Bytes,
) -> Response {
    if !valid_status_list_key(&owner_bucket, &list_id) {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    }
    if let Some(resp) =
        check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &owner_bucket)
    {
        return resp;
    }
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    if auth.delegated.is_some() {
        return err_json(StatusCode::FORBIDDEN, "root_auth_required");
    }
    if auth.bucket.to_string() != owner_bucket {
        return err_json(StatusCode::FORBIDDEN, "wrong_status_list_owner");
    }
    if body.is_empty() || body.len() > STATUS_LIST_MAX_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "invalid_status_list_size");
    }
    let raw_ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let now = now_ms();
    let now_sec = now / 1000;
    let expires_at = if raw_ct == STATUS_LIST_JWT_CT {
        let Ok(jwt) = std::str::from_utf8(&body) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        };
        let parts: Vec<&str> = jwt.trim().split('.').collect();
        if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        }
        let Ok(hdr_raw) = Base64UrlUnpadded::decode_vec(parts[0]) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        };
        let Ok(hdr) = serde_json::from_slice::<serde_json::Value>(&hdr_raw) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        };
        if hdr.get("alg").and_then(|v| v.as_str()) != Some("ES256")
            || hdr.get("typ").and_then(|v| v.as_str()) != Some("statuslist+jwt")
        {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_header");
        }
        let Ok(pub_jwk) = auth.did.decode_public_jwk() else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_issuer_key");
        };
        let Ok(sig_bytes) = Base64UrlUnpadded::decode_vec(parts[2]) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_signature");
        };
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        if verify_es256_jwk(&pub_jwk, signing_input.as_bytes(), &sig_bytes).is_err() {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_signature");
        }
        let Ok(payload_raw) = Base64UrlUnpadded::decode_vec(parts[1]) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        };
        let Ok(payload) = serde_json::from_slice::<serde_json::Value>(&payload_raw) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_jwt");
        };
        if payload.get("iss").and_then(|v| v.as_str()) != Some(auth.did.as_str()) {
            return err_json(StatusCode::BAD_REQUEST, "status_list_issuer_mismatch");
        }
        let Some(exp_sec) = payload.get("exp").and_then(|v| v.as_u64()) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_status_list_exp");
        };
        if exp_sec <= now_sec {
            return err_json(StatusCode::BAD_REQUEST, "status_list_expired");
        }
        exp_sec
            .saturating_mul(1000)
            .min(now.saturating_add(STATUS_LIST_MAX_TTL_MS))
    } else if raw_ct == STATUS_LIST_CWT_CT {
        now.saturating_add(24 * 60 * 60 * 1000)
    } else {
        return err_json(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_status_list_type",
        );
    };

    let sha256 = hex::encode(Sha256::digest(&body));
    let item = PublishedStatusList {
        content_type: raw_ct.clone(),
        body: body.to_vec(),
        sha256: sha256.clone(),
        expires_at,
    };
    if !status_lists.put(&owner_bucket, &list_id, item, now) {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "status_list_quota_exceeded");
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "owner_bucket": owner_bucket,
            "list_id": list_id,
            "content_type": raw_ct,
            "sha256": sha256,
            "expires_at": expires_at,
        })),
    )
        .into_response()
}
