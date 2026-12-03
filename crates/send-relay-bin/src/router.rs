// SPDX-License-Identifier: MIT OR Apache-2.0
//! Axum HTTP/WebSocket/SSE router for Sorane Send Relay.

use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{Extension, Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64ct::{Base64UrlUnpadded, Encoding};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use send_crypto::cose::{
    Es256SigningKeyPair, key_hash_from_did, verify_cose_sign1, verify_key_succession,
    verify_signed_manifest,
};
use send_crypto::delegation::{compute_effective_scopes, verify_delegation_credential};
use send_crypto::receipt::{issue_receipt_credential, verify_receipt_credential};
use send_crypto::sigv4::{S3PresignConfig, presign_s3_url};
use send_relay_core::directory::{is_blind_alias, is_reserved_alias_prefix, normalize_alias_key};
use send_relay_core::ssrf::validate_notification_url;
use send_relay_core::store::{
    AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome, BlobOutcome, CHALLENGE_TTL_MS,
    DEFAULT_DELIVERY_TTL_MS, DelegatedSessionRecord, DeliveryThreadMessage,
    DeliveryThreadMessageKind, DeliveryThreadRecord, DeliveryThreadStatus, INBOX_PAGE_SIZE,
    MAX_COSE_BINARY_BYTES, MAX_ENVELOPES_PER_BUCKET, MAX_FALLBACK_BLOB_BYTES,
    MAX_PRESIGN_BLOB_BYTES, MAX_THREAD_PARTICIPANTS, NotificationChannel, NotificationSubscription,
    RelayStore, ThreadAppendOutcome, ThreadCreateOutcome,
};
use send_relay_core::stream::{StreamEvent, StreamHub};
use send_relay_core::tee::TeeAttestationProvider;
use send_relay_core::verify_challenge_credentials;
use send_types::{
    AgentDelegationCredential, AliasAttestation, AliasBindingRecord, BlobId, DelegationScope,
    DeliveryReceiptCredential, DidJwk, Digest32, EndpointManifest, EnvelopeId, KeyHash,
    KeySuccessionCert, TrustLevel,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_stream::wrappers::ReceiverStream;

#[derive(Clone)]
pub struct AppState {
    pub store: Arc<dyn RelayStore>,
    pub stream_hub: StreamHub,
    pub relay_key: Arc<Es256SigningKeyPair>,
    pub s3_presign: Option<S3PresignConfig>,
    pub max_blob_bytes_per_key: u64,
    pub relay_public_url: String,
    pub blind_read_token: Option<String>,
    pub notification_hosts: HashSet<String>,
}

#[derive(Clone)]
pub struct RouterOptions {
    pub storage_kind: String,
    pub immutable: bool,
    pub maintenance_auth_token: Option<String>,
    pub tee_provider: Option<Arc<dyn TeeAttestationProvider>>,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            storage_kind: "sqlite".into(),
            immutable: false,
            maintenance_auth_token: None,
            tee_provider: None,
        }
    }
}

/// Zero-state marker kept for handler signatures; delegated sessions are persisted in `AppState.store`.
#[derive(Default)]
struct DelegatedSessionStore;

#[derive(Clone, Debug)]
struct DelegatedAuthInfo {
    actor_did: DidJwk,
    actor_bucket: KeyHash,
    delegation_digest: Digest32,
    scopes: HashSet<DelegationScope>,
}

#[derive(Clone, Debug)]
struct AuthContext {
    did: DidJwk,
    bucket: KeyHash,
    delegated: Option<DelegatedAuthInfo>,
}

impl AuthContext {
    fn require_root(&self) -> Result<(), Response> {
        if self.delegated.is_some() {
            return Err(err_json(
                StatusCode::FORBIDDEN,
                "delegation_forbidden_for_root_operation",
            ));
        }
        Ok(())
    }

    fn require_scope(&self, allowed: &[DelegationScope]) -> Result<(), Response> {
        let Some(ref info) = self.delegated else {
            return Ok(());
        };
        if allowed.iter().any(|s| info.scopes.contains(s)) {
            Ok(())
        } else {
            Err(err_json(
                StatusCode::FORBIDDEN,
                "insufficient_delegation_scope",
            ))
        }
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn now_iso(ms: u64) -> String {
    // Simple RFC3339 UTC timestamp from epoch ms
    let sec = ms / 1000;
    let days = (sec / 86_400) as i64;
    let sod = sec % 86_400;
    let (hh, mm, ss) = (sod / 3600, (sod % 3600) / 60, sod % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn random_hex(bytes_len: usize) -> String {
    use rand_core::{OsRng, RngCore};
    let mut buf = vec![0u8; bytes_len];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn err_json(status: StatusCode, code: &str) -> Response {
    (status, Json(serde_json::json!({ "error": code }))).into_response()
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn authenticate_headers(
    state: &AppState,
    _delegated_sessions: &DelegatedSessionStore,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<AuthContext, Response> {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .or(query_token);
    if let Some(token) = bearer
        && token.starts_with("sdd_sess_")
    {
        let ms = now_ms();
        let delegated_opt = match state.store.get_delegated_session(token, ms).await {
            Ok(v) => v,
            Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
        };
        if let Some(sess) = delegated_opt {
            let now_sec = ms / 1000;
            let manifest = match state.store.get_manifest(&sess.bucket).await {
                Ok(m) => m,
                Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
            };
            let active = manifest.as_ref().and_then(|m| {
                m.signing_keys.iter().find(|sk| {
                    sk.id == sess.signing_key_id
                        && sk.actor_did.as_ref().is_none_or(|ad| ad == &sess.actor_did)
                        && sk.expires_at.is_none_or(|exp| exp > now_sec)
                })
            });
            if active.is_none() {
                let _ = state.store.delete_delegated_session(token).await;
                return Err(err_json(StatusCode::UNAUTHORIZED, "delegation_revoked"));
            }
            return Ok(AuthContext {
                did: sess.did,
                bucket: sess.bucket,
                delegated: Some(DelegatedAuthInfo {
                    actor_did: sess.actor_did,
                    actor_bucket: sess.actor_bucket,
                    delegation_digest: sess.delegation_digest,
                    scopes: sess.scopes,
                }),
            });
        }
        match state.store.get_session(token, ms).await {
            Ok(Some((did, bucket))) => {
                return Ok(AuthContext {
                    did,
                    bucket,
                    delegated: None,
                });
            }
            Ok(None) => {
                return Err(err_json(
                    StatusCode::UNAUTHORIZED,
                    "invalid_or_expired_session",
                ));
            }
            Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
        }
    }
    let did = headers
        .get("x-delivery-did")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let nonce = headers
        .get("x-delivery-nonce")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let sig = headers
        .get("x-delivery-sig")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if did.is_empty() || nonce.is_empty() || sig.is_empty() {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "missing_challenge_headers",
        ));
    }
    let (did, bucket) =
        verify_challenge_credentials(state.store.as_ref(), did, nonce, sig, now_ms())
            .await
            .map_err(|code| err_json(StatusCode::UNAUTHORIZED, code))?;
    Ok(AuthContext {
        did,
        bucket,
        delegated: None,
    })
}

async fn healthz(Extension(opts): Extension<Arc<RouterOptions>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "service": "send-relay-rs",
        "storage": opts.storage_kind,
        "immutable": opts.immutable,
    }))
}

async fn get_receipt_issuer(State(state): State<AppState>) -> impl IntoResponse {
    Json(serde_json::json!({ "issuer": state.relay_key.did }))
}

#[derive(Deserialize)]
struct AttestationQuery {
    nonce: String,
}

async fn get_attestation(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Query(q): Query<AttestationQuery>,
) -> Response {
    let Some(ref provider) = opts.tee_provider else {
        return err_json(StatusCode::NOT_FOUND, "tee_attestation_not_enabled");
    };
    let nonce = q.nonce.trim();
    if nonce.len() < 8
        || nonce.len() > 128
        || !nonce
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_attestation_nonce");
    }
    match provider
        .attest(state.relay_key.did.as_str(), nonce, now_ms())
        .await
    {
        Ok(report) => Json(report).into_response(),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "attestation_failed"),
    }
}

async fn post_internal_maintenance_storage(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
) -> Response {
    let Some(ref expected) = opts.maintenance_auth_token else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "maintenance_not_configured",
        );
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_eq(provided, expected) {
        return err_json(StatusCode::UNAUTHORIZED, "unauthorized");
    }
    match state.store.purge_expired(now_ms()).await {
        Ok(stats) => Json(serde_json::json!({
            "ok": true,
            "purged": {
                "challenges": stats.challenges,
                "sessions": stats.sessions,
                "envelopes": stats.envelopes,
                "blobs": stats.blobs,
            }
        }))
        .into_response(),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "maintenance_failed"),
    }
}

#[derive(Clone)]
pub struct RateLimiter {
    max_requests: u32,
    window_ms: u64,
    buckets: Arc<Mutex<HashMap<String, (u32, u64)>>>,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window_ms: u64) -> Self {
        Self {
            max_requests,
            window_ms,
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn allow(&self, key: &str, now_ms: u64) -> bool {
        let mut guard = self.buckets.lock().unwrap();
        if guard.len() > 10_000 {
            guard.retain(|_, (_, reset_at)| *reset_at > now_ms);
        }
        let entry = guard
            .entry(key.to_string())
            .or_insert((0, now_ms.saturating_add(self.window_ms)));
        if now_ms >= entry.1 {
            *entry = (1, now_ms.saturating_add(self.window_ms));
            return true;
        }
        if entry.0 >= self.max_requests {
            return false;
        }
        entry.0 += 1;
        true
    }
}

#[derive(Deserialize)]
struct ChallengeQuery {
    recipient_bucket: KeyHash,
}

async fn get_challenge(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    Query(q): Query<ChallengeQuery>,
) -> Response {
    let ms = now_ms();
    if !limiter.allow(&format!("challenge:{}", q.recipient_bucket), ms) {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded");
    }
    let nonce = random_hex(16);
    let exp = ms + CHALLENGE_TTL_MS;
    if state
        .store
        .put_challenge(&nonce, &q.recipient_bucket, exp)
        .await
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    Json(serde_json::json!({
        "nonce": nonce,
        "recipient_bucket": q.recipient_bucket,
        "expires_in_ms": CHALLENGE_TTL_MS,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct SessionReq {
    did: String,
    nonce: String,
    sig: String,
    #[serde(default)]
    actor_did: Option<String>,
    #[serde(default)]
    signing_key_id: Option<String>,
    #[serde(default)]
    delegation_vc: Option<AgentDelegationCredential>,
}

async fn post_auth_session(
    State(state): State<AppState>,
    Extension(_delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Json(req): Json<SessionReq>,
) -> Response {
    let ms = now_ms();
    let now_sec = ms / 1000;

    if req.actor_did.is_some() || req.signing_key_id.is_some() || req.delegation_vc.is_some() {
        let (Some(actor_did_str), Some(signing_key_id), Some(delegation_vc)) =
            (req.actor_did, req.signing_key_id, req.delegation_vc)
        else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_session_request");
        };
        let Ok(principal_did) = DidJwk::from_str(&req.did) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_did");
        };
        let Ok(actor_did) = DidJwk::from_str(&actor_did_str) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_did");
        };
        let Ok(principal_bucket) = key_hash_from_did(&principal_did) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_did");
        };
        let Ok(actor_bucket) = key_hash_from_did(&actor_did) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_did");
        };
        let Ok(actor_pub) = actor_did.decode_public_jwk() else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_did");
        };

        let Ok(Some(manifest)) = state.store.get_manifest(&principal_bucket).await else {
            return err_json(StatusCode::UNAUTHORIZED, "delegation_revoked");
        };
        let Some(subkey) = manifest
            .signing_keys
            .iter()
            .find(|sk| sk.id == signing_key_id)
        else {
            return err_json(StatusCode::UNAUTHORIZED, "delegation_revoked");
        };
        if subkey.expires_at.is_some_and(|exp| exp <= now_sec) {
            return err_json(StatusCode::UNAUTHORIZED, "delegation_revoked");
        }
        if subkey.actor_did.as_ref().is_some_and(|ad| ad != &actor_did) {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_delegation");
        }
        let Ok(subkey_did) = DidJwk::from_public_jwk(&subkey.public_key_jwk) else {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_delegation");
        };
        if subkey_did != actor_did {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_delegation");
        }

        let Ok(vc_check) = verify_delegation_credential(
            &delegation_vc,
            ms,
            Some(&principal_did),
            Some(&actor_did),
            Some(&signing_key_id),
        ) else {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_delegation");
        };
        if delegation_vc
            .credential_subject
            .min_manifest_seq
            .is_some_and(|min_seq| manifest.seq < min_seq)
        {
            return err_json(StatusCode::UNAUTHORIZED, "delegation_revoked");
        }

        let Ok(sig_bytes) = Base64UrlUnpadded::decode_vec(&req.sig) else {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_challenge_signature");
        };
        let Ok(verified_sig) = verify_cose_sign1(&sig_bytes, &actor_pub, &[]) else {
            return err_json(StatusCode::UNAUTHORIZED, "invalid_challenge_signature");
        };
        let expected_challenge = format!("{}:{principal_bucket}:{actor_bucket}", req.nonce);
        if verified_sig.payload != expected_challenge.as_bytes() {
            return err_json(StatusCode::UNAUTHORIZED, "challenge_payload_mismatch");
        }

        match state
            .store
            .consume_challenge(&req.nonce, &principal_bucket, ms)
            .await
        {
            Ok(true) => {}
            Ok(false) => return err_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_nonce"),
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }

        let effective_scopes = compute_effective_scopes(subkey.scopes.as_deref(), &vc_check.scopes);
        if effective_scopes.is_empty() {
            return err_json(StatusCode::FORBIDDEN, "insufficient_delegation_scope");
        }

        let ttl_ms = CHALLENGE_TTL_MS.min(vc_check.valid_until_ms.saturating_sub(ms).max(1_000));
        let token = format!("sdd_sess_{}", random_hex(32));
        if state
            .store
            .put_delegated_session(
                &token,
                DelegatedSessionRecord {
                    did: principal_did.clone(),
                    bucket: principal_bucket,
                    actor_did: actor_did.clone(),
                    actor_bucket,
                    signing_key_id: signing_key_id.clone(),
                    delegation_digest: vc_check.digest,
                    scopes: effective_scopes.iter().copied().collect(),
                    expires_at_ms: ms + ttl_ms,
                },
            )
            .await
            .is_err()
        {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
        }
        return Json(serde_json::json!({
            "ok": true,
            "token": token,
            "did": principal_did,
            "recipient_bucket": principal_bucket,
            "delegated": true,
            "actor_did": actor_did,
            "actor_bucket": actor_bucket,
            "signing_key_id": signing_key_id,
            "delegation_digest": vc_check.digest,
            "scopes": effective_scopes,
            "expires_in_ms": ttl_ms,
        }))
        .into_response();
    }

    let (did, bucket) = match verify_challenge_credentials(
        state.store.as_ref(),
        &req.did,
        &req.nonce,
        &req.sig,
        ms,
    )
    .await
    {
        Ok(v) => v,
        Err(code) => return err_json(StatusCode::UNAUTHORIZED, code),
    };
    let token = format!("sdd_sess_{}", random_hex(32));
    if state
        .store
        .put_session(&token, &did, &bucket, ms + CHALLENGE_TTL_MS)
        .await
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    Json(serde_json::json!({
        "token": token,
        "did": did,
        "recipient_bucket": bucket,
        "expires_in_ms": CHALLENGE_TTL_MS,
    }))
    .into_response()
}

async fn put_manifest(
    State(state): State<AppState>,
    Path(key_hash): Path<KeyHash>,
    Json(manifest): Json<EndpointManifest>,
) -> Response {
    let sec = now_ms() / 1000;
    if verify_signed_manifest(&manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest_signature");
    }
    let Ok(actual_hash) = key_hash_from_did(&manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_subject_did");
    };
    if actual_hash != key_hash {
        return err_json(StatusCode::BAD_REQUEST, "key_hash_mismatch");
    }
    match state.store.put_manifest(&key_hash, &manifest).await {
        Ok(true) => {
            Json(serde_json::json!({ "ok": true, "key_hash": key_hash, "seq": manifest.seq }))
                .into_response()
        }
        Ok(false) => err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn get_manifest(State(state): State<AppState>, Path(key_hash): Path<KeyHash>) -> Response {
    match state.store.get_manifest(&key_hash).await {
        Ok(Some(m)) => Json(m).into_response(),
        Ok(None) => err_json(StatusCode::NOT_FOUND, "manifest_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
struct ManifestSuccessionReq {
    cert: KeySuccessionCert,
    new_manifest: EndpointManifest,
}

async fn post_manifest_succeed(
    State(state): State<AppState>,
    Path(key_hash): Path<KeyHash>,
    Json(req): Json<ManifestSuccessionReq>,
) -> Response {
    if verify_key_succession(&req.cert).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_key_succession_cert");
    }
    let Ok(old_hash) = key_hash_from_did(&req.cert.old_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_old_did");
    };
    if old_hash != key_hash {
        return err_json(StatusCode::FORBIDDEN, "key_hash_mismatch");
    }
    if req.new_manifest.subject_did != req.cert.new_did {
        return err_json(StatusCode::BAD_REQUEST, "new_did_mismatch");
    }
    let sec = now_ms() / 1000;
    if verify_signed_manifest(&req.new_manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest_signature");
    }
    if let Ok(Some(existing)) = state.store.get_manifest(&key_hash).await
        && existing.subject_did != req.cert.old_did
        && existing.subject_did != req.cert.new_did
    {
        return err_json(StatusCode::FORBIDDEN, "existing_subject_did_mismatch");
    }
    match state.store.put_manifest(&key_hash, &req.new_manifest).await {
        Ok(true) => Json(serde_json::json!({
            "ok": true,
            "key_hash": key_hash,
            "new_did": req.cert.new_did,
            "seq": req.new_manifest.seq,
        }))
        .into_response(),
        Ok(false) => err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
struct PresignUploadReq {
    blob_id: BlobId,
    size_bytes: u64,
    #[serde(default)]
    sha256_base64: Option<String>,
    #[serde(default)]
    recipients: Vec<KeyHash>,
}

async fn enforce_oid4vp_push_policy(
    state: &AppState,
    recipient_bucket: &KeyHash,
) -> Result<(), Response> {
    match state.store.get_manifest(recipient_bucket).await {
        Ok(Some(manifest))
            if manifest
                .submission_policy
                .as_ref()
                .is_some_and(|policy| policy.require_oid4vp) =>
        {
            // A holder-key signature alone cannot satisfy an issuer-backed presentation policy.
            Err(err_json(
                StatusCode::FORBIDDEN,
                "oid4vp_verifier_unavailable",
            ))
        }
        Ok(_) => Ok(()),
        Err(_) => Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    }
}

async fn post_presign_upload(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<PresignUploadReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    for rec in &req.recipients {
        if let Err(resp) = enforce_oid4vp_push_policy(&state, rec).await {
            return resp;
        }
    }
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    if req.size_bytes == 0 || req.size_bytes > MAX_PRESIGN_BLOB_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "invalid_size_bytes");
    }
    let ms = now_ms();
    match state
        .store
        .reserve_blob(
            &req.blob_id,
            &caller,
            req.size_bytes,
            state.max_blob_bytes_per_key,
            &req.recipients,
            Some(ms + DEFAULT_DELIVERY_TTL_MS),
        )
        .await
    {
        Ok(BlobOutcome::Conflict) => {
            return err_json(StatusCode::CONFLICT, "blob_owned_by_another_key");
        }
        Ok(BlobOutcome::QuotaExceeded) => {
            return err_json(StatusCode::INSUFFICIENT_STORAGE, "blob_quota_exceeded");
        }
        Ok(_) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let mut signed_headers = BTreeMap::new();
    signed_headers.insert("content-length".into(), req.size_bytes.to_string());
    if let Some(csum) = req.sha256_base64 {
        signed_headers.insert("x-amz-checksum-sha256".into(), csum);
    }
    let Ok(signed) = presign_s3_url(
        s3,
        "PUT",
        &format!("blobs/{}", req.blob_id.0),
        300,
        &BTreeMap::new(),
        &signed_headers,
        ms,
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "method": "PUT",
        "upload_url": signed.url,
        "required_headers": signed.signed_headers,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

async fn get_presign_download(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(blob_id): Path<BlobId>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobDownload]) {
        return r;
    }
    let caller = auth.bucket;
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    let meta = match state.store.get_blob_meta(&blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller && !meta.recipients.contains(&caller) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let Ok(signed) = presign_s3_url(
        s3,
        "GET",
        &format!("blobs/{}", blob_id.0),
        300,
        &BTreeMap::new(),
        &BTreeMap::new(),
        now_ms(),
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    Json(serde_json::json!({
        "ok": true,
        "blob_id": blob_id,
        "method": "GET",
        "download_url": signed.url,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct MultipartInitReq {
    blob_id: BlobId,
    #[serde(alias = "total_size_bytes")]
    size_bytes: u64,
    #[serde(default)]
    recipients: Vec<KeyHash>,
    #[serde(default)]
    storage_id: Option<String>,
}

#[derive(Deserialize)]
struct MultipartPartReq {
    blob_id: BlobId,
    upload_id: String,
    part_number: u32,
}

#[derive(Deserialize)]
struct MultipartCompleteReq {
    blob_id: BlobId,
    upload_id: String,
}

async fn post_multipart_init(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<MultipartInitReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    if req
        .storage_id
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return err_json(StatusCode::NOT_IMPLEMENTED, "custom_storage_not_configured");
    }
    for rec in &req.recipients {
        if let Err(resp) = enforce_oid4vp_push_policy(&state, rec).await {
            return resp;
        }
    }
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    if req.size_bytes == 0 || req.size_bytes > MAX_PRESIGN_BLOB_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "invalid_size_bytes");
    }
    let ms = now_ms();
    match state
        .store
        .reserve_blob(
            &req.blob_id,
            &caller,
            req.size_bytes,
            state.max_blob_bytes_per_key,
            &req.recipients,
            Some(ms + DEFAULT_DELIVERY_TTL_MS),
        )
        .await
    {
        Ok(BlobOutcome::Conflict) => {
            return err_json(StatusCode::CONFLICT, "blob_owned_by_another_key");
        }
        Ok(BlobOutcome::QuotaExceeded) => {
            return err_json(StatusCode::INSUFFICIENT_STORAGE, "blob_quota_exceeded");
        }
        Ok(_) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let mut query = BTreeMap::new();
    query.insert("uploads".into(), String::new());
    let Ok(signed) = presign_s3_url(
        s3,
        "POST",
        &format!("blobs/{}", req.blob_id.0),
        300,
        &query,
        &BTreeMap::new(),
        ms,
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "method": "POST",
        "init_url": signed.url,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

async fn post_multipart_part_url(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<MultipartPartReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    if req.part_number == 0 || req.part_number > 10_000 || req.upload_id.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_params");
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let mut query = BTreeMap::new();
    query.insert("partNumber".into(), req.part_number.to_string());
    query.insert("uploadId".into(), req.upload_id);
    let Ok(signed) = presign_s3_url(
        s3,
        "PUT",
        &format!("blobs/{}", req.blob_id.0),
        900,
        &query,
        &BTreeMap::new(),
        now_ms(),
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "part_number": req.part_number,
        "method": "PUT",
        "upload_url": signed.url,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

async fn post_multipart_complete(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<MultipartCompleteReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    if req.upload_id.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_params");
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let mut query = BTreeMap::new();
    query.insert("uploadId".into(), req.upload_id);
    let Ok(signed) = presign_s3_url(
        s3,
        "POST",
        &format!("blobs/{}", req.blob_id.0),
        300,
        &query,
        &BTreeMap::new(),
        now_ms(),
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "method": "POST",
        "complete_url": signed.url,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

async fn post_multipart_abort(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<MultipartCompleteReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    let Some(s3) = &state.s3_presign else {
        return err_json(StatusCode::NOT_IMPLEMENTED, "s3_presign_not_configured");
    };
    if req.upload_id.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_params");
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let mut query = BTreeMap::new();
    query.insert("uploadId".into(), req.upload_id);
    let Ok(signed) = presign_s3_url(
        s3,
        "DELETE",
        &format!("blobs/{}", req.blob_id.0),
        300,
        &query,
        &BTreeMap::new(),
        now_ms(),
    ) else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    let _ = state.store.delete_blob(&req.blob_id).await;
    Json(serde_json::json!({
        "ok": true,
        "aborted": true,
        "blob_id": req.blob_id,
        "method": "DELETE",
        "abort_url": signed.url,
        "expires_at": signed.expires_at_ms,
    }))
    .into_response()
}

async fn handle_storage_buckets(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    err_json(StatusCode::NOT_IMPLEMENTED, "custom_storage_not_configured")
}

async fn put_fallback_blob(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(blob_id): Path<BlobId>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    if body.is_empty() || body.len() > MAX_FALLBACK_BLOB_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "invalid_blob_size");
    }
    let mut recipients = Vec::new();
    if let Some(hdr) = headers
        .get("x-delivery-recipients")
        .and_then(|v| v.to_str().ok())
    {
        for part in hdr.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            let Ok(kh) = part.parse::<KeyHash>() else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
            };
            recipients.push(kh);
        }
    }
    for rec in &recipients {
        if let Err(resp) = enforce_oid4vp_push_policy(&state, rec).await {
            return resp;
        }
    }
    let ms = now_ms();
    match state
        .store
        .reserve_blob(
            &blob_id,
            &caller,
            body.len() as u64,
            state.max_blob_bytes_per_key,
            &recipients,
            Some(ms + DEFAULT_DELIVERY_TTL_MS),
        )
        .await
    {
        Ok(BlobOutcome::Conflict) => {
            return err_json(StatusCode::CONFLICT, "blob_owned_by_another_key");
        }
        Ok(BlobOutcome::QuotaExceeded) => {
            return err_json(StatusCode::INSUFFICIENT_STORAGE, "blob_quota_exceeded");
        }
        Ok(_) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    if state
        .store
        .put_blob_bytes(&blob_id, body.to_vec())
        .await
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    Json(serde_json::json!({
        "ok": true,
        "blob_id": blob_id,
        "size_bytes": body.len(),
    }))
    .into_response()
}

async fn get_fallback_blob(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(blob_id): Path<BlobId>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobDownload]) {
        return r;
    }
    let caller = auth.bucket;
    let meta = match state.store.get_blob_meta(&blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller && !meta.recipients.contains(&caller) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    match state.store.get_blob_bytes(&blob_id).await {
        Ok(Some(bytes)) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/octet-stream")],
            bytes,
        )
            .into_response(),
        Ok(None) => err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn delete_fallback_blob(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(blob_id): Path<BlobId>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload, DelegationScope::InboxAck]) {
        return r;
    }
    match state.store.ack_blob_recipient(&blob_id, &auth.bucket).await {
        Ok(BlobAckOutcome::Deleted) => Json(serde_json::json!({
            "ok": true,
            "blob_id": blob_id,
            "deleted": true,
        }))
        .into_response(),
        Ok(BlobAckOutcome::Retained) => Json(serde_json::json!({
            "ok": true,
            "blob_id": blob_id,
            "deleted": false,
            "retained": true,
        }))
        .into_response(),
        Ok(BlobAckOutcome::Forbidden) => err_json(StatusCode::FORBIDDEN, "forbidden"),
        Ok(BlobAckOutcome::NotFound) => err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

fn sign_webhook_hmac_hex(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

fn notification_endpoint(raw: &str, trusted_hosts: &HashSet<String>) -> Option<url::Url> {
    let url = validate_notification_url(raw).ok()?;
    let host = url.host_str()?.trim_end_matches('.');
    if url.port().is_some() || !trusted_hosts.contains(host) {
        return None;
    }
    Some(url)
}

static WEBHOOK_PERMITS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);

async fn dispatch_webhook_notifications(
    state: &AppState,
    recipient_bucket: &KeyHash,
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
        "event": "dev.sorane.delivery.inbox.updated",
        "recipient_bucket": recipient_bucket,
        "envelope_ids": envelope_ids,
        "timestamp_ms": timestamp_ms,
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
            let client = match reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
            {
                Ok(c) => c,
                Err(_) => return,
            };
            let mut req = client
                .post(endpoint)
                .header("content-type", "application/json");
            if let Some(secret) = sub.webhook_secret.as_deref() {
                let sig = sign_webhook_hmac_hex(secret, &body);
                req = req.header("x-delivery-signature-256", format!("sha256={sig}"));
            }
            let _ = req.body(body).send().await;
        });
    }
}

#[derive(Deserialize)]
struct SubmitJsonItem {
    envelope_id: EnvelopeId,
    envelope: String,
}

#[derive(Deserialize)]
struct SubmitJsonReq {
    recipient_bucket: KeyHash,
    items: Vec<SubmitJsonItem>,
}

async fn post_submit(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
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
            let Some(bucket_hdr) = headers
                .get("x-delivery-recipient-bucket")
                .and_then(|v| v.to_str().ok())
            else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
            };
            let Ok(bucket) = bucket_hdr.trim().parse::<KeyHash>() else {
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
                let Some(b64) = item.envelope.strip_prefix("sdd1:") else {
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

    if let Err(resp) = enforce_oid4vp_push_policy(&state, &recipient_bucket).await {
        return resp;
    }

    let ms = now_ms();
    if !limiter.allow(&format!("submit:{recipient_bucket}"), ms) {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "rate_limit_exceeded");
    }
    match state.store.count_inbox(&recipient_bucket).await {
        Ok(cnt) if cnt >= MAX_ENVELOPES_PER_BUCKET => {
            return err_json(StatusCode::TOO_MANY_REQUESTS, "inbox_full");
        }
        Ok(_) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let item_ids: Vec<EnvelopeId> = items.iter().map(|(id, _)| *id).collect();
    let Ok((accepted, duplicates)) = state
        .store
        .put_envelopes(&recipient_bucket, items, ms)
        .await
    else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };

    let mut submission_receipts = Vec::with_capacity(item_ids.len());
    for eid in &item_ids {
        if let Ok(Some(existing)) = state.store.get_receipt(eid).await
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
            &state.relay_key,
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
        dispatch_webhook_notifications(&state, &recipient_bucket, &accepted, ms).await;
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
struct InboxQuery {
    #[serde(default)]
    since: u64,
    cursor: Option<String>,
}

async fn get_inbox(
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
struct AckReq {
    envelope_ids: Vec<EnvelopeId>,
    #[serde(default)]
    blob_ids: Vec<BlobId>,
    #[serde(default)]
    recipient_receipts: HashMap<EnvelopeId, DeliveryReceiptCredential>,
}

async fn post_inbox_ack(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<AckReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::InboxAck]) {
        return r;
    }
    let (caller_did, caller_bucket) = (auth.did.clone(), auth.bucket);
    for (eid, vc) in &req.recipient_receipts {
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
        if verify_receipt_credential(vc).is_err()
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

    let Ok(removed_ids) = state
        .store
        .ack_envelopes(&caller_bucket, &req.envelope_ids)
        .await
    else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let removed = removed_ids.len();
    let mut blobs_deleted = 0usize;
    if removed > 0 {
        for bid in &req.blob_ids {
            if let Ok(send_relay_core::store::BlobAckOutcome::Deleted) =
                state.store.ack_blob_recipient(bid, &caller_bucket).await
            {
                blobs_deleted += 1;
            }
        }
    }

    let ms = now_ms();
    let mut delivery_receipts = Vec::new();
    if removed > 0 {
        for eid in &removed_ids {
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
                &state.relay_key,
                &now_iso(ms),
                None,
            ) else {
                continue;
            };
            let rec_vc = req.recipient_receipts.get(eid).cloned();
            let Ok(saved) = state
                .store
                .upsert_receipt(eid, caller_bucket, None, None, Some(vc.clone()), rec_vc, ms)
                .await
            else {
                continue;
            };
            if let Some(sb) = saved.sender_bucket {
                state.stream_hub.publish(
                    &sb,
                    StreamEvent::ReceiptIssued {
                        recipient_bucket: sb,
                        envelope_ids: vec![*eid],
                        timestamp_ms: ms,
                    },
                );
            }
            delivery_receipts.push(vc);
        }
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
struct StreamQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

async fn get_inbox_stream(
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
                Some((auth.did, auth.bucket))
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
            .on_upgrade(move |socket| handle_ws(socket, state, pre_auth));
    }

    let (_, bucket) = pre_auth.expect("SSE requires pre-authentication");
    let Some(rx) = state.stream_hub.subscribe(bucket) else {
        return err_json(StatusCode::TOO_MANY_REQUESTS, "stream_limit_exceeded");
    };
    let stream = ReceiverStream::new(rx).map(|ev| -> Result<Event, Infallible> {
        match ev {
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
        }
    });
    Sse::new(stream)
        .keep_alive(KeepAlive::default())
        .into_response()
}

async fn handle_ws(socket: WebSocket, state: AppState, pre_auth: Option<(DidJwk, KeyHash)>) {
    let (mut sender, mut receiver) = socket.split();
    let mut bucket = if let Some((_, b)) = pre_auth {
        Some(b)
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
        Some(b)
    };

    let b = bucket.take().unwrap();
    let Some(mut rx) = state.stream_hub.subscribe(b) else {
        return;
    };
    loop {
        tokio::select! {
            event = rx.recv() => {
                let Some(ev) = event else { break; };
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
                        let mut target = [0u8; 32];
                        target.copy_from_slice(&data[..32]);
                        let target_bucket = KeyHash(Digest32::from_bytes(target));
                        state.stream_hub.publish(&target_bucket, StreamEvent::EphemeralCose(data[32..].to_vec()));
                    }
                    Some(Ok(WsMessage::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}

async fn post_ephemeral(
    State(state): State<AppState>,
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
    let delivered = state
        .stream_hub
        .publish(&target_bucket, StreamEvent::EphemeralCose(body.to_vec()));
    Json(serde_json::json!({ "ok": true, "recipient_bucket": target_bucket, "delivered": delivered })).into_response()
}

#[derive(Deserialize)]
struct CreateSubReq {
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

async fn post_subscription(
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
    let sub_id = req
        .subscription_id
        .unwrap_or_else(|| format!("sub_{}", random_hex(12)));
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

async fn list_subscriptions(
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
struct DeleteSubReq {
    subscription_id: String,
}

async fn delete_subscription(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<DeleteSubReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let bucket = auth.bucket;
    match state
        .store
        .delete_subscription(&bucket, &req.subscription_id)
        .await
    {
        Ok(true) => Json(serde_json::json!({ "ok": true, "deleted": true })).into_response(),
        Ok(false) => err_json(StatusCode::NOT_FOUND, "subscription_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn get_receipt(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(envelope_id): Path<EnvelopeId>,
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
    let rec = match state.store.get_receipt(&envelope_id).await {
        Ok(Some(r)) => r,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "receipt_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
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

#[derive(Deserialize)]
struct BindAliasRequest {
    alias: String,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    trust_level: Option<TrustLevel>,
    #[serde(default)]
    org_domain: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    attestation: Option<AliasAttestation>,
    #[serde(default)]
    kb_jwt: Option<String>,
}

#[derive(Deserialize)]
struct AliasQuery {
    alias: String,
}

async fn post_bind_alias(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<BindAliasRequest>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let (auth_did, auth_bucket) = (auth.did, auth.bucket);
    let Some(alias_key) = normalize_alias_key(&req.alias) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
    };
    if req
        .trust_level
        .is_some_and(|level| level != TrustLevel::SelfAsserted)
        || req.kb_jwt.is_some()
        || req.attestation.is_some()
        || is_reserved_alias_prefix(&alias_key)
    {
        return err_json(StatusCode::FORBIDDEN, "alias_verification_required");
    }
    let now = now_ms();
    let attestation = AliasAttestation {
        kind: "self_asserted".into(),
        provider: None,
        issuer: None,
        subject: None,
        verified_at: now,
    };
    let record = AliasBindingRecord {
        alias_key: alias_key.clone(),
        did: auth_did,
        key_hash: auth_bucket,
        trust_level: TrustLevel::SelfAsserted,
        display_name: req.display_name.unwrap_or(alias_key),
        org_domain: req.org_domain,
        tenant_id: req.tenant_id,
        attestation,
        updated_at: now,
    };
    match state.store.bind_alias(record).await {
        Ok(AliasBindOutcome::Bound(rec)) => (StatusCode::OK, Json(rec)).into_response(),
        Ok(AliasBindOutcome::Conflict { .. }) => {
            err_json(StatusCode::CONFLICT, "alias_already_bound")
        }
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn delete_bind_alias(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<AliasQuery>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let auth_did = auth.did;
    let Some(alias_key) = normalize_alias_key(&q.alias) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
    };
    match state.store.delete_alias(&alias_key, &auth_did).await {
        Ok(AliasDeleteOutcome::Deleted) => (
            StatusCode::OK,
            Json(serde_json::json!({ "deleted": true, "alias_key": alias_key })),
        )
            .into_response(),
        Ok(AliasDeleteOutcome::NotFound) => err_json(StatusCode::NOT_FOUND, "alias_not_found"),
        Ok(AliasDeleteOutcome::Forbidden) => {
            err_json(StatusCode::FORBIDDEN, "alias_owner_mismatch")
        }
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn get_resolve_alias(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<AliasQuery>,
) -> Response {
    let Some(alias_key) = normalize_alias_key(&q.alias) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
    };
    if is_blind_alias(&alias_key) {
        let bearer = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        let token_ok = match (&state.blind_read_token, bearer) {
            (Some(expected), Some(actual)) => expected == actual,
            _ => false,
        };
        if !token_ok
            && authenticate_headers(&state, &delegated_sessions, &headers, None)
                .await
                .is_err()
        {
            return err_json(StatusCode::UNAUTHORIZED, "blind_alias_requires_tenant_auth");
        }
    }
    match state.store.get_alias(&alias_key).await {
        Ok(Some(rec))
            if rec.trust_level == TrustLevel::SelfAsserted
                && !is_reserved_alias_prefix(&alias_key) =>
        {
            (StatusCode::OK, Json(rec)).into_response()
        }
        Ok(_) => err_json(StatusCode::NOT_FOUND, "alias_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

fn is_valid_thread_token(s: &str) -> bool {
    (4..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn next_thread_status(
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

fn scope_for_thread_kind(kind: DeliveryThreadMessageKind) -> DelegationScope {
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
struct CreateThreadRequest {
    thread_id: String,
    procedure: String,
    #[serde(default)]
    participants: Vec<String>,
    #[serde(default)]
    message_id: Option<String>,
    #[serde(default)]
    envelope: Option<String>,
}

async fn post_create_thread(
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
struct PostThreadMessageRequest {
    thread_id: String,
    message_id: String,
    kind: DeliveryThreadMessageKind,
    envelope: String,
    #[serde(default)]
    invite_bucket: Option<String>,
}

async fn post_thread_message(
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
struct GetThreadQuery {
    thread_id: String,
    #[serde(default)]
    since: u64,
}

async fn get_thread_route(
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
struct ListThreadsQuery {
    #[serde(default)]
    status: Option<DeliveryThreadStatus>,
}

async fn get_threads_list(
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

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, RouterOptions::default())
}

pub fn build_router_with_options(state: AppState, options: RouterOptions) -> Router {
    let limiter = Arc::new(RateLimiter::new(120, 60_000));
    let delegated_sessions = Arc::new(DelegatedSessionStore);
    let options = Arc::new(options);
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/internal/maintenance/storage",
            post(post_internal_maintenance_storage),
        )
        .route("/api/delivery/v1/receipt-issuer", get(get_receipt_issuer))
        .route("/api/delivery/v1/attestation", get(get_attestation))
        .route("/api/delivery/v1/challenge", get(get_challenge))
        .route("/api/delivery/v1/auth/session", post(post_auth_session))
        .route(
            "/api/delivery/v1/manifests/{key_hash}",
            get(get_manifest).put(put_manifest),
        )
        .route(
            "/api/delivery/v1/manifests/{key_hash}/succeed",
            post(post_manifest_succeed),
        )
        .route(
            "/api/delivery/v1/storage/buckets",
            get(handle_storage_buckets)
                .post(handle_storage_buckets)
                .patch(handle_storage_buckets)
                .delete(handle_storage_buckets),
        )
        .route(
            "/api/delivery/v1/blobs/presign-upload",
            post(post_presign_upload),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/initiate",
            post(post_multipart_init),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/init",
            post(post_multipart_init),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/presign-part",
            post(post_multipart_part_url),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/part-url",
            post(post_multipart_part_url),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/complete",
            post(post_multipart_complete),
        )
        .route(
            "/api/delivery/v1/blobs/multipart/abort",
            post(post_multipart_abort),
        )
        .route(
            "/api/delivery/v1/blobs/{blob_id}",
            put(put_fallback_blob)
                .get(get_fallback_blob)
                .delete(delete_fallback_blob),
        )
        .route(
            "/api/delivery/v1/blobs/{blob_id}/presign-download",
            get(get_presign_download),
        )
        .route("/api/delivery/v1/submit", post(post_submit))
        .route("/api/delivery/v1/inbox", get(get_inbox))
        .route("/api/delivery/v1/inbox/ack", post(post_inbox_ack))
        .route("/api/delivery/v1/inbox/stream", get(get_inbox_stream))
        .route("/api/delivery/v1/inbox/ephemeral", post(post_ephemeral))
        .route(
            "/api/delivery/v1/notifications/subscriptions",
            get(list_subscriptions)
                .post(post_subscription)
                .delete(delete_subscription),
        )
        .route("/api/delivery/v1/receipts/{envelope_id}", get(get_receipt))
        .route(
            "/api/delivery/v1/threads",
            post(post_create_thread).get(get_thread_route),
        )
        .route(
            "/api/delivery/v1/threads/message",
            post(post_thread_message),
        )
        .route("/api/delivery/v1/threads/list", get(get_threads_list))
        .route(
            "/api/delivery/v1/aliases/bind",
            post(post_bind_alias).delete(delete_bind_alias),
        )
        .route("/api/delivery/v1/aliases/resolve", get(get_resolve_alias))
        .layer(Extension(limiter))
        .layer(Extension(delegated_sessions))
        .layer(Extension(options))
        .with_state(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite_store::SqliteRelayStore;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use send_crypto::cose::{
        EncryptionPrivateKey, open_delivery_envelope, seal_delivery_envelope, sign_cose_sign1,
        sign_key_succession, sign_manifest,
    };
    use send_types::{DeliveryBody, DeliveryPayload, ManifestEncryptionKey, RelayEndpoint};
    use tower::ServiceExt;

    async fn call_json(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    async fn auth_headers(app: &Router, kp: &Es256SigningKeyPair) -> Vec<(&'static str, String)> {
        let bucket = key_hash_from_did(&kp.did).unwrap();
        let (st, ch) = call_json(
            app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={bucket}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        let nonce = ch["nonce"].as_str().unwrap();
        let payload = format!("{nonce}:{bucket}");
        let sig = sign_cose_sign1(
            payload.as_bytes(),
            kp,
            &format!("{}#root", kp.did),
            &[],
            vec![],
        )
        .unwrap();
        vec![
            ("x-delivery-did", kp.did.as_str().to_owned()),
            ("x-delivery-nonce", nonce.to_owned()),
            ("x-delivery-sig", Base64UrlUnpadded::encode_string(&sig)),
        ]
    }

    #[tokio::test]
    async fn full_relay_e2e_sqlite_binary_cose_receipts_ssrf_and_presign() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: "https://s3.mock.local".into(),
                region: "auto".into(),
                bucket: "send-blobs".into(),
                access_key_id: "AKIA_TEST".into(),
                secret_access_key: "SECRET_TEST".into(),
                force_path_style: true,
            }),
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: ["hooks.example.jp", "webhook.example.jp", "example.jp"]
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let app = build_router(state);

        let sender = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let stranger = Es256SigningKeyPair::generate().unwrap();
        let rec_xwing = EncryptionPrivateKey::generate_xwing("#enc-1");
        let rec_bucket = key_hash_from_did(&recipient.did).unwrap();
        let now_sec = now_ms() / 1000;

        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: recipient.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: rec_xwing.id().into(),
                    alg: rec_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: rec_xwing.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "govcloud".into(),
                }],
                proof: None,
            },
            &recipient,
        )
        .unwrap();

        // 1. PUT & GET manifest (stale seq -> 409)
        let (st, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{rec_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);

        let (st_stale, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{rec_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_stale, StatusCode::CONFLICT);

        // 2. SSRF rejection on notification subscription
        let rec_hdrs = auth_headers(&app, &recipient).await;
        let mut req_ssrf = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/notifications/subscriptions")
            .header("content-type", "application/json");
        for (k, v) in &rec_hdrs {
            req_ssrf = req_ssrf.header(*k, v);
        }
        let (st_ssrf, _) = call_json(
            &app,
            req_ssrf
                .body(Body::from(
                    serde_json::json!({
                        "channel": "webhook",
                        "endpoint": "https://169.254.169.254/latest/meta-data"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ssrf, StatusCode::BAD_REQUEST);

        // 3. Submit raw application/cose binary envelope + verify SubmissionReceiptCredential
        let (env_id, cose_bytes) = seal_delivery_envelope(
            &sender,
            &manifest,
            "doc-rs-1",
            "application/json",
            &DeliveryPayload {
                kind: "document".into(),
                filename: Some("notice.txt".into()),
                body: DeliveryBody::Text {
                    text: "Hello Rust!".into(),
                },
                expires_at: None,
                act: None,
            },
            None,
            now_sec,
        )
        .unwrap();

        let sender_hdrs = auth_headers(&app, &sender).await;
        let mut sub_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", rec_bucket.0.to_hex());
        for (k, v) in &sender_hdrs {
            sub_req = sub_req.header(*k, v);
        }
        let (st_sub, sub_json) =
            call_json(&app, sub_req.body(Body::from(cose_bytes.clone())).unwrap()).await;
        assert_eq!(st_sub, StatusCode::OK);
        let sub_vc: DeliveryReceiptCredential =
            serde_json::from_value(sub_json["submission_receipt"].clone()).unwrap();
        assert!(verify_receipt_credential(&sub_vc).is_ok());

        // 4. Recipient collects inbox, opens envelope, issues RecipientReceiptCredential, ACKs
        let rec_hdrs2 = auth_headers(&app, &recipient).await;
        let mut inbox_req = Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/inbox");
        for (k, v) in &rec_hdrs2 {
            inbox_req = inbox_req.header(*k, v);
        }
        let (st_in, inbox_json) = call_json(&app, inbox_req.body(Body::empty()).unwrap()).await;
        assert_eq!(st_in, StatusCode::OK);
        let env_str = inbox_json["items"][0]["envelope"].as_str().unwrap();
        let raw_cose =
            Base64UrlUnpadded::decode_vec(env_str.strip_prefix("sdd1:").unwrap()).unwrap();
        let opened =
            open_delivery_envelope(&raw_cose, &[&rec_xwing], &recipient.did, None, now_sec)
                .unwrap();
        assert!(matches!(
            opened.payload.body,
            DeliveryBody::Text { ref text } if text == "Hello Rust!"
        ));

        let rec_vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": recipient.did,
                "envelope_id": env_id,
                "recipient_did": recipient.did,
            }),
            &recipient,
            &now_iso(now_ms()),
            None,
        )
        .unwrap();
        let rec_hdrs3 = auth_headers(&app, &recipient).await;
        let mut ack_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/inbox/ack")
            .header("content-type", "application/json");
        for (k, v) in &rec_hdrs3 {
            ack_req = ack_req.header(*k, v);
        }
        let (st_ack, ack_json) = call_json(
            &app,
            ack_req
                .body(Body::from(
                    serde_json::json!({
                        "envelope_ids": [env_id],
                        "recipient_receipts": { env_id.0.to_hex(): rec_vc },
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ack, StatusCode::OK);
        assert_eq!(ack_json["removed"], 1);

        // 5. Stranger cannot read receipts (403); sender can read all 3 VCs (200)
        let str_hdrs = auth_headers(&app, &stranger).await;
        let mut str_req = Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/receipts/{}", env_id.0));
        for (k, v) in &str_hdrs {
            str_req = str_req.header(*k, v);
        }
        let (st_str, _) = call_json(&app, str_req.body(Body::empty()).unwrap()).await;
        assert_eq!(st_str, StatusCode::FORBIDDEN);

        let sender_hdrs2 = auth_headers(&app, &sender).await;
        let mut s_req = Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/receipts/{}", env_id.0));
        for (k, v) in &sender_hdrs2 {
            s_req = s_req.header(*k, v);
        }
        let (st_s, s_json) = call_json(&app, s_req.body(Body::empty()).unwrap()).await;
        assert_eq!(st_s, StatusCode::OK);
        assert!(s_json["submission_receipt"].is_object());
        assert!(s_json["delivery_receipt"].is_object());
        assert!(s_json["recipient_receipt"].is_object());

        // 6. S3 Presigned upload/download authz
        let blob_id = "f".repeat(64);
        let sender_hdrs3 = auth_headers(&app, &sender).await;
        let mut up_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/blobs/presign-upload")
            .header("content-type", "application/json");
        for (k, v) in &sender_hdrs3 {
            up_req = up_req.header(*k, v);
        }
        let (st_up, up_json) = call_json(
            &app,
            up_req
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "size_bytes": 4096,
                        "recipients": [rec_bucket],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_up, StatusCode::OK);
        assert!(
            up_json["upload_url"]
                .as_str()
                .unwrap()
                .contains("X-Amz-Signature=")
        );

        let str_hdrs2 = auth_headers(&app, &stranger).await;
        let mut dl_str_req = Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/blobs/{blob_id}/presign-download"));
        for (k, v) in &str_hdrs2 {
            dl_str_req = dl_str_req.header(*k, v);
        }
        let (st_dl_str, _) = call_json(&app, dl_str_req.body(Body::empty()).unwrap()).await;
        assert_eq!(st_dl_str, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn profile_a_b_d_aliases_blind_oid4vp_and_threads() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: Some("tenant-secret-token".into()),
            notification_hosts: Default::default(),
        };
        let app = build_router(state);

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let charlie = Es256SigningKeyPair::generate().unwrap();

        // 1. Reserved prefix self_asserted -> 403
        let hdrs = auth_headers(&app, &alice).await;
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs {
            req = req.header(*k, v);
        }
        let (st, _) = call_json(
            &app,
            req.body(Body::from(
                serde_json::json!({ "alias": "github:alice" }).to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        // 2. Bind public alias & conflict check (409)
        let hdrs = auth_headers(&app, &alice).await;
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs {
            req = req.header(*k, v);
        }
        let (st, bound) = call_json(
            &app,
            req.body(Body::from(
                serde_json::json!({ "alias": "local:alice", "display_name": "Alice" }).to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(bound["alias_key"], "local:alice");

        let hdrs_bob = auth_headers(&app, &bob).await;
        let mut req_conflict = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_bob {
            req_conflict = req_conflict.header(*k, v);
        }
        let (st_conflict, _) = call_json(
            &app,
            req_conflict
                .body(Body::from(
                    serde_json::json!({ "alias": "local:alice" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_conflict, StatusCode::CONFLICT);

        // 3. Blind alias via OID4VP KB-JWT + no existence oracle
        let blind_alias = format!("person:blind:{}", "a".repeat(64));
        let missing_blind = format!("person:blind:{}", "b".repeat(64));
        let hdr_b64 = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","typ":"kb+jwt"}"#);
        let pay_b64 = Base64UrlUnpadded::encode_string(
            serde_json::json!({
                "aud": "https://relay.example.jp/api/delivery/v1",
                "nonce": "vp-nonce-1",
                "iat": 1700000000
            })
            .to_string()
            .as_bytes(),
        );
        let sig = alice
            .sign(format!("{hdr_b64}.{pay_b64}").as_bytes())
            .unwrap();
        let kb_jwt = format!(
            "{hdr_b64}.{pay_b64}.{}",
            Base64UrlUnpadded::encode_string(&sig)
        );

        let hdrs = auth_headers(&app, &alice).await;
        let mut req_blind = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs {
            req_blind = req_blind.header(*k, v);
        }
        let (st_blind, _) = call_json(
            &app,
            req_blind
                .body(Body::from(
                    serde_json::json!({
                        "alias": blind_alias,
                        "kb_jwt": kb_jwt,
                        "expected_nonce": "vp-nonce-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_blind, StatusCode::FORBIDDEN);

        // Unauthenticated resolve of nonexistent blind alias -> 401 (not 404!)
        let (st_oracle, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={missing_blind}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_oracle, StatusCode::UNAUTHORIZED);

        // Tenant token resolve -> 200 for existing
        let (st_ok, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .header("authorization", "Bearer tenant-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::NOT_FOUND);

        // 4. Delete alias: Bob forbidden (403), Alice allowed (200)
        let hdrs_bob2 = auth_headers(&app, &bob).await;
        let mut del_bob = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/aliases/bind?alias=local:alice");
        for (k, v) in &hdrs_bob2 {
            del_bob = del_bob.header(*k, v);
        }
        let (st_del_bob, _) = call_json(&app, del_bob.body(Body::empty()).unwrap()).await;
        assert_eq!(st_del_bob, StatusCode::FORBIDDEN);

        let hdrs_alice2 = auth_headers(&app, &alice).await;
        let mut del_alice = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/aliases/bind?alias=local:alice");
        for (k, v) in &hdrs_alice2 {
            del_alice = del_alice.header(*k, v);
        }
        let (st_del_alice, _) = call_json(&app, del_alice.body(Body::empty()).unwrap()).await;
        assert_eq!(st_del_alice, StatusCode::OK);

        // 5. KeySuccessionCert rotation (/manifests/{key_hash}/succeed) & RateLimiter
        let alice_bucket = key_hash_from_did(&alice.did).unwrap();
        let now_sec = now_ms() / 1000;
        let alice_enc = EncryptionPrivateKey::generate_xwing("#enc-alice-1");
        let alice_enc_entry = ManifestEncryptionKey {
            id: alice_enc.id().into(),
            alg: alice_enc.alg_name().into(),
            status: None,
            decrypt_only_until: None,
            holder_label: None,
            role: None,
            public_key_jwk: alice_enc.public_jwk().clone(),
        };
        let m_old = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: alice.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![alice_enc_entry.clone()],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                relays: vec![],
                proof: None,
            },
            &alice,
        )
        .unwrap();
        let (st_m1, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{alice_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&m_old).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_m1, StatusCode::OK);

        let alice_new = Es256SigningKeyPair::generate().unwrap();
        let cert = sign_key_succession(&alice, &alice_new, now_sec).unwrap();
        let m_new = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: alice_new.did.clone(),
                seq: 2,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![alice_enc_entry],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                relays: vec![],
                proof: None,
            },
            &alice_new,
        )
        .unwrap();
        let (st_succ, succ_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{alice_bucket}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": cert,
                        "new_manifest": m_new,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_succ, StatusCode::OK);
        assert_eq!(succ_json["new_did"], alice_new.did.as_str());

        let rl = RateLimiter::new(2, 60_000);
        assert!(rl.allow("k1", 1000));
        assert!(rl.allow("k1", 1001));
        assert!(!rl.allow("k1", 1002));
        assert!(rl.allow("k1", 61_000));
        let _ = charlie;
    }

    #[tokio::test]
    async fn phase4_ws_token_rejection_sub_cap_and_oid4vp_push_gate() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: ["hooks.example.jp", "webhook.example.jp", "example.jp"]
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let app = build_router(state);

        // 1. WebSocket upgrade with ?access_token=... -> 400 ws_query_token_forbidden
        let (st_ws, ws_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox/stream?access_token=sdd_sess_leak")
                .header("upgrade", "websocket")
                .header("connection", "upgrade")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .header("sec-websocket-version", "13")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ws, StatusCode::BAD_REQUEST);
        assert_eq!(ws_json["error"], "ws_query_token_forbidden");

        // 2. Notification subscription cap = 8 -> 9th returns 429
        let user = Es256SigningKeyPair::generate().unwrap();
        for i in 0..8 {
            let hdrs = auth_headers(&app, &user).await;
            let mut req = Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("content-type", "application/json");
            for (k, v) in &hdrs {
                req = req.header(*k, v);
            }
            let (st, _) = call_json(
                &app,
                req.body(Body::from(
                    serde_json::json!({
                        "subscription_id": format!("sub_{i}"),
                        "channel": "webhook",
                        "endpoint": format!("https://hooks.example.jp/h/{i}")
                    })
                    .to_string(),
                ))
                .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
        let hdrs9 = auth_headers(&app, &user).await;
        let mut req9 = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/notifications/subscriptions")
            .header("content-type", "application/json");
        for (k, v) in &hdrs9 {
            req9 = req9.header(*k, v);
        }
        let (st9, json9) = call_json(
            &app,
            req9.body(Body::from(
                serde_json::json!({
                    "subscription_id": "sub_overflow",
                    "channel": "webhook",
                    "endpoint": "https://hooks.example.jp/h/overflow"
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st9, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(json9["error"], "subscription_limit_exceeded");

        // 3. OID4VP Push policy gate on POST /submit + replay protection
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let rec_xwing = EncryptionPrivateKey::generate_xwing("#enc-1");
        let rec_bucket = key_hash_from_did(&recipient.did).unwrap();
        let now_sec = now_ms() / 1000;
        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: recipient.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: rec_xwing.id().into(),
                    alg: rec_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: rec_xwing.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: Some(send_types::SubmissionPolicy {
                    min_trust_level: Some(TrustLevel::VcAttested),
                    require_oid4vp: true,
                    accepted_vc_types: vec!["jp.go.digital.IdentityCredential".into()],
                    ..Default::default()
                }),
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "govcloud".into(),
                }],
                proof: None,
            },
            &recipient,
        )
        .unwrap();
        let (st_m, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{rec_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_m, StatusCode::OK);

        let sender = Es256SigningKeyPair::generate().unwrap();
        let (_eid, cose_bytes) = seal_delivery_envelope(
            &sender,
            &manifest,
            "doc-oid4vp",
            "text/plain",
            &DeliveryPayload {
                kind: "text".into(),
                filename: None,
                body: DeliveryBody::Text {
                    text: "gated".into(),
                },
                expires_at: None,
                act: None,
            },
            None,
            now_sec,
        )
        .unwrap();

        // Missing OID4VP headers -> 401
        let (st_no_vp, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", rec_bucket.to_string())
                .body(Body::from(cose_bytes.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_no_vp, StatusCode::FORBIDDEN);

        // A holder-only KB-JWT must not satisfy an issuer-backed policy.
        let hdr_b64 = Base64UrlUnpadded::encode_string(br#"{"alg":"ES256","typ":"kb+jwt"}"#);
        let pay_b64 = Base64UrlUnpadded::encode_string(
            serde_json::json!({
                "aud": "https://relay.example.jp/api/delivery/v1",
                "nonce": "push-nonce-1",
            })
            .to_string()
            .as_bytes(),
        );
        let sig = sender
            .sign(format!("{hdr_b64}.{pay_b64}").as_bytes())
            .unwrap();
        let kb_jwt = format!(
            "{hdr_b64}.{pay_b64}.{}",
            Base64UrlUnpadded::encode_string(&sig)
        );

        let sender_hdrs1 = auth_headers(&app, &sender).await;
        let mut req_ok = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", rec_bucket.to_string())
            .header("x-delivery-oid4vp-nonce", "push-nonce-1")
            .header("x-delivery-oid4vp-kb-jwt", kb_jwt.clone());
        for (k, v) in &sender_hdrs1 {
            req_ok = req_ok.header(*k, v);
        }
        let (st_ok, _) =
            call_json(&app, req_ok.body(Body::from(cose_bytes.clone())).unwrap()).await;
        assert_eq!(st_ok, StatusCode::FORBIDDEN);

        // Retrying a holder-only proof must still be forbidden.
        let sender_hdrs2 = auth_headers(&app, &sender).await;
        let mut req_replay = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", rec_bucket.to_string())
            .header("x-delivery-oid4vp-nonce", "push-nonce-1")
            .header("x-delivery-oid4vp-kb-jwt", kb_jwt);
        for (k, v) in &sender_hdrs2 {
            req_replay = req_replay.header(*k, v);
        }
        let (st_replay, replay_json) =
            call_json(&app, req_replay.body(Body::from(cose_bytes)).unwrap()).await;
        assert_eq!(st_replay, StatusCode::FORBIDDEN);
        assert_eq!(replay_json["error"], "oid4vp_verifier_unavailable");
    }

    #[tokio::test]
    async fn phase4_multipart_fallback_blob_and_webhook_dispatch() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: "https://s3.mock.local".into(),
                region: "auto".into(),
                bucket: "send-blobs".into(),
                access_key_id: "AKIA_TEST".into(),
                secret_access_key: "SECRET_TEST".into(),
                force_path_style: true,
            }),
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: ["hooks.example.jp", "webhook.example.jp", "example.jp"]
                .into_iter()
                .map(String::from)
                .collect(),
        };
        let app = build_router(state);

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let charlie = Es256SigningKeyPair::generate().unwrap();
        let bob_bucket = key_hash_from_did(&bob.did).unwrap();

        // 1. Multipart init -> part-url (owner 200, non-owner 403) -> complete
        let mp_blob_id = "1".repeat(64);
        let hdrs_a = auth_headers(&app, &alice).await;
        let mut req_init = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/blobs/multipart/init")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_a {
            req_init = req_init.header(*k, v);
        }
        let (st_init, init_json) = call_json(
            &app,
            req_init
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": mp_blob_id,
                        "size_bytes": 65536,
                        "recipients": [bob_bucket],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_init, StatusCode::OK);
        assert!(init_json["init_url"].as_str().unwrap().contains("uploads="));

        // Non-owner Bob cannot get part-url
        let hdrs_b = auth_headers(&app, &bob).await;
        let mut req_part_bob = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/blobs/multipart/part-url")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_b {
            req_part_bob = req_part_bob.header(*k, v);
        }
        let (st_part_bob, _) = call_json(
            &app,
            req_part_bob
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": mp_blob_id,
                        "upload_id": "up_123",
                        "part_number": 1,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part_bob, StatusCode::FORBIDDEN);

        // Owner Alice gets part-url and complete_url
        let hdrs_a2 = auth_headers(&app, &alice).await;
        let mut req_part = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/blobs/multipart/part-url")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_a2 {
            req_part = req_part.header(*k, v);
        }
        let (st_part, part_json) = call_json(
            &app,
            req_part
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": mp_blob_id,
                        "upload_id": "up_123",
                        "part_number": 1,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part, StatusCode::OK);
        assert!(
            part_json["upload_url"]
                .as_str()
                .unwrap()
                .contains("partNumber=1")
        );

        let hdrs_a3 = auth_headers(&app, &alice).await;
        let mut req_comp = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/blobs/multipart/complete")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_a3 {
            req_comp = req_comp.header(*k, v);
        }
        let (st_comp, comp_json) = call_json(
            &app,
            req_comp
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": mp_blob_id,
                        "upload_id": "up_123",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_comp, StatusCode::OK);
        assert!(
            comp_json["complete_url"]
                .as_str()
                .unwrap()
                .contains("uploadId=up_123")
        );

        // 2. Fallback Blob PUT & GET ACL
        let fb_blob_id = "2".repeat(64);
        let hdrs_a4 = auth_headers(&app, &alice).await;
        let mut req_put = Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/blobs/{fb_blob_id}"))
            .header("x-delivery-recipients", bob_bucket.to_string());
        for (k, v) in &hdrs_a4 {
            req_put = req_put.header(*k, v);
        }
        let (st_put, _) = call_json(
            &app,
            req_put
                .body(Body::from(&b"encrypted-fallback-bytes"[..]))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put, StatusCode::OK);

        // Recipient Bob can download
        let hdrs_b2 = auth_headers(&app, &bob).await;
        let mut req_get_bob = Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/blobs/{fb_blob_id}"));
        for (k, v) in &hdrs_b2 {
            req_get_bob = req_get_bob.header(*k, v);
        }
        let res_bob = app
            .clone()
            .oneshot(req_get_bob.body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res_bob.status(), StatusCode::OK);
        let got_bytes = res_bob.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&got_bytes[..], b"encrypted-fallback-bytes");

        // Stranger Charlie is forbidden (403)
        let hdrs_c = auth_headers(&app, &charlie).await;
        let mut req_get_c = Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/blobs/{fb_blob_id}"));
        for (k, v) in &hdrs_c {
            req_get_c = req_get_c.header(*k, v);
        }
        let (st_c, _) = call_json(&app, req_get_c.body(Body::empty()).unwrap()).await;
        assert_eq!(st_c, StatusCode::FORBIDDEN);

        // 3. Webhook HMAC-SHA256 helper sanity check
        let sig = sign_webhook_hmac_hex("whsec_test", b"{\"hello\":1}");
        assert_eq!(sig.len(), 64);
    }

    #[tokio::test]
    async fn profile_e_agent_delegation_scopes_revocation_and_receipts() {
        use send_crypto::delegation::{compute_delegation_digest, issue_delegation_credential};
        use send_types::{ActorType, DelegationConstraints, DelegationScope, ManifestSigningKey};

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: ["hooks.example.jp".to_string()].into_iter().collect(),
        };
        let app = build_router(state);

        let principal = Es256SigningKeyPair::generate().unwrap();
        let principal_xwing = EncryptionPrivateKey::generate_xwing("#enc-1");
        let principal_bucket = key_hash_from_did(&principal.did).unwrap();

        let agent = Es256SigningKeyPair::generate().unwrap();
        let agent_key_hash = key_hash_from_did(&agent.did).unwrap();

        let sender = Es256SigningKeyPair::generate().unwrap();
        let now_sec = now_ms() / 1000;

        // 1. Principal publishes Manifest (seq=1) registering agent with inbox.read + inbox.ack + send.submit
        let manifest_v1 = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: principal_xwing.id().into(),
                    alg: principal_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: principal_xwing.public_jwk().clone(),
                }],
                signing_keys: vec![ManifestSigningKey {
                    id: "#agent-triage".into(),
                    alg: "ES256".into(),
                    public_key_jwk: agent.public_jwk.clone(),
                    expires_at: Some(now_sec + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.did.clone()),
                    agent_label: Some("triage-bot".into()),
                    scopes: Some(vec![
                        DelegationScope::InboxRead,
                        DelegationScope::InboxAck,
                        DelegationScope::EnvelopeSend,
                    ]),
                }],
                successor: None,
                submission_policy: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "govcloud".into(),
                }],
                proof: None,
            },
            &principal,
        )
        .unwrap();

        let (st_put1, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{principal_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest_v1).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put1, StatusCode::OK);

        // 2. Principal issues read-only Delegation VC (inbox:read only — narrower than Manifest)
        let ro_vc = issue_delegation_credential(
            &principal,
            send_types::AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-triage".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "triage-ro".into(),
                scopes: vec![DelegationScope::InboxRead],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms(),
            now_ms() + 3_600_000,
        )
        .unwrap();

        async fn exchange_delegated(
            app: &Router,
            agent_kp: &Es256SigningKeyPair,
            principal_did: &DidJwk,
            principal_bucket: KeyHash,
            vc: &send_types::AgentDelegationCredential,
            req_scopes: Option<&[DelegationScope]>,
        ) -> (StatusCode, serde_json::Value) {
            let (st_ch, ch) = call_json(
                app,
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/delivery/v1/challenge?recipient_bucket={principal_bucket}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            assert_eq!(st_ch, StatusCode::OK);
            let nonce = ch["nonce"].as_str().unwrap().to_string();
            let actor_bucket = key_hash_from_did(&agent_kp.did).unwrap();
            let sig_payload = format!("{nonce}:{principal_bucket}:{actor_bucket}");
            let sig = sign_cose_sign1(
                sig_payload.as_bytes(),
                agent_kp,
                &format!("{}#agent", agent_kp.did),
                &[],
                vec![],
            )
            .unwrap();
            let mut body = serde_json::json!({
                "did": principal_did,
                "actor_did": agent_kp.did,
                "signing_key_id": vc.credential_subject.signing_key_id,
                "nonce": nonce,
                "sig": Base64UrlUnpadded::encode_string(&sig),
                "delegation_vc": vc,
            });
            if let Some(s) = req_scopes {
                body["requested_scopes"] = serde_json::to_value(s).unwrap();
            }
            call_json(
                app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/auth/session")
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
        }

        let (st_ro, ro_json) =
            exchange_delegated(&app, &agent, &principal.did, principal_bucket, &ro_vc, None).await;
        assert_eq!(st_ro, StatusCode::OK);
        let ro_token = ro_json["token"].as_str().unwrap().to_string();
        assert_eq!(ro_json["delegated"], true);
        assert_eq!(ro_json["scopes"], serde_json::json!(["inbox:read"]));

        // 3. Sender submits an envelope to Principal
        let (env_id, cose_bytes) = seal_delivery_envelope(
            &sender,
            &manifest_v1,
            "doc-agent-1",
            "application/json",
            &DeliveryPayload {
                kind: "document".into(),
                filename: Some("invoice.json".into()),
                body: DeliveryBody::Text {
                    text: "hello agent".into(),
                },
                expires_at: None,
                act: None,
            },
            None,
            now_sec,
        )
        .unwrap();
        let sender_hdrs = auth_headers(&app, &sender).await;
        let mut sub_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", principal_bucket.0.to_hex());
        for (k, v) in &sender_hdrs {
            sub_req = sub_req.header(*k, v);
        }
        let (st_sub, _) = call_json(&app, sub_req.body(Body::from(cose_bytes)).unwrap()).await;
        assert_eq!(st_sub, StatusCode::OK);

        // 4. Read-only agent token can GET /inbox (200)
        let (st_in, in_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox")
                .header("authorization", format!("Bearer {ro_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_in, StatusCode::OK);
        assert_eq!(in_json["items"].as_array().unwrap().len(), 1);

        // 5. Read-only agent token is blocked on POST /inbox/ack (403 insufficient_delegation_scope)
        let (st_ack_ro, ack_ro_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {ro_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "envelope_ids": [env_id] }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ack_ro, StatusCode::FORBIDDEN);
        assert_eq!(ack_ro_json["error"], "insufficient_delegation_scope");

        // 6. Delegated token is blocked on root-only ops (403 delegation_forbidden_for_root_operation)
        let (st_alias, alias_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/aliases/bind")
                .header("authorization", format!("Bearer {ro_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "alias": "local:agent-hack" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_alias, StatusCode::FORBIDDEN);
        assert_eq!(
            alias_json["error"],
            "delegation_forbidden_for_root_operation"
        );

        let (st_sub_notif, notif_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("authorization", format!("Bearer {ro_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "channel": "webhook",
                        "endpoint": "https://hooks.example.jp/notify"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sub_notif, StatusCode::FORBIDDEN);
        assert_eq!(
            notif_json["error"],
            "delegation_forbidden_for_root_operation"
        );

        // 7. Full-scope VC (inbox:read + inbox:ack + envelope:send) ACKs with delegated RecipientReceiptCredential
        let full_vc = issue_delegation_credential(
            &principal,
            send_types::AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-triage".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "triage-bot".into(),
                scopes: vec![
                    DelegationScope::InboxRead,
                    DelegationScope::InboxAck,
                    DelegationScope::EnvelopeSend,
                ],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms(),
            now_ms() + 3_600_000,
        )
        .unwrap();
        let full_digest = compute_delegation_digest(&full_vc).unwrap().to_hex();
        let (st_full, full_json) = exchange_delegated(
            &app,
            &agent,
            &principal.did,
            principal_bucket,
            &full_vc,
            None,
        )
        .await;
        assert_eq!(st_full, StatusCode::OK);
        let full_token = full_json["token"].as_str().unwrap().to_string();

        let agent_rec_vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": principal.did,
                "envelope_id": env_id,
                "recipient_did": principal.did,
                "acted_on_behalf_of": principal.did,
                "actor_did": agent.did,
                "actor_type": "ai_agent",
                "delegation_digest": full_digest,
                "receipt_level": "agent_accepted",
            }),
            &agent,
            &now_iso(now_ms()),
            None,
        )
        .unwrap();

        let (st_ack, ack_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {full_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "envelope_ids": [env_id],
                        "recipient_receipts": { env_id.0.to_hex(): agent_rec_vc },
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ack, StatusCode::OK);
        assert_eq!(ack_json["removed"], 1);

        // Verify stored 3-layer receipts include actor_key_hash / acked_by_actor_key_hash / delegation_digest
        let (st_rcpt, rcpt_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/api/delivery/v1/receipts/{}", env_id.0))
                .header("authorization", format!("Bearer {full_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rcpt, StatusCode::OK);
        assert_eq!(
            rcpt_json["delivery_receipt"]["credentialSubject"]["acked_by_actor_key_hash"],
            agent_key_hash.0.to_hex()
        );
        assert_eq!(
            rcpt_json["delivery_receipt"]["credentialSubject"]["delegation_digest"],
            full_digest
        );
        assert_eq!(
            rcpt_json["recipient_receipt"]["credentialSubject"]["actor_did"],
            agent.did.as_str()
        );
        assert_eq!(
            rcpt_json["recipient_receipt"]["credentialSubject"]["receipt_level"],
            "agent_accepted"
        );

        // 8. Delegated POST /submit records actor_key_hash & delegation_digest on SubmissionReceiptCredential
        let (env_id2, cose_bytes2) = seal_delivery_envelope(
            &agent,
            &manifest_v1,
            "doc-agent-out",
            "application/json",
            &DeliveryPayload {
                kind: "document".into(),
                filename: None,
                body: DeliveryBody::Text {
                    text: "delegated submit".into(),
                },
                expires_at: None,
                act: None,
            },
            None,
            now_sec,
        )
        .unwrap();
        let (st_sub2, sub2_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("authorization", format!("Bearer {full_token}"))
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", principal_bucket.0.to_hex())
                .body(Body::from(cose_bytes2))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sub2, StatusCode::OK);
        assert_eq!(sub2_json["accepted"][0], env_id2.0.to_hex());
        assert_eq!(
            sub2_json["submission_receipt"]["credentialSubject"]["actor_key_hash"],
            agent_key_hash.0.to_hex()
        );
        assert_eq!(
            sub2_json["submission_receipt"]["credentialSubject"]["delegation_digest"],
            full_digest
        );

        // 9. Live revocation via Manifest seq=2 (removing agent subkey) immediately invalidates active token
        let manifest_v2 = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.did.clone(),
                seq: 2,
                updated_at: now_sec + 1,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: principal_xwing.id().into(),
                    alg: principal_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: principal_xwing.public_jwk().clone(),
                }],
                signing_keys: vec![],
                successor: None,
                submission_policy: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "govcloud".into(),
                }],
                proof: None,
            },
            &principal,
        )
        .unwrap();
        let (st_put2, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{principal_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest_v2).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put2, StatusCode::OK);

        // Existing token is immediately rejected with 401 delegation_revoked
        let (st_revoked, rev_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox")
                .header("authorization", format!("Bearer {full_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_revoked, StatusCode::UNAUTHORIZED);
        assert_eq!(rev_json["error"], "delegation_revoked");

        // Re-exchanging session with revoked agent key is also rejected
        let (st_reex, reex_json) = exchange_delegated(
            &app,
            &agent,
            &principal.did,
            principal_bucket,
            &full_vc,
            None,
        )
        .await;
        assert_eq!(st_reex, StatusCode::UNAUTHORIZED);
        assert_eq!(reex_json["error"], "delegation_revoked");
    }

    #[tokio::test]
    async fn openapi_multipart_routes_and_storage_buckets_root_only_enforcement() {
        use send_crypto::delegation::issue_delegation_credential;
        use send_types::{
            ActorType, AgentDelegationSubject, DelegationConstraints, ManifestSigningKey,
        };

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: "https://s3.mock.local".into(),
                region: "auto".into(),
                bucket: "send-blobs".into(),
                access_key_id: "AKIA_TEST".into(),
                secret_access_key: "SECRET_TEST".into(),
                force_path_style: true,
            }),
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: Default::default(),
        };
        let app = build_router(state);

        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent = Es256SigningKeyPair::generate().unwrap();
        let principal_xwing = EncryptionPrivateKey::generate_xwing("#enc-1");
        let principal_bucket = key_hash_from_did(&principal.did).unwrap();
        let now_sec = now_ms() / 1000;

        let manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: principal.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: principal_xwing.id().into(),
                    alg: principal_xwing.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: principal_xwing.public_jwk().clone(),
                }],
                signing_keys: vec![ManifestSigningKey {
                    id: "#agent-blob".into(),
                    alg: "ES256".into(),
                    public_key_jwk: agent.public_jwk.clone(),
                    expires_at: Some(now_sec + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.did.clone()),
                    agent_label: Some("blob-bot".into()),
                    scopes: Some(vec![
                        DelegationScope::BlobUpload,
                        DelegationScope::BlobDownload,
                    ]),
                }],
                successor: None,
                submission_policy: None,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "custom".into(),
                }],
                proof: None,
            },
            &principal,
        )
        .unwrap();
        let (st_put, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{principal_bucket}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&manifest).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put, StatusCode::OK);

        let blob_vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#agent-blob".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "blob-bot".into(),
                scopes: vec![DelegationScope::BlobUpload, DelegationScope::BlobDownload],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms().saturating_sub(1000),
            now_ms() + 3_600_000,
        )
        .unwrap();

        let (st_ch, ch) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={principal_bucket}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        let nonce = ch["nonce"].as_str().unwrap().to_string();
        let actor_bucket = key_hash_from_did(&agent.did).unwrap();
        let sig_payload = format!("{nonce}:{principal_bucket}:{actor_bucket}");
        let sig = sign_cose_sign1(
            sig_payload.as_bytes(),
            &agent,
            &format!("{}#agent", agent.did),
            &[],
            vec![],
        )
        .unwrap();
        let (st_sess, sess_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": principal.did,
                        "actor_did": agent.did,
                        "signing_key_id": "#agent-blob",
                        "nonce": nonce,
                        "sig": Base64UrlUnpadded::encode_string(&sig),
                        "delegation_vc": blob_vc,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sess, StatusCode::OK);
        let token = sess_json["token"].as_str().unwrap().to_string();

        // 1. /storage/buckets rejects delegated token with 403 delegation_forbidden_for_root_operation
        let (st_del_bkt, del_bkt_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del_bkt, StatusCode::FORBIDDEN);
        assert_eq!(
            del_bkt_json["error"],
            "delegation_forbidden_for_root_operation"
        );

        // 2. /storage/buckets returns 501 custom_storage_not_configured for root auth
        let root_hdrs = auth_headers(&app, &principal).await;
        let mut root_bkt_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &root_hdrs {
            root_bkt_req = root_bkt_req.header(*k, v);
        }
        let (st_root_bkt, root_bkt_json) =
            call_json(&app, root_bkt_req.body(Body::from("{}")).unwrap()).await;
        assert_eq!(st_root_bkt, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(root_bkt_json["error"], "custom_storage_not_configured");

        // 3. OpenAPI multipart/initiate with storage_id returns 501 custom_storage_not_configured
        let blob_id = "e".repeat(64);
        let (st_custom, custom_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "total_size_bytes": 16384,
                        "storage_id": "custom-s3-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_custom, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(custom_json["error"], "custom_storage_not_configured");

        // 4. OpenAPI multipart/initiate (with total_size_bytes alias), presign-part, and abort
        let (st_init, init_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "total_size_bytes": 16384
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_init, StatusCode::OK);
        assert!(init_json["init_url"].as_str().unwrap().contains("uploads"));

        let (st_part, part_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/presign-part")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "upload_id": "upload-test-1",
                        "part_number": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part, StatusCode::OK);
        assert!(
            part_json["upload_url"]
                .as_str()
                .unwrap()
                .contains("partNumber=1")
        );

        let (st_abort, abort_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/abort")
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "upload_id": "upload-test-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_abort, StatusCode::OK);
        assert_eq!(abort_json["aborted"], true);
        assert_eq!(abort_json["method"], "DELETE");
        assert!(
            abort_json["abort_url"]
                .as_str()
                .unwrap()
                .contains("uploadId=upload-test-1")
        );
    }

    #[tokio::test]
    async fn kv_stateless_replicas_threads_blob_delete_maintenance_and_tee_attestation() {
        use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore};
        use send_relay_core::tee::{MockTeeAttestationProvider, compute_attestation_report_data};

        let kv = Arc::new(MemoryKvBackend::new());
        let obj = Arc::new(MemoryObjectStore::new());
        let store = Arc::new(KvRelayStore::new(kv, Some(obj)));
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let issuer_did = relay_key.did.as_str().to_owned();

        let mk_app = |store: Arc<dyn RelayStore>, relay_key: Arc<Es256SigningKeyPair>| {
            let state = AppState {
                store,
                stream_hub: StreamHub::new(),
                relay_key,
                s3_presign: None,
                max_blob_bytes_per_key: 1024 * 1024,
                relay_public_url: "https://relay.example.test".into(),
                blind_read_token: None,
                notification_hosts: HashSet::new(),
            };
            build_router_with_options(
                state,
                RouterOptions {
                    storage_kind: "kvs-memory".into(),
                    immutable: true,
                    maintenance_auth_token: Some("maint-secret-xyz".into()),
                    tee_provider: Some(Arc::new(MockTeeAttestationProvider::new(Some(
                        "sha256:dev-image-digest".into(),
                    )))),
                },
            )
        };

        let app_a = mk_app(store.clone(), relay_key.clone());
        let app_b = mk_app(store.clone(), relay_key.clone());

        // 1. /healthz reports backend + immutable flag
        let (st_hz, hz) = call_json(
            &app_a,
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_hz, StatusCode::OK);
        assert_eq!(hz["storage"], "kvs-memory");
        assert_eq!(hz["immutable"], true);

        // 2. TEE attestation binds issuer DID + nonce
        let (st_att, att) = call_json(
            &app_a,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/attestation?nonce=test-nonce-123")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_att, StatusCode::OK);
        let expected_rd = compute_attestation_report_data(&issuer_did, "test-nonce-123");
        assert_eq!(att["report_data_hex"], hex::encode(expected_rd));

        // 3. Maintenance endpoint requires Bearer token
        let (st_m_unauth, _) = call_json(
            &app_a,
            Request::builder()
                .method("POST")
                .uri("/internal/maintenance/storage")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_m_unauth, StatusCode::UNAUTHORIZED);
        let (st_m_ok, m_json) = call_json(
            &app_b,
            Request::builder()
                .method("POST")
                .uri("/internal/maintenance/storage")
                .header("authorization", "Bearer maint-secret-xyz")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_m_ok, StatusCode::OK);
        assert_eq!(m_json["ok"], true);

        // 4. Session issued on Replica A works immediately on Replica B
        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let bob_bucket = key_hash_from_did(&bob.did).unwrap();
        let alice_hdrs = auth_headers(&app_a, &alice).await;
        let (st_s, s_json) = call_json(
            &app_a,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": alice_hdrs[0].1,
                        "nonce": alice_hdrs[1].1,
                        "sig": alice_hdrs[2].1,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_s, StatusCode::OK);
        let alice_token = s_json["token"].as_str().unwrap().to_owned();

        // 5. Blob PUT on Replica A -> DELETE by non-owner forbidden -> DELETE by owner on Replica B
        let blob_id = "f".repeat(64);
        let (st_put, _) = call_json(
            &app_a,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
                .header("authorization", format!("Bearer {alice_token}"))
                .header("x-delivery-recipients", bob_bucket.to_string())
                .body(Body::from("stateless-blob-bytes"))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put, StatusCode::OK);

        let stranger = Es256SigningKeyPair::generate().unwrap();
        let stranger_hdrs = auth_headers(&app_b, &stranger).await;
        let mut stranger_del = Request::builder()
            .method("DELETE")
            .uri(format!("/api/delivery/v1/blobs/{blob_id}"));
        for (k, v) in &stranger_hdrs {
            stranger_del = stranger_del.header(*k, v);
        }
        let (st_stranger_del, _) =
            call_json(&app_b, stranger_del.body(Body::empty()).unwrap()).await;
        assert_eq!(st_stranger_del, StatusCode::FORBIDDEN);

        let (st_del, del_json) = call_json(
            &app_b,
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
                .header("authorization", format!("Bearer {alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del, StatusCode::OK);
        assert_eq!(del_json["deleted"], true);

        let (st_gone, _) = call_json(
            &app_a,
            Request::builder()
                .method("GET")
                .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
                .header("authorization", format!("Bearer {alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_gone, StatusCode::NOT_FOUND);

        // 6. Threads API across Replica A and Replica B
        let (st_tc, tc_json) = call_json(
            &app_a,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads")
                .header("authorization", format!("Bearer {alice_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_rust_01",
                        "procedure": "permit-app",
                        "participants": [bob_bucket.to_string()],
                        "message_id": "m_init",
                        "envelope": "sdd1:init"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tc, StatusCode::CREATED);
        assert_eq!(tc_json["thread"]["status"], "submitted");

        let (st_tm, tm_json) = call_json(
            &app_b,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads/message")
                .header("authorization", format!("Bearer {alice_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_rust_01",
                        "message_id": "m_acc",
                        "kind": "acceptance",
                        "envelope": "sdd1:acc"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tm, StatusCode::CREATED);
        assert_eq!(tm_json["thread"]["status"], "accepted");

        let (st_tl, tl_json) = call_json(
            &app_a,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/threads/list?status=accepted")
                .header("authorization", format!("Bearer {alice_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_tl, StatusCode::OK);
        assert_eq!(tl_json["items"].as_array().unwrap().len(), 1);
    }
}
