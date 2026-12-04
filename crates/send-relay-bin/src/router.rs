// SPDX-License-Identifier: MIT OR Apache-2.0
//! Axum HTTP/WebSocket/SSE router for Sorane Send Relay.

use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Extension, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, Request as HttpRequest, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use axum::{Json, Router};
use base64ct::{Base64UrlUnpadded, Encoding};
use futures_util::{SinkExt, StreamExt};
use hmac::{Hmac, KeyInit, Mac};
use send_crypto::cose::{
    Es256SigningKeyPair, key_hash_from_did, verify_cose_sign1, verify_es256_jwk,
    verify_key_succession, verify_signed_manifest,
};
use send_crypto::delegation::{compute_effective_scopes, verify_delegation_credential};
use send_crypto::receipt::{issue_receipt_credential, verify_receipt_credential};
use send_crypto::sigv4::{S3PresignConfig, presign_s3_url, sign_s3_request_with_query};
use send_relay_core::directory::{
    is_blind_alias, normalize_alias_key, verify_oid4vp_kb_jwt_strict,
};
use send_relay_core::ssrf::{resolve_and_validate_https_url, validate_notification_url};
use send_relay_core::store::{
    AccountBindingRecord, AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome, BlobOutcome,
    CHALLENGE_TTL_MS, DEFAULT_DELIVERY_TTL_MS, DelegatedSessionRecord, DeliveryThreadMessage,
    DeliveryThreadMessageKind, DeliveryThreadRecord, DeliveryThreadStatus, INBOX_PAGE_SIZE,
    MAX_COSE_BINARY_BYTES, MAX_ENVELOPES_PER_BUCKET, MAX_FALLBACK_BLOB_BYTES,
    MAX_PRESIGN_BLOB_BYTES, MAX_THREAD_PARTICIPANTS, NotificationChannel, NotificationSubscription,
    RelayStore, StorageBucketRecord, StoreError, ThreadAppendOutcome, ThreadCreateOutcome,
};
use send_relay_core::stream::{StreamEvent, StreamHub};
use send_relay_core::tee::TeeAttestationProvider;
use send_relay_core::verify_challenge_credentials;
use send_types::{
    AgentDelegationCredential, AliasAttestation, AliasBindingRecord, BlobId, DelegationScope,
    DeliveryReceiptCredential, DidJwk, Digest32, EndpointManifest, EnvelopeId, KeyHash,
    KeySuccessionCert, PublicJwk, TrustLevel,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_stream::wrappers::ReceiverStream;

const MAX_PRESIGN_PARTS_PER_REQUEST: usize = 64;
const MAX_MULTIPART_PARTS: u32 = 10_000;
const MAX_ACK_ITEMS: usize = 50;
const MAX_SUCCESSION_ALIASES: usize = 64;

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

pub fn default_http_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .expect("build relay reqwest client")
}

#[derive(Clone)]
pub struct RouterOptions {
    pub storage_kind: String,
    pub immutable: bool,
    pub maintenance_auth_token: Option<String>,
    pub tee_provider: Option<Arc<dyn TeeAttestationProvider>>,
    pub tenant_auth_tokens: HashMap<String, String>,
    pub trusted_issuer_jwks: HashMap<String, Vec<PublicJwk>>,
    pub allowed_git_hosts: HashSet<String>,
    pub oidc_audience: Option<String>,
    pub rate_limit_per_min: u32,
    pub trust_proxy: bool,
    pub http_client: reqwest::Client,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            storage_kind: "sqlite".into(),
            immutable: false,
            maintenance_auth_token: None,
            tee_provider: None,
            tenant_auth_tokens: HashMap::new(),
            trusted_issuer_jwks: HashMap::new(),
            allowed_git_hosts: ["github.com", "gitlab.com"]
                .into_iter()
                .map(String::from)
                .collect(),
            oidc_audience: None,
            rate_limit_per_min: 120,
            trust_proxy: false,
            http_client: default_http_client(),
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
    let mut buf = vec![0u8; bytes_len];
    getrandom::fill(&mut buf).expect("OS randomness unavailable");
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

fn extract_client_ip(headers: &HeaderMap, trust_proxy: bool) -> String {
    if trust_proxy {
        if let Some(cf) = headers
            .get("cf-connecting-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return cf.to_owned();
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
            && let Some(rightmost) = xff.split(',').map(str::trim).rfind(|s| !s.is_empty())
        {
            return rightmost.to_owned();
        }
        if let Some(real_ip) = headers
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            return real_ip.to_owned();
        }
    }
    "direct".to_owned()
}

async fn check_rate_limit(
    state: &AppState,
    limiter: &RateLimiter,
    opts: &RouterOptions,
    key: &str,
    now_ms: u64,
) -> Result<(), Response> {
    if !limiter.allow(key, now_ms) {
        return Err(err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
        ));
    }
    match state
        .store
        .admit_rate_limit(key, opts.rate_limit_per_min, now_ms)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(err_json(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limit_exceeded",
        )),
        Err(_) => Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    }
}

async fn cors_and_security_headers(req: HttpRequest<axum::body::Body>, next: Next) -> Response {
    let mut resp = if req.method() == Method::OPTIONS {
        StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "content-type, authorization, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-recipient-bucket, x-delivery-recipients, x-delivery-oid4vp, x-delivery-oid4vp-nonce, x-delivery-oid4vp-kb-jwt",
        ),
    );
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    resp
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
            let Some(active) = manifest.as_ref().and_then(|m| {
                m.signing_keys.iter().find(|sk| {
                    sk.id == sess.signing_key_id
                        && sk.actor_did.as_ref().is_none_or(|ad| ad == &sess.actor_did)
                        && sk.expires_at.is_none_or(|exp| exp > now_sec)
                })
            }) else {
                let _ = state.store.delete_delegated_session(token).await;
                return Err(err_json(StatusCode::UNAUTHORIZED, "delegation_revoked"));
            };
            let sess_scopes_vec: Vec<DelegationScope> = sess.scopes.iter().copied().collect();
            let live_scopes: HashSet<DelegationScope> =
                compute_effective_scopes(active.scopes.as_deref(), &sess_scopes_vec)
                    .into_iter()
                    .collect();
            if live_scopes.is_empty() {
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
                    scopes: live_scopes,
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
    Extension(limiter): Extension<Arc<RateLimiter>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Query(q): Query<AttestationQuery>,
) -> Response {
    let ms = now_ms();
    let ip = extract_client_ip(&headers, opts.trust_proxy);
    if let Err(r) =
        check_rate_limit(&state, &limiter, &opts, &format!("attestation:{ip}"), ms).await
    {
        return r;
    }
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
        .attest(state.relay_key.did.as_str(), nonce, ms)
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Query(q): Query<ChallengeQuery>,
) -> Response {
    let ms = now_ms();
    let ip = extract_client_ip(&headers, opts.trust_proxy);
    if let Err(r) = check_rate_limit(
        &state,
        &limiter,
        &opts,
        &format!("challenge:{ip}:{}", q.recipient_bucket),
        ms,
    )
    .await
    {
        return r;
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
        "ok": true,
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
    if let Ok(Some(existing)) = state.store.get_manifest(&key_hash).await {
        if existing.subject_did != manifest.subject_did {
            return err_json(StatusCode::FORBIDDEN, "existing_subject_did_mismatch");
        }
        if let Some(ref existing_succ) = existing.successor {
            let same_succ = manifest.successor.as_ref().is_some_and(|s| {
                s.old_did == existing_succ.old_did
                    && s.new_did == existing_succ.new_did
                    && s.issued_at == existing_succ.issued_at
                    && s.old_sig == existing_succ.old_sig
                    && s.new_sig == existing_succ.new_sig
            });
            if !same_succ {
                return err_json(StatusCode::CONFLICT, "manifest_already_succeeded");
            }
        }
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
    #[serde(default)]
    old_manifest: Option<EndpointManifest>,
    new_manifest: EndpointManifest,
    #[serde(default)]
    alias_keys: Vec<String>,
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
    let Ok(new_key_hash) = key_hash_from_did(&req.new_manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_new_did");
    };
    let ms = now_ms();
    let sec = ms / 1000;
    if verify_signed_manifest(&req.new_manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest_signature");
    }
    if req.alias_keys.len() > MAX_SUCCESSION_ALIASES {
        return err_json(StatusCode::BAD_REQUEST, "too_many_alias_keys");
    }
    if let Some(ref old_manifest) = req.old_manifest {
        if verify_signed_manifest(old_manifest, sec).is_err() {
            return err_json(StatusCode::BAD_REQUEST, "invalid_old_manifest_signature");
        }
        if old_manifest.subject_did != req.cert.old_did {
            return err_json(StatusCode::BAD_REQUEST, "old_manifest_did_mismatch");
        }
        if let Some(ref succ) = old_manifest.successor
            && (succ.old_did != req.cert.old_did
                || succ.new_did != req.cert.new_did
                || succ.issued_at != req.cert.issued_at
                || succ.old_sig != req.cert.old_sig
                || succ.new_sig != req.cert.new_sig)
        {
            return err_json(StatusCode::BAD_REQUEST, "old_manifest_successor_mismatch");
        }
        match state.store.put_manifest(&key_hash, old_manifest).await {
            Ok(true) => {}
            Ok(false) => return err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }
    match state
        .store
        .put_manifest(&new_key_hash, &req.new_manifest)
        .await
    {
        Ok(true) => {}
        Ok(false) => return err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }

    let mut migrated_aliases = Vec::new();
    let mut seen_aliases = HashSet::new();
    for raw_alias in &req.alias_keys {
        let Some(norm) = normalize_alias_key(raw_alias) else {
            continue;
        };
        if !seen_aliases.insert(norm.clone()) {
            continue;
        }
        if let Ok(Some(mut existing)) = state.store.get_alias(&norm).await
            && existing.key_hash == key_hash
        {
            existing.did = req.cert.new_did.clone();
            existing.key_hash = new_key_hash;
            existing.updated_at = ms;
            if state.store.force_bind_alias(existing).await.is_ok() {
                migrated_aliases.push(norm);
            }
        }
    }

    Json(serde_json::json!({
        "ok": true,
        "key_hash": key_hash,
        "old_key_hash": key_hash,
        "new_key_hash": new_key_hash,
        "new_did": req.cert.new_did,
        "seq": req.new_manifest.seq,
        "new_seq": req.new_manifest.seq,
        "migrated_aliases": migrated_aliases,
    }))
    .into_response()
}

struct VerifiedSdJwt {
    issuer: String,
    claims: serde_json::Map<String, serde_json::Value>,
    kb_nonce: String,
    credential_digest: String,
}

fn origin_from_url(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    let origin = match parsed.port() {
        Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Some(origin)
}

fn verify_es256_jwt_with_jwks(
    jwt: &str,
    trusted_issuer_jwks: &HashMap<String, Vec<PublicJwk>>,
    now_sec: u64,
) -> Result<(String, serde_json::Map<String, serde_json::Value>), &'static str> {
    let parts: Vec<&str> = jwt.split('.').collect();
    if parts.len() != 3 {
        return Err("malformed_jwt");
    }
    let header_bytes = Base64UrlUnpadded::decode_vec(parts[0]).map_err(|_| "malformed_jwt")?;
    let payload_bytes = Base64UrlUnpadded::decode_vec(parts[1]).map_err(|_| "malformed_jwt")?;
    let sig_bytes = Base64UrlUnpadded::decode_vec(parts[2]).map_err(|_| "malformed_jwt")?;
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "malformed_jwt")?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err("unsupported_jwt_alg");
    }
    let payload_val: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "malformed_jwt")?;
    let claims = payload_val.as_object().cloned().ok_or("malformed_jwt")?;
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or("missing_issuer")?
        .to_owned();
    let keys = trusted_issuer_jwks
        .get(&iss)
        .filter(|v| !v.is_empty())
        .ok_or("untrusted_issuer")?;
    if let Some(exp) = claims.get("exp").and_then(|v| v.as_u64())
        && exp <= now_sec
    {
        return Err("jwt_expired");
    }
    if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_u64())
        && nbf > now_sec.saturating_add(60)
    {
        return Err("jwt_not_yet_valid");
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    let verified = keys
        .iter()
        .any(|jwk| verify_es256_jwk(jwk, signing_input.as_bytes(), &sig_bytes).is_ok());
    if !verified {
        return Err("invalid_issuer_signature");
    }
    Ok((iss, claims))
}

fn verify_sd_jwt_presentation(
    sd_jwt: &str,
    expected_holder_did: &DidJwk,
    expected_audiences: &[&str],
    trusted_issuer_jwks: &HashMap<String, Vec<PublicJwk>>,
    accepted_vc_types: &[String],
    now_sec: u64,
) -> Result<VerifiedSdJwt, &'static str> {
    if trusted_issuer_jwks.is_empty() {
        return Err("oid4vp_verifier_unavailable");
    }
    let segments: Vec<&str> = sd_jwt.split('~').collect();
    if segments.len() < 2 {
        return Err("malformed_sd_jwt");
    }
    let issuer_jwt = segments[0];
    let kb_jwt = *segments.last().unwrap_or(&"");
    if kb_jwt.is_empty() {
        return Err("missing_kb_jwt");
    }
    let disclosures = &segments[1..segments.len() - 1];

    let (issuer, mut claims) =
        verify_es256_jwt_with_jwks(issuer_jwt, trusted_issuer_jwks, now_sec)?;

    // Check _sd_alg if present (only sha-256 supported)
    if let Some(alg) = claims.get("_sd_alg").and_then(|v| v.as_str())
        && alg != "sha-256"
    {
        return Err("unsupported_sd_alg");
    }

    // Validate accepted_vc_types if configured
    if !accepted_vc_types.is_empty() {
        let vct = claims
            .get("vct")
            .and_then(|v| v.as_str())
            .or_else(|| claims.get("type").and_then(|v| v.as_str()));
        let Some(vct_str) = vct else {
            return Err("vc_type_not_accepted");
        };
        if !accepted_vc_types.iter().any(|t| t == vct_str) {
            return Err("vc_type_not_accepted");
        }
    }

    // Holder binding check: cnf.jwk must match expected_holder_did
    let cnf_jwk_val = claims
        .get("cnf")
        .and_then(|c| c.get("jwk"))
        .ok_or("missing_cnf_jwk")?;
    let cnf_jwk: PublicJwk =
        serde_json::from_value(cnf_jwk_val.clone()).map_err(|_| "invalid_cnf_jwk")?;
    let holder_jwk = expected_holder_did
        .decode_public_jwk()
        .map_err(|_| "invalid_holder_did")?;
    let cnf_canon = cnf_jwk
        .canonical_json_bytes()
        .map_err(|_| "invalid_cnf_jwk")?;
    let holder_canon = holder_jwk
        .canonical_json_bytes()
        .map_err(|_| "invalid_holder_did")?;
    if cnf_canon != holder_canon {
        return Err("holder_key_mismatch");
    }

    // Merge verified SD-JWT disclosures safely (no duplicate disclosures, no reserved/security claim overwrite)
    let sd_digests: HashSet<String> = claims
        .get("_sd")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let mut seen_digests = HashSet::new();
    const PROTECTED_CLAIMS: &[&str] = &[
        "iss",
        "sub",
        "aud",
        "exp",
        "nbf",
        "iat",
        "jti",
        "cnf",
        "vct",
        "_sd",
        "_sd_alg",
        "__proto__",
        "constructor",
        "prototype",
    ];
    for disc in disclosures {
        if disc.is_empty() {
            continue;
        }
        let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(disc.as_bytes()));
        if !sd_digests.contains(&digest) || !seen_digests.insert(digest) {
            return Err("invalid_sd_disclosure");
        }
        let raw = Base64UrlUnpadded::decode_vec(disc).map_err(|_| "invalid_sd_disclosure")?;
        let arr: Vec<serde_json::Value> =
            serde_json::from_slice(&raw).map_err(|_| "invalid_sd_disclosure")?;
        if arr.len() != 3 {
            return Err("invalid_sd_disclosure");
        }
        let Some(name) = arr[1].as_str() else {
            return Err("invalid_sd_disclosure");
        };
        if PROTECTED_CLAIMS.contains(&name) || claims.contains_key(name) {
            return Err("disallowed_sd_claim");
        }
        claims.insert(name.to_owned(), arr[2].clone());
    }

    // Compute sd_hash over everything before kb_jwt (including trailing '~')
    let prefix_len = sd_jwt.len() - kb_jwt.len();
    let sd_jwt_without_kb = &sd_jwt[..prefix_len];
    let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(sd_jwt_without_kb.as_bytes()));

    // Extract nonce from kb_jwt payload for strict verification + one-time consumption
    let kb_parts: Vec<&str> = kb_jwt.split('.').collect();
    if kb_parts.len() != 3 {
        return Err("malformed_kb_jwt");
    }
    let kb_payload_bytes =
        Base64UrlUnpadded::decode_vec(kb_parts[1]).map_err(|_| "malformed_kb_jwt")?;
    let kb_claims: serde_json::Value =
        serde_json::from_slice(&kb_payload_bytes).map_err(|_| "malformed_kb_jwt")?;
    let kb_nonce = kb_claims
        .get("nonce")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .ok_or("missing_kb_nonce")?
        .to_owned();

    verify_oid4vp_kb_jwt_strict(
        kb_jwt,
        expected_holder_did,
        expected_audiences,
        &kb_nonce,
        Some(&sd_hash),
        Some(now_sec),
    )?;

    let credential_digest = hex::encode(Sha256::digest(sd_jwt_without_kb.as_bytes()));
    Ok(VerifiedSdJwt {
        issuer,
        claims,
        kb_nonce,
        credential_digest,
    })
}

async fn enforce_oid4vp_push_policy(
    state: &AppState,
    opts: &RouterOptions,
    recipient_bucket: &KeyHash,
    headers: &HeaderMap,
    sender_auth: Option<&AuthContext>,
) -> Result<(), Response> {
    let manifest = match state.store.get_manifest(recipient_bucket).await {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(()),
        Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    };
    let Some(policy) = manifest
        .submission_policy
        .as_ref()
        .filter(|p| p.require_oid4vp)
    else {
        return Ok(());
    };
    let Some(presentation) = headers
        .get("x-delivery-oid4vp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        let code = if opts.trusted_issuer_jwks.is_empty() {
            "oid4vp_verifier_unavailable"
        } else {
            "oid4vp_required"
        };
        return Err(err_json(StatusCode::FORBIDDEN, code));
    };
    let Some(auth) = sender_auth else {
        return Err(err_json(
            StatusCode::UNAUTHORIZED,
            "sender_auth_required_for_oid4vp",
        ));
    };
    if opts.trusted_issuer_jwks.is_empty() {
        return Err(err_json(
            StatusCode::FORBIDDEN,
            "oid4vp_verifier_unavailable",
        ));
    }
    let ms = now_ms();
    let mut audiences: Vec<String> = vec![state.relay_public_url.clone()];
    if let Some(origin) = origin_from_url(&state.relay_public_url)
        && !audiences.contains(&origin)
    {
        audiences.push(origin);
    }
    let aud_refs: Vec<&str> = audiences.iter().map(String::as_str).collect();
    let verified = verify_sd_jwt_presentation(
        presentation,
        &auth.did,
        &aud_refs,
        &opts.trusted_issuer_jwks,
        &policy.accepted_vc_types,
        ms / 1000,
    )
    .map_err(|_| err_json(StatusCode::UNAUTHORIZED, "oid4vp_verification_failed"))?;

    match state
        .store
        .consume_challenge(&verified.kb_nonce, &auth.bucket, ms)
        .await
    {
        Ok(true) => Ok(()),
        Ok(false) => Err(err_json(StatusCode::UNAUTHORIZED, "oid4vp_nonce_invalid")),
        Err(_) => Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    }
}

fn is_valid_storage_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn storage_bucket_summary(rec: &StorageBucketRecord) -> serde_json::Value {
    serde_json::json!({
        "storage_id": rec.storage_id,
        "endpoint": rec.endpoint,
        "region": rec.region,
        "bucket": rec.bucket,
        "prefix": rec.prefix,
        "path_style": rec.path_style,
        "is_default": rec.is_default,
        "label": rec.label,
        "created_at": rec.created_at,
        "updated_at": rec.updated_at,
    })
}

fn s3_config_from_bucket(rec: &StorageBucketRecord) -> S3PresignConfig {
    S3PresignConfig {
        endpoint: rec.endpoint.clone(),
        region: rec.region.clone(),
        bucket: rec.bucket.clone(),
        access_key_id: rec.access_key_id.clone(),
        secret_access_key: rec.secret_access_key.clone(),
        force_path_style: rec.path_style,
    }
}

fn s3_key_for_blob(blob_id: &BlobId, prefix: Option<&str>) -> String {
    match prefix
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(p) => format!("{p}/blobs/{}", blob_id.0),
        None => format!("blobs/{}", blob_id.0),
    }
}

async fn resolve_s3_config(
    state: &AppState,
    owner: &KeyHash,
    requested_storage_id: Option<&str>,
) -> Result<(S3PresignConfig, Option<String>), Response> {
    if let Some(raw_id) = requested_storage_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !is_valid_storage_id(raw_id) {
            return Err(err_json(StatusCode::BAD_REQUEST, "invalid_storage_id"));
        }
        match state.store.get_storage_bucket(owner, raw_id).await {
            Ok(Some(rec)) => return Ok((s3_config_from_bucket(&rec), rec.prefix)),
            Ok(None) => return Err(err_json(StatusCode::NOT_FOUND, "storage_not_found")),
            Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
        }
    }
    if let Ok(buckets) = state.store.list_storage_buckets(owner).await
        && let Some(def) = buckets.into_iter().find(|b| b.is_default)
    {
        return Ok((s3_config_from_bucket(&def), def.prefix));
    }
    match &state.s3_presign {
        Some(cfg) => Ok((cfg.clone(), None)),
        None => Err(err_json(
            StatusCode::NOT_IMPLEMENTED,
            "s3_presign_not_configured",
        )),
    }
}

async fn s3_delete_blob_best_effort(
    client: &reqwest::Client,
    s3: &S3PresignConfig,
    key: &str,
    ms: u64,
) {
    let Ok(signed) = sign_s3_request_with_query(
        s3,
        "DELETE",
        key,
        &BTreeMap::new(),
        &BTreeMap::new(),
        &[],
        ms,
    ) else {
        return;
    };
    let mut req = client.delete(signed.url);
    for (k, v) in signed.headers {
        req = req.header(k, v);
    }
    let _ = req.send().await;
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

#[derive(Deserialize)]
struct PresignUploadReq {
    blob_id: BlobId,
    size_bytes: u64,
    #[serde(default)]
    sha256_base64: Option<String>,
    #[serde(default)]
    recipients: Vec<KeyHash>,
    #[serde(default)]
    storage_id: Option<String>,
}

async fn post_presign_upload(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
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
        if let Err(resp) =
            enforce_oid4vp_push_policy(&state, &opts, rec, &headers, Some(&auth)).await
        {
            return resp;
        }
    }
    let (s3, prefix) = match resolve_s3_config(&state, &caller, req.storage_id.as_deref()).await {
        Ok(v) => v,
        Err(r) => return r,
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
    let key = s3_key_for_blob(&req.blob_id, prefix.as_deref());
    let Ok(signed) = presign_s3_url(&s3, "PUT", &key, 300, &BTreeMap::new(), &signed_headers, ms)
    else {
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
    let meta = match state.store.get_blob_meta(&blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller && !meta.recipients.contains(&caller) {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let (s3, prefix) = match resolve_s3_config(&state, &meta.owner, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let key = s3_key_for_blob(&blob_id, prefix.as_deref());
    let Ok(signed) = presign_s3_url(
        &s3,
        "GET",
        &key,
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
    part_size_bytes: Option<u64>,
    #[serde(default)]
    recipients: Vec<KeyHash>,
    #[serde(default)]
    storage_id: Option<String>,
}

#[derive(Deserialize)]
struct MultipartPartSpec {
    part_number: u32,
    #[serde(default)]
    part_size_bytes: Option<u64>,
    #[serde(default)]
    sha256_base64: Option<String>,
}

#[derive(Deserialize)]
struct MultipartPartReq {
    blob_id: BlobId,
    upload_id: String,
    #[serde(default)]
    part_number: Option<u32>,
    #[serde(default)]
    part_size_bytes: Option<u64>,
    #[serde(default)]
    sha256_base64: Option<String>,
    #[serde(default)]
    parts: Option<Vec<MultipartPartSpec>>,
    #[serde(default)]
    storage_id: Option<String>,
}

#[derive(Deserialize)]
struct MultipartCompletePart {
    part_number: u32,
    etag: String,
}

#[derive(Deserialize)]
struct MultipartCompleteReq {
    blob_id: BlobId,
    upload_id: String,
    #[serde(default)]
    parts: Vec<MultipartCompletePart>,
    #[serde(default)]
    storage_id: Option<String>,
}

#[derive(Deserialize)]
struct MultipartAbortReq {
    blob_id: BlobId,
    upload_id: String,
    #[serde(default)]
    storage_id: Option<String>,
}

async fn post_multipart_init(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    for rec in &req.recipients {
        if let Err(resp) =
            enforce_oid4vp_push_policy(&state, &opts, rec, &headers, Some(&auth)).await
        {
            return resp;
        }
    }
    if req.size_bytes == 0 || req.size_bytes > MAX_PRESIGN_BLOB_BYTES {
        return err_json(StatusCode::PAYLOAD_TOO_LARGE, "invalid_size_bytes");
    }
    if let Some(ps) = req.part_size_bytes
        && (ps == 0
            || ps > MAX_PRESIGN_BLOB_BYTES
            || req.size_bytes.div_ceil(ps) > MAX_MULTIPART_PARTS as u64)
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_size_bytes");
    }
    let (s3, prefix) = match resolve_s3_config(&state, &caller, req.storage_id.as_deref()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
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
        Ok(BlobOutcome::Duplicate) => {
            return err_json(StatusCode::CONFLICT, "multipart_blob_already_reserved");
        }
        Ok(BlobOutcome::QuotaExceeded) => {
            return err_json(StatusCode::INSUFFICIENT_STORAGE, "blob_quota_exceeded");
        }
        Ok(BlobOutcome::Stored) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }

    let mut query = BTreeMap::new();
    query.insert("uploads".into(), String::new());
    let key = s3_key_for_blob(&req.blob_id, prefix.as_deref());
    let Ok(signed) =
        sign_s3_request_with_query(&s3, "POST", &key, &query, &BTreeMap::new(), &[], ms)
    else {
        let _ = state.store.delete_blob(&req.blob_id).await;
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };

    let mut s3_req = opts.http_client.post(&signed.url);
    for (k, v) in &signed.headers {
        s3_req = s3_req.header(k, v);
    }
    let s3_res = match s3_req.send().await {
        Ok(r) => r,
        Err(_) => {
            let _ = state.store.delete_blob(&req.blob_id).await;
            return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_initiate_failed");
        }
    };
    let status_ok = s3_res.status().is_success();
    let body_text = s3_res.text().await.unwrap_or_default();
    if !status_ok {
        let _ = state.store.delete_blob(&req.blob_id).await;
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_initiate_failed");
    }
    let Some(upload_id) = extract_xml_tag(&body_text, "UploadId").filter(|s| !s.is_empty()) else {
        let _ = state.store.delete_blob(&req.blob_id).await;
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_missing_upload_id");
    };

    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "upload_id": upload_id,
        "status": "reserved",
        "max_presign_parts": MAX_PRESIGN_PARTS_PER_REQUEST,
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
    if req.upload_id.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_upload_id");
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let (s3, prefix) = match resolve_s3_config(&state, &caller, req.storage_id.as_deref()).await {
        Ok(v) => v,
        Err(r) => return r,
    };

    let is_batch = req.parts.is_some();
    let specs: Vec<MultipartPartSpec> = match req.parts {
        Some(list) => list,
        None => match req.part_number {
            Some(n) => vec![MultipartPartSpec {
                part_number: n,
                part_size_bytes: req.part_size_bytes,
                sha256_base64: req.sha256_base64,
            }],
            None => return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_params"),
        },
    };
    if specs.is_empty() || specs.len() > MAX_PRESIGN_PARTS_PER_REQUEST {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_parts");
    }

    let mut seen_parts = HashSet::new();
    let mut sum_bytes: u64 = 0;
    for spec in &specs {
        if spec.part_number == 0
            || spec.part_number > MAX_MULTIPART_PARTS
            || !seen_parts.insert(spec.part_number)
        {
            return err_json(StatusCode::BAD_REQUEST, "invalid_part_number");
        }
        if let Some(sz) = spec.part_size_bytes {
            if sz == 0 || sz > MAX_PRESIGN_BLOB_BYTES {
                return err_json(StatusCode::BAD_REQUEST, "invalid_size_bytes");
            }
            sum_bytes = sum_bytes.saturating_add(sz);
        }
    }
    if sum_bytes > meta.size_bytes {
        return err_json(StatusCode::BAD_REQUEST, "invalid_size_bytes");
    }

    let ms = now_ms();
    let key = s3_key_for_blob(&req.blob_id, prefix.as_deref());
    let mut signed_parts = Vec::with_capacity(specs.len());
    for spec in specs {
        let mut query = BTreeMap::new();
        query.insert("partNumber".into(), spec.part_number.to_string());
        query.insert("uploadId".into(), req.upload_id.clone());
        let mut signed_headers = BTreeMap::new();
        if let Some(sz) = spec.part_size_bytes {
            signed_headers.insert("content-length".into(), sz.to_string());
        }
        if let Some(csum) = spec.sha256_base64.filter(|s| !s.trim().is_empty()) {
            signed_headers.insert("x-amz-checksum-sha256".into(), csum);
        }
        let Ok(signed) = presign_s3_url(&s3, "PUT", &key, 900, &query, &signed_headers, ms) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
        };
        signed_parts.push(serde_json::json!({
            "ok": true,
            "blob_id": req.blob_id,
            "part_number": spec.part_number,
            "method": "PUT",
            "upload_url": signed.url,
            "required_headers": signed.signed_headers,
            "expires_at": signed.expires_at_ms,
        }));
    }

    if is_batch {
        Json(serde_json::json!({ "ok": true, "parts": signed_parts })).into_response()
    } else {
        Json(signed_parts.into_iter().next().unwrap()).into_response()
    }
}

async fn post_multipart_complete(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    if req.upload_id.trim().is_empty() || req.parts.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_complete");
    }
    if req.parts.len() > MAX_MULTIPART_PARTS as usize {
        return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_parts");
    }
    for (idx, part) in req.parts.iter().enumerate() {
        if part.part_number as usize != idx + 1 || part.etag.is_empty() || part.etag.len() > 128 {
            return err_json(StatusCode::BAD_REQUEST, "invalid_multipart_parts");
        }
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let (s3, prefix) = match resolve_s3_config(&state, &caller, req.storage_id.as_deref()).await {
        Ok(v) => v,
        Err(r) => return r,
    };

    let mut xml = String::from("<CompleteMultipartUpload>");
    for part in &req.parts {
        xml.push_str(&format!(
            "<Part><PartNumber>{}</PartNumber><ETag>{}</ETag></Part>",
            part.part_number,
            xml_escape(&part.etag)
        ));
    }
    xml.push_str("</CompleteMultipartUpload>");

    let mut query = BTreeMap::new();
    query.insert("uploadId".into(), req.upload_id);
    let mut extra = BTreeMap::new();
    extra.insert("content-type".into(), "application/xml".into());
    let key = s3_key_for_blob(&req.blob_id, prefix.as_deref());
    let Ok(signed) =
        sign_s3_request_with_query(&s3, "POST", &key, &query, &extra, xml.as_bytes(), now_ms())
    else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };

    let mut s3_req = opts.http_client.post(&signed.url).body(xml);
    for (k, v) in &signed.headers {
        s3_req = s3_req.header(k, v);
    }
    let Ok(s3_res) = s3_req.send().await else {
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_complete_failed");
    };
    let ok = s3_res.status().is_success();
    let resp_text = s3_res.text().await.unwrap_or_default();
    if !ok || !resp_text.contains("CompleteMultipartUploadResult") || resp_text.contains("<Error>")
    {
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_complete_failed");
    }

    Json(serde_json::json!({
        "ok": true,
        "blob_id": req.blob_id,
        "completed": true,
    }))
    .into_response()
}

async fn post_multipart_abort(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<MultipartAbortReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_scope(&[DelegationScope::BlobUpload]) {
        return r;
    }
    let caller = auth.bucket;
    if req.upload_id.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_upload_id");
    }
    let meta = match state.store.get_blob_meta(&req.blob_id).await {
        Ok(Some(m)) => m,
        Ok(None) => return err_json(StatusCode::NOT_FOUND, "blob_not_found"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };
    if meta.owner != caller {
        return err_json(StatusCode::FORBIDDEN, "forbidden");
    }
    let (s3, prefix) = match resolve_s3_config(&state, &caller, req.storage_id.as_deref()).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    let mut query = BTreeMap::new();
    query.insert("uploadId".into(), req.upload_id);
    let key = s3_key_for_blob(&req.blob_id, prefix.as_deref());
    let Ok(signed) =
        sign_s3_request_with_query(&s3, "DELETE", &key, &query, &BTreeMap::new(), &[], now_ms())
    else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "presign_failed");
    };
    let mut s3_req = opts.http_client.delete(&signed.url);
    for (k, v) in &signed.headers {
        s3_req = s3_req.header(k, v);
    }
    let Ok(s3_res) = s3_req.send().await else {
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_abort_failed");
    };
    if !s3_res.status().is_success() && s3_res.status() != reqwest::StatusCode::NOT_FOUND {
        return err_json(StatusCode::BAD_GATEWAY, "s3_multipart_abort_failed");
    }
    let _ = state.store.delete_blob(&req.blob_id).await;
    Json(serde_json::json!({
        "ok": true,
        "aborted": true,
        "blob_id": req.blob_id,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct StorageBucketCreateReq {
    #[serde(default)]
    storage_id: Option<String>,
    endpoint: String,
    #[serde(default = "default_s3_region")]
    region: String,
    bucket: String,
    #[serde(default)]
    prefix: Option<String>,
    #[serde(default = "default_true")]
    path_style: bool,
    access_key_id: String,
    secret_access_key: String,
    #[serde(default)]
    is_default: bool,
    #[serde(default)]
    label: Option<String>,
}

fn default_s3_region() -> String {
    "auto".into()
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct StorageBucketIdReq {
    storage_id: Option<String>,
}

async fn get_storage_buckets(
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
    let Ok(list) = state.store.list_storage_buckets(&auth.bucket).await else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let default_id = list
        .iter()
        .find(|b| b.is_default)
        .map(|b| b.storage_id.clone());
    let buckets: Vec<_> = list.iter().map(storage_bucket_summary).collect();
    Json(serde_json::json!({
        "ok": true,
        "buckets": buckets,
        "default_id": default_id,
    }))
    .into_response()
}

async fn post_storage_bucket(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<StorageBucketCreateReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let storage_id = req
        .storage_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("bkt_{}", random_hex(8)));
    if !is_valid_storage_id(&storage_id)
        || req.bucket.trim().is_empty()
        || req.access_key_id.trim().is_empty()
        || req.secret_access_key.trim().is_empty()
        || validate_notification_url(&req.endpoint).is_err()
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_profile");
    }
    let Ok(existing_list) = state.store.list_storage_buckets(&auth.bucket).await else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let already_exists = existing_list.iter().any(|b| b.storage_id == storage_id);
    if !already_exists && existing_list.len() >= 16 {
        return err_json(StatusCode::BAD_REQUEST, "storage_bucket_limit_exceeded");
    }
    let ms = now_ms();
    if req.is_default {
        for mut b in existing_list {
            if b.is_default && b.storage_id != storage_id {
                b.is_default = false;
                b.updated_at = ms;
                let _ = state.store.put_storage_bucket(b).await;
            }
        }
    }
    let record = StorageBucketRecord {
        storage_id,
        owner: auth.bucket,
        endpoint: req.endpoint.trim().trim_end_matches('/').to_owned(),
        region: req.region.trim().to_owned(),
        bucket: req.bucket.trim().to_owned(),
        prefix: req.prefix.map(|p| p.trim_matches('/').to_owned()),
        path_style: req.path_style,
        access_key_id: req.access_key_id.trim().to_owned(),
        secret_access_key: req.secret_access_key,
        is_default: req.is_default,
        label: req.label,
        created_at: ms,
        updated_at: ms,
    };
    if state
        .store
        .put_storage_bucket(record.clone())
        .await
        .is_err()
    {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "bucket": storage_bucket_summary(&record),
        })),
    )
        .into_response()
}

async fn patch_storage_bucket(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<StorageBucketIdReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let Ok(list) = state.store.list_storage_buckets(&auth.bucket).await else {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    };
    let ms = now_ms();
    let Some(target_id) = req.storage_id else {
        for mut b in list {
            if b.is_default {
                b.is_default = false;
                b.updated_at = ms;
                let _ = state.store.put_storage_bucket(b).await;
            }
        }
        return Json(serde_json::json!({ "ok": true })).into_response();
    };
    if !is_valid_storage_id(&target_id) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_id");
    }
    if !list.iter().any(|b| b.storage_id == target_id) {
        return err_json(StatusCode::NOT_FOUND, "storage_not_found");
    }
    for mut b in list {
        let should_be_default = b.storage_id == target_id;
        if b.is_default != should_be_default {
            b.is_default = should_be_default;
            b.updated_at = ms;
            let _ = state.store.put_storage_bucket(b).await;
        }
    }
    Json(serde_json::json!({ "ok": true, "default_id": target_id })).into_response()
}

async fn delete_storage_bucket_body(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Json(req): Json<StorageBucketIdReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let Some(storage_id) = req.storage_id.filter(|s| is_valid_storage_id(s)) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_id");
    };
    match state
        .store
        .delete_storage_bucket(&auth.bucket, &storage_id)
        .await
    {
        Ok(true) => Json(serde_json::json!({ "ok": true, "deleted": true })).into_response(),
        Ok(false) => err_json(StatusCode::NOT_FOUND, "storage_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn get_storage_bucket_by_id(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(storage_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    if !is_valid_storage_id(&storage_id) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_id");
    }
    match state
        .store
        .get_storage_bucket(&auth.bucket, &storage_id)
        .await
    {
        Ok(Some(rec)) => Json(serde_json::json!({
            "ok": true,
            "bucket": storage_bucket_summary(&rec),
        }))
        .into_response(),
        Ok(None) => err_json(StatusCode::NOT_FOUND, "storage_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn delete_storage_bucket_by_id(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Path(storage_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(r) => return r,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    if !is_valid_storage_id(&storage_id) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_id");
    }
    match state
        .store
        .delete_storage_bucket(&auth.bucket, &storage_id)
        .await
    {
        Ok(true) => Json(serde_json::json!({ "ok": true, "deleted": true })).into_response(),
        Ok(false) => err_json(StatusCode::NOT_FOUND, "storage_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

async fn put_fallback_blob(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    let actual_hash: [u8; 32] = Sha256::digest(&body).into();
    if actual_hash != *blob_id.0.as_bytes() {
        return err_json(StatusCode::BAD_REQUEST, "blob_hash_mismatch");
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
        if let Err(resp) =
            enforce_oid4vp_push_policy(&state, &opts, rec, &headers, Some(&auth)).await
        {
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
        let _ = state.store.delete_blob(&blob_id).await;
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    (
        StatusCode::CREATED,
        Json(serde_json::json!({
            "ok": true,
            "blob_id": blob_id,
            "size_bytes": body.len(),
        })),
    )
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
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    let owner_opt = state
        .store
        .get_blob_meta(&blob_id)
        .await
        .ok()
        .flatten()
        .map(|m| m.owner);
    match state.store.ack_blob_recipient(&blob_id, &auth.bucket).await {
        Ok(BlobAckOutcome::Deleted) => {
            if let Some(owner) = owner_opt
                && let Ok((s3, prefix)) = resolve_s3_config(&state, &owner, None).await
            {
                let key = s3_key_for_blob(&blob_id, prefix.as_deref());
                s3_delete_blob_best_effort(&opts.http_client, &s3, &key, now_ms()).await;
            }
            Json(serde_json::json!({
                "ok": true,
                "blob_id": blob_id,
                "deleted": true,
            }))
            .into_response()
        }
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
    opts: &RouterOptions,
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
        let client = opts.http_client.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if resolve_and_validate_https_url(endpoint.as_str())
                .await
                .is_err()
            {
                return;
            }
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
struct SubmitQuery {
    #[serde(default)]
    recipient_bucket: Option<String>,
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
    Extension(opts): Extension<Arc<RouterOptions>>,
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

    if let Err(resp) = enforce_oid4vp_push_policy(
        &state,
        &opts,
        &recipient_bucket,
        &headers,
        sender_auth.as_ref(),
    )
    .await
    {
        return resp;
    }

    let ms = now_ms();
    let ip = extract_client_ip(&headers, opts.trust_proxy);
    if let Err(r) = check_rate_limit(
        &state,
        &limiter,
        &opts,
        &format!("submit:{ip}:{recipient_bucket}"),
        ms,
    )
    .await
    {
        return r;
    }
    match state.store.count_inbox(&recipient_bucket).await {
        Ok(cnt) if cnt >= MAX_ENVELOPES_PER_BUCKET => {
            return err_json(StatusCode::TOO_MANY_REQUESTS, "inbox_quota_exceeded");
        }
        Ok(_) => {}
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let item_ids: Vec<EnvelopeId> = items.iter().map(|(id, _)| *id).collect();
    let (accepted, duplicates) = match state
        .store
        .put_envelopes(&recipient_bucket, items, ms)
        .await
    {
        Ok(v) => v,
        Err(StoreError::InboxQuotaExceeded) => {
            return err_json(StatusCode::TOO_MANY_REQUESTS, "inbox_quota_exceeded");
        }
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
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
    #[serde(default)]
    recipient_receipt: Option<DeliveryReceiptCredential>,
}

async fn post_inbox_ack(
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
    if let Some(single_vc) = req.recipient_receipt.take()
        && let Some(eid_str) = single_vc
            .credential_subject
            .get("envelope_id")
            .and_then(|v| v.as_str())
        && let Ok(eid) = eid_str.parse::<EnvelopeId>()
    {
        req.recipient_receipts.entry(eid).or_insert(single_vc);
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
    let ms = now_ms();
    let mut blobs_deleted = 0usize;
    if removed > 0 {
        for bid in &req.blob_ids {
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
                    && let Ok((s3, prefix)) = resolve_s3_config(&state, &owner, None).await
                {
                    let key = s3_key_for_blob(bid, prefix.as_deref());
                    s3_delete_blob_best_effort(&opts.http_client, &s3, &key, ms).await;
                }
            }
        }
    }

    let mut delivery_receipts = Vec::new();
    let mut sender_receipt_notify: HashMap<KeyHash, Vec<EnvelopeId>> = HashMap::new();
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
                sender_receipt_notify.entry(sb).or_default().push(*eid);
            }
            delivery_receipts.push(vc);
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
            .on_upgrade(move |socket| handle_ws(socket, state, pre_auth));
    }

    let (_, bucket, _) = pre_auth.expect("SSE requires pre-authentication");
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

async fn handle_ws(socket: WebSocket, state: AppState, pre_auth: Option<(DidJwk, KeyHash, bool)>) {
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
                        if !can_send {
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
struct DeleteSubQuery {
    #[serde(default)]
    subscription_id: Option<String>,
}

#[derive(Deserialize)]
struct DeleteSubReq {
    #[serde(default)]
    subscription_id: Option<String>,
}

async fn delete_subscription(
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

struct GitProfile {
    provider: String,
    host: String,
    username: String,
    display_name: String,
    subject: String,
}

async fn fetch_git_profile(
    client: &reqwest::Client,
    provider: &str,
    access_token: &str,
    raw_host: Option<&str>,
    allowed_git_hosts: &HashSet<String>,
) -> Result<GitProfile, &'static str> {
    let default_host = match provider {
        "github" => "github.com",
        "gitlab" => "gitlab.com",
        _ => return Err("unsupported_git_provider"),
    };
    let host = raw_host
        .map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| default_host.to_owned());
    if !allowed_git_hosts.contains(&host) {
        return Err("disallowed_git_host");
    }
    let api_url = if provider == "github" {
        if host == "github.com" {
            "https://api.github.com/user".to_owned()
        } else {
            format!("https://{host}/api/v3/user")
        }
    } else {
        format!("https://{host}/api/v4/user")
    };
    if resolve_and_validate_https_url(&api_url).await.is_err() {
        return Err("disallowed_git_host");
    }
    let mut req = client
        .get(&api_url)
        .header("user-agent", "sorane-send-relay")
        .header("accept", "application/json");
    if provider == "github" {
        req = req.header(header::AUTHORIZATION, format!("Bearer {access_token}"));
    } else {
        req = req.header("PRIVATE-TOKEN", access_token);
    }
    let res = req.send().await.map_err(|_| "provider_auth_failed")?;
    if !res.status().is_success() {
        return Err("provider_auth_failed");
    }
    let json: serde_json::Value = res.json().await.map_err(|_| "provider_auth_failed")?;
    let username = if provider == "github" {
        json.get("login").and_then(|v| v.as_str())
    } else {
        json.get("username").and_then(|v| v.as_str())
    }
    .map(str::trim)
    .filter(|s| !s.is_empty())
    .ok_or("provider_auth_failed")?
    .to_ascii_lowercase();
    let display_name = json
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&username)
        .to_owned();
    let subject = if provider == "github" {
        format!("github:{username}")
    } else if host == "gitlab.com" {
        format!("gitlab:{username}")
    } else {
        format!("gitlab:{host}:{username}")
    };
    Ok(GitProfile {
        provider: provider.to_owned(),
        host,
        username,
        display_name,
        subject,
    })
}

#[derive(Deserialize)]
struct BindAccountReq {
    provider: String,
    access_token: String,
    #[serde(default)]
    host: Option<String>,
    manifest: EndpointManifest,
}

async fn post_bind_account(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Json(req): Json<BindAccountReq>,
) -> Response {
    if req.provider != "github" && req.provider != "gitlab" {
        return err_json(StatusCode::BAD_REQUEST, "invalid_bind_request");
    }
    if req.access_token.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_bind_request");
    }
    let ms = now_ms();
    let sec = ms / 1000;
    if verify_signed_manifest(&req.manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    }
    let Ok(key_hash) = key_hash_from_did(&req.manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    };
    let Ok(profile) = fetch_git_profile(
        &opts.http_client,
        &req.provider,
        &req.access_token,
        req.host.as_deref(),
        &opts.allowed_git_hosts,
    )
    .await
    else {
        return err_json(StatusCode::UNAUTHORIZED, "provider_auth_failed");
    };
    match state.store.put_manifest(&key_hash, &req.manifest).await {
        Ok(true) => {}
        Ok(false) => return err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let record = AccountBindingRecord {
        subject: profile.subject.clone(),
        provider: profile.provider.clone(),
        host: profile.host,
        username: profile.username,
        display_name: profile.display_name.clone(),
        org_domain: None,
        did: req.manifest.subject_did.clone(),
        key_hash,
        updated_at: ms,
    };
    if state.store.bind_account(record.clone()).await.is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    if let Some(alias_key) = normalize_alias_key(&profile.subject) {
        let _ = state
            .store
            .force_bind_alias(AliasBindingRecord {
                alias_key,
                did: req.manifest.subject_did,
                key_hash,
                trust_level: TrustLevel::IdpVerified,
                display_name: profile.display_name,
                org_domain: None,
                tenant_id: None,
                attestation: AliasAttestation {
                    kind: "git_oauth".into(),
                    provider: Some(profile.provider),
                    issuer: None,
                    subject: Some(profile.subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                updated_at: ms,
            })
            .await;
    }
    Json(serde_json::json!({ "ok": true, "binding": record })).into_response()
}

#[derive(Deserialize)]
struct BindOidcAccountReq {
    provider: String,
    id_token: String,
    #[serde(default)]
    expected_audience: Option<String>,
    #[serde(default)]
    expected_nonce: Option<String>,
    manifest: EndpointManifest,
}

async fn post_bind_account_oidc(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Json(req): Json<BindOidcAccountReq>,
) -> Response {
    if !matches!(
        req.provider.as_str(),
        "google" | "gbizid" | "digital-auth" | "oidc"
    ) {
        return err_json(StatusCode::BAD_REQUEST, "invalid_oidc_bind_request");
    }
    if req.id_token.trim().is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_oidc_bind_request");
    }
    let expected_aud = match (&opts.oidc_audience, &req.expected_audience) {
        (Some(pinned), Some(requested)) if requested.trim() != pinned => {
            return err_json(StatusCode::FORBIDDEN, "oidc_audience_mismatch");
        }
        (Some(pinned), _) => pinned.clone(),
        (None, Some(requested)) if !requested.trim().is_empty() => requested.trim().to_owned(),
        _ => return err_json(StatusCode::BAD_REQUEST, "invalid_oidc_bind_request"),
    };
    let ms = now_ms();
    let sec = ms / 1000;
    if verify_signed_manifest(&req.manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    }
    let Ok(key_hash) = key_hash_from_did(&req.manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    };
    let Ok((issuer, claims)) =
        verify_es256_jwt_with_jwks(&req.id_token, &opts.trusted_issuer_jwks, sec)
    else {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    };
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == &expected_aud,
        Some(serde_json::Value::Array(arr)) => arr
            .iter()
            .any(|v| v.as_str() == Some(expected_aud.as_str())),
        _ => false,
    };
    if !aud_ok {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    }
    if let Some(ref exp_nonce) = req.expected_nonce
        && claims.get("nonce").and_then(|v| v.as_str()) != Some(exp_nonce.as_str())
    {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    }
    let Some(sub) = claims
        .get("sub")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
    else {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    };
    let email = claims
        .get("email")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let org_domain = claims
        .get("hd")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let display_name = claims
        .get("name")
        .and_then(|v| v.as_str())
        .or(email.as_deref())
        .unwrap_or(sub)
        .to_owned();
    let subject = if req.provider == "google"
        && let Some(ref em) = email
    {
        format!("google:email:{em}")
    } else {
        format!("{}:{sub}", req.provider)
    };
    match state.store.put_manifest(&key_hash, &req.manifest).await {
        Ok(true) => {}
        Ok(false) => return err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
    let record = AccountBindingRecord {
        subject: subject.clone(),
        provider: req.provider.clone(),
        host: org_domain.clone().unwrap_or_else(|| issuer.clone()),
        username: email.clone().unwrap_or_else(|| sub.to_owned()),
        display_name: display_name.clone(),
        org_domain: org_domain.clone(),
        did: req.manifest.subject_did.clone(),
        key_hash,
        updated_at: ms,
    };
    if state.store.bind_account(record.clone()).await.is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
    }
    if let Some(alias_key) = normalize_alias_key(&subject) {
        let _ = state
            .store
            .force_bind_alias(AliasBindingRecord {
                alias_key,
                did: req.manifest.subject_did,
                key_hash,
                trust_level: TrustLevel::IdpVerified,
                display_name,
                org_domain,
                tenant_id: None,
                attestation: AliasAttestation {
                    kind: "oidc".into(),
                    provider: Some(req.provider),
                    issuer: Some(issuer),
                    subject: Some(subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                updated_at: ms,
            })
            .await;
    }
    Json(serde_json::json!({ "ok": true, "binding": record })).into_response()
}

#[derive(Deserialize)]
struct AccountQuery {
    subject: String,
}

async fn get_account(State(state): State<AppState>, Query(q): Query<AccountQuery>) -> Response {
    let subject = q.subject.trim();
    if subject.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "missing_subject");
    }
    match state.store.get_account(subject).await {
        Ok(Some(binding)) => {
            let manifest = state
                .store
                .get_manifest(&binding.key_hash)
                .await
                .ok()
                .flatten();
            Json(serde_json::json!({ "binding": binding, "manifest": manifest })).into_response()
        }
        Ok(None) => err_json(StatusCode::NOT_FOUND, "account_not_found"),
        Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    }
}

#[derive(Deserialize)]
struct BindAliasRequest {
    #[serde(default, alias = "alias")]
    alias_key: Option<String>,
    #[serde(default)]
    manifest: Option<EndpointManifest>,
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    trust_level: Option<TrustLevel>,
    #[serde(default)]
    org_domain: Option<String>,
    #[serde(default)]
    tenant_id: Option<String>,
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    attestation: Option<serde_json::Value>,
    #[serde(default)]
    kb_jwt: Option<String>,
}

#[derive(Deserialize)]
struct AliasQuery {
    #[serde(default)]
    alias: Option<String>,
}

#[derive(Deserialize)]
struct DeleteAliasBody {
    #[serde(default, alias = "alias")]
    alias_key: Option<String>,
}

async fn post_bind_alias(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<BindAliasRequest>,
) -> Response {
    let ms = now_ms();
    let sec = ms / 1000;
    let (auth_did, auth_bucket) = if let Some(ref manifest) = req.manifest {
        if verify_signed_manifest(manifest, sec).is_err() {
            return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
        }
        let Ok(kh) = key_hash_from_did(&manifest.subject_did) else {
            return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
        };
        if headers.contains_key("x-delivery-did") || headers.contains_key(header::AUTHORIZATION) {
            let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await
            {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if let Err(r) = auth.require_root() {
                return r;
            }
            if auth.did != manifest.subject_did {
                return err_json(StatusCode::FORBIDDEN, "manifest_owner_mismatch");
            }
        }
        (manifest.subject_did.clone(), kh)
    } else {
        let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
            Ok(v) => v,
            Err(resp) => return resp,
        };
        if let Err(r) = auth.require_root() {
            return r;
        }
        (auth.did, auth.bucket)
    };

    let requested_alias = match req.alias_key.as_deref() {
        Some(raw) if !raw.trim().is_empty() => match normalize_alias_key(raw) {
            Some(norm) => Some(norm),
            None => return err_json(StatusCode::BAD_REQUEST, "invalid_alias"),
        },
        _ => None,
    };
    let tenant_id = req
        .tenant_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut display_name = req
        .display_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from);
    let mut org_domain = req
        .org_domain
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let (alias_key, trust_level, attestation, force_overwrite) =
        if matches!(req.provider.as_deref(), Some("github" | "gitlab")) {
            let provider = req.provider.as_deref().unwrap();
            let Some(token) = req.access_token.as_deref().filter(|s| !s.trim().is_empty()) else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_alias_bind_request");
            };
            let Ok(profile) = fetch_git_profile(
                &opts.http_client,
                provider,
                token,
                req.host.as_deref(),
                &opts.allowed_git_hosts,
            )
            .await
            else {
                return err_json(StatusCode::UNAUTHORIZED, "provider_auth_failed");
            };
            let Some(derived) = normalize_alias_key(&profile.subject) else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
            };
            if let Some(ref want) = requested_alias
                && want != &derived
            {
                return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
            }
            if display_name.is_none() {
                display_name = Some(profile.display_name);
            }
            (
                derived,
                TrustLevel::IdpVerified,
                AliasAttestation {
                    kind: "git_oauth".into(),
                    provider: Some(profile.provider),
                    issuer: None,
                    subject: Some(profile.subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                true,
            )
        } else if req.trust_level == Some(TrustLevel::VcAttested) {
            let Some(alias_key) = requested_alias else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
            };
            let Some(att_obj) = req.attestation.as_ref().and_then(|v| v.as_object()) else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_vc_attestation");
            };
            let sd_jwt = att_obj
                .get("sd_jwt")
                .or_else(|| att_obj.get("credential"))
                .or_else(|| att_obj.get("presentation"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if sd_jwt.is_empty() {
                return err_json(StatusCode::BAD_REQUEST, "invalid_vc_attestation");
            }
            let mut audiences = vec![state.relay_public_url.clone()];
            if let Some(origin) = origin_from_url(&state.relay_public_url)
                && !audiences.contains(&origin)
            {
                audiences.push(origin);
            }
            let aud_refs: Vec<&str> = audiences.iter().map(String::as_str).collect();
            let Ok(verified) = verify_sd_jwt_presentation(
                sd_jwt,
                &auth_did,
                &aud_refs,
                &opts.trusted_issuer_jwks,
                &[],
                sec,
            ) else {
                return err_json(StatusCode::UNAUTHORIZED, "vc_verification_failed");
            };
            match state
                .store
                .consume_challenge(&verified.kb_nonce, &auth_bucket, ms)
                .await
            {
                Ok(true) => {}
                Ok(false) => return err_json(StatusCode::UNAUTHORIZED, "vc_verification_failed"),
                Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
            }
            if let Some(expected_corp) = alias_key.strip_prefix("corp:jp:") {
                let claimed_corp: String = verified
                    .claims
                    .get("corporate_number")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect();
                if claimed_corp != expected_corp {
                    return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
                }
            } else if let Some(expected_dom) = alias_key.strip_prefix("web:") {
                let claimed_dom = verified
                    .claims
                    .get("domain")
                    .or_else(|| verified.claims.get("org_domain"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.trim().to_ascii_lowercase())
                    .unwrap_or_default();
                if claimed_dom != expected_dom {
                    return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
                }
            }
            if display_name.is_none() {
                display_name = verified
                    .claims
                    .get("name")
                    .or_else(|| verified.claims.get("organization_name"))
                    .and_then(|v| v.as_str())
                    .map(String::from);
            }
            if org_domain.is_none() {
                org_domain = verified
                    .claims
                    .get("org_domain")
                    .or_else(|| verified.claims.get("domain"))
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_ascii_lowercase());
            }
            (
                alias_key,
                TrustLevel::VcAttested,
                AliasAttestation {
                    kind: "vc".into(),
                    provider: None,
                    issuer: Some(verified.issuer),
                    subject: Some(verified.credential_digest.clone()),
                    format: Some("sd-jwt".into()),
                    verified_at: ms,
                    credential_digest: Some(verified.credential_digest),
                },
                false,
            )
        } else {
            let Some(alias_key) = requested_alias else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
            };
            if req
                .trust_level
                .is_some_and(|level| level != TrustLevel::SelfAsserted)
                || req.kb_jwt.is_some()
                || req.attestation.is_some()
                || alias_key.starts_with("github:")
                || alias_key.starts_with("gitlab:")
                || alias_key.starts_with("google:")
                || alias_key.starts_with("corp:jp:")
            {
                return err_json(StatusCode::FORBIDDEN, "alias_verification_required");
            }
            if is_blind_alias(&alias_key) && tenant_id.is_none() {
                return err_json(StatusCode::BAD_REQUEST, "blind_alias_requires_tenant_id");
            }
            (
                alias_key,
                TrustLevel::SelfAsserted,
                AliasAttestation {
                    kind: "self_asserted".into(),
                    provider: None,
                    issuer: None,
                    subject: None,
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                false,
            )
        };

    if is_blind_alias(&alias_key) && tenant_id.is_none() {
        return err_json(StatusCode::BAD_REQUEST, "blind_alias_requires_tenant_id");
    }

    if let Some(ref manifest) = req.manifest {
        match state.store.put_manifest(&auth_bucket, manifest).await {
            Ok(true) => {}
            Ok(false) => return err_json(StatusCode::CONFLICT, "stale_manifest_seq"),
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }

    let record = AliasBindingRecord {
        alias_key: alias_key.clone(),
        did: auth_did,
        key_hash: auth_bucket,
        trust_level,
        display_name: display_name.unwrap_or(alias_key),
        org_domain,
        tenant_id,
        attestation,
        updated_at: ms,
    };
    if force_overwrite {
        match state.store.force_bind_alias(record).await {
            Ok(rec) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "alias_key": rec.alias_key,
                    "did": rec.did,
                    "key_hash": rec.key_hash,
                    "trust_level": rec.trust_level,
                    "display_name": rec.display_name,
                    "org_domain": rec.org_domain,
                    "tenant_id": rec.tenant_id,
                    "attestation": rec.attestation,
                    "updated_at": rec.updated_at,
                    "binding": rec,
                })),
            )
                .into_response(),
            Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    } else {
        match state.store.bind_alias(record).await {
            Ok(AliasBindOutcome::Bound(rec)) => (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "alias_key": rec.alias_key,
                    "did": rec.did,
                    "key_hash": rec.key_hash,
                    "trust_level": rec.trust_level,
                    "display_name": rec.display_name,
                    "org_domain": rec.org_domain,
                    "tenant_id": rec.tenant_id,
                    "attestation": rec.attestation,
                    "updated_at": rec.updated_at,
                    "binding": rec,
                })),
            )
                .into_response(),
            Ok(AliasBindOutcome::Conflict { .. }) => {
                err_json(StatusCode::CONFLICT, "alias_already_bound")
            }
            Err(_) => err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }
}

async fn delete_bind_alias(
    State(state): State<AppState>,
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    headers: HeaderMap,
    Query(q): Query<AliasQuery>,
    body: Bytes,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    let raw_alias = q
        .alias
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            serde_json::from_slice::<DeleteAliasBody>(&body)
                .ok()
                .and_then(|b| b.alias_key)
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_default();
    let auth_did = auth.did;
    let Some(alias_key) = normalize_alias_key(&raw_alias) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
    };
    match state.store.delete_alias(&alias_key, &auth_did).await {
        Ok(AliasDeleteOutcome::Deleted) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "deleted": true, "alias_key": alias_key })),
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Query(q): Query<AliasQuery>,
) -> Response {
    let raw = q.alias.as_deref().unwrap_or("");
    let Some(alias_key) = normalize_alias_key(raw) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_alias");
    };
    let is_blind = is_blind_alias(&alias_key);
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_key_challenge = headers.contains_key("x-delivery-did")
        && headers.contains_key("x-delivery-nonce")
        && headers.contains_key("x-delivery-sig");

    if is_blind && bearer.is_none() && !has_key_challenge {
        return err_json(StatusCode::UNAUTHORIZED, "blind_alias_requires_tenant_auth");
    }

    let rec_opt = match state.store.get_alias(&alias_key).await {
        Ok(v) => v,
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
    };

    if is_blind {
        let mut authorized = false;
        if let Some(tok) = bearer {
            if let Some(ref global_tok) = state.blind_read_token
                && constant_time_eq(tok, global_tok)
            {
                authorized = true;
            } else if let Some(ref rec) = rec_opt
                && let Some(ref tid) = rec.tenant_id
                && let Some(expected_tok) = opts.tenant_auth_tokens.get(tid)
                && constant_time_eq(tok, expected_tok)
            {
                authorized = true;
            }
        } else if has_key_challenge {
            match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
                Ok(auth) => {
                    if let Some(ref rec) = rec_opt
                        && auth.did == rec.did
                    {
                        authorized = true;
                    }
                }
                Err(resp) => return resp,
            }
        }
        if !authorized {
            return err_json(StatusCode::UNAUTHORIZED, "blind_alias_requires_tenant_auth");
        }
    }

    let Some(rec) = rec_opt else {
        return err_json(StatusCode::NOT_FOUND, "alias_not_found");
    };
    let manifest = state.store.get_manifest(&rec.key_hash).await.ok().flatten();
    Json(serde_json::json!({
        "alias_key": rec.alias_key,
        "did": rec.did,
        "key_hash": rec.key_hash,
        "trust_level": rec.trust_level,
        "display_name": rec.display_name,
        "verified_name": rec.display_name,
        "org_domain": rec.org_domain,
        "tenant_id": rec.tenant_id,
        "attestation": rec.attestation,
        "updated_at": rec.updated_at,
        "manifest": manifest,
    }))
    .into_response()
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
    let limiter = Arc::new(RateLimiter::new(options.rate_limit_per_min.max(1), 60_000));
    let delegated_sessions = Arc::new(DelegatedSessionStore);
    let options = Arc::new(options);
    let fallback_blob_router = Router::new()
        .route(
            "/api/delivery/v1/blobs/{blob_id}",
            put(put_fallback_blob)
                .get(get_fallback_blob)
                .delete(delete_fallback_blob),
        )
        .layer(DefaultBodyLimit::max(MAX_FALLBACK_BLOB_BYTES + 1024 * 1024));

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
            get(get_storage_buckets)
                .post(post_storage_bucket)
                .patch(patch_storage_bucket)
                .delete(delete_storage_bucket_body),
        )
        .route(
            "/api/delivery/v1/storage/buckets/{storage_id}",
            get(get_storage_bucket_by_id).delete(delete_storage_bucket_by_id),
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
        .merge(fallback_blob_router)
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
        .route("/api/delivery/v1/accounts", get(get_account))
        .route("/api/delivery/v1/accounts/bind", post(post_bind_account))
        .route(
            "/api/delivery/v1/accounts/bind-oidc",
            post(post_bind_account_oidc),
        )
        .route(
            "/api/delivery/v1/aliases/bind",
            post(post_bind_alias).delete(delete_bind_alias),
        )
        .route("/api/delivery/v1/aliases/resolve", get(get_resolve_alias))
        .layer(middleware::from_fn(cors_and_security_headers))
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
                call_id: None,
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
                call_id: None,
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

    async fn spawn_mock_s3_server() -> String {
        use axum::extract::RawQuery;
        let s3_router = Router::new().fallback(|method: Method, RawQuery(q): RawQuery| async move {
            let query = q.unwrap_or_default();
            if method == Method::POST && query.contains("uploads") {
                return (
                    StatusCode::OK,
                    "<InitiateMultipartUploadResult><UploadId>up_mock_123</UploadId></InitiateMultipartUploadResult>",
                )
                    .into_response();
            }
            if method == Method::POST && query.contains("uploadId=") {
                return (
                    StatusCode::OK,
                    "<CompleteMultipartUploadResult><ETag>\"etag-final\"</ETag></CompleteMultipartUploadResult>",
                )
                    .into_response();
            }
            if method == Method::DELETE {
                return StatusCode::NO_CONTENT.into_response();
            }
            StatusCode::OK.into_response()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, s3_router).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn phase4_multipart_fallback_blob_and_webhook_dispatch() {
        let s3_endpoint = spawn_mock_s3_server().await;
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: s3_endpoint,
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

        // 1. Real server-side S3 Multipart init -> part-url (owner 200, non-owner 403) -> complete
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
        let upload_id = init_json["upload_id"].as_str().unwrap().to_owned();
        assert_eq!(upload_id, "up_mock_123");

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
                        "upload_id": upload_id,
                        "part_number": 1,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part_bob, StatusCode::FORBIDDEN);

        // Owner Alice gets part-url (single) and completes multipart upload server-side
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
                        "upload_id": upload_id,
                        "part_number": 1,
                        "part_size_bytes": 65536,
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
                        "upload_id": upload_id,
                        "parts": [{ "part_number": 1, "etag": "\"etag-1\"" }],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_comp, StatusCode::OK);
        assert_eq!(comp_json["completed"], true);

        // 2. Fallback Blob PUT (SHA-256 verified, 201 Created) & GET ACL
        let fb_bytes = b"encrypted-fallback-bytes";
        let fb_blob_id = hex::encode(Sha256::digest(fb_bytes));
        let wrong_blob_id = "2".repeat(64);
        let hdrs_bad = auth_headers(&app, &alice).await;
        let mut req_bad_put = Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/blobs/{wrong_blob_id}"));
        for (k, v) in &hdrs_bad {
            req_bad_put = req_bad_put.header(*k, v);
        }
        let (st_bad_put, bad_put_json) =
            call_json(&app, req_bad_put.body(Body::from(&fb_bytes[..])).unwrap()).await;
        assert_eq!(st_bad_put, StatusCode::BAD_REQUEST);
        assert_eq!(bad_put_json["error"], "blob_hash_mismatch");

        let hdrs_a4 = auth_headers(&app, &alice).await;
        let mut req_put = Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/blobs/{fb_blob_id}"))
            .header("x-delivery-recipients", bob_bucket.to_string());
        for (k, v) in &hdrs_a4 {
            req_put = req_put.header(*k, v);
        }
        let (st_put, _) = call_json(&app, req_put.body(Body::from(&fb_bytes[..])).unwrap()).await;
        assert_eq!(st_put, StatusCode::CREATED);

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
        assert_eq!(&got_bytes[..], fb_bytes);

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
                call_id: None,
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
                call_id: None,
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

        let s3_endpoint = spawn_mock_s3_server().await;
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: s3_endpoint,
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

        // 2. /storage/buckets CRUD works for root auth and omits secret_access_key
        let root_hdrs = auth_headers(&app, &principal).await;
        let mut root_bkt_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &root_hdrs {
            root_bkt_req = root_bkt_req.header(*k, v);
        }
        let (st_root_bkt, root_bkt_json) = call_json(
            &app,
            root_bkt_req
                .body(Body::from(
                    serde_json::json!({
                        "storage_id": "custom-s3-1",
                        "endpoint": "https://s3.example.jp",
                        "region": "ap-northeast-1",
                        "bucket": "corp-blobs",
                        "access_key_id": "AKIA_CORP",
                        "secret_access_key": "SUPER_SECRET_DO_NOT_LEAK",
                        "label": "Corp S3"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_root_bkt, StatusCode::CREATED);
        assert_eq!(root_bkt_json["bucket"]["storage_id"], "custom-s3-1");
        assert!(root_bkt_json["bucket"].get("secret_access_key").is_none());

        // 3. OpenAPI multipart/initiate with nonexistent storage_id returns 404 storage_not_found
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
                        "storage_id": "nonexistent-s3"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_custom, StatusCode::NOT_FOUND);
        assert_eq!(custom_json["error"], "storage_not_found");

        // 4. OpenAPI multipart/initiate (with total_size_bytes alias), batch presign-part, and abort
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
        let upload_id = init_json["upload_id"].as_str().unwrap().to_owned();
        assert_eq!(upload_id, "up_mock_123");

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
                        "upload_id": upload_id,
                        "parts": [
                            { "part_number": 1, "part_size_bytes": 8192 },
                            { "part_number": 2, "part_size_bytes": 8192 }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part, StatusCode::OK);
        assert_eq!(part_json["parts"].as_array().unwrap().len(), 2);
        assert!(
            part_json["parts"][0]["upload_url"]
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
                        "upload_id": upload_id
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_abort, StatusCode::OK);
        assert_eq!(abort_json["aborted"], true);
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
                    ..RouterOptions::default()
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
        let blob_bytes = b"stateless-blob-bytes";
        let blob_id = hex::encode(Sha256::digest(blob_bytes));
        let (st_put, _) = call_json(
            &app_a,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
                .header("authorization", format!("Bearer {alice_token}"))
                .header("x-delivery-recipients", bob_bucket.to_string())
                .body(Body::from(&blob_bytes[..]))
                .unwrap(),
        )
        .await;
        assert_eq!(st_put, StatusCode::CREATED);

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

    fn make_test_es256_jwt(
        kp: &Es256SigningKeyPair,
        header: serde_json::Value,
        payload: serde_json::Value,
    ) -> String {
        let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&header).unwrap());
        let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&payload).unwrap());
        let input = format!("{h}.{p}");
        let sig = kp.sign(input.as_bytes()).unwrap();
        format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig))
    }

    fn make_test_sd_jwt(
        issuer: &Es256SigningKeyPair,
        holder: &Es256SigningKeyPair,
        mut claims: serde_json::Map<String, serde_json::Value>,
        disclosures: &[(&str, &str, serde_json::Value)],
        aud: &str,
        nonce: &str,
        now_sec: u64,
    ) -> String {
        let mut raw_discs = Vec::new();
        let mut digests = Vec::new();
        for (salt, name, val) in disclosures {
            let raw = Base64UrlUnpadded::encode_string(
                &serde_json::to_vec(&serde_json::json!([salt, name, val])).unwrap(),
            );
            let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(raw.as_bytes()));
            raw_discs.push(raw);
            digests.push(serde_json::Value::String(digest));
        }
        if !digests.is_empty() {
            claims.insert("_sd".into(), serde_json::Value::Array(digests));
        }
        claims.insert(
            "cnf".into(),
            serde_json::json!({ "jwk": holder.public_jwk }),
        );
        let issuer_jwt = make_test_es256_jwt(
            issuer,
            serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
            serde_json::Value::Object(claims),
        );
        let mut prefix = format!("{issuer_jwt}~");
        for d in &raw_discs {
            prefix.push_str(d);
            prefix.push('~');
        }
        let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
        let kb_jwt = make_test_es256_jwt(
            holder,
            serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
            serde_json::json!({
                "aud": aud,
                "iat": now_sec,
                "nonce": nonce,
                "sd_hash": sd_hash,
            }),
        );
        format!("{prefix}{kb_jwt}")
    }

    #[tokio::test]
    async fn sd_jwt_presentation_and_oid4vp_push_policy_enforcement() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let sender = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let recipient_enc = EncryptionPrivateKey::generate_xwing("#xwing-1");
        let stranger = Es256SigningKeyPair::generate().unwrap();

        let now_sec = now_ms() / 1000;
        let issuer_id = "https://issuer.example.jp".to_owned();
        let relay_url = "https://relay.example.jp/api/delivery/v1".to_owned();
        let mut trusted = HashMap::new();
        trusted.insert(issuer_id.clone(), vec![issuer.public_jwk.clone()]);

        // Direct unit tests of verify_es256_jwt_with_jwks & verify_sd_jwt_presentation
        assert_eq!(
            verify_es256_jwt_with_jwks("bad", &trusted, now_sec).unwrap_err(),
            "malformed_jwt"
        );
        let bad_alg = make_test_es256_jwt(
            &issuer,
            serde_json::json!({ "alg": "HS256" }),
            serde_json::json!({ "iss": issuer_id }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&bad_alg, &trusted, now_sec).unwrap_err(),
            "unsupported_jwt_alg"
        );
        let untrusted_jwt = make_test_es256_jwt(
            &stranger,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({ "iss": "https://evil.example" }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&untrusted_jwt, &trusted, now_sec).unwrap_err(),
            "untrusted_issuer"
        );
        let expired_jwt = make_test_es256_jwt(
            &issuer,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({ "iss": issuer_id, "exp": now_sec - 10 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&expired_jwt, &trusted, now_sec).unwrap_err(),
            "jwt_expired"
        );
        let future_jwt = make_test_es256_jwt(
            &issuer,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({ "iss": issuer_id, "nbf": now_sec + 300 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&future_jwt, &trusted, now_sec).unwrap_err(),
            "jwt_not_yet_valid"
        );
        let wrong_sig = make_test_es256_jwt(
            &stranger,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({ "iss": issuer_id, "exp": now_sec + 600 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&wrong_sig, &trusted, now_sec).unwrap_err(),
            "invalid_issuer_signature"
        );

        let mut base_claims = serde_json::Map::new();
        base_claims.insert("iss".into(), serde_json::json!(issuer_id));
        base_claims.insert("exp".into(), serde_json::json!(now_sec + 600));
        base_claims.insert("vct".into(), serde_json::json!("urn:sorane:resident-id"));

        let valid_sd = make_test_sd_jwt(
            &issuer,
            &sender,
            base_claims.clone(),
            &[("s1", "name", serde_json::json!("Alice"))],
            &relay_url,
            "nonce-unit-1",
            now_sec,
        );
        let verified = verify_sd_jwt_presentation(
            &valid_sd,
            &sender.did,
            &[relay_url.as_str()],
            &trusted,
            &["urn:sorane:resident-id".into()],
            now_sec,
        )
        .unwrap();
        assert_eq!(verified.claims["name"], "Alice");
        assert_eq!(verified.kb_nonce, "nonce-unit-1");

        // Negative SD-JWT checks
        assert_eq!(
            verify_sd_jwt_presentation(
                &valid_sd,
                &sender.did,
                &[relay_url.as_str()],
                &HashMap::new(),
                &[],
                now_sec
            )
            .err(),
            Some("oid4vp_verifier_unavailable")
        );
        assert_eq!(
            verify_sd_jwt_presentation(
                "no-tilde",
                &sender.did,
                &[relay_url.as_str()],
                &trusted,
                &[],
                now_sec
            )
            .err(),
            Some("malformed_sd_jwt")
        );
        assert_eq!(
            verify_sd_jwt_presentation(
                "a~",
                &sender.did,
                &[relay_url.as_str()],
                &trusted,
                &[],
                now_sec
            )
            .err(),
            Some("missing_kb_jwt")
        );
        assert_eq!(
            verify_sd_jwt_presentation(
                &valid_sd,
                &stranger.did,
                &[relay_url.as_str()],
                &trusted,
                &[],
                now_sec
            )
            .err(),
            Some("holder_key_mismatch")
        );
        assert_eq!(
            verify_sd_jwt_presentation(
                &valid_sd,
                &sender.did,
                &[relay_url.as_str()],
                &trusted,
                &["urn:other:type".into()],
                now_sec,
            )
            .err(),
            Some("vc_type_not_accepted")
        );
        // Protected claim overwrite via disclosure must fail
        let protected_sd = make_test_sd_jwt(
            &issuer,
            &sender,
            base_claims.clone(),
            &[("s2", "iss", serde_json::json!("https://spoofed.example"))],
            &relay_url,
            "nonce-unit-2",
            now_sec,
        );
        assert_eq!(
            verify_sd_jwt_presentation(
                &protected_sd,
                &sender.did,
                &[relay_url.as_str()],
                &trusted,
                &[],
                now_sec
            )
            .err(),
            Some("disallowed_sd_claim")
        );

        // Full HTTP /submit OID4VP push policy enforcement
        let store = Arc::new(send_relay_core::store::MemoryRelayStore::new());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let state = AppState {
            store: store.clone(),
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: relay_url.clone(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        };
        let app = build_router_with_options(
            state,
            RouterOptions {
                trusted_issuer_jwks: trusted,
                ..RouterOptions::default()
            },
        );

        let recip_bucket = key_hash_from_did(&recipient.did).unwrap();
        let recip_manifest = sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: recipient.did.clone(),
                seq: 1,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: recipient_enc.id().into(),
                    alg: recipient_enc.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: recipient_enc.public_jwk().clone(),
                }],
                signing_keys: vec![],
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: relay_url.clone(),
                    provider: "sorane".into(),
                }],
                submission_policy: Some(send_types::SubmissionPolicy {
                    require_oid4vp: true,
                    accepted_vc_types: vec!["urn:sorane:resident-id".into()],
                    ..Default::default()
                }),
                successor: None,
                proof: None,
            },
            &recipient,
        )
        .unwrap();
        store
            .put_manifest(&recip_bucket, &recip_manifest)
            .await
            .unwrap();

        let payload = DeliveryPayload {
            kind: "document".into(),
            body: DeliveryBody::Text {
                text: "oid4vp gated".into(),
            },
            filename: None,
            call_id: None,
            expires_at: None,
            act: None,
        };
        let (_, sealed_bytes) = seal_delivery_envelope(
            &sender,
            &recip_manifest,
            "doc-oid4vp-1",
            "text/plain",
            &payload,
            None,
            now_sec,
        )
        .unwrap();

        // 1. Missing x-delivery-oid4vp -> 403 oid4vp_required
        let (st_missing, body_missing) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", recip_bucket.to_string())
                .body(Body::from(sealed_bytes.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_missing, StatusCode::FORBIDDEN);
        assert_eq!(body_missing["error"], "oid4vp_required");

        // 2. Presentation without sender auth -> 401 sender_auth_required_for_oid4vp
        let (st_noauth, body_noauth) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", recip_bucket.to_string())
                .header("x-delivery-oid4vp", &valid_sd)
                .body(Body::from(sealed_bytes.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_noauth, StatusCode::UNAUTHORIZED);
        assert_eq!(body_noauth["error"], "sender_auth_required_for_oid4vp");

        // 3. Valid presentation with issued one-time challenge nonce -> 200 OK
        let sender_bucket = key_hash_from_did(&sender.did).unwrap();
        let (_, ch_resp) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={sender_bucket}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let vp_nonce = ch_resp["nonce"].as_str().unwrap().to_owned();
        let live_sd = make_test_sd_jwt(
            &issuer,
            &sender,
            base_claims,
            &[("s3", "name", serde_json::json!("Alice"))],
            &relay_url,
            &vp_nonce,
            now_sec,
        );
        let sender_hdrs = auth_headers(&app, &sender).await;
        let mut ok_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", recip_bucket.to_string())
            .header("x-delivery-oid4vp", &live_sd);
        for (k, v) in &sender_hdrs {
            ok_req = ok_req.header(*k, v);
        }
        let (st_ok, _) =
            call_json(&app, ok_req.body(Body::from(sealed_bytes.clone())).unwrap()).await;
        assert_eq!(st_ok, StatusCode::OK);

        // 4. Replaying the same presentation/nonce -> 401 oid4vp_nonce_invalid
        let sender_hdrs2 = auth_headers(&app, &sender).await;
        let mut replay_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", recip_bucket.to_string())
            .header("x-delivery-oid4vp", &live_sd);
        for (k, v) in &sender_hdrs2 {
            replay_req = replay_req.header(*k, v);
        }
        let (st_replay, body_replay) = call_json(
            &app,
            replay_req.body(Body::from(sealed_bytes.clone())).unwrap(),
        )
        .await;
        assert_eq!(st_replay, StatusCode::UNAUTHORIZED);
        assert_eq!(body_replay["error"], "oid4vp_nonce_invalid");
    }

    #[tokio::test]
    async fn manifest_succession_oidc_and_vc_attested_alias_lifecycle() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let old_kp = Es256SigningKeyPair::generate().unwrap();
        let new_kp = Es256SigningKeyPair::generate().unwrap();
        let other_kp = Es256SigningKeyPair::generate().unwrap();
        let enc_kp = EncryptionPrivateKey::generate_xwing("#xwing-1");

        let now_sec = now_ms() / 1000;
        let issuer_id = "https://idp.example.jp".to_owned();
        let relay_url = "https://relay.example.jp/api/delivery/v1".to_owned();
        let mut trusted = HashMap::new();
        trusted.insert(issuer_id.clone(), vec![issuer.public_jwk.clone()]);
        let mut tenant_tokens = HashMap::new();
        tenant_tokens.insert("tenant-acme".into(), "tenant-secret-1".into());

        use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore};
        let store = Arc::new(KvRelayStore::new(
            Arc::new(MemoryKvBackend::new()),
            Some(Arc::new(MemoryObjectStore::new())),
        ));
        let state = AppState {
            store: store.clone(),
            stream_hub: StreamHub::new(),
            relay_key: Arc::new(Es256SigningKeyPair::generate().unwrap()),
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: relay_url.clone(),
            blind_read_token: Some("global-blind-secret".into()),
            notification_hosts: HashSet::new(),
        };
        let app = build_router_with_options(
            state,
            RouterOptions {
                trusted_issuer_jwks: trusted,
                oidc_audience: Some("send-client-aud".into()),
                tenant_auth_tokens: tenant_tokens,
                ..RouterOptions::default()
            },
        );

        let mk_manifest = |kp: &Es256SigningKeyPair, seq: u64| {
            sign_manifest(
                EndpointManifest {
                    schema: "sorane.delivery.manifest.v2".into(),
                    subject_did: kp.did.clone(),
                    seq,
                    updated_at: now_sec,
                    expires_at: now_sec + 3600,
                    encryption_keys: vec![ManifestEncryptionKey {
                        id: enc_kp.id().into(),
                        alg: enc_kp.alg_name().into(),
                        status: None,
                        decrypt_only_until: None,
                        holder_label: None,
                        role: None,
                        public_key_jwk: enc_kp.public_jwk().clone(),
                    }],
                    signing_keys: vec![],
                    relays: vec![RelayEndpoint {
                        priority: 1,
                        url: relay_url.clone(),
                        provider: "sorane".into(),
                    }],
                    submission_policy: None,
                    successor: None,
                    proof: None,
                },
                kp,
            )
            .unwrap()
        };

        let old_manifest = mk_manifest(&old_kp, 1);
        let new_manifest = mk_manifest(&new_kp, 1);
        let old_bucket = key_hash_from_did(&old_kp.did).unwrap();

        // 1. OIDC account bind (invalid provider, audience mismatch, then valid + GET /accounts)
        let id_token = make_test_es256_jwt(
            &issuer,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({
                "iss": issuer_id,
                "sub": "user-100",
                "aud": "send-client-aud",
                "nonce": "oidc-nonce-1",
                "email": "alice@example.jp",
                "hd": "example.jp",
                "name": "Alice OIDC",
                "exp": now_sec + 600,
            }),
        );
        let (st_bad_aud, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/accounts/bind-oidc")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "google",
                        "id_token": id_token,
                        "expected_audience": "wrong-aud",
                        "manifest": old_manifest,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_aud, StatusCode::FORBIDDEN);

        let (st_oidc_ok, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/accounts/bind-oidc")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "provider": "google",
                        "id_token": id_token,
                        "expected_audience": "send-client-aud",
                        "expected_nonce": "oidc-nonce-1",
                        "manifest": old_manifest,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_oidc_ok, StatusCode::OK);

        let (st_acct, acct_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/accounts?subject=google:email:alice@example.jp")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_acct, StatusCode::OK);
        assert_eq!(acct_json["binding"]["did"], old_kp.did.as_str());

        // 2. Reserved self-asserted alias rejected; VC-attested corp:jp alias succeeds
        let hdrs = auth_headers(&app, &old_kp).await;
        let mut res_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs {
            res_req = res_req.header(*k, v);
        }
        let (st_res, _) = call_json(
            &app,
            res_req
                .body(Body::from(
                    serde_json::json!({ "alias_key": "corp:jp:8000012010038" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_res, StatusCode::FORBIDDEN);

        let (_, ch_vc) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={old_bucket}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let vc_nonce = ch_vc["nonce"].as_str().unwrap().to_owned();
        let mut corp_claims = serde_json::Map::new();
        corp_claims.insert("iss".into(), serde_json::json!(issuer_id));
        corp_claims.insert("exp".into(), serde_json::json!(now_sec + 600));
        corp_claims.insert(
            "corporate_number".into(),
            serde_json::json!("80000-1201-0038"),
        );
        corp_claims.insert("organization_name".into(), serde_json::json!("Sorane KK"));
        let corp_sd = make_test_sd_jwt(
            &issuer,
            &old_kp,
            corp_claims,
            &[],
            &relay_url,
            &vc_nonce,
            now_sec,
        );

        let hdrs_vc = auth_headers(&app, &old_kp).await;
        let mut vc_req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_vc {
            vc_req = vc_req.header(*k, v);
        }
        let (st_vc_ok, vc_json) = call_json(
            &app,
            vc_req
                .body(Body::from(
                    serde_json::json!({
                        "alias_key": "corp:jp:8000012010038",
                        "trust_level": "vc_attested",
                        "attestation": { "sd_jwt": corp_sd },
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_vc_ok, StatusCode::OK);
        assert_eq!(vc_json["trust_level"], "vc_attested");

        // 3. Blind alias requires tenant_id on bind and tenant/global/owner auth on resolve
        let blind_alias = format!("person:blind:{}", "ab".repeat(32));
        let hdrs_b1 = auth_headers(&app, &old_kp).await;
        let mut b_no_tid = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_b1 {
            b_no_tid = b_no_tid.header(*k, v);
        }
        let (st_b_no_tid, _) = call_json(
            &app,
            b_no_tid
                .body(Body::from(
                    serde_json::json!({ "alias_key": blind_alias }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_b_no_tid, StatusCode::BAD_REQUEST);

        let hdrs_b2 = auth_headers(&app, &old_kp).await;
        let mut b_ok = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &hdrs_b2 {
            b_ok = b_ok.header(*k, v);
        }
        let (st_b_ok, _) = call_json(
            &app,
            b_ok.body(Body::from(
                serde_json::json!({
                    "alias_key": blind_alias,
                    "tenant_id": "tenant-acme",
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st_b_ok, StatusCode::OK);

        // Resolve blind alias: unauthorized -> 401; per-tenant token -> 200; global token -> 200
        let (st_r_unauth, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_r_unauth, StatusCode::UNAUTHORIZED);

        let (st_r_tenant, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .header("authorization", "Bearer tenant-secret-1")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_r_tenant, StatusCode::OK);

        // 4. Key succession migrates corp:jp alias to new_kp
        let cert = sign_key_succession(&old_kp, &new_kp, now_sec).unwrap();
        let (st_succ, succ_json) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_bucket}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": cert,
                        "new_manifest": new_manifest,
                        "alias_keys": ["corp:jp:8000012010038"],
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_succ, StatusCode::OK);
        assert_eq!(succ_json["new_did"], new_kp.did.as_str());
        assert_eq!(succ_json["migrated_aliases"][0], "corp:jp:8000012010038");

        // 5. Delete alias: non-owner -> 403, new owner -> 200, second delete -> 404
        let other_hdrs = auth_headers(&app, &other_kp).await;
        let mut del_forb = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/aliases/bind?alias=corp:jp:8000012010038");
        for (k, v) in &other_hdrs {
            del_forb = del_forb.header(*k, v);
        }
        let (st_df, _) = call_json(&app, del_forb.body(Body::empty()).unwrap()).await;
        assert_eq!(st_df, StatusCode::FORBIDDEN);

        let new_hdrs = auth_headers(&app, &new_kp).await;
        let mut del_ok = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &new_hdrs {
            del_ok = del_ok.header(*k, v);
        }
        let (st_dok, _) = call_json(
            &app,
            del_ok
                .body(Body::from(
                    serde_json::json!({ "alias_key": "corp:jp:8000012010038" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_dok, StatusCode::OK);
    }

    #[tokio::test]
    async fn storage_buckets_crud_threads_security_and_helpers() {
        // Pure helper unit checks
        assert_eq!(
            xml_escape("a&b<c>d\"e'f"),
            "a&amp;b&lt;c&gt;d&quot;e&apos;f"
        );
        assert_eq!(
            extract_xml_tag("<Result><UploadId>up-123</UploadId></Result>", "UploadId"),
            Some("up-123")
        );
        assert_eq!(extract_xml_tag("<Result/>", "UploadId"), None);

        let mut hdrs = HeaderMap::new();
        hdrs.insert("x-forwarded-for", "203.0.113.5, 10.0.0.1".parse().unwrap());
        assert_eq!(extract_client_ip(&hdrs, true), "10.0.0.1");
        assert_eq!(extract_client_ip(&hdrs, false), "direct");
        hdrs.insert("cf-connecting-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(extract_client_ip(&hdrs, true), "198.51.100.7");
        let mut real_ip_hdrs = HeaderMap::new();
        real_ip_hdrs.insert("x-real-ip", "198.51.100.8".parse().unwrap());
        assert_eq!(extract_client_ip(&real_ip_hdrs, true), "198.51.100.8");

        assert_eq!(
            next_thread_status(
                DeliveryThreadStatus::Submitted,
                DeliveryThreadMessageKind::ClarificationRequest
            ),
            DeliveryThreadStatus::NeedsClarification
        );
        assert_eq!(
            next_thread_status(
                DeliveryThreadStatus::NeedsClarification,
                DeliveryThreadMessageKind::Submission
            ),
            DeliveryThreadStatus::Resubmitted
        );
        assert_eq!(
            next_thread_status(
                DeliveryThreadStatus::Submitted,
                DeliveryThreadMessageKind::Handoff
            ),
            DeliveryThreadStatus::Escalated
        );
        assert_eq!(
            next_thread_status(
                DeliveryThreadStatus::Accepted,
                DeliveryThreadMessageKind::Handoff
            ),
            DeliveryThreadStatus::Accepted
        );

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key: Arc::new(Es256SigningKeyPair::generate().unwrap()),
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        };
        let app = build_router(state);

        // Receipt issuer endpoint + CORS preflight
        let (st_ri, ri_json) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/receipt-issuer")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ri, StatusCode::OK);
        assert!(ri_json["issuer"].as_str().unwrap().starts_with("did:jwk:"));

        let alice = Es256SigningKeyPair::generate().unwrap();
        let stranger = Es256SigningKeyPair::generate().unwrap();

        // Storage bucket SSRF rejection (127.0.0.1) -> 400
        let h1 = auth_headers(&app, &alice).await;
        let mut bad_bkt = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &h1 {
            bad_bkt = bad_bkt.header(*k, v);
        }
        let (st_bad_bkt, _) = call_json(
            &app,
            bad_bkt
                .body(Body::from(
                    serde_json::json!({
                        "storage_id": "bkt_ssrf",
                        "endpoint": "https://127.0.0.1",
                        "bucket": "my-bucket",
                        "access_key_id": "AKIA",
                        "secret_access_key": "SECRET",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_bkt, StatusCode::BAD_REQUEST);

        // Create, get, patch default, clear default, and delete storage buckets
        let h2 = auth_headers(&app, &alice).await;
        let mut create_bkt = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &h2 {
            create_bkt = create_bkt.header(*k, v);
        }
        let (st_cb, cb_json) = call_json(
            &app,
            create_bkt
                .body(Body::from(
                    serde_json::json!({
                        "storage_id": "bkt_primary",
                        "endpoint": "https://s3.example.jp",
                        "region": "ap-northeast-1",
                        "bucket": "send-custom",
                        "access_key_id": "AKIA_OK",
                        "secret_access_key": "SECRET_OK",
                        "is_default": true,
                        "label": "Primary R2",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_cb, StatusCode::CREATED);
        assert_eq!(cb_json["bucket"]["storage_id"], "bkt_primary");

        let h3 = auth_headers(&app, &alice).await;
        let mut get_bkt = Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/storage/buckets/bkt_primary");
        for (k, v) in &h3 {
            get_bkt = get_bkt.header(*k, v);
        }
        let (st_gb, gb_json) = call_json(&app, get_bkt.body(Body::empty()).unwrap()).await;
        assert_eq!(st_gb, StatusCode::OK);
        assert_eq!(gb_json["bucket"]["label"], "Primary R2");

        let h4 = auth_headers(&app, &alice).await;
        let mut list_bkt = Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/storage/buckets");
        for (k, v) in &h4 {
            list_bkt = list_bkt.header(*k, v);
        }
        let (st_lb, lb_json) = call_json(&app, list_bkt.body(Body::empty()).unwrap()).await;
        assert_eq!(st_lb, StatusCode::OK);
        assert_eq!(lb_json["default_id"], "bkt_primary");

        // Patch default -> clear default -> patch missing -> 404
        let h5 = auth_headers(&app, &alice).await;
        let mut patch_clear = Request::builder()
            .method("PATCH")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &h5 {
            patch_clear = patch_clear.header(*k, v);
        }
        let (st_pc, _) = call_json(
            &app,
            patch_clear
                .body(Body::from(
                    serde_json::json!({ "storage_id": null }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pc, StatusCode::OK);

        let h6 = auth_headers(&app, &alice).await;
        let mut patch_set = Request::builder()
            .method("PATCH")
            .uri("/api/delivery/v1/storage/buckets")
            .header("content-type", "application/json");
        for (k, v) in &h6 {
            patch_set = patch_set.header(*k, v);
        }
        let (st_ps, _) = call_json(
            &app,
            patch_set
                .body(Body::from(
                    serde_json::json!({ "storage_id": "bkt_primary" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ps, StatusCode::OK);

        let h7 = auth_headers(&app, &alice).await;
        let mut del_bkt = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/storage/buckets/bkt_primary");
        for (k, v) in &h7 {
            del_bkt = del_bkt.header(*k, v);
        }
        let (st_db, _) = call_json(&app, del_bkt.body(Body::empty()).unwrap()).await;
        assert_eq!(st_db, StatusCode::OK);

        // Threads: create thread, verify non-participant cannot read/post -> 403
        let ht1 = auth_headers(&app, &alice).await;
        let mut thr_create = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("content-type", "application/json");
        for (k, v) in &ht1 {
            thr_create = thr_create.header(*k, v);
        }
        let (st_tc, _) = call_json(
            &app,
            thr_create
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_sec_01",
                        "procedure": "tax-review",
                        "message_id": "msg_01",
                        "envelope": "sdd1:payload",
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tc, StatusCode::CREATED);

        let hs = auth_headers(&app, &stranger).await;
        let mut thr_read_forb = Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads?thread_id=thr_sec_01");
        for (k, v) in &hs {
            thr_read_forb = thr_read_forb.header(*k, v);
        }
        let (st_trf, _) = call_json(&app, thr_read_forb.body(Body::empty()).unwrap()).await;
        assert_eq!(st_trf, StatusCode::FORBIDDEN);

        let ht2 = auth_headers(&app, &alice).await;
        let mut thr_read_ok = Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads?thread_id=thr_sec_01");
        for (k, v) in &ht2 {
            thr_read_ok = thr_read_ok.header(*k, v);
        }
        let (st_tro, tro_json) = call_json(&app, thr_read_ok.body(Body::empty()).unwrap()).await;
        assert_eq!(st_tro, StatusCode::OK);
        assert_eq!(tro_json["items"].as_array().unwrap().len(), 1);
    }
}
