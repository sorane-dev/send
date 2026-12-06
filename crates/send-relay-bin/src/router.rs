// SPDX-License-Identifier: MIT OR Apache-2.0
//! Axum HTTP/WebSocket/SSE router for soraneSend Relay.

use crate::storage_credentials::StorageCredentialCipher;
use axum::body::Bytes;
use axum::extract::ws::{Message as WsMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Extension, Path, Query, State};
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
use send_relay_core::compliance::{
    AccessAuditEventType, AccessAuditRecord, ClientNetworkInfo, ComplianceStore,
    ComplianceTargetKind, DEFAULT_ACCESS_LOG_TTL_MS, LegalHoldRecord, MemoryComplianceStore,
    SuspensionRecord, seal_access_network_info, verify_admin_audit_chain,
};
use send_relay_core::directory::{
    is_blind_alias, normalize_alias_key, verify_oid4vp_kb_jwt_strict,
};
use send_relay_core::ssrf::{SsrfError, resolve_and_validate_https_url, validate_notification_url};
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
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MAX_PRESIGN_PARTS_PER_REQUEST: usize = 64;
const MAX_MULTIPART_PARTS: u32 = 10_000;
const MAX_ACK_ITEMS: usize = 50;
const MAX_SUCCESSION_ALIASES: usize = 64;
const MAX_LOCAL_RATE_LIMIT_BUCKETS: usize = 50_000;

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
    pub admin_auth_token: Option<String>,
    pub access_log_enc_key: Option<String>,
    pub access_log_ttl_ms: u64,
    pub appeal_url: Option<String>,
    pub allow_public_submit: bool,
    pub allowed_recipient_buckets: Option<HashSet<String>>,
    pub compliance: Arc<dyn ComplianceStore>,
    pub tee_provider: Option<Arc<dyn TeeAttestationProvider>>,
    pub tenant_auth_tokens: HashMap<String, String>,
    pub trusted_issuer_jwks: HashMap<String, Vec<PublicJwk>>,
    pub allowed_git_hosts: HashSet<String>,
    pub oidc_audience: Option<String>,
    pub oidc_issuers: HashMap<String, Vec<String>>,
    pub rate_limit_per_min: u32,
    pub trust_proxy: bool,
    pub http_client: reqwest::Client,
    pub custom_storage_cipher: Option<Arc<StorageCredentialCipher>>,
    pub custom_storage_origins: HashSet<String>,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            storage_kind: "sqlite".into(),
            immutable: false,
            maintenance_auth_token: None,
            admin_auth_token: None,
            access_log_enc_key: None,
            access_log_ttl_ms: DEFAULT_ACCESS_LOG_TTL_MS,
            appeal_url: None,
            allow_public_submit: true,
            allowed_recipient_buckets: None,
            compliance: Arc::new(MemoryComplianceStore::new()),
            tee_provider: None,
            tenant_auth_tokens: HashMap::new(),
            trusted_issuer_jwks: HashMap::new(),
            allowed_git_hosts: ["github.com", "gitlab.com"]
                .into_iter()
                .map(String::from)
                .collect(),
            oidc_audience: None,
            oidc_issuers: HashMap::new(),
            rate_limit_per_min: 120,
            trust_proxy: false,
            http_client: default_http_client(),
            custom_storage_cipher: None,
            custom_storage_origins: HashSet::new(),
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

fn extract_client_ip(headers: &HeaderMap, trust_proxy: bool, peer_ip: Option<IpAddr>) -> String {
    if trust_proxy
        && let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok())
        && let Some(ip) = xff
            .split(',')
            .map(str::trim)
            .rfind(|s| !s.is_empty())
            .and_then(|candidate| candidate.parse::<IpAddr>().ok())
    {
        return ip.to_string();
    }
    peer_ip
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "direct".to_owned())
}

fn extract_client_network_info(
    headers: &HeaderMap,
    trust_proxy: bool,
    peer_addr: Option<SocketAddr>,
) -> ClientNetworkInfo {
    let ip = extract_client_ip(headers, trust_proxy, peer_addr.map(|a| a.ip()));
    let mut port = peer_addr.map(|a| a.port());
    if trust_proxy {
        for hdr in ["x-forwarded-port", "x-client-port", "cf-connecting-port"] {
            if let Some(p) = headers
                .get(hdr)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
            {
                port = Some(p);
                break;
            }
        }
    }
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().chars().take(256).collect::<String>())
        .filter(|s| !s.is_empty());
    ClientNetworkInfo {
        ip,
        port,
        user_agent,
    }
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

fn api_rate_limit_scope(method: &Method, path: &str) -> Option<&'static str> {
    if method == Method::OPTIONS || !path.starts_with("/api/delivery/v1/") {
        return None;
    }
    if method == Method::GET && path == "/api/delivery/v1/challenge" {
        return Some("challenge");
    }
    if method == Method::GET && path == "/api/delivery/v1/attestation" {
        return Some("attestation");
    }
    if method == Method::POST && path == "/api/delivery/v1/submit" {
        return Some("submit");
    }
    if method == Method::POST
        || method == Method::PUT
        || method == Method::PATCH
        || method == Method::DELETE
    {
        return Some("write");
    }
    None
}

async fn api_rate_limit(
    State(state): State<AppState>,
    Extension(limiter): Extension<Arc<RateLimiter>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    req: HttpRequest<axum::body::Body>,
    next: Next,
) -> Response {
    let Some(scope) = api_rate_limit_scope(req.method(), req.uri().path()) else {
        return next.run(req).await;
    };
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ConnectInfo(addr)| addr.ip());
    let ip = extract_client_ip(req.headers(), opts.trust_proxy, peer_ip);
    if let Err(mut response) = check_rate_limit(
        &state,
        &limiter,
        &opts,
        &format!("api:{scope}:{ip}"),
        now_ms(),
    )
    .await
    {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }
    next.run(req).await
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
            "content-type, authorization, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-recipient-bucket, x-delivery-recipients, x-delivery-oid4vp, x-delivery-oid4vp-nonce, x-delivery-oid4vp-kb-jwt, x-delivery-sender-alias, x-delivery-pow",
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
                    m.expires_at > now_sec
                        && sk.id == sess.signing_key_id
                        && DidJwk::from_public_jwk(&sk.public_key_jwk).ok().as_ref()
                            == Some(&sess.actor_did)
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    Query(q): Query<AttestationQuery>,
) -> Response {
    let ms = now_ms();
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

fn require_admin_auth(opts: &RouterOptions, headers: &HeaderMap) -> Result<String, Response> {
    let Some(ref expected) = opts.admin_auth_token else {
        return Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "admin_compliance_not_configured",
        ));
    };
    let provided = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if provided.is_empty() || !constant_time_eq(provided, expected) {
        return Err(err_json(StatusCode::UNAUTHORIZED, "unauthorized"));
    }
    let actor = headers
        .get("x-admin-actor")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.chars().take(128).collect::<String>())
        .unwrap_or_else(|| "admin".to_owned());
    Ok(actor)
}

fn check_suspended_response(
    opts: &RouterOptions,
    kind: ComplianceTargetKind,
    target_id: &str,
) -> Option<Response> {
    let susp = opts.compliance.get_suspension(kind, target_id, now_ms())?;
    let appeal = susp.appeal_url.or_else(|| opts.appeal_url.clone());
    if susp.takedown {
        let mut body = serde_json::json!({
            "error": "unavailable_for_legal_reasons",
            "reason_code": susp.reason_code,
        });
        if let Some(url) = appeal {
            body["appeal_url"] = serde_json::Value::String(url);
        }
        Some((StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS, Json(body)).into_response())
    } else {
        let mut body = serde_json::json!({
            "error": "target_suspended",
            "reason_code": susp.reason_code,
        });
        if let Some(url) = appeal {
            body["appeal_url"] = serde_json::Value::String(url);
        }
        Some((StatusCode::FORBIDDEN, Json(body)).into_response())
    }
}

fn record_access_audit_rust(
    opts: &RouterOptions,
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    event_type: AccessAuditEventType,
    target_id: impl Into<String>,
    actor_bucket: Option<String>,
) {
    let net = extract_client_network_info(headers, opts.trust_proxy, peer_addr);
    if let Ok(sealed) = seal_access_network_info(&net, opts.access_log_enc_key.as_deref()) {
        let now = now_ms();
        opts.compliance.append_access_audit(AccessAuditRecord {
            event_id: random_hex(16),
            event_type,
            target_id: target_id.into(),
            actor_bucket,
            occurred_at_ms: now,
            sealed_network_info: sealed,
            expires_at: now.saturating_add(opts.access_log_ttl_ms),
        });
    }
}

#[derive(Deserialize)]
struct AdminTakedownReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    legal_basis: Option<String>,
    #[serde(default)]
    case_ref: Option<String>,
    #[serde(default)]
    appeal_url: Option<String>,
    #[serde(default)]
    recipient_bucket: Option<String>,
}

async fn post_admin_takedown(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminTakedownReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let target_id = req.target_id.trim().to_owned();
    if target_id.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_takedown_request");
    }
    let reason_code = req
        .reason_code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "legal_takedown".to_owned());
    let mut deleted = false;
    match req.target_kind {
        ComplianceTargetKind::BlobId => {
            if let Ok(blob_id) = BlobId::from_str(&target_id) {
                deleted = state.store.delete_blob(&blob_id).await.unwrap_or(false);
            }
        }
        ComplianceTargetKind::EnvelopeId => {
            if let (Some(rb), Ok(eid)) = (
                req.recipient_bucket
                    .as_deref()
                    .and_then(|s| KeyHash::from_str(s).ok()),
                EnvelopeId::from_str(&target_id),
            ) {
                deleted = !state
                    .store
                    .ack_envelopes(&rb, &[eid])
                    .await
                    .unwrap_or_default()
                    .is_empty();
            }
        }
        _ => {}
    }
    let now = now_ms();
    opts.compliance.put_suspension(SuspensionRecord {
        target_kind: req.target_kind,
        target_id: target_id.clone(),
        reason_code: reason_code.clone(),
        legal_basis: req.legal_basis,
        case_ref: req.case_ref.clone(),
        appeal_url: req.appeal_url.or_else(|| opts.appeal_url.clone()),
        takedown: true,
        created_at: now,
        expires_at: None,
    });
    let audit = opts.compliance.append_admin_audit(
        "takedown".into(),
        actor,
        Some(req.target_kind),
        Some(target_id),
        req.case_ref,
        Some(serde_json::json!({ "reason_code": reason_code, "deleted": deleted })),
        now,
    );
    Json(serde_json::json!({
        "ok": true,
        "deleted": deleted,
        "audit_seq": audit.seq,
        "entry_hash": audit.entry_hash,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AdminSuspendReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    #[serde(default)]
    reason_code: Option<String>,
    #[serde(default)]
    case_ref: Option<String>,
    #[serde(default)]
    appeal_url: Option<String>,
    #[serde(default)]
    takedown: bool,
    #[serde(default)]
    ttl_seconds: Option<u64>,
}

async fn post_admin_suspend(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminSuspendReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let target_id = req.target_id.trim().to_owned();
    if target_id.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_suspend_request");
    }
    let now = now_ms();
    let reason_code = req
        .reason_code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "policy_suspension".to_owned());
    let expires_at = req
        .ttl_seconds
        .filter(|&s| s > 0)
        .map(|s| now.saturating_add(s.saturating_mul(1000)));
    opts.compliance.put_suspension(SuspensionRecord {
        target_kind: req.target_kind,
        target_id: target_id.clone(),
        reason_code: reason_code.clone(),
        legal_basis: None,
        case_ref: req.case_ref.clone(),
        appeal_url: req.appeal_url.or_else(|| opts.appeal_url.clone()),
        takedown: req.takedown,
        created_at: now,
        expires_at,
    });
    let audit = opts.compliance.append_admin_audit(
        "suspend".into(),
        actor,
        Some(req.target_kind),
        Some(target_id),
        req.case_ref,
        Some(serde_json::json!({ "reason_code": reason_code, "takedown": req.takedown })),
        now,
    );
    Json(serde_json::json!({ "ok": true, "audit_seq": audit.seq })).into_response()
}

#[derive(Deserialize)]
struct AdminUnsuspendReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
}

async fn delete_admin_suspend(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminUnsuspendReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let removed = opts
        .compliance
        .delete_suspension(req.target_kind, req.target_id.trim());
    let audit = opts.compliance.append_admin_audit(
        "unsuspend".into(),
        actor,
        Some(req.target_kind),
        Some(req.target_id.trim().to_owned()),
        None,
        Some(serde_json::json!({ "removed": removed })),
        now_ms(),
    );
    Json(serde_json::json!({ "ok": true, "removed": removed, "audit_seq": audit.seq }))
        .into_response()
}

#[derive(Deserialize)]
struct AdminLegalHoldReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    case_ref: String,
    #[serde(default)]
    hold_days: Option<u64>,
}

async fn post_admin_legal_hold(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminLegalHoldReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let target_id = req.target_id.trim().to_owned();
    let case_ref = req.case_ref.trim().to_owned();
    if target_id.is_empty() || case_ref.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_legal_hold_request");
    }
    let now = now_ms();
    let hold_days = req.hold_days.unwrap_or(90).clamp(1, 365);
    let hold_id = random_hex(16);
    let expires_at = now.saturating_add(hold_days.saturating_mul(24 * 60 * 60 * 1000));
    opts.compliance.put_legal_hold(LegalHoldRecord {
        hold_id: hold_id.clone(),
        target_kind: req.target_kind,
        target_id: target_id.clone(),
        case_ref: case_ref.clone(),
        created_at: now,
        expires_at,
    });
    let audit = opts.compliance.append_admin_audit(
        "legal_hold_create".into(),
        actor,
        Some(req.target_kind),
        Some(target_id),
        Some(case_ref),
        Some(serde_json::json!({ "hold_id": hold_id, "expires_at": expires_at })),
        now,
    );
    Json(serde_json::json!({
        "ok": true,
        "hold_id": hold_id,
        "expires_at": expires_at,
        "audit_seq": audit.seq,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AdminDisclosureReq {
    case_ref: String,
    #[serde(default)]
    target_id: Option<String>,
    #[serde(default)]
    actor_bucket: Option<String>,
    #[serde(default)]
    from_ms: Option<u64>,
    #[serde(default)]
    to_ms: Option<u64>,
    #[serde(default)]
    limit: Option<usize>,
}

async fn post_admin_disclosure_export(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminDisclosureReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let case_ref = req.case_ref.trim().to_owned();
    if case_ref.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "case_ref_required");
    }
    let access_records = opts.compliance.query_access_audit(
        req.target_id.as_deref(),
        req.actor_bucket.as_deref(),
        req.from_ms,
        req.to_ms,
        req.limit.unwrap_or(200),
    );
    let now = now_ms();
    let audit = opts.compliance.append_admin_audit(
        "disclosure_export".into(),
        actor,
        None,
        req.target_id.clone().or_else(|| req.actor_bucket.clone()),
        Some(case_ref.clone()),
        Some(serde_json::json!({ "access_record_count": access_records.len() })),
        now,
    );
    Json(serde_json::json!({
        "ok": true,
        "case_ref": case_ref,
        "exported_at_ms": now,
        "access_audit_records": access_records,
        "audit_seq": audit.seq,
    }))
    .into_response()
}

async fn get_admin_audit_log(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin_auth(&opts, &headers) {
        return resp;
    }
    let entries = opts.compliance.list_admin_audit(500);
    let chain_valid = verify_admin_audit_chain(&entries);
    Json(serde_json::json!({
        "ok": true,
        "chain_valid": chain_valid,
        "entries": entries,
    }))
    .into_response()
}

#[derive(Clone)]
pub struct RateLimiter {
    max_requests: u32,
    window_ms: u64,
    buckets: Arc<Mutex<HashMap<String, (u32, u64)>>>,
    next_cleanup_ms: Arc<AtomicU64>,
}

impl RateLimiter {
    pub fn new(max_requests: u32, window_ms: u64) -> Self {
        Self {
            max_requests,
            window_ms,
            buckets: Arc::new(Mutex::new(HashMap::new())),
            next_cleanup_ms: Arc::new(AtomicU64::new(0)),
        }
    }

    pub fn allow(&self, key: &str, now_ms: u64) -> bool {
        let mut guard = self.buckets.lock().unwrap();
        if guard.len() > 10_000 && now_ms >= self.next_cleanup_ms.load(Ordering::Relaxed) {
            guard.retain(|_, (_, reset_at)| *reset_at > now_ms);
            self.next_cleanup_ms
                .store(now_ms.saturating_add(self.window_ms), Ordering::Relaxed);
        }
        if guard.len() >= MAX_LOCAL_RATE_LIMIT_BUCKETS && !guard.contains_key(key) {
            let victim = guard.keys().next().cloned();
            if let Some(victim) = victim {
                guard.remove(&victim);
            }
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
    purpose: Option<String>,
}

async fn get_challenge(State(state): State<AppState>, Query(q): Query<ChallengeQuery>) -> Response {
    let ms = now_ms();
    let nonce = random_hex(16);
    let exp = ms + CHALLENGE_TTL_MS;
    let scope = match q.purpose.as_deref() {
        Some(purpose @ ("oidc" | "pow")) => intake_challenge_bucket(purpose, &q.recipient_bucket),
        Some(_) => return err_json(StatusCode::BAD_REQUEST, "invalid_challenge_purpose"),
        None => q.recipient_bucket,
    };
    if state
        .store
        .put_challenge(&nonce, &scope, exp)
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
        if manifest.expires_at <= now_sec {
            return err_json(StatusCode::UNAUTHORIZED, "delegation_revoked");
        }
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(key_hash): Path<KeyHash>,
    Json(manifest): Json<EndpointManifest>,
) -> Response {
    let key_hash_str = key_hash.to_string();
    if let Some(resp) =
        check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &key_hash_str)
    {
        return resp;
    }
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
    if let Err(resp) = store_manifest_checked(&state, &key_hash, &manifest).await {
        return resp;
    }
    record_access_audit_rust(
        &opts,
        &headers,
        peer.map(|Extension(ConnectInfo(a))| a),
        AccessAuditEventType::ManifestPut,
        key_hash_str.clone(),
        Some(key_hash_str),
    );
    Json(serde_json::json!({ "ok": true, "key_hash": key_hash, "seq": manifest.seq }))
        .into_response()
}

fn same_succession_cert(a: &KeySuccessionCert, b: &KeySuccessionCert) -> bool {
    a.old_did == b.old_did
        && a.new_did == b.new_did
        && a.issued_at == b.issued_at
        && a.old_sig == b.old_sig
        && a.new_sig == b.new_sig
}

async fn store_manifest_checked(
    state: &AppState,
    key_hash: &KeyHash,
    manifest: &EndpointManifest,
) -> Result<(), Response> {
    if let Ok(Some(existing)) = state.store.get_manifest(key_hash).await {
        if existing.subject_did != manifest.subject_did {
            return Err(err_json(
                StatusCode::FORBIDDEN,
                "existing_subject_did_mismatch",
            ));
        }
        if let Some(ref existing_succ) = existing.successor {
            let same_succ = manifest
                .successor
                .as_ref()
                .is_some_and(|s| same_succession_cert(s, existing_succ));
            if !same_succ {
                return Err(err_json(StatusCode::CONFLICT, "manifest_already_succeeded"));
            }
        }
    }
    match state.store.put_manifest(key_hash, manifest).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(err_json(StatusCode::CONFLICT, "stale_manifest_seq")),
        Err(_) => Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    }
}

async fn get_manifest(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Path(key_hash): Path<KeyHash>,
) -> Response {
    let key_hash_str = key_hash.to_string();
    if let Some(resp) =
        check_suspended_response(&opts, ComplianceTargetKind::KeyHash, &key_hash_str)
    {
        return resp;
    }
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
    if let Ok(Some(existing_old)) = state.store.get_manifest(&key_hash).await
        && let Some(ref existing_succ) = existing_old.successor
        && !same_succession_cert(existing_succ, &req.cert)
    {
        return err_json(StatusCode::CONFLICT, "manifest_already_succeeded");
    }
    if let Some(ref old_manifest) = req.old_manifest {
        if verify_signed_manifest(old_manifest, sec).is_err() {
            return err_json(StatusCode::BAD_REQUEST, "invalid_old_manifest_signature");
        }
        if old_manifest.subject_did != req.cert.old_did {
            return err_json(StatusCode::BAD_REQUEST, "old_manifest_did_mismatch");
        }
        if !old_manifest
            .successor
            .as_ref()
            .is_some_and(|succ| same_succession_cert(succ, &req.cert))
        {
            return err_json(StatusCode::BAD_REQUEST, "old_manifest_successor_mismatch");
        }
        if let Err(resp) = store_manifest_checked(&state, &key_hash, old_manifest).await {
            return resp;
        }
    }
    if let Err(resp) = store_manifest_checked(&state, &new_key_hash, &req.new_manifest).await {
        return resp;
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
        if let Ok(Some(existing)) = state.store.get_alias(&norm).await
            && existing.key_hash == key_hash
        {
            let next = AliasBindingRecord {
                did: req.cert.new_did.clone(),
                key_hash: new_key_hash,
                updated_at: ms,
                ..existing.clone()
            };
            if matches!(
                state.store.replace_alias_if_current(&existing, next).await,
                Ok(true)
            ) {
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

fn intake_challenge_bucket(purpose: &str, bucket: &KeyHash) -> KeyHash {
    KeyHash(Digest32::from_bytes(
        Sha256::digest(format!(
            "sorane.delivery.{purpose}.v1:{}",
            bucket.0.to_hex()
        ))
        .into(),
    ))
}

fn restricted_intake(manifest: &EndpointManifest) -> bool {
    manifest.submission_policy.as_ref().is_some_and(|policy| {
        policy.require_oid4vp
            || policy.min_trust_level.is_some()
            || policy.pow_difficulty.unwrap_or(0) != 0
            || policy.require_pqc_encryption == Some(true)
    })
}

async fn permit_unproved_intake(state: &AppState, bucket: &KeyHash) -> bool {
    state
        .store
        .get_manifest(bucket)
        .await
        .is_ok_and(|manifest| {
            manifest
                .as_ref()
                .is_none_or(|manifest| !restricted_intake(manifest))
        })
}

async fn intake_trust(
    state: &AppState,
    headers: &HeaderMap,
    sender: Option<&AuthContext>,
) -> Result<Option<TrustLevel>, Response> {
    let Some(sender) = sender else {
        return Ok(None);
    };
    let Some(alias) = headers
        .get("x-delivery-sender-alias")
        .and_then(|h| h.to_str().ok())
        .and_then(normalize_alias_key)
    else {
        return Ok(Some(TrustLevel::SelfAsserted));
    };
    let binding = state
        .store
        .get_alias(&alias)
        .await
        .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"))?;
    Ok(Some(
        binding
            .filter(|record| {
                record.did == sender.did && record.attestation.verification_version == Some(2)
            })
            .map_or(TrustLevel::SelfAsserted, |record| record.trust_level),
    ))
}

async fn enforce_intake_policy(
    state: &AppState,
    opts: &RouterOptions,
    recipient_bucket: &KeyHash,
    headers: &HeaderMap,
    sender_auth: Option<&AuthContext>,
    target: &str,
    envelopes: Option<&[(EnvelopeId, Vec<u8>)]>,
) -> Result<(), Response> {
    let manifest = match state.store.get_manifest(recipient_bucket).await {
        Ok(Some(m)) => m,
        Ok(None) => return Ok(()),
        Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
    };
    let Some(policy) = manifest.submission_policy.as_ref() else {
        return Ok(());
    };
    if policy.require_pqc_encryption == Some(true)
        && envelopes.is_some_and(|items| {
            items
                .iter()
                .any(|(_, bytes)| !send_crypto::cose::has_only_pqc_recipient_wraps(bytes))
        })
    {
        let mut response = err_json(StatusCode::FORBIDDEN, "pqc_encryption_required");
        let wants_problem = headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| {
                accept.split(',').any(|range| {
                    let mut fields = range.split(';');
                    fields.next().is_some_and(|mime| {
                        mime.trim().eq_ignore_ascii_case("application/problem+json")
                    }) && !fields.any(|parameter| {
                        matches!(
                            parameter
                                .trim()
                                .strip_prefix("q=")
                                .and_then(|q| q.parse::<f64>().ok()),
                            Some(0.0)
                        )
                    })
                })
            });
        if wants_problem {
            response = (
                StatusCode::FORBIDDEN,
                Json(serde_json::json!({
                    "type": "about:blank", "title": "Forbidden", "status": 403,
                    "error": "pqc_encryption_required",
                    "detail": "The signed recipient policy requires X-Wing for every key wrap.",
                })),
            )
                .into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/problem+json"),
            );
        }
        response
            .headers_mut()
            .insert(header::VARY, HeaderValue::from_static("Accept"));
        return Err(response);
    }
    if let Some(minimum) = policy.min_trust_level
        && intake_trust(state, headers, sender_auth).await? < Some(minimum)
    {
        return Err(err_json(StatusCode::FORBIDDEN, "insufficient_sender_trust"));
    }
    let difficulty = policy.pow_difficulty.unwrap_or(0);
    if difficulty != 0 {
        let proof = headers
            .get("x-delivery-pow")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(':'));
        let is_hex = |value: &str| {
            value
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        };
        let Some((nonce, solution)) = proof.filter(|(nonce, solution)| {
            nonce.len() == 32
                && (1..=64).contains(&solution.len())
                && is_hex(nonce)
                && is_hex(solution)
        }) else {
            return Err(err_json(StatusCode::FORBIDDEN, "proof_of_work_required"));
        };
        let digest = Sha256::digest(format!(
            "sorane.delivery.pow.v1:{}:{target}:{nonce}:{solution}",
            recipient_bucket.0.to_hex()
        ));
        let zeros: u32 = digest.iter().take_while(|byte| **byte == 0).count() as u32 * 8
            + digest
                .iter()
                .find(|byte| **byte != 0)
                .map_or(0, |byte| byte.leading_zeros());
        if zeros < difficulty
            || !state
                .store
                .consume_challenge(
                    nonce,
                    &intake_challenge_bucket("pow", recipient_bucket),
                    now_ms(),
                )
                .await
                .map_err(|_| err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"))?
        {
            return Err(err_json(StatusCode::FORBIDDEN, "invalid_proof_of_work"));
        }
    }
    if !policy.require_oid4vp {
        return Ok(());
    }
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

pub fn normalize_custom_storage_origin(raw: &str) -> Result<String, SsrfError> {
    let url = validate_notification_url(raw)?;
    if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
        return Err(SsrfError::InvalidUrl(
            "custom storage endpoint must be an origin without a path, query, or fragment".into(),
        ));
    }
    Ok(url.origin().ascii_serialization())
}

fn is_valid_custom_bucket_name(bucket: &str) -> bool {
    let bytes = bucket.as_bytes();
    (3..=63).contains(&bytes.len())
        && bytes
            .first()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .last()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn s3_config_from_bucket(
    rec: &StorageBucketRecord,
    cipher: Option<&StorageCredentialCipher>,
    allowed_origins: &HashSet<String>,
) -> Result<S3PresignConfig, Response> {
    let Some(cipher) = cipher else {
        return Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "custom_storage_not_configured",
        ));
    };
    let Some(encrypted) = rec.credentials.as_deref() else {
        return Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_credentials_migration_required",
        ));
    };
    let credentials = cipher
        .decrypt(&rec.owner.to_string(), &rec.storage_id, encrypted)
        .map_err(|_| {
            err_json(
                StatusCode::SERVICE_UNAVAILABLE,
                "storage_credentials_unavailable",
            )
        })?;
    let origin = normalize_custom_storage_origin(&rec.endpoint).map_err(|_| {
        err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_endpoint_not_allowed",
        )
    })?;
    if !allowed_origins.contains(&origin) {
        return Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_endpoint_not_allowed",
        ));
    }
    if !is_valid_custom_bucket_name(&rec.bucket)
        || rec
            .prefix
            .as_deref()
            .is_some_and(|p| !is_valid_storage_prefix(p))
    {
        return Err(err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "storage_profile_invalid",
        ));
    }
    Ok(S3PresignConfig {
        endpoint: origin,
        region: rec.region.clone(),
        bucket: rec.bucket.clone(),
        access_key_id: credentials.access_key_id,
        secret_access_key: credentials.secret_access_key,
        force_path_style: rec.path_style,
    })
}

fn is_valid_storage_prefix(prefix: &str) -> bool {
    let trimmed = prefix.trim_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    if trimmed.len() > 256 {
        return false;
    }
    trimmed.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    })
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
    opts: &RouterOptions,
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
            Ok(Some(rec)) => {
                let config = s3_config_from_bucket(
                    &rec,
                    opts.custom_storage_cipher.as_deref(),
                    &opts.custom_storage_origins,
                )?;
                return Ok((config, rec.prefix));
            }
            Ok(None) => return Err(err_json(StatusCode::NOT_FOUND, "storage_not_found")),
            Err(_) => return Err(err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error")),
        }
    }
    if let Ok(buckets) = state.store.list_storage_buckets(owner).await
        && let Some(def) = buckets.into_iter().find(|b| b.is_default)
    {
        let config = s3_config_from_bucket(
            &def,
            opts.custom_storage_cipher.as_deref(),
            &opts.custom_storage_origins,
        )?;
        return Ok((config, def.prefix));
    }
    match &state.s3_presign {
        Some(cfg) => Ok((cfg.clone(), None)),
        None => Err(err_json(
            StatusCode::NOT_IMPLEMENTED,
            "s3_presign_not_configured",
        )),
    }
}

fn is_custom_storage_endpoint(opts: &RouterOptions, s3: &S3PresignConfig) -> bool {
    normalize_custom_storage_origin(&s3.endpoint)
        .is_ok_and(|origin| opts.custom_storage_origins.contains(&origin))
}

async fn pinned_https_client(request_url: &str) -> Result<reqwest::Client, ()> {
    let (url, addrs) = resolve_and_validate_https_url(request_url)
        .await
        .map_err(|_| ())?;
    let host = url.host_str().ok_or(())?;
    reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(|_| ())
}

async fn s3_request_client(
    opts: &RouterOptions,
    s3: &S3PresignConfig,
    request_url: &str,
) -> Result<reqwest::Client, ()> {
    if !is_custom_storage_endpoint(opts, s3) {
        return Ok(opts.http_client.clone());
    }
    pinned_https_client(request_url).await
}

async fn s3_delete_blob_best_effort(
    opts: &RouterOptions,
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
    let Ok(client) = s3_request_client(opts, s3, &signed.url).await else {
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

const MAX_BLOB_RECIPIENTS: usize = 16;

fn is_valid_sha256_base64(value: &str) -> bool {
    value.len() == 44
        && value.ends_with('=')
        && value[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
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
    if req.recipients.len() > MAX_BLOB_RECIPIENTS {
        return err_json(StatusCode::BAD_REQUEST, "too_many_recipients");
    }
    if let Some(ref csum) = req.sha256_base64
        && !is_valid_sha256_base64(csum)
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_sha256_base64");
    }
    let caller = auth.bucket;
    for rec in &req.recipients {
        if let Err(resp) = enforce_intake_policy(
            &state,
            &opts,
            rec,
            &headers,
            Some(&auth),
            "POST:/api/delivery/v1/blobs/presign-upload",
            None,
        )
        .await
        {
            return resp;
        }
    }
    let (s3, prefix) =
        match resolve_s3_config(&state, &opts, &caller, req.storage_id.as_deref()).await {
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
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    let (s3, prefix) = match resolve_s3_config(&state, &opts, &meta.owner, None).await {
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
    if req.recipients.len() > MAX_BLOB_RECIPIENTS {
        return err_json(StatusCode::BAD_REQUEST, "too_many_recipients");
    }
    let caller = auth.bucket;
    for rec in &req.recipients {
        if let Err(resp) = enforce_intake_policy(
            &state,
            &opts,
            rec,
            &headers,
            Some(&auth),
            "POST:/api/delivery/v1/blobs/multipart/initiate",
            None,
        )
        .await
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
    let (s3, prefix) =
        match resolve_s3_config(&state, &opts, &caller, req.storage_id.as_deref()).await {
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

    let Ok(s3_client) = s3_request_client(&opts, &s3, &signed.url).await else {
        let _ = state.store.delete_blob(&req.blob_id).await;
        return err_json(StatusCode::BAD_GATEWAY, "s3_endpoint_rejected");
    };
    let mut s3_req = s3_client.post(&signed.url);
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
    Extension(opts): Extension<Arc<RouterOptions>>,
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
    let (s3, prefix) =
        match resolve_s3_config(&state, &opts, &caller, req.storage_id.as_deref()).await {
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
            if !is_valid_sha256_base64(&csum) {
                return err_json(StatusCode::BAD_REQUEST, "invalid_sha256_base64");
            }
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
    let (s3, prefix) =
        match resolve_s3_config(&state, &opts, &caller, req.storage_id.as_deref()).await {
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

    let Ok(s3_client) = s3_request_client(&opts, &s3, &signed.url).await else {
        return err_json(StatusCode::BAD_GATEWAY, "s3_endpoint_rejected");
    };
    let mut s3_req = s3_client.post(&signed.url).body(xml);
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
    let (s3, prefix) =
        match resolve_s3_config(&state, &opts, &caller, req.storage_id.as_deref()).await {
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
    let Ok(s3_client) = s3_request_client(&opts, &s3, &signed.url).await else {
        return err_json(StatusCode::BAD_GATEWAY, "s3_endpoint_rejected");
    };
    let mut s3_req = s3_client.delete(&signed.url);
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

impl Drop for StorageBucketCreateReq {
    fn drop(&mut self) {
        self.access_key_id.zeroize();
        self.secret_access_key.zeroize();
    }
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(mut req): Json<StorageBucketCreateReq>,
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
        .as_deref()
        .map(str::trim)
        .map(str::to_owned)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("bkt_{}", random_hex(8)));
    if !is_valid_storage_id(&storage_id)
        || !is_valid_custom_bucket_name(req.bucket.trim())
        || req.region.is_empty()
        || req.region.len() > 64
        || !req
            .region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || req.access_key_id.trim().is_empty()
        || req.access_key_id.len() > 256
        || !req
            .access_key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'=' | b'-'))
        || req.secret_access_key.trim().is_empty()
        || req.secret_access_key.len() > 512
        || req
            .label
            .as_ref()
            .is_some_and(|label| label.is_empty() || label.len() > 120)
        || req
            .prefix
            .as_deref()
            .is_some_and(|prefix| !is_valid_storage_prefix(prefix))
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_profile");
    }
    let Ok(endpoint) = normalize_custom_storage_origin(&req.endpoint) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_storage_profile");
    };
    if !opts.custom_storage_origins.contains(&endpoint) {
        return err_json(StatusCode::BAD_REQUEST, "storage_endpoint_not_allowed");
    }
    let Some(cipher) = opts.custom_storage_cipher.as_deref() else {
        return err_json(
            StatusCode::SERVICE_UNAVAILABLE,
            "custom_storage_not_configured",
        );
    };
    let credentials_result = cipher.encrypt(
        &auth.bucket.to_string(),
        &storage_id,
        req.access_key_id.trim(),
        &req.secret_access_key,
    );
    req.access_key_id.zeroize();
    req.secret_access_key.zeroize();
    let credentials = match credentials_result {
        Ok(value) => value,
        Err(_) => {
            return err_json(
                StatusCode::INTERNAL_SERVER_ERROR,
                "storage_credentials_encrypt_failed",
            );
        }
    };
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
        endpoint,
        region: req.region.trim().to_owned(),
        bucket: req.bucket.trim().to_owned(),
        prefix: req.prefix.take().map(|p| p.trim_matches('/').to_owned()),
        path_style: req.path_style,
        access_key_id: String::new(),
        secret_access_key: String::new(),
        credentials: Some(credentials),
        is_default: req.is_default,
        label: req.label.take(),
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
            if recipients.len() >= MAX_BLOB_RECIPIENTS {
                return err_json(StatusCode::BAD_REQUEST, "too_many_recipients");
            }
            let Ok(kh) = part.parse::<KeyHash>() else {
                return err_json(StatusCode::BAD_REQUEST, "invalid_recipient_bucket");
            };
            recipients.push(kh);
        }
    }
    for rec in &recipients {
        if let Err(resp) = enforce_intake_policy(
            &state,
            &opts,
            rec,
            &headers,
            Some(&auth),
            &format!("PUT:/api/delivery/v1/blobs/{}", blob_id.0.to_hex()),
            None,
        )
        .await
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
                && let Ok((s3, prefix)) = resolve_s3_config(&state, &opts, &owner, None).await
            {
                let key = s3_key_for_blob(&blob_id, prefix.as_deref());
                s3_delete_blob_best_effort(&opts, &s3, &key, now_ms()).await;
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
        .or(Some(recipient_bucket_str));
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
            &state.relay_key,
            &now_iso(ms),
            None,
        ) else {
            return err_json(StatusCode::INTERNAL_SERVER_ERROR, "receipt_signing_failed");
        };
        let rec_vc = req.recipient_receipts.get(eid).cloned();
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
struct StreamQuery {
    #[serde(default)]
    access_token: Option<String>,
    #[serde(default)]
    token: Option<String>,
}

#[derive(Clone)]
struct StreamAuthorization {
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

async fn handle_ws(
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

async fn post_ephemeral(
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

#[derive(Deserialize)]
struct ReceiptQuery {
    recipient_bucket: Option<KeyHash>,
}

async fn get_receipt(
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

struct GitProfile {
    provider: String,
    host: String,
    username: String,
    display_name: String,
    subject: String,
}

async fn fetch_git_profile(
    _client: &reqwest::Client,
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
    let Ok(pinned_client) = pinned_https_client(&api_url).await else {
        return Err("disallowed_git_host");
    };
    let mut req = pinned_client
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
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<BindAccountReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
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
    if auth.did != req.manifest.subject_did {
        return err_json(StatusCode::FORBIDDEN, "manifest_owner_mismatch");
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
    if let Err(resp) = store_manifest_checked(&state, &key_hash, &req.manifest).await {
        return resp;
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
    if let Some(alias_key) = normalize_alias_key(&profile.subject) {
        match state
            .store
            .bind_alias(AliasBindingRecord {
                alias_key,
                did: req.manifest.subject_did,
                key_hash,
                trust_level: TrustLevel::IdpVerified,
                display_name: profile.display_name,
                org_domain: None,
                tenant_id: None,
                attestation: AliasAttestation {
                    kind: "git_oauth".into(),
                    verification_version: Some(2),
                    provider: Some(profile.provider),
                    issuer: None,
                    subject: Some(profile.subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                updated_at: ms,
            })
            .await
        {
            Ok(AliasBindOutcome::Bound(_)) => {}
            Ok(AliasBindOutcome::Conflict { .. }) => {
                return err_json(StatusCode::CONFLICT, "alias_already_bound");
            }
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }
    if state.store.bind_account(record.clone()).await.is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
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
    Extension(delegated_sessions): Extension<Arc<DelegatedSessionStore>>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<BindOidcAccountReq>,
) -> Response {
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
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
        _ => return err_json(StatusCode::BAD_REQUEST, "oidc_provider_not_configured"),
    };
    let ms = now_ms();
    let sec = ms / 1000;
    if verify_signed_manifest(&req.manifest, sec).is_err() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    }
    if auth.did != req.manifest.subject_did {
        return err_json(StatusCode::FORBIDDEN, "manifest_owner_mismatch");
    }
    let Ok(key_hash) = key_hash_from_did(&req.manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    };
    let Ok((issuer, claims)) =
        verify_es256_jwt_with_jwks(&req.id_token, &opts.trusted_issuer_jwks, sec)
    else {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    };
    let issuer_allowed = if req.provider == "google" {
        matches!(
            issuer.as_str(),
            "https://accounts.google.com" | "accounts.google.com"
        )
    } else {
        opts.oidc_issuers
            .get(&req.provider)
            .is_some_and(|issuers| issuers.contains(&issuer))
    };
    let aud_ok = match claims.get("aud") {
        Some(serde_json::Value::String(s)) => s == &expected_aud,
        Some(serde_json::Value::Array(arr)) => {
            arr.len() == 1 && arr[0].as_str() == Some(expected_aud.as_str())
        }
        _ => false,
    };
    if !issuer_allowed
        || !aud_ok
        || claims.get("exp").and_then(|v| v.as_u64()).is_none()
        || claims
            .get("azp")
            .is_some_and(|azp| azp.as_str() != Some(expected_aud.as_str()))
        || (req.provider == "google"
            && claims.get("email_verified").and_then(|v| v.as_bool()) != Some(true))
    {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    }
    let Some(nonce) = req.expected_nonce.as_deref().filter(|nonce| {
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    }) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_oidc_bind_request");
    };
    if claims.get("nonce").and_then(|v| v.as_str()) != Some(nonce) {
        return err_json(StatusCode::UNAUTHORIZED, "oidc_auth_failed");
    }
    match state
        .store
        .consume_challenge(nonce, &intake_challenge_bucket("oidc", &key_hash), ms)
        .await
    {
        Ok(true) => {}
        Ok(false) => return err_json(StatusCode::UNAUTHORIZED, "invalid_or_expired_oidc_nonce"),
        Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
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
        format!(
            "{}:sub:{}:{}",
            req.provider,
            Base64UrlUnpadded::encode_string(issuer.as_bytes()),
            Base64UrlUnpadded::encode_string(sub.as_bytes())
        )
    };
    if let Err(resp) = store_manifest_checked(&state, &key_hash, &req.manifest).await {
        return resp;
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
    if let Some(alias_key) = normalize_alias_key(&subject) {
        match state
            .store
            .bind_alias(AliasBindingRecord {
                alias_key,
                did: req.manifest.subject_did,
                key_hash,
                trust_level: TrustLevel::IdpVerified,
                display_name,
                org_domain,
                tenant_id: None,
                attestation: AliasAttestation {
                    kind: "oidc".into(),
                    verification_version: Some(2),
                    provider: Some(req.provider),
                    issuer: Some(issuer),
                    subject: Some(subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
                updated_at: ms,
            })
            .await
        {
            Ok(AliasBindOutcome::Bound(_)) => {}
            Ok(AliasBindOutcome::Conflict { .. }) => {
                return err_json(StatusCode::CONFLICT, "alias_already_bound");
            }
            Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
        }
    }
    if state.store.bind_account(record.clone()).await.is_err() {
        return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error");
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
        Ok(Some(mut binding)) => {
            let Some(alias_key) = normalize_alias_key(subject) else {
                return err_json(StatusCode::FORBIDDEN, "account_reverification_required");
            };
            let alias = match state.store.get_alias(&alias_key).await {
                Ok(Some(alias))
                    if alias.attestation.verification_version == Some(2)
                        && alias.attestation.subject.as_deref() == Some(subject) =>
                {
                    alias
                }
                Ok(_) => return err_json(StatusCode::FORBIDDEN, "account_reverification_required"),
                Err(_) => return err_json(StatusCode::INTERNAL_SERVER_ERROR, "store_error"),
            };
            binding.did = alias.did;
            binding.key_hash = alias.key_hash;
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
    let auth = match authenticate_headers(&state, &delegated_sessions, &headers, None).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if let Err(r) = auth.require_root() {
        return r;
    }
    if let Some(ref manifest) = req.manifest {
        if verify_signed_manifest(manifest, sec).is_err() {
            return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
        }
        if auth.did != manifest.subject_did {
            return err_json(StatusCode::FORBIDDEN, "manifest_owner_mismatch");
        }
    }
    let (auth_did, auth_bucket) = (auth.did, auth.bucket);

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

    let (alias_key, trust_level, attestation) =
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
            display_name = Some(profile.display_name);
            org_domain = None;
            (
                derived,
                TrustLevel::IdpVerified,
                AliasAttestation {
                    kind: "git_oauth".into(),
                    verification_version: Some(2),
                    provider: Some(profile.provider),
                    issuer: None,
                    subject: Some(profile.subject),
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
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
            if !alias_key.starts_with("corp:jp:")
                && !alias_key.starts_with("web:")
                && verified.claims.get("alias_key").and_then(|v| v.as_str())
                    != Some(alias_key.as_str())
            {
                return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
            }
            display_name = None;
            org_domain = None;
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
                    verification_version: Some(2),
                    provider: None,
                    issuer: Some(verified.issuer),
                    subject: Some(verified.credential_digest.clone()),
                    format: Some("sd-jwt".into()),
                    verified_at: ms,
                    credential_digest: Some(verified.credential_digest),
                },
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
                || alias_key.starts_with("web:")
                || alias_key.starts_with("matrix:")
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
                    verification_version: None,
                    provider: None,
                    issuer: None,
                    subject: None,
                    format: None,
                    verified_at: ms,
                    credential_digest: None,
                },
            )
        };

    if is_blind_alias(&alias_key) && tenant_id.is_none() {
        return err_json(StatusCode::BAD_REQUEST, "blind_alias_requires_tenant_id");
    }

    if let Some(ref manifest) = req.manifest
        && let Err(resp) = store_manifest_checked(&state, &auth_bucket, manifest).await
    {
        return resp;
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

    if let Some(resp) = check_suspended_response(&opts, ComplianceTargetKind::AliasKey, &alias_key)
    {
        return resp;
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
    let verified = rec.attestation.verification_version == Some(2)
        && rec.trust_level != TrustLevel::SelfAsserted;
    Json(serde_json::json!({
        "alias_key": rec.alias_key,
        "did": rec.did,
        "key_hash": rec.key_hash,
        "trust_level": if verified { rec.trust_level } else { TrustLevel::SelfAsserted },
        "display_name": rec.display_name,
        "verified_name": verified.then_some(&rec.display_name),
        "org_domain": rec.org_domain.as_ref().filter(|_| verified),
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

async fn get_self_export(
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

async fn delete_self(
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

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, RouterOptions::default())
}

pub fn build_router_with_options(state: AppState, options: RouterOptions) -> Router {
    let rate_limit_state = state.clone();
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
        .route("/internal/admin/takedown", post(post_admin_takedown))
        .route(
            "/internal/admin/suspend",
            post(post_admin_suspend).delete(delete_admin_suspend),
        )
        .route("/internal/admin/legal-hold", post(post_admin_legal_hold))
        .route(
            "/internal/admin/disclosure-export",
            post(post_admin_disclosure_export),
        )
        .route("/internal/admin/audit-log", get(get_admin_audit_log))
        .route("/api/delivery/v1/self/export", get(get_self_export))
        .route("/api/delivery/v1/self", axum::routing::delete(delete_self))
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
        .layer(middleware::from_fn_with_state(
            rate_limit_state,
            api_rate_limit,
        ))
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

    fn storage_router_options() -> RouterOptions {
        RouterOptions {
            custom_storage_cipher: Some(Arc::new(StorageCredentialCipher::for_tests())),
            custom_storage_origins: ["https://s3.example.jp".into()].into_iter().collect(),
            ..RouterOptions::default()
        }
    }

    #[test]
    fn custom_storage_credentials_fail_closed_without_key_or_migration() {
        let record = StorageBucketRecord {
            storage_id: "legacy-bucket".into(),
            owner: KeyHash(Digest32::from_bytes([0x11; 32])),
            endpoint: "https://s3.example.jp".into(),
            region: "auto".into(),
            bucket: "documents".into(),
            prefix: None,
            path_style: true,
            access_key_id: "LEGACY_ACCESS".into(),
            secret_access_key: "LEGACY_SECRET".into(),
            credentials: None,
            is_default: true,
            label: None,
            created_at: 1,
            updated_at: 1,
        };
        let allowed_origins = ["https://s3.example.jp".into()].into_iter().collect();
        assert_eq!(
            s3_config_from_bucket(&record, None, &allowed_origins)
                .err()
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let cipher = StorageCredentialCipher::for_tests();
        assert_eq!(
            s3_config_from_bucket(&record, Some(&cipher), &allowed_origins)
                .err()
                .unwrap()
                .status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
    }

    #[test]
    fn custom_storage_origins_are_exact_https_origins() {
        assert_eq!(
            normalize_custom_storage_origin("https://S3.Example.JP/").unwrap(),
            "https://s3.example.jp"
        );
        for rejected in [
            "http://s3.example.jp",
            "https://s3.example.jp/path",
            "https://s3.example.jp/?query=1",
            "https://user@s3.example.jp/",
            "https://127.0.0.1/",
        ] {
            assert!(normalize_custom_storage_origin(rejected).is_err());
        }
        assert!(is_valid_custom_bucket_name("documents-2026"));
        for rejected in ["b", "evil.example#", "../private", "Uppercase"] {
            assert!(!is_valid_custom_bucket_name(rejected));
        }
    }

    #[tokio::test]
    async fn custom_storage_server_requests_reject_private_destinations() {
        let opts = storage_router_options();
        let s3 = S3PresignConfig {
            endpoint: "https://s3.example.jp".into(),
            region: "auto".into(),
            bucket: "documents".into(),
            access_key_id: "AK".into(),
            secret_access_key: "SK".into(),
            force_path_style: true,
        };
        assert!(
            s3_request_client(&opts, &s3, "https://127.0.0.1/private")
                .await
                .is_err()
        );
        assert!(
            s3_request_client(&opts, &s3, "https://93.184.216.34/object")
                .await
                .is_ok()
        );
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
                    min_trust_level: None,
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
        let app = build_router_with_options(state, storage_router_options());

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
        trusted.insert(
            "https://accounts.google.com".into(),
            vec![issuer.public_jwk.clone()],
        );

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
        trusted.insert(
            "https://accounts.google.com".into(),
            vec![issuer.public_jwk.clone()],
        );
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
        let (_, challenge) = call_json(
            &app,
            Request::builder()
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={old_bucket}&purpose=oidc"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let oidc_nonce = challenge["nonce"].as_str().unwrap();
        let id_token = make_test_es256_jwt(
            &issuer,
            serde_json::json!({ "alg": "ES256" }),
            serde_json::json!({
                "iss": "https://accounts.google.com",
                "email_verified": true,
                "sub": "user-100",
                "aud": "send-client-aud",
                "nonce": oidc_nonce,
                "email": "alice@example.jp",
                "hd": "example.jp",
                "name": "Alice OIDC",
                "exp": now_sec + 600,
            }),
        );
        let mut req_bad_aud = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/accounts/bind-oidc")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &old_kp).await {
            req_bad_aud = req_bad_aud.header(k, v);
        }
        let (st_bad_aud, _) = call_json(
            &app,
            req_bad_aud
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

        let mut req_oidc_ok = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/accounts/bind-oidc")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &old_kp).await {
            req_oidc_ok = req_oidc_ok.header(k, v);
        }
        let (st_oidc_ok, _) = call_json(
            &app,
            req_oidc_ok
                .body(Body::from(
                    serde_json::json!({
                        "provider": "google",
                        "id_token": id_token,
                        "expected_audience": "send-client-aud",
                        "expected_nonce": oidc_nonce,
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
        let peer: IpAddr = "192.0.2.9".parse().unwrap();
        assert_eq!(extract_client_ip(&hdrs, true, Some(peer)), "10.0.0.1");
        assert_eq!(extract_client_ip(&hdrs, false, Some(peer)), "192.0.2.9");
        hdrs.insert("cf-connecting-ip", "198.51.100.7".parse().unwrap());
        assert_eq!(extract_client_ip(&hdrs, true, Some(peer)), "10.0.0.1");
        let mut real_ip_hdrs = HeaderMap::new();
        real_ip_hdrs.insert("x-real-ip", "198.51.100.8".parse().unwrap());
        assert_eq!(
            extract_client_ip(&real_ip_hdrs, true, Some(peer)),
            "192.0.2.9"
        );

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
        let app = build_router_with_options(state, storage_router_options());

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

    fn make_signed_manifest(
        kp: &Es256SigningKeyPair,
        seq: u64,
        signing_keys: Vec<send_types::ManifestSigningKey>,
        successor: Option<KeySuccessionCert>,
        submission_policy: Option<send_types::SubmissionPolicy>,
    ) -> EndpointManifest {
        let now_sec = now_ms() / 1000;
        let enc = EncryptionPrivateKey::generate_xwing("#enc-1");
        sign_manifest(
            EndpointManifest {
                schema: "sorane.delivery.manifest.v2".into(),
                subject_did: kp.did.clone(),
                seq,
                updated_at: now_sec,
                expires_at: now_sec + 3600,
                encryption_keys: vec![ManifestEncryptionKey {
                    id: enc.id().into(),
                    alg: enc.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: None,
                    role: None,
                    public_key_jwk: enc.public_jwk().clone(),
                }],
                signing_keys,
                successor,
                submission_policy,
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://relay.example.jp/api/delivery/v1".into(),
                    provider: "custom".into(),
                }],
                proof: None,
            },
            kp,
        )
        .unwrap()
    }

    fn sign_es256_jwt(
        kp: &Es256SigningKeyPair,
        header: &serde_json::Value,
        payload: &serde_json::Value,
    ) -> String {
        let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(header).unwrap());
        let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(payload).unwrap());
        let sig = kp.sign(format!("{h}.{p}").as_bytes()).unwrap();
        format!("{h}.{p}.{}", Base64UrlUnpadded::encode_string(&sig))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_sd_jwt(
        issuer_kp: &Es256SigningKeyPair,
        issuer_id: &str,
        holder_kp: &Es256SigningKeyPair,
        aud: &str,
        nonce: &str,
        vct: &str,
        disclosed_claims: &[(&str, serde_json::Value)],
        extra_claims: serde_json::Map<String, serde_json::Value>,
    ) -> String {
        let now_sec = now_ms() / 1000;
        let mut disclosures = Vec::new();
        let mut sd_digests = Vec::new();
        for (i, (k, v)) in disclosed_claims.iter().enumerate() {
            let arr = serde_json::json!([format!("salt_{i}"), k, v]);
            let disc = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&arr).unwrap());
            let dig = Base64UrlUnpadded::encode_string(&Sha256::digest(disc.as_bytes()));
            disclosures.push(disc);
            sd_digests.push(serde_json::Value::String(dig));
        }
        let mut payload = extra_claims;
        payload.insert("iss".into(), serde_json::json!(issuer_id));
        payload.insert("vct".into(), serde_json::json!(vct));
        payload.insert("iat".into(), serde_json::json!(now_sec));
        payload.insert("exp".into(), serde_json::json!(now_sec + 600));
        payload.insert(
            "cnf".into(),
            serde_json::json!({ "jwk": holder_kp.public_jwk }),
        );
        if !sd_digests.is_empty() {
            payload.insert("_sd_alg".into(), serde_json::json!("sha-256"));
            payload.insert("_sd".into(), serde_json::Value::Array(sd_digests));
        }
        let issuer_jwt = sign_es256_jwt(
            issuer_kp,
            &serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
            &serde_json::Value::Object(payload),
        );
        let mut prefix = format!("{issuer_jwt}~");
        for d in &disclosures {
            prefix.push_str(d);
            prefix.push('~');
        }
        let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
        let kb_jwt = sign_es256_jwt(
            holder_kp,
            &serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
            &serde_json::json!({
                "aud": aud,
                "nonce": nonce,
                "iat": now_sec,
                "sd_hash": sd_hash,
            }),
        );
        format!("{prefix}{kb_jwt}")
    }

    #[tokio::test]
    async fn cors_preflight_client_ip_rate_limit_attestation_and_maintenance() {
        use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore};
        use send_relay_core::tee::MockTeeAttestationProvider;

        // 1. extract_client_ip & constant_time_eq unit checks
        assert!(constant_time_eq("abc", "abc"));
        assert!(!constant_time_eq("abc", "abd"));
        assert!(!constant_time_eq("abc", "ab"));

        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", "203.0.113.10".parse().unwrap());
        h.insert(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.20".parse().unwrap(),
        );
        h.insert("x-real-ip", "203.0.113.30".parse().unwrap());
        let peer: IpAddr = "192.0.2.40".parse().unwrap();
        assert_eq!(extract_client_ip(&h, false, Some(peer)), "192.0.2.40");
        assert_eq!(extract_client_ip(&h, true, Some(peer)), "203.0.113.20");
        h.remove("cf-connecting-ip");
        assert_eq!(extract_client_ip(&h, true, Some(peer)), "203.0.113.20");
        h.insert(
            "x-forwarded-for",
            "198.51.100.1, attacker-controlled".parse().unwrap(),
        );
        assert_eq!(extract_client_ip(&h, true, Some(peer)), "192.0.2.40");
        h.remove("x-forwarded-for");
        assert_eq!(extract_client_ip(&h, true, Some(peer)), "192.0.2.40");
        h.remove("x-real-ip");
        assert_eq!(extract_client_ip(&h, true, None), "direct");

        let bounded_limiter = RateLimiter::new(1, 60_000);
        for i in 0..(MAX_LOCAL_RATE_LIMIT_BUCKETS + 100) {
            assert!(bounded_limiter.allow(&format!("client-{i}"), 1_000));
        }
        assert!(
            bounded_limiter.buckets.lock().unwrap().len() <= MAX_LOCAL_RATE_LIMIT_BUCKETS,
            "local rate-limit buckets must remain bounded within a live window"
        );

        // 2. Maintenance not configured (503) & attestation disabled (404) & receipt-issuer (200)
        let store_plain = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let app_plain = build_router(AppState {
            store: store_plain,
            stream_hub: StreamHub::new(),
            relay_key: relay_key.clone(),
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        });

        // OPTIONS CORS preflight + Cache-Control: no-store
        let opt_res = app_plain
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/delivery/v1/inbox")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(opt_res.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            opt_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_ORIGIN)
                .unwrap(),
            "*"
        );
        assert!(
            opt_res
                .headers()
                .get(header::ACCESS_CONTROL_ALLOW_METHODS)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("PATCH")
        );
        assert_eq!(
            opt_res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let ri_res = app_plain
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri("/api/delivery/v1/receipt-issuer")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ri_res.status(), StatusCode::OK);
        assert_eq!(
            ri_res.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let (st_m503, m503) = call_json(
            &app_plain,
            Request::builder()
                .method("POST")
                .uri("/internal/maintenance/storage")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_m503, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(m503["error"], "maintenance_not_configured");

        let (st_a404, a404) = call_json(
            &app_plain,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/attestation?nonce=valid_nonce_123")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_a404, StatusCode::NOT_FOUND);
        assert_eq!(a404["error"], "tee_attestation_not_enabled");

        // 3. Distributed rate limiting (429) on /challenge, /submit, /attestation across two replicas
        let kv = Arc::new(MemoryKvBackend::new());
        let obj = Arc::new(MemoryObjectStore::new());
        let kv_store: Arc<dyn RelayStore> = Arc::new(KvRelayStore::new(kv, Some(obj)));
        let mk_rl_app = || {
            build_router_with_options(
                AppState {
                    store: kv_store.clone(),
                    stream_hub: StreamHub::new(),
                    relay_key: relay_key.clone(),
                    s3_presign: None,
                    max_blob_bytes_per_key: 1024 * 1024,
                    relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
                    blind_read_token: None,
                    notification_hosts: HashSet::new(),
                },
                RouterOptions {
                    rate_limit_per_min: 1,
                    trust_proxy: true,
                    tee_provider: Some(Arc::new(MockTeeAttestationProvider::new(None))),
                    ..RouterOptions::default()
                },
            )
        };
        let rep1 = mk_rl_app();
        let rep2 = mk_rl_app();

        // Bad attestation nonce -> 400
        let (st_bad_n, bad_n) = call_json(
            &rep1,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/attestation?nonce=short")
                .header("x-forwarded-for", "198.51.100.9")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_n, StatusCode::BAD_REQUEST);
        assert_eq!(bad_n["error"], "invalid_attestation_nonce");

        // /attestation distributed limit = 1 -> rep1 succeeds, rep2 (same IP, fresh in-memory limiter) gets 429 from store
        let (st_att1, _) = call_json(
            &rep1,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/attestation?nonce=valid_nonce_abc1")
                .header("x-forwarded-for", "203.0.113.50")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_att1, StatusCode::OK);
        let (st_att2, att2) = call_json(
            &rep2,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/attestation?nonce=valid_nonce_abc2")
                .header("x-forwarded-for", "203.0.113.50")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_att2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(att2["error"], "rate_limit_exceeded");

        // /challenge rate limit = 1 -> 1st OK, 2nd 429, different IP OK
        let rec = Es256SigningKeyPair::generate().unwrap();
        let rec_b = key_hash_from_did(&rec.did).unwrap();
        let (st_c1, _) = call_json(
            &rep1,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={rec_b}"
                ))
                .header("x-forwarded-for", "10.1.1.1, 203.0.113.60")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_c1, StatusCode::OK);
        let (st_c2, c2) = call_json(
            &rep1,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={rec_b}"
                ))
                .header("x-forwarded-for", "10.1.1.1, 203.0.113.60")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_c2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(c2["error"], "rate_limit_exceeded");
        let (st_c3, _) = call_json(
            &rep1,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={rec_b}"
                ))
                .header("x-forwarded-for", "203.0.113.61")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_c3, StatusCode::OK);

        // /submit rate limit = 1 -> 1st OK, 2nd 429
        let (st_s1, _) = call_json(
            &rep1,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", rec_b.to_string())
                .header("x-forwarded-for", "203.0.113.70")
                .body(Body::from(b"cose-bytes-1".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_s1, StatusCode::OK);
        let (st_s2, s2) = call_json(
            &rep2,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", rec_b.to_string())
                .header("x-forwarded-for", "203.0.113.70")
                .body(Body::from(b"cose-bytes-2".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_s2, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(s2["error"], "rate_limit_exceeded");

        // Rate limiting runs before JSON extraction and signature verification on other writes.
        let manifest_path = format!("/api/delivery/v1/manifests/{rec_b}");
        let malformed_manifest = || {
            Request::builder()
                .method("PUT")
                .uri(&manifest_path)
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.80")
                .body(Body::from("{"))
                .unwrap()
        };
        let first = rep1.clone().oneshot(malformed_manifest()).await.unwrap();
        assert_eq!(first.status(), StatusCode::BAD_REQUEST);
        let second = rep2.clone().oneshot(malformed_manifest()).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(second.headers().get(header::RETRY_AFTER).unwrap(), "60");
    }

    #[tokio::test]
    async fn manifest_succession_edge_cases_alias_migration_and_overwrite_blocking() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let app = build_router(AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        });

        let old_kp = Es256SigningKeyPair::generate().unwrap();
        let new_kp = Es256SigningKeyPair::generate().unwrap();
        let other_kp = Es256SigningKeyPair::generate().unwrap();
        let old_kh = key_hash_from_did(&old_kp.did).unwrap();
        let new_kh = key_hash_from_did(&new_kp.did).unwrap();
        let other_kh = key_hash_from_did(&other_kp.did).unwrap();
        let now_sec = now_ms() / 1000;

        // GET missing manifest -> 404
        let (st_404, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);

        // PUT unsigned manifest -> 400, wrong path key_hash -> 400
        let mut unsigned_m = make_signed_manifest(&old_kp, 1, vec![], None, None);
        unsigned_m.proof = None;
        let (st_unsig, unsig_j) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&unsigned_m).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_unsig, StatusCode::BAD_REQUEST);
        assert_eq!(unsig_j["error"], "invalid_manifest_signature");

        let m_old_1 = make_signed_manifest(&old_kp, 1, vec![], None, None);
        let (st_kh_mm, kh_mm_j) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{new_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&m_old_1).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_kh_mm, StatusCode::BAD_REQUEST);
        assert_eq!(kh_mm_j["error"], "key_hash_mismatch");

        let (st_ok1, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&m_old_1).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok1, StatusCode::OK);

        // Bind aliases: one owned by old_kp, one owned by other_kp
        for (kp, alias) in [(&old_kp, "local:migrate-me"), (&other_kp, "local:not-mine")] {
            let hdrs = auth_headers(&app, kp).await;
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
                    serde_json::json!({ "alias": alias }).to_string(),
                ))
                .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }

        let valid_cert = sign_key_succession(&old_kp, &new_kp, now_sec).unwrap();
        let m_new_1 = make_signed_manifest(&new_kp, 1, vec![], None, None);

        // Forged succession cert -> 400
        let mut forged_cert = valid_cert.clone();
        forged_cert.old_sig = "AAAA".into();
        let (st_f, fj) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "cert": forged_cert, "new_manifest": m_new_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_f, StatusCode::BAD_REQUEST);
        assert_eq!(fj["error"], "invalid_key_succession_cert");

        // Wrong path key_hash -> 403
        let (st_p403, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{other_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "cert": valid_cert, "new_manifest": m_new_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_p403, StatusCode::FORBIDDEN);

        // new_manifest subject_did mismatch -> 400
        let (st_nm, nm_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "cert": valid_cert, "new_manifest": m_old_1 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_nm, StatusCode::BAD_REQUEST);
        assert_eq!(nm_j["error"], "new_did_mismatch");

        // Too many alias_keys (> 64) -> 400
        let many_aliases: Vec<String> = (0..65).map(|i| format!("local:a{i}")).collect();
        let (st_many, many_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": valid_cert,
                        "new_manifest": m_new_1,
                        "alias_keys": many_aliases
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_many, StatusCode::BAD_REQUEST);
        assert_eq!(many_j["error"], "too_many_alias_keys");

        // old_manifest with wrong DID -> 400, mismatched successor -> 400, stale seq -> 409
        let other_m = make_signed_manifest(&other_kp, 2, vec![], None, None);
        let (st_od, od_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": valid_cert,
                        "old_manifest": other_m,
                        "new_manifest": m_new_1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_od, StatusCode::BAD_REQUEST);
        assert_eq!(od_j["error"], "old_manifest_did_mismatch");

        let alt_cert = sign_key_succession(&old_kp, &other_kp, now_sec).unwrap();
        let m_old_wrong_succ = make_signed_manifest(&old_kp, 2, vec![], Some(alt_cert), None);
        let (st_ws, ws_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": valid_cert,
                        "old_manifest": m_old_wrong_succ,
                        "new_manifest": m_new_1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ws, StatusCode::BAD_REQUEST);
        assert_eq!(ws_j["error"], "old_manifest_successor_mismatch");

        // Valid succession with old_manifest carrying successor + alias migration
        let m_old_2 = make_signed_manifest(&old_kp, 2, vec![], Some(valid_cert.clone()), None);
        let (st_ok, ok_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "cert": valid_cert,
                        "old_manifest": m_old_2,
                        "new_manifest": m_new_1,
                        "alias_keys": ["local:migrate-me", "local:migrate-me", "bad", "local:not-mine"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);
        assert_eq!(
            ok_j["migrated_aliases"],
            serde_json::json!(["local:migrate-me"])
        );

        // Resolved alias now points to new_kp with new_manifest
        let (st_res, res_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/aliases/resolve?alias=local:migrate-me")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_res, StatusCode::OK);
        assert_eq!(res_j["did"], new_kp.did.as_str());
        assert_eq!(res_j["manifest"]["subject_did"], new_kp.did.as_str());

        // Subsequent PUT /manifests/{old} without matching successor is blocked (409 manifest_already_succeeded)
        let m_old_3_no_succ = make_signed_manifest(&old_kp, 3, vec![], None, None);
        let (st_blk, blk_j) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&m_old_3_no_succ).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_blk, StatusCode::CONFLICT);
        assert_eq!(blk_j["error"], "manifest_already_succeeded");

        // POST /aliases/bind with a manifest clearing successor is also blocked (409 manifest_already_succeeded)
        let mut req_alias_blk = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &old_kp).await {
            req_alias_blk = req_alias_blk.header(k, v);
        }
        let (st_alias_blk, alias_blk_j) = call_json(
            &app,
            req_alias_blk
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "alias": "local:hijack-attempt",
                        "manifest": m_old_3_no_succ,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_alias_blk, StatusCode::CONFLICT);
        assert_eq!(alias_blk_j["error"], "manifest_already_succeeded");

        // POST /manifests/{old}/succeed with a different successor cert is blocked (409 manifest_already_succeeded)
        let hijack_cert = sign_key_succession(&old_kp, &other_kp, now_ms() / 1000).unwrap();
        let m_hijacker = make_signed_manifest(&other_kp, 1, vec![], None, None);
        let (st_succ_blk, succ_blk_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}/succeed"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::to_vec(&serde_json::json!({
                        "cert": hijack_cert,
                        "new_manifest": m_hijacker,
                        "alias_keys": ["local:migrate-me"],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_succ_blk, StatusCode::CONFLICT);
        assert_eq!(succ_blk_j["error"], "manifest_already_succeeded");

        // PUT /manifests/{old} with identical successor cert IS allowed
        let m_old_3_same = make_signed_manifest(&old_kp, 3, vec![], Some(valid_cert), None);
        let (st_same, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{old_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&m_old_3_same).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_same, StatusCode::OK);
    }

    #[tokio::test]
    async fn sd_jwt_oid4vp_push_policy_vc_alias_and_oidc_accounts() {
        let issuer = Es256SigningKeyPair::generate().unwrap();
        let holder = Es256SigningKeyPair::generate().unwrap();
        let recipient = Es256SigningKeyPair::generate().unwrap();
        let stranger = Es256SigningKeyPair::generate().unwrap();
        let issuer_url = "https://idp.example.jp";
        let now_sec = now_ms() / 1000;

        let mut jwks = HashMap::new();
        jwks.insert(issuer_url.to_owned(), vec![issuer.public_jwk.clone()]);

        // 1. Direct unit tests for verify_es256_jwt_with_jwks error branches
        assert_eq!(
            verify_es256_jwt_with_jwks("bad.jwt", &jwks, now_sec).unwrap_err(),
            "malformed_jwt"
        );
        let rs_jwt = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "RS256" }),
            &serde_json::json!({ "iss": issuer_url }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&rs_jwt, &jwks, now_sec).unwrap_err(),
            "unsupported_jwt_alg"
        );
        let no_iss = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({ "sub": "u1" }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&no_iss, &jwks, now_sec).unwrap_err(),
            "missing_issuer"
        );
        let untrusted = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({ "iss": "https://evil.example" }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&untrusted, &jwks, now_sec).unwrap_err(),
            "untrusted_issuer"
        );
        let expired = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({ "iss": issuer_url, "exp": now_sec - 1 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&expired, &jwks, now_sec).unwrap_err(),
            "jwt_expired"
        );
        let future_nbf = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({ "iss": issuer_url, "nbf": now_sec + 3600 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&future_nbf, &jwks, now_sec).unwrap_err(),
            "jwt_not_yet_valid"
        );
        let wrong_sig = sign_es256_jwt(
            &stranger,
            &serde_json::json!({ "alg": "ES256" }),
            &serde_json::json!({ "iss": issuer_url, "exp": now_sec + 60 }),
        );
        assert_eq!(
            verify_es256_jwt_with_jwks(&wrong_sig, &jwks, now_sec).unwrap_err(),
            "invalid_issuer_signature"
        );

        // 2. Direct unit tests for verify_sd_jwt_presentation error branches
        let aud = "https://relay.example.jp/api/delivery/v1";
        assert!(
            verify_sd_jwt_presentation("a~b", &holder.did, &[aud], &HashMap::new(), &[], now_sec)
                .is_err()
        );
        assert!(
            verify_sd_jwt_presentation("no-tilde", &holder.did, &[aud], &jwks, &[], now_sec)
                .is_err()
        );
        assert!(
            verify_sd_jwt_presentation("jwt~", &holder.did, &[aud], &jwks, &[], now_sec).is_err()
        );

        // Bad _sd_alg
        let mut bad_alg_extra = serde_json::Map::new();
        bad_alg_extra.insert("_sd_alg".into(), serde_json::json!("sha-512"));
        let sd_bad_alg = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            "n1",
            "v1",
            &[],
            bad_alg_extra,
        );
        assert!(
            verify_sd_jwt_presentation(&sd_bad_alg, &holder.did, &[aud], &jwks, &[], now_sec)
                .is_err()
        );

        // vc_type_not_accepted & holder_key_mismatch
        let sd_valid = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            "n1",
            "jp.go.digital.IdentityCredential",
            &[("organization_name", serde_json::json!("Sorane Corp"))],
            serde_json::Map::new(),
        );
        assert!(
            verify_sd_jwt_presentation(
                &sd_valid,
                &holder.did,
                &[aud],
                &jwks,
                &["other.vc.Type".into()],
                now_sec,
            )
            .is_err()
        );
        assert!(
            verify_sd_jwt_presentation(&sd_valid, &stranger.did, &[aud], &jwks, &[], now_sec)
                .is_err()
        );
        // Protected claim overwrite via disclosure -> disallowed_sd_claim
        let sd_prot = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            "n1",
            "v1",
            &[("iss", serde_json::json!("spoof"))],
            serde_json::Map::new(),
        );
        assert!(
            verify_sd_jwt_presentation(&sd_prot, &holder.did, &[aud], &jwks, &[], now_sec).is_err()
        );

        // 3. Router with trusted_issuer_jwks + oidc_audience
        jwks.insert(
            "https://accounts.google.com".into(),
            vec![issuer.public_jwk.clone()],
        );
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let app = build_router_with_options(
            AppState {
                store: store.clone(),
                stream_hub: StreamHub::new(),
                relay_key,
                s3_presign: None,
                max_blob_bytes_per_key: 1024 * 1024,
                relay_public_url: aud.into(),
                blind_read_token: None,
                notification_hosts: HashSet::new(),
            },
            RouterOptions {
                trusted_issuer_jwks: jwks,
                oidc_audience: Some("sorane-client-id".into()),
                ..RouterOptions::default()
            },
        );

        // Publish recipient manifest requiring OID4VP
        let rec_kh = key_hash_from_did(&recipient.did).unwrap();
        let rec_m = make_signed_manifest(
            &recipient,
            1,
            vec![],
            None,
            Some(send_types::SubmissionPolicy {
                min_trust_level: None,
                require_oid4vp: true,
                accepted_vc_types: vec!["jp.go.digital.IdentityCredential".into()],
                ..Default::default()
            }),
        );
        let (st_pm, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{rec_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&rec_m).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pm, StatusCode::OK);

        // Missing x-delivery-oid4vp -> 403 oid4vp_required
        let (st_req, req_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", rec_kh.to_string())
                .body(Body::from(b"cose1".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_req, StatusCode::FORBIDDEN);
        assert_eq!(req_j["error"], "oid4vp_required");

        // Present x-delivery-oid4vp without sender auth -> 401 sender_auth_required_for_oid4vp
        let (st_noauth, noauth_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .header("x-delivery-recipient-bucket", rec_kh.to_string())
                .header("x-delivery-oid4vp", &sd_valid)
                .body(Body::from(b"cose1".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_noauth, StatusCode::UNAUTHORIZED);
        assert_eq!(noauth_j["error"], "sender_auth_required_for_oid4vp");

        // Issue a challenge nonce for holder, embed in SD-JWT, and submit -> 200 OK; replay -> 401
        let holder_kh = key_hash_from_did(&holder.did).unwrap();
        let (st_ch, ch_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={holder_kh}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ch, StatusCode::OK);
        let vp_nonce = ch_j["nonce"].as_str().unwrap().to_owned();
        let sd_push = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            &vp_nonce,
            "jp.go.digital.IdentityCredential",
            &[],
            serde_json::Map::new(),
        );
        let hdrs_h = auth_headers(&app, &holder).await;
        let mut req_ok = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", rec_kh.to_string())
            .header("x-delivery-oid4vp", &sd_push);
        for (k, v) in &hdrs_h {
            req_ok = req_ok.header(*k, v);
        }
        let (st_ok, _) =
            call_json(&app, req_ok.body(Body::from(b"cose-ok".to_vec())).unwrap()).await;
        assert_eq!(st_ok, StatusCode::OK);

        // Replay same SD-JWT -> 401 oid4vp_nonce_invalid
        let hdrs_h2 = auth_headers(&app, &holder).await;
        let mut req_rep = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", rec_kh.to_string())
            .header("x-delivery-oid4vp", &sd_push);
        for (k, v) in &hdrs_h2 {
            req_rep = req_rep.header(*k, v);
        }
        let (st_rep, rep_j) = call_json(
            &app,
            req_rep.body(Body::from(b"cose-rep".to_vec())).unwrap(),
        )
        .await;
        assert_eq!(st_rep, StatusCode::UNAUTHORIZED);
        assert_eq!(rep_j["error"], "oid4vp_nonce_invalid");

        // 4. POST /aliases/bind with trust_level = vc_attested (corp:jp & web:)
        let mk_vc_nonce = || async {
            let (_, j) = call_json(
                &app,
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/delivery/v1/challenge?recipient_bucket={holder_kh}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await;
            j["nonce"].as_str().unwrap().to_owned()
        };

        // Missing attestation -> 400
        let h_a = auth_headers(&app, &holder).await;
        let mut r_bad_vc = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &h_a {
            r_bad_vc = r_bad_vc.header(*k, v);
        }
        let (st_bvc, _) = call_json(
            &app,
            r_bad_vc
                .body(Body::from(
                    serde_json::json!({
                        "alias": "corp:jp:8000012010038",
                        "trust_level": "vc_attested"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bvc, StatusCode::BAD_REQUEST);

        // Mismatched corporate_number -> 403 alias_key_mismatch
        let n_corp_bad = mk_vc_nonce().await;
        let sd_corp_bad = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            &n_corp_bad,
            "jp.go.digital.CorporateCredential",
            &[("corporate_number", serde_json::json!("9999999999999"))],
            serde_json::Map::new(),
        );
        let h_cb = auth_headers(&app, &holder).await;
        let mut r_cb = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &h_cb {
            r_cb = r_cb.header(*k, v);
        }
        let (st_cb, cb_j) = call_json(
            &app,
            r_cb.body(Body::from(
                serde_json::json!({
                    "alias": "corp:jp:8000012010038",
                    "trust_level": "vc_attested",
                    "attestation": { "sd_jwt": sd_corp_bad }
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st_cb, StatusCode::FORBIDDEN);
        assert_eq!(cb_j["error"], "alias_key_mismatch");

        // Matching corporate_number -> 200 OK
        let n_corp_ok = mk_vc_nonce().await;
        let sd_corp_ok = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            &n_corp_ok,
            "jp.go.digital.CorporateCredential",
            &[
                ("corporate_number", serde_json::json!("8000012010038")),
                ("organization_name", serde_json::json!("Sorane KK")),
                ("org_domain", serde_json::json!("sorane.jp")),
            ],
            serde_json::Map::new(),
        );
        let h_co = auth_headers(&app, &holder).await;
        let mut r_co = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &h_co {
            r_co = r_co.header(*k, v);
        }
        let (st_co, co_j) = call_json(
            &app,
            r_co.body(Body::from(
                serde_json::json!({
                    "alias": "corp:jp:8000012010038",
                    "trust_level": "vc_attested",
                    "attestation": { "sd_jwt": sd_corp_ok }
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st_co, StatusCode::OK);
        assert_eq!(co_j["display_name"], "Sorane KK");
        assert_eq!(co_j["org_domain"], "sorane.jp");

        // Matching web: domain -> 200 OK
        let n_web = mk_vc_nonce().await;
        let sd_web = build_sd_jwt(
            &issuer,
            issuer_url,
            &holder,
            aud,
            &n_web,
            "jp.go.digital.DomainCredential",
            &[("domain", serde_json::json!("sorane.jp"))],
            serde_json::Map::new(),
        );
        let h_w = auth_headers(&app, &holder).await;
        let mut r_w = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &h_w {
            r_w = r_w.header(*k, v);
        }
        let (st_w, _) = call_json(
            &app,
            r_w.body(Body::from(
                serde_json::json!({
                    "alias": "web:sorane.jp",
                    "trust_level": "vc_attested",
                    "attestation": { "credential": sd_web }
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        assert_eq!(st_w, StatusCode::OK);

        // 5. POST /accounts/bind (invalid paths) & POST /accounts/bind-oidc + GET /accounts
        let holder_m1 = make_signed_manifest(&holder, 1, vec![], None, None);
        let post_holder =
            |uri: &'static str, body: serde_json::Value, hdrs: Vec<(&'static str, String)>| {
                let mut req = Request::builder()
                    .method("POST")
                    .uri(uri)
                    .header("content-type", "application/json");
                for (k, v) in hdrs {
                    req = req.header(k, v);
                }
                req.body(Body::from(body.to_string())).unwrap()
            };

        let (st_gp, _) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind",
                serde_json::json!({
                    "provider": "bitbucket",
                    "access_token": "tok",
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_gp, StatusCode::BAD_REQUEST);

        let (st_gh_badhost, _) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind",
                serde_json::json!({
                    "provider": "github",
                    "access_token": "tok",
                    "host": "evil.example.com",
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_gh_badhost, StatusCode::UNAUTHORIZED);

        // OIDC bind error branches: bad provider, pinned audience mismatch, wrong nonce, missing sub
        let (st_op, _) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind-oidc",
                serde_json::json!({
                    "provider": "unknown",
                    "id_token": "x.y.z",
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_op, StatusCode::BAD_REQUEST);

        let (st_aud_mm, aud_mm_j) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind-oidc",
                serde_json::json!({
                    "provider": "google",
                    "id_token": "x.y.z",
                    "expected_audience": "wrong-aud",
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_aud_mm, StatusCode::FORBIDDEN);
        assert_eq!(aud_mm_j["error"], "oidc_audience_mismatch");

        let (_, challenge) = call_json(
            &app,
            Request::builder()
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={holder_kh}&purpose=oidc"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let oidc_nonce = challenge["nonce"].as_str().unwrap();
        let oidc_jwt = sign_es256_jwt(
            &issuer,
            &serde_json::json!({ "alg": "ES256", "typ": "JWT" }),
            &serde_json::json!({
                "iss": "https://accounts.google.com",
                "email_verified": true,
                "sub": "10987654321",
                "aud": ["sorane-client-id"],
                "nonce": oidc_nonce,
                "email": "Alice@Sorane.JP",
                "hd": "Sorane.JP",
                "name": "Alice Sato",
                "exp": now_sec + 600
            }),
        );
        // Wrong expected_nonce -> 401
        let (st_wn, _) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind-oidc",
                serde_json::json!({
                    "provider": "google",
                    "id_token": oidc_jwt,
                    "expected_nonce": "0".repeat(32),
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_wn, StatusCode::UNAUTHORIZED);

        // Valid Google OIDC bind -> 200 OK
        let (st_ok_oidc, ok_oidc) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind-oidc",
                serde_json::json!({
                    "provider": "google",
                    "id_token": oidc_jwt,
                    "expected_nonce": oidc_nonce,
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_ok_oidc, StatusCode::OK);
        assert_eq!(
            ok_oidc["binding"]["subject"],
            "google:email:alice@sorane.jp"
        );
        assert_eq!(ok_oidc["binding"]["org_domain"], "sorane.jp");

        // GET /accounts: empty -> 400, missing -> 404, existing -> 200 with binding + manifest
        let (st_ae, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/accounts?subject=")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ae, StatusCode::BAD_REQUEST);

        let (st_a404, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/accounts?subject=github:nobody")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_a404, StatusCode::NOT_FOUND);

        let (st_a200, a200) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/accounts?subject=google:email:alice@sorane.jp")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_a200, StatusCode::OK);
        assert_eq!(a200["binding"]["username"], "alice@sorane.jp");
        assert_eq!(a200["manifest"]["subject_did"], holder.did.as_str());

        // Replaying a used ID token with its original nonce -> 401
        let (st_stale, _) = call_json(
            &app,
            post_holder(
                "/api/delivery/v1/accounts/bind-oidc",
                serde_json::json!({
                    "provider": "google",
                    "expected_nonce": oidc_nonce,
                    "id_token": oidc_jwt,
                    "manifest": holder_m1
                }),
                auth_headers(&app, &holder).await,
            ),
        )
        .await;
        assert_eq!(st_stale, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn aliases_blind_tenant_auth_inline_manifest_and_delete() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let mut tenant_tokens = HashMap::new();
        tenant_tokens.insert("tenant-alpha".into(), "alpha-secret-token".into());
        tenant_tokens.insert("tenant-beta".into(), "beta-secret-token".into());

        let app = build_router_with_options(
            AppState {
                store,
                stream_hub: StreamHub::new(),
                relay_key,
                s3_presign: None,
                max_blob_bytes_per_key: 1024 * 1024,
                relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
                blind_read_token: Some("global-blind-token".into()),
                notification_hosts: HashSet::new(),
            },
            RouterOptions {
                tenant_auth_tokens: tenant_tokens,
                ..RouterOptions::default()
            },
        );

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let alice_m = make_signed_manifest(&alice, 1, vec![], None, None);
        let blind_alias = format!("person:blind:{}", "c".repeat(64));

        // 0. Replaying a valid public manifest without challenge/session auth must fail (401)
        let (st_unauth, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/aliases/bind")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "alias": blind_alias,
                        "tenant_id": "tenant-alpha",
                        "manifest": alice_m
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

        // 1. Blind alias without tenant_id -> 400
        let mut req_not = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &alice).await {
            req_not = req_not.header(k, v);
        }
        let (st_not, not_j) = call_json(
            &app,
            req_not
                .body(Body::from(
                    serde_json::json!({
                        "alias": blind_alias,
                        "manifest": alice_m
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_not, StatusCode::BAD_REQUEST);
        assert_eq!(not_j["error"], "blind_alias_requires_tenant_id");

        // Inline manifest with mismatched auth headers -> 403 manifest_owner_mismatch
        let bob_hdrs = auth_headers(&app, &bob).await;
        let mut req_mm = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &bob_hdrs {
            req_mm = req_mm.header(*k, v);
        }
        let (st_mm, mm_j) = call_json(
            &app,
            req_mm
                .body(Body::from(
                    serde_json::json!({
                        "alias": blind_alias,
                        "tenant_id": "tenant-alpha",
                        "manifest": alice_m
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_mm, StatusCode::FORBIDDEN);
        assert_eq!(mm_j["error"], "manifest_owner_mismatch");

        // Valid blind alias bind with inline manifest & tenant_id
        let mut req_bind = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &alice).await {
            req_bind = req_bind.header(k, v);
        }
        let (st_bind, bind_j) = call_json(
            &app,
            req_bind
                .body(Body::from(
                    serde_json::json!({
                        "alias": blind_alias,
                        "tenant_id": "tenant-alpha",
                        "display_name": "Alice Blind",
                        "manifest": alice_m
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bind, StatusCode::OK);
        assert_eq!(bind_j["tenant_id"], "tenant-alpha");

        // 2. Blind alias resolve auth matrix:
        // Wrong tenant token -> 401
        let (st_wt, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .header("authorization", "Bearer beta-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_wt, StatusCode::UNAUTHORIZED);

        // Correct per-tenant token -> 200 with manifest
        let (st_ok_t, ok_t) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .header("authorization", "Bearer alpha-secret-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok_t, StatusCode::OK);
        assert_eq!(ok_t["did"], alice.did.as_str());
        assert_eq!(ok_t["manifest"]["subject_did"], alice.did.as_str());

        // Global blind read token -> 200
        let (st_ok_g, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
                ))
                .header("authorization", "Bearer global-blind-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok_g, StatusCode::OK);

        // Owner key-challenge headers -> 200; non-owner key-challenge -> 401
        let alice_hdrs = auth_headers(&app, &alice).await;
        let mut req_owner = Request::builder().method("GET").uri(format!(
            "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
        ));
        for (k, v) in &alice_hdrs {
            req_owner = req_owner.header(*k, v);
        }
        let (st_own, _) = call_json(&app, req_owner.body(Body::empty()).unwrap()).await;
        assert_eq!(st_own, StatusCode::OK);

        let bob_hdrs2 = auth_headers(&app, &bob).await;
        let mut req_non_owner = Request::builder().method("GET").uri(format!(
            "/api/delivery/v1/aliases/resolve?alias={blind_alias}"
        ));
        for (k, v) in &bob_hdrs2 {
            req_non_owner = req_non_owner.header(*k, v);
        }
        let (st_no, _) = call_json(&app, req_non_owner.body(Body::empty()).unwrap()).await;
        assert_eq!(st_no, StatusCode::UNAUTHORIZED);

        // 3. Invalid & missing public resolve, and DELETE via JSON body
        let (st_inv, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/aliases/resolve?alias=bad")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_inv, StatusCode::BAD_REQUEST);

        let (st_404, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/aliases/resolve?alias=local:nonexistent")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_404, StatusCode::NOT_FOUND);

        let alice_hdrs2 = auth_headers(&app, &alice).await;
        let mut del_body_req = Request::builder()
            .method("DELETE")
            .uri("/api/delivery/v1/aliases/bind")
            .header("content-type", "application/json");
        for (k, v) in &alice_hdrs2 {
            del_body_req = del_body_req.header(*k, v);
        }
        let (st_del, _) = call_json(
            &app,
            del_body_req
                .body(Body::from(
                    serde_json::json!({ "alias": blind_alias }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_del, StatusCode::OK);

        // Deleting already-deleted alias -> 404
        let alice_hdrs3 = auth_headers(&app, &alice).await;
        let mut del_again = Request::builder()
            .method("DELETE")
            .uri(format!("/api/delivery/v1/aliases/bind?alias={blind_alias}"));
        for (k, v) in &alice_hdrs3 {
            del_again = del_again.header(*k, v);
        }
        let (st_del404, _) = call_json(&app, del_again.body(Body::empty()).unwrap()).await;
        assert_eq!(st_del404, StatusCode::NOT_FOUND);
    }

    async fn root_session_token(app: &Router, kp: &Es256SigningKeyPair) -> String {
        let hdrs = auth_headers(app, kp).await;
        let (st, j) = call_json(
            app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": hdrs[0].1,
                        "nonce": hdrs[1].1,
                        "sig": hdrs[2].1,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        j["token"].as_str().unwrap().to_owned()
    }

    #[tokio::test]
    async fn storage_buckets_full_crud_and_s3_resolution() {
        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let app = build_router_with_options(
            AppState {
                store: store.clone(),
                stream_hub: StreamHub::new(),
                relay_key,
                s3_presign: None,
                max_blob_bytes_per_key: 1024 * 1024,
                relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
                blind_read_token: None,
                notification_hosts: HashSet::new(),
            },
            storage_router_options(),
        );

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let tok_a = root_session_token(&app, &alice).await;
        let tok_b = root_session_token(&app, &bob).await;

        // 1. Presign upload without default S3 -> 501; invalid storage_id -> 400
        let blob_id = "a".repeat(64);
        let (st_501, j_501) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/presign-upload")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": blob_id, "size_bytes": 128 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_501, StatusCode::NOT_IMPLEMENTED);
        assert_eq!(j_501["error"], "s3_presign_not_configured");

        let (st_bad_sid, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/presign-upload")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "size_bytes": 128,
                        "storage_id": "bad id!"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_sid, StatusCode::BAD_REQUEST);

        // 2. Invalid storage profile (HTTP/private endpoint) -> 400
        let (st_bad_prof, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "storage_id": "bkt-bad",
                        "endpoint": "http://127.0.0.1:9000",
                        "bucket": "valid-bucket",
                        "access_key_id": "ak",
                        "secret_access_key": "sk"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_prof, StatusCode::BAD_REQUEST);

        let (st_unlisted, unlisted) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "storage_id": "bkt-unlisted",
                        "endpoint": "https://unlisted.example.jp",
                        "bucket": "valid-bucket",
                        "access_key_id": "ak",
                        "secret_access_key": "sk"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_unlisted, StatusCode::BAD_REQUEST);
        assert_eq!(unlisted["error"], "storage_endpoint_not_allowed");

        // 3. Create bkt-1 (default) then bkt-2 (default switches)
        for (sid, prefix) in [("bkt-1", "/pfx1/"), ("bkt-2", "/pfx2/")] {
            let (st, j) = call_json(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/storage/buckets")
                    .header("authorization", format!("Bearer {tok_a}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "storage_id": sid,
                            "endpoint": "https://s3.example.jp",
                            "bucket": "corp-bkt",
                            "prefix": prefix,
                            "access_key_id": "AK_TEST",
                            "secret_access_key": "NEVER_EXPOSE",
                            "is_default": true,
                            "label": sid
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            assert!(j["bucket"].get("secret_access_key").is_none());
        }

        let alice_bucket = key_hash_from_did(&alice.did).unwrap();
        let persisted = store
            .get_storage_bucket(&alice_bucket, "bkt-1")
            .await
            .unwrap()
            .unwrap();
        assert!(persisted.access_key_id.is_empty());
        assert!(persisted.secret_access_key.is_empty());
        let encrypted = persisted.credentials.as_deref().unwrap();
        assert!(!encrypted.contains("AK_TEST"));
        assert!(!encrypted.contains("NEVER_EXPOSE"));

        // GET /storage/buckets lists both & default_id == bkt-2
        let (st_list, list_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_list, StatusCode::OK);
        assert_eq!(list_j["buckets"].as_array().unwrap().len(), 2);
        assert_eq!(list_j["default_id"], "bkt-2");

        // GET /storage/buckets/{id}: valid for owner, 404 for non-owner Bob, 400 for invalid id
        let (st_get1, get1) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/storage/buckets/bkt-1")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_get1, StatusCode::OK);
        assert!(get1["bucket"].get("secret_access_key").is_none());

        let (st_bob404, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/storage/buckets/bkt-1")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_bob404, StatusCode::NOT_FOUND);

        let (st_inv_id, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/storage/buckets/bad!id")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_inv_id, StatusCode::BAD_REQUEST);

        // Presign upload resolves default custom bucket (pfx2) & explicit storage_id (pfx1)
        let (st_p1, p1) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/presign-upload")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "size_bytes": 128,
                        "sha256_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_p1, StatusCode::OK);
        assert!(p1["upload_url"].as_str().unwrap().contains("pfx2/blobs/"));

        let (st_p2, p2) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/presign-upload")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": blob_id,
                        "size_bytes": 128,
                        "storage_id": "bkt-1"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_p2, StatusCode::OK);
        assert!(p2["upload_url"].as_str().unwrap().contains("pfx1/blobs/"));

        // PATCH /storage/buckets: invalid -> 400, missing -> 404, switch -> 200, clear -> 200
        let (st_p400, _) = call_json(
            &app,
            Request::builder()
                .method("PATCH")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": "bad!" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_p400, StatusCode::BAD_REQUEST);

        let (st_p404, _) = call_json(
            &app,
            Request::builder()
                .method("PATCH")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": "missing" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_p404, StatusCode::NOT_FOUND);

        let (st_pswitch, pswitch) = call_json(
            &app,
            Request::builder()
                .method("PATCH")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": "bkt-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pswitch, StatusCode::OK);
        assert_eq!(pswitch["default_id"], "bkt-1");

        let (st_pclear, _) = call_json(
            &app,
            Request::builder()
                .method("PATCH")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": null }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pclear, StatusCode::OK);

        // DELETE /storage/buckets (JSON body) & DELETE /storage/buckets/{id}
        let (st_db1, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": "bkt-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_db1, StatusCode::OK);

        let (st_db1_404, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/storage/buckets")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "storage_id": "bkt-1" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_db1_404, StatusCode::NOT_FOUND);

        let (st_db2, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/storage/buckets/bkt-2")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_db2, StatusCode::OK);

        let (st_db2_404, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/storage/buckets/bkt-2")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_db2_404, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn multipart_and_fallback_blob_error_paths_and_s3_cleanup() {
        use axum::extract::RawQuery;
        use std::sync::atomic::{AtomicUsize, Ordering};

        #[derive(Clone)]
        struct MockS3Ctrl {
            mode: Arc<Mutex<String>>,
            deletes: Arc<AtomicUsize>,
        }
        let ctrl = MockS3Ctrl {
            mode: Arc::new(Mutex::new(String::new())),
            deletes: Arc::new(AtomicUsize::new(0)),
        };
        let ctrl_srv = ctrl.clone();
        let s3_router = Router::new().fallback(move |method: Method, RawQuery(q): RawQuery| {
            let c = ctrl_srv.clone();
            async move {
                let query = q.unwrap_or_default();
                let mode = c.mode.lock().unwrap().clone();
                if method == Method::POST && query.contains("uploads") {
                    return match mode.as_str() {
                        "init_500" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        "init_no_id" => (StatusCode::OK, "<InitiateMultipartUploadResult/>").into_response(),
                        _ => (
                            StatusCode::OK,
                            "<InitiateMultipartUploadResult><UploadId>up_err_test</UploadId></InitiateMultipartUploadResult>",
                        )
                            .into_response(),
                    };
                }
                if method == Method::POST && query.contains("uploadId=") {
                    return match mode.as_str() {
                        "complete_xml_err" => (
                            StatusCode::OK,
                            "<CompleteMultipartUploadResult><Error><Code>InternalError</Code></Error></CompleteMultipartUploadResult>",
                        )
                            .into_response(),
                        "complete_500" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        _ => (
                            StatusCode::OK,
                            "<CompleteMultipartUploadResult><ETag>\"e\"</ETag></CompleteMultipartUploadResult>",
                        )
                            .into_response(),
                    };
                }
                if method == Method::DELETE {
                    c.deletes.fetch_add(1, Ordering::SeqCst);
                    return match mode.as_str() {
                        "abort_500" => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                        "abort_404" => StatusCode::NOT_FOUND.into_response(),
                        _ => StatusCode::NO_CONTENT.into_response(),
                    };
                }
                StatusCode::OK.into_response()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let s3_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, s3_router).await;
        });

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let app = build_router(AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: Some(S3PresignConfig {
                endpoint: format!("http://{s3_addr}"),
                region: "auto".into(),
                bucket: "send-blobs".into(),
                access_key_id: "AK".into(),
                secret_access_key: "SK".into(),
                force_path_style: true,
            }),
            max_blob_bytes_per_key: 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        });

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let charlie = Es256SigningKeyPair::generate().unwrap();
        let bob_kh = key_hash_from_did(&bob.did).unwrap();
        let charlie_kh = key_hash_from_did(&charlie.did).unwrap();
        let tok_a = root_session_token(&app, &alice).await;
        let tok_b = root_session_token(&app, &bob).await;
        let tok_c = root_session_token(&app, &charlie).await;

        let bid = "7".repeat(64);
        // 1. Multipart initiate validation & S3 failure paths
        let (st_z, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 0 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_z, StatusCode::PAYLOAD_TOO_LARGE);

        let (st_ps, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": bid,
                        "size_bytes": 512,
                        "part_size_bytes": 0
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ps, StatusCode::BAD_REQUEST);

        *ctrl.mode.lock().unwrap() = "init_500".into();
        let (st_i500, i500) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 512 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_i500, StatusCode::BAD_GATEWAY);
        assert_eq!(i500["error"], "s3_multipart_initiate_failed");

        *ctrl.mode.lock().unwrap() = "init_no_id".into();
        let (st_inoid, inoid) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 512 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_inoid, StatusCode::BAD_GATEWAY);
        assert_eq!(inoid["error"], "s3_multipart_missing_upload_id");

        // Normal initiate -> duplicate 409, conflict 409, quota exceeded 507
        *ctrl.mode.lock().unwrap() = String::new();
        let (st_ok, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 512 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ok, StatusCode::OK);

        let (st_dup, dup_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 512 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_dup, StatusCode::CONFLICT);
        assert_eq!(dup_j["error"], "multipart_blob_already_reserved");

        let (st_conf, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "size_bytes": 512 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_conf, StatusCode::CONFLICT);

        let bid_q = "8".repeat(64);
        let (st_quota, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/initiate")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid_q, "size_bytes": 600 }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_quota, StatusCode::INSUFFICIENT_STORAGE);

        // 2. presign-part validation errors + batch with sha256_base64
        for bad_body in [
            serde_json::json!({ "blob_id": bid, "upload_id": "", "part_number": 1 }),
            serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test" }),
            serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test", "parts": [] }),
            serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test", "parts": [{ "part_number": 0 }] }),
            serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test", "parts": [{ "part_number": 1, "part_size_bytes": 600 }] }),
        ] {
            let (st, _) = call_json(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/blobs/multipart/presign-part")
                    .header("authorization", format!("Bearer {tok_a}"))
                    .header("content-type", "application/json")
                    .body(Body::from(bad_body.to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }

        let (st_batch, batch_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/presign-part")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": bid,
                        "upload_id": "up_err_test",
                        "parts": [
                            { "part_number": 1, "part_size_bytes": 256, "sha256_base64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" },
                            { "part_number": 2, "part_size_bytes": 256 }
                        ]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_batch, StatusCode::OK);
        assert_eq!(batch_j["parts"].as_array().unwrap().len(), 2);

        // 3. complete with <Error> XML body -> 502 + invalid parts -> 400
        let (st_bad_comp, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/complete")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": bid,
                        "upload_id": "up_err_test",
                        "parts": [{ "part_number": 2, "etag": "\"e\"" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_comp, StatusCode::BAD_REQUEST);

        *ctrl.mode.lock().unwrap() = "complete_xml_err".into();
        let (st_xml_err, xml_err_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/complete")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "blob_id": bid,
                        "upload_id": "up_err_test",
                        "parts": [{ "part_number": 1, "etag": "\"e1&<>\"" }]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_xml_err, StatusCode::BAD_GATEWAY);
        assert_eq!(xml_err_j["error"], "s3_multipart_complete_failed");

        // 4. abort error (500 -> 502) and abort 404 (-> 200 aborted: true, calls S3 DELETE)
        *ctrl.mode.lock().unwrap() = "abort_500".into();
        let (st_ab500, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/abort")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ab500, StatusCode::BAD_GATEWAY);

        let before_del = ctrl.deletes.load(Ordering::SeqCst);
        *ctrl.mode.lock().unwrap() = "abort_404".into();
        let (st_ab404, ab404_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/blobs/multipart/abort")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "blob_id": bid, "upload_id": "up_err_test" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ab404, StatusCode::OK);
        assert_eq!(ab404_j["aborted"], true);
        assert!(ctrl.deletes.load(Ordering::SeqCst) > before_del);

        // 5. Fallback blob PUT error branches + CC multi-recipient DELETE + S3 cleanup
        *ctrl.mode.lock().unwrap() = String::new();
        let fb = b"cc-blob-payload";
        let fb_id = hex::encode(Sha256::digest(fb));
        // Empty body -> 413
        let (st_empty, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_empty, StatusCode::PAYLOAD_TOO_LARGE);

        // Invalid x-delivery-recipients -> 400
        let (st_bad_r, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_a}"))
                .header("x-delivery-recipients", "not-hex")
                .body(Body::from(&fb[..]))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_r, StatusCode::BAD_REQUEST);

        // Valid PUT with 2 recipients (Bob & Charlie)
        let (st_fb_ok, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_a}"))
                .header("x-delivery-recipients", format!("{bob_kh},{charlie_kh}"))
                .body(Body::from(&fb[..]))
                .unwrap(),
        )
        .await;
        assert_eq!(st_fb_ok, StatusCode::CREATED);

        // Bob DELETE -> retained (deleted: false, retained: true)
        let (st_ret, ret_j) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ret, StatusCode::OK);
        assert_eq!(ret_j["retained"], true);
        assert_eq!(ret_j["deleted"], false);

        // Charlie DELETE -> deleted: true AND triggers S3 DELETE cleanup
        let dels_before = ctrl.deletes.load(Ordering::SeqCst);
        let (st_del_c, del_c_j) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_c}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del_c, StatusCode::OK);
        assert_eq!(del_c_j["deleted"], true);
        assert_eq!(ctrl.deletes.load(Ordering::SeqCst), dels_before + 1);

        // Deleting already-deleted blob -> 404
        let (st_del_404, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri(format!("/api/delivery/v1/blobs/{fb_id}"))
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_del_404, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn submit_inbox_ack_notifications_ephemeral_sse_and_ws_scope_denial() {
        use send_crypto::delegation::issue_delegation_credential;
        use send_types::{
            ActorType, AgentDelegationSubject, DelegationConstraints, ManifestSigningKey,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let stream_hub = StreamHub::new();
        let app = build_router(AppState {
            store,
            stream_hub: stream_hub.clone(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: ["hooks.example.jp"].into_iter().map(String::from).collect(),
        });

        let alice = Es256SigningKeyPair::generate().unwrap();
        let bob = Es256SigningKeyPair::generate().unwrap();
        let agent = Es256SigningKeyPair::generate().unwrap();
        let alice_kh = key_hash_from_did(&alice.did).unwrap();
        let bob_kh = key_hash_from_did(&bob.did).unwrap();
        let tok_a = root_session_token(&app, &alice).await;
        let tok_b = root_session_token(&app, &bob).await;

        // 1. Register webhook subscriptions for Alice & Bob, list, and delete via query param vs JSON body
        for (tok, sub_id) in [
            (&tok_a, "sub_alice_1"),
            (&tok_b, "sub_bob_1"),
            (&tok_b, "sub_bob_2"),
        ] {
            let (st, _) = call_json(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/notifications/subscriptions")
                    .header("authorization", format!("Bearer {tok}"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::json!({
                            "subscription_id": sub_id,
                            "channel": "webhook",
                            "endpoint": "https://hooks.example.jp/ce",
                            "webhook_secret": "whsec_123"
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }

        let (st_lsub, lsub_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_lsub, StatusCode::OK);
        assert_eq!(lsub_j["subscriptions"].as_array().unwrap().len(), 2);

        // DELETE missing subscription_id -> 400
        let (st_dmiss, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_dmiss, StatusCode::BAD_REQUEST);

        // DELETE via query param -> 200, then 404
        let (st_dq, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/notifications/subscriptions?subscription_id=sub_bob_2")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_dq, StatusCode::OK);

        let (st_dq404, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/notifications/subscriptions?subscription_id=sub_bob_2")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_dq404, StatusCode::NOT_FOUND);

        // Re-add and delete via JSON body
        let (st_readd, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "subscription_id": "sub_bob_body",
                        "channel": "webhook",
                        "endpoint": "https://hooks.example.jp/ce2"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_readd, StatusCode::OK);
        let (st_db, _) = call_json(
            &app,
            Request::builder()
                .method("DELETE")
                .uri("/api/delivery/v1/notifications/subscriptions")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "subscription_id": "sub_bob_body" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_db, StatusCode::OK);

        // 2. POST /submit JSON error branches + valid JSON (sdd1: and spot1:) + binary query-param bucket
        for bad_json in [
            "not-json".to_owned(),
            serde_json::json!({ "recipient_bucket": bob_kh, "items": [] }).to_string(),
            serde_json::json!({
                "recipient_bucket": bob_kh,
                "items": [{ "envelope_id": "0".repeat(64), "envelope": "badprefix:abc" }]
            })
            .to_string(),
            serde_json::json!({
                "recipient_bucket": bob_kh,
                "items": [{ "envelope_id": "0".repeat(64), "envelope": "sdd1:!!!bad-b64!!!" }]
            })
            .to_string(),
            serde_json::json!({
                "recipient_bucket": bob_kh,
                "items": [{ "envelope_id": "0".repeat(64), "envelope": "sdd1:AQID" }]
            })
            .to_string(),
        ] {
            let (st, _) = call_json(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/submit")
                    .header("content-type", "application/json")
                    .body(Body::from(bad_json))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::BAD_REQUEST);
        }

        // Binary COSE missing bucket -> 400; empty body -> 400
        let (st_mb, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("content-type", "application/cose")
                .body(Body::from(b"x".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_mb, StatusCode::BAD_REQUEST);
        let (st_eb, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri(format!("/api/delivery/v1/submit?recipient_bucket={bob_kh}"))
                .header("content-type", "application/cose")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_eb, StatusCode::BAD_REQUEST);

        // Valid JSON submit (triggers CloudEvents webhook dispatch on Bob)
        let raw_env1 = b"env-json-1";
        let eid1 = EnvelopeId(Digest32::from_bytes(Sha256::digest(raw_env1).into()));
        let raw_env2 = b"env-json-2";
        let eid2 = EnvelopeId(Digest32::from_bytes(Sha256::digest(raw_env2).into()));
        let submit_body = serde_json::json!({
            "recipient_bucket": bob_kh,
            "items": [
                { "envelope_id": eid1, "envelope": format!("sdd1:{}", Base64UrlUnpadded::encode_string(raw_env1)) },
                { "envelope_id": eid2, "envelope": format!("spot1:{}", Base64UrlUnpadded::encode_string(raw_env2)) }
            ]
        })
        .to_string();
        let (st_sub, sub_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(submit_body.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sub, StatusCode::OK);
        assert_eq!(sub_j["accepted"].as_array().unwrap().len(), 2);

        // Duplicate submit by same authenticated sender returns existing receipts
        let (st_sub_dup, sub_dup_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/submit")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("content-type", "application/json")
                .body(Body::from(submit_body))
                .unwrap(),
        )
        .await;
        assert_eq!(st_sub_dup, StatusCode::OK);
        assert_eq!(sub_dup_j["duplicates"].as_array().unwrap().len(), 2);
        assert_eq!(
            sub_dup_j["submission_receipts"].as_array().unwrap().len(),
            2
        );

        // 3. GET /inbox invalid cursor & invalid since
        let (st_ic, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox?cursor=malformed")
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_ic, StatusCode::BAD_REQUEST);
        let (st_is, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/api/delivery/v1/inbox?since={}", u64::MAX))
                .header("authorization", format!("Bearer {tok_b}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_is, StatusCode::BAD_REQUEST);

        // 4. POST /inbox/ack: >50 items rejected, singular recipient_receipt accepted + webhook dispatch on ACK
        let too_many_eids: Vec<String> = (0..51).map(|i| format!("{i:064x}")).collect();
        let (st_51, j_51) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "envelope_ids": too_many_eids }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_51, StatusCode::BAD_REQUEST);
        assert_eq!(j_51["error"], "too_many_ack_items");

        let singular_vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": bob.did,
                "envelope_id": eid1,
                "recipient_did": bob.did,
            }),
            &bob,
            &now_iso(now_ms()),
            None,
        )
        .unwrap();
        // Wrong issuer recipient_receipt -> 400
        let wrong_issuer_vc = issue_receipt_credential(
            "RecipientReceiptCredential",
            serde_json::json!({
                "id": alice.did,
                "envelope_id": eid1,
            }),
            &alice,
            &now_iso(now_ms()),
            None,
        )
        .unwrap();
        let (st_bad_vc, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "envelope_ids": [eid1],
                        "recipient_receipt": wrong_issuer_vc
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_bad_vc, StatusCode::BAD_REQUEST);

        // Valid ACK with singular recipient_receipt (also triggers receipt webhook to Alice)
        let (st_ack, ack_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {tok_b}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "envelope_ids": [eid1],
                        "recipient_receipt": singular_vc
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ack, StatusCode::OK);
        assert_eq!(ack_j["removed"], 1);
        let (st_rcpt, rcpt_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!("/api/delivery/v1/receipts/{eid1}"))
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rcpt, StatusCode::OK);
        assert!(rcpt_j["recipient_receipt"].is_object());

        // 5. POST /inbox/ephemeral (bad bucket -> 400, empty -> 400, valid -> 200)
        let (st_eph_b, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ephemeral")
                .header("authorization", format!("Bearer {tok_a}"))
                .body(Body::from(b"hi".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_eph_b, StatusCode::BAD_REQUEST);
        let (st_eph_e, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ephemeral")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("x-delivery-recipient-bucket", bob_kh.to_string())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_eph_e, StatusCode::BAD_REQUEST);

        // 6. SSE stream with ?access_token=... receives InboxUpdated, ReceiptIssued, EphemeralCose
        let sse_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/delivery/v1/inbox/stream?access_token={tok_b}"
                    ))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(sse_res.status(), StatusCode::OK);
        stream_hub.publish(
            &bob_kh,
            StreamEvent::InboxUpdated {
                recipient_bucket: bob_kh,
                envelope_ids: vec![eid1],
                timestamp_ms: now_ms(),
            },
        );
        stream_hub.publish(
            &bob_kh,
            StreamEvent::ReceiptIssued {
                recipient_bucket: bob_kh,
                envelope_ids: vec![eid1],
                timestamp_ms: now_ms(),
            },
        );
        let (st_eph_ok, eph_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ephemeral")
                .header("authorization", format!("Bearer {tok_a}"))
                .header("x-delivery-recipient-bucket", bob_kh.to_string())
                .body(Body::from(b"ephemeral-cose".to_vec()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_eph_ok, StatusCode::OK);
        assert_eq!(eph_j["delivered"], 1);
        let mut sse_body = sse_res.into_body();
        let mut collected = String::new();
        for _ in 0..3 {
            if let Some(Ok(frame)) = sse_body.frame().await
                && let Ok(bytes) = frame.into_data()
            {
                collected.push_str(&String::from_utf8_lossy(&bytes));
            }
        }
        assert!(collected.contains("dev.sorane.delivery.inbox.updated"));
        assert!(collected.contains("dev.sorane.delivery.receipt.issued"));
        assert!(collected.contains("dev.sorane.delivery.ephemeral.cose"));
        drop(sse_body);

        // 7. Real WebSocket test: delegated InboxRead-only token denied binary send over WS
        let now_sec = now_ms() / 1000;
        let alice_m = make_signed_manifest(
            &alice,
            1,
            vec![ManifestSigningKey {
                id: "#ws-reader".into(),
                alg: "ES256".into(),
                public_key_jwk: agent.public_jwk.clone(),
                expires_at: Some(now_sec + 3600),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.did.clone()),
                agent_label: Some("ws-reader".into()),
                scopes: Some(vec![DelegationScope::InboxRead]),
            }],
            None,
            None,
        );
        let (st_pm, _) = call_json(
            &app,
            Request::builder()
                .method("PUT")
                .uri(format!("/api/delivery/v1/manifests/{alice_kh}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::to_vec(&alice_m).unwrap()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_pm, StatusCode::OK);

        let del_vc = issue_delegation_credential(
            &alice,
            AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: alice.did.clone(),
                signing_key_id: "#ws-reader".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "ws-reader".into(),
                scopes: vec![DelegationScope::InboxRead],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms().saturating_sub(1000),
            now_ms() + 3_600_000,
        )
        .unwrap();
        let (_, ch_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={alice_kh}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let nonce = ch_j["nonce"].as_str().unwrap();
        let agent_kh = key_hash_from_did(&agent.did).unwrap();
        let sig = sign_cose_sign1(
            format!("{nonce}:{alice_kh}:{agent_kh}").as_bytes(),
            &agent,
            &format!("{}#agent", agent.did),
            &[],
            vec![],
        )
        .unwrap();
        let (st_ds, ds_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": alice.did,
                        "actor_did": agent.did,
                        "signing_key_id": "#ws-reader",
                        "nonce": nonce,
                        "sig": Base64UrlUnpadded::encode_string(&sig),
                        "delegation_vc": del_vc,
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ds, StatusCode::OK);
        let del_tok = ds_j["token"].as_str().unwrap().to_owned();

        // Spawn TCP server for live WebSocket upgrade test
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let app_srv = app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app_srv).await;
        });

        let mut stream = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
        let upgrade_req = format!(
            "GET /api/delivery/v1/inbox/stream HTTP/1.1\r\n\
             Host: {ws_addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Authorization: Bearer {del_tok}\r\n\r\n"
        );
        stream.write_all(upgrade_req.as_bytes()).await.unwrap();
        let mut resp_buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.unwrap();
            resp_buf.extend_from_slice(&tmp[..n]);
            if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&resp_buf).contains("101 Switching Protocols"));

        // Send a masked RFC 6455 binary frame (32-byte target bucket + 4-byte payload)
        let mut bin_payload = Vec::with_capacity(36);
        bin_payload.extend_from_slice(bob_kh.0.as_bytes());
        bin_payload.extend_from_slice(b"test");
        let mut frame = vec![0x82u8, 0x80u8 | (bin_payload.len() as u8), 0, 0, 0, 0];
        frame.extend_from_slice(&bin_payload);
        stream.write_all(&frame).await.unwrap();

        // Server responds with JSON text frame: insufficient_delegation_scope
        let mut hdr2 = [0u8; 2];
        stream.read_exact(&mut hdr2).await.unwrap();
        assert_eq!(hdr2[0] & 0x0f, 0x01); // text frame
        let plen = (hdr2[1] & 0x7f) as usize;
        let mut msg_bytes = vec![0u8; plen];
        stream.read_exact(&mut msg_bytes).await.unwrap();
        let ws_err: serde_json::Value = serde_json::from_slice(&msg_bytes).unwrap();
        assert_eq!(ws_err["error"], "insufficient_delegation_scope");

        // Send close frame
        stream.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await.unwrap();
    }

    #[tokio::test]
    async fn delegated_live_scope_reintersection_auth_session_and_threads_errors() {
        use send_crypto::delegation::issue_delegation_credential;
        use send_types::{
            ActorType, AgentDelegationSubject, DelegationConstraints, ManifestSigningKey,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
        let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap());
        let stream_hub = StreamHub::new();
        let app = build_router(AppState {
            store,
            stream_hub: stream_hub.clone(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        });

        let principal = Es256SigningKeyPair::generate().unwrap();
        let agent = Es256SigningKeyPair::generate().unwrap();
        let other = Es256SigningKeyPair::generate().unwrap();
        let principal_kh = key_hash_from_did(&principal.did).unwrap();
        let agent_kh = key_hash_from_did(&agent.did).unwrap();
        let other_kh = key_hash_from_did(&other.did).unwrap();
        let now_sec = now_ms() / 1000;

        // 1. post_auth_session delegated validation errors
        // Partial delegated fields -> 400
        let (st_part, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": principal.did,
                        "actor_did": agent.did,
                        "nonce": "n",
                        "sig": "s"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_part, StatusCode::BAD_REQUEST);

        let del_vc = issue_delegation_credential(
            &principal,
            AgentDelegationSubject {
                id: agent.did.clone(),
                principal_did: principal.did.clone(),
                signing_key_id: "#sub1".into(),
                encryption_key_id: None,
                actor_type: ActorType::AiAgent,
                agent_label: "bot".into(),
                scopes: vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
                constraints: Some(DelegationConstraints::default()),
                min_manifest_seq: Some(1),
                parent_delegation: None,
            },
            None,
            now_ms().saturating_sub(1000),
            now_ms() + 3_600_000,
        )
        .unwrap();

        // Missing manifest -> 401 delegation_revoked
        let (st_nm, nm_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": principal.did,
                        "actor_did": agent.did,
                        "signing_key_id": "#sub1",
                        "nonce": "n",
                        "sig": "s",
                        "delegation_vc": del_vc
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_nm, StatusCode::UNAUTHORIZED);
        assert_eq!(nm_j["error"], "delegation_revoked");

        // Publish manifest seq=1 with #sub1 having [InboxRead, InboxAck]
        let put_m = |seq: u64, scopes: Vec<DelegationScope>| {
            let m = make_signed_manifest(
                &principal,
                seq,
                vec![ManifestSigningKey {
                    id: "#sub1".into(),
                    alg: "ES256".into(),
                    public_key_jwk: agent.public_jwk.clone(),
                    expires_at: Some(now_sec + 3600),
                    actor_type: Some(ActorType::AiAgent),
                    actor_did: Some(agent.did.clone()),
                    agent_label: Some("bot".into()),
                    scopes: Some(scopes),
                }],
                None,
                None,
            );
            let app_c = app.clone();
            async move {
                let (st, _) = call_json(
                    &app_c,
                    Request::builder()
                        .method("PUT")
                        .uri(format!("/api/delivery/v1/manifests/{principal_kh}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::to_vec(&m).unwrap()))
                        .unwrap(),
                )
                .await;
                assert_eq!(st, StatusCode::OK);
            }
        };
        put_m(
            1,
            vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
        )
        .await;

        // Issue delegated session with [InboxRead, InboxAck]
        let (_, ch_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={principal_kh}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let nonce = ch_j["nonce"].as_str().unwrap();
        let sig = sign_cose_sign1(
            format!("{nonce}:{principal_kh}:{agent_kh}").as_bytes(),
            &agent,
            &format!("{}#sub1", agent.did),
            &[],
            vec![],
        )
        .unwrap();
        let (st_ds, ds_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "did": principal.did,
                        "actor_did": agent.did,
                        "signing_key_id": "#sub1",
                        "nonce": nonce,
                        "sig": Base64UrlUnpadded::encode_string(&sig),
                        "delegation_vc": del_vc
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ds, StatusCode::OK);
        let del_tok = ds_j["token"].as_str().unwrap().to_owned();

        // 2. Live scope re-intersection: narrow manifest subkey to [InboxRead] only
        put_m(2, vec![DelegationScope::InboxRead]).await;
        // GET /inbox still allowed (200)
        let (st_read, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox")
                .header("authorization", format!("Bearer {del_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_read, StatusCode::OK);
        // POST /inbox/ack now denied by live re-intersection (403 insufficient_delegation_scope)
        let (st_ack_403, ack_403_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/inbox/ack")
                .header("authorization", format!("Bearer {del_tok}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "envelope_ids": [] }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_ack_403, StatusCode::FORBIDDEN);
        assert_eq!(ack_403_j["error"], "insufficient_delegation_scope");

        // Narrow manifest subkey to disjoint [BlobUpload] -> empty live intersection -> 401 delegation_revoked
        put_m(3, vec![DelegationScope::BlobUpload]).await;
        let (st_rev, rev_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/inbox")
                .header("authorization", format!("Bearer {del_tok}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_rev, StatusCode::UNAUTHORIZED);
        assert_eq!(rev_j["error"], "delegation_revoked");

        // 3. Threads API error paths & full status transition state machine
        let tok_p = root_session_token(&app, &principal).await;
        let tok_o = root_session_token(&app, &other).await;

        // Invalid thread metadata -> 400
        let (st_tbad, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "thread_id": "x", "procedure": "" }).to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tbad, StatusCode::BAD_REQUEST);

        // Invalid participant -> 400
        let (st_tbp, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_valid_01",
                        "procedure": "proc",
                        "participants": ["not-a-hash"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tbp, StatusCode::BAD_REQUEST);

        // Create thread -> 201, duplicate -> 409
        let create_body = serde_json::json!({
            "thread_id": "thr_state_01",
            "procedure": "proc"
        })
        .to_string();
        let (st_tc1, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(create_body.clone()))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tc1, StatusCode::CREATED);
        let (st_tc2, _) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(create_body))
                .unwrap(),
        )
        .await;
        assert_eq!(st_tc2, StatusCode::CONFLICT);

        // invite_bucket with non-handoff -> 400 invite_requires_handoff
        let (st_inv_err, inv_err_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads/message")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_state_01",
                        "message_id": "msg_inv_bad",
                        "kind": "submission",
                        "envelope": "sdd1:x",
                        "invite_bucket": other_kh.to_string()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_inv_err, StatusCode::BAD_REQUEST);
        assert_eq!(inv_err_j["error"], "invite_requires_handoff");

        // Non-participant GET /threads & POST /threads/message -> 403; missing -> 404
        let (st_g403, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/threads?thread_id=thr_state_01")
                .header("authorization", format!("Bearer {tok_o}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_g403, StatusCode::FORBIDDEN);
        let (st_g404, _) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/threads?thread_id=thr_missing_99")
                .header("authorization", format!("Bearer {tok_p}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_g404, StatusCode::NOT_FOUND);

        // Full status transition cycle: clarification_request -> needs_clarification -> submission -> resubmitted -> validation_report -> handoff -> escalated -> acceptance -> accepted (sticky)
        for (mid, kind, expected_status, invite) in [
            (
                "msg_01",
                "clarification_request",
                "needs_clarification",
                None,
            ),
            ("msg_02", "submission", "resubmitted", None),
            ("msg_03", "validation_report", "resubmitted", None),
            ("msg_04", "handoff", "escalated", Some(other_kh.to_string())),
            ("msg_05", "acceptance", "accepted", None),
            ("msg_06", "clarification_request", "accepted", None),
        ] {
            let mut body = serde_json::json!({
                "thread_id": "thr_state_01",
                "message_id": mid,
                "kind": kind,
                "envelope": "sdd1:payload"
            });
            if let Some(inv) = invite {
                body["invite_bucket"] = serde_json::json!(inv);
            }
            let (st, j) = call_json(
                &app,
                Request::builder()
                    .method("POST")
                    .uri("/api/delivery/v1/threads/message")
                    .header("authorization", format!("Bearer {tok_p}"))
                    .header("content-type", "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::CREATED);
            assert_eq!(j["thread"]["status"], expected_status);
        }
        // Duplicate message_id -> 200 duplicate: true
        let (st_dmsg, dmsg_j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads/message")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({
                        "thread_id": "thr_state_01",
                        "message_id": "msg_01",
                        "kind": "clarification_request",
                        "envelope": "sdd1:payload"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(st_dmsg, StatusCode::OK);
        assert_eq!(dmsg_j["duplicate"], true);

        // GET /threads & GET /threads/list (no status filter)
        let (st_gt, gt_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/threads?thread_id=thr_state_01")
                .header("authorization", format!("Bearer {tok_o}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_gt, StatusCode::OK);
        assert_eq!(gt_j["items"].as_array().unwrap().len(), 6);

        let (st_tl, tl_j) = call_json(
            &app,
            Request::builder()
                .method("GET")
                .uri("/api/delivery/v1/threads/list")
                .header("authorization", format!("Bearer {tok_o}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(st_tl, StatusCode::OK);
        assert_eq!(tl_j["items"].as_array().unwrap().len(), 1);

        // 4. WebSocket first-frame challenge auth + receiving inbox_updated/receipt_issued/binary + sending binary
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = listener.local_addr().unwrap();
        let app_srv = app.clone();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app_srv).await;
        });

        let ws_hdrs = auth_headers(&app, &principal).await;
        let mut ws = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
        let up = format!(
            "GET /api/delivery/v1/inbox/stream HTTP/1.1\r\n\
             Host: {ws_addr}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(up.as_bytes()).await.unwrap();
        let mut rbuf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = ws.read(&mut tmp).await.unwrap();
            rbuf.extend_from_slice(&tmp[..n]);
            if rbuf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&rbuf).contains("101 Switching Protocols"));

        let auth_payload = serde_json::json!({
            "did": ws_hdrs[0].1,
            "nonce": ws_hdrs[1].1,
            "sig": ws_hdrs[2].1,
        })
        .to_string();
        let ab = auth_payload.as_bytes();
        let mut auth_frame = vec![0x81u8];
        if ab.len() < 126 {
            auth_frame.push(0x80 | (ab.len() as u8));
        } else {
            auth_frame.push(0x80 | 126);
            auth_frame.extend_from_slice(&(ab.len() as u16).to_be_bytes());
        }
        auth_frame.extend_from_slice(&[0, 0, 0, 0]);
        auth_frame.extend_from_slice(ab);
        ws.write_all(&auth_frame).await.unwrap();

        // Read auth_ok frame
        async fn read_ws_frame(s: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
            let mut h2 = [0u8; 2];
            s.read_exact(&mut h2).await.unwrap();
            let opcode = h2[0] & 0x0f;
            let len_code = (h2[1] & 0x7f) as usize;
            let len = if len_code == 126 {
                let mut ext = [0u8; 2];
                s.read_exact(&mut ext).await.unwrap();
                u16::from_be_bytes(ext) as usize
            } else {
                len_code
            };
            let mut data = vec![0u8; len];
            s.read_exact(&mut data).await.unwrap();
            (opcode, data)
        }
        let (op0, d0) = read_ws_frame(&mut ws).await;
        assert_eq!(op0, 1);
        let j0: serde_json::Value = serde_json::from_slice(&d0).unwrap();
        assert_eq!(j0["type"], "auth_ok");

        // Subscribe other_kh to verify binary send delivery, and publish events to principal_kh
        let mut other_rx = stream_hub.subscribe(other_kh).unwrap();
        let mut bin_send = Vec::with_capacity(36);
        bin_send.extend_from_slice(other_kh.0.as_bytes());
        bin_send.extend_from_slice(b"ping");
        let mut bf = vec![0x82u8, 0x80 | (bin_send.len() as u8), 0, 0, 0, 0];
        bf.extend_from_slice(&bin_send);
        ws.write_all(&bf).await.unwrap();
        let recv_other = other_rx.recv().await.unwrap();
        assert!(matches!(recv_other, StreamEvent::EphemeralCose(b) if b == b"ping"));

        // Publish InboxUpdated, ReceiptIssued, EphemeralCose to principal_kh and read all 3 WS frames
        let eid = EnvelopeId(Digest32::from_bytes([0x11; 32]));
        stream_hub.publish(
            &principal_kh,
            StreamEvent::InboxUpdated {
                recipient_bucket: principal_kh,
                envelope_ids: vec![eid],
                timestamp_ms: 100,
            },
        );
        stream_hub.publish(
            &principal_kh,
            StreamEvent::ReceiptIssued {
                recipient_bucket: principal_kh,
                envelope_ids: vec![eid],
                timestamp_ms: 101,
            },
        );
        stream_hub.publish(&principal_kh, StreamEvent::EphemeralCose(b"pong".to_vec()));

        let (op1, d1) = read_ws_frame(&mut ws).await;
        assert_eq!(op1, 1);
        assert!(String::from_utf8_lossy(&d1).contains("inbox_updated"));
        let (op2, d2) = read_ws_frame(&mut ws).await;
        assert_eq!(op2, 1);
        assert!(String::from_utf8_lossy(&d2).contains("receipt_issued"));
        let (op3, d3) = read_ws_frame(&mut ws).await;
        assert_eq!(op3, 2);
        assert_eq!(d3, b"pong");

        ws.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await.unwrap();
    }
}
