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
    CoseSigner, SigningKeyPair, key_hash_from_did, verify_cose_sign1, verify_es256_jwk,
    verify_key_succession, verify_ml_dsa_65_jwk, verify_ml_dsa_87_jwk, verify_signed_manifest,
};
use send_crypto::delegation::{compute_effective_scopes, verify_delegation_credential};
#[cfg(test)]
use send_crypto::receipt::verify_receipt_credential;
use send_crypto::receipt::{issue_receipt_credential, verify_receipt_credential_with_policy};
use send_crypto::sigv4::{S3PresignConfig, presign_s3_url, sign_s3_request_with_query};
use send_relay_core::audit::{CryptoAuditEvent, CryptoAuditLog};
use send_relay_core::compliance::{
    AccessAuditEventType, AccessAuditRecord, ClientNetworkInfo, ComplianceStore,
    ComplianceTargetKind, DEFAULT_ACCESS_LOG_TTL_MS, LegalHoldRecord, MemoryComplianceStore,
    SuspensionRecord, seal_access_network_info, verify_admin_audit_chain,
};
use send_relay_core::directory::{
    GbizAccountType, extract_gbiz_account_type, is_blind_alias, normalize_alias_key,
    parse_corporate_alias_key, verify_oid4vp_kb_jwt_strict,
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
    pub relay_key: Arc<SigningKeyPair>,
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
    pub audit_public_jwk: Option<PublicJwk>,
    pub agility_policy: send_crypto::agility::AgilityPolicy,
    pub audit_profile: &'static str,
    pub access_log_ttl_ms: u64,
    pub appeal_url: Option<String>,
    pub allow_public_submit: bool,
    pub allowed_recipient_buckets: Option<HashSet<String>>,
    pub compliance: Arc<dyn ComplianceStore>,
    pub tee_provider: Option<Arc<dyn TeeAttestationProvider>>,
    pub tenant_auth_tokens: HashMap<String, String>,
    pub trusted_issuer_jwks: HashMap<String, Vec<PublicJwk>>,
    pub allowed_git_hosts: HashSet<String>,
    pub organization_policy: crate::org_alias::OrganizationPolicy,
    pub ssf: Option<crate::signals::Receiver>,
    pub oidc_keys: crate::signals::Issuers,
    pub oidc_audience: Option<String>,
    pub oidc_issuers: HashMap<String, Vec<String>>,
    pub rate_limit_per_min: u32,
    pub trust_proxy: bool,
    pub http_client: reqwest::Client,
    pub custom_storage_cipher: Option<Arc<StorageCredentialCipher>>,
    pub custom_storage_origins: HashSet<String>,
    pub audit_log: Arc<CryptoAuditLog>,
    pub static_site_dir: Option<std::path::PathBuf>,
}

impl Default for RouterOptions {
    fn default() -> Self {
        Self {
            storage_kind: "sqlite".into(),
            immutable: false,
            maintenance_auth_token: None,
            admin_auth_token: None,
            access_log_enc_key: None,
            audit_public_jwk: None,
            agility_policy: send_crypto::agility::AgilityPolicy::default(),
            audit_profile: "compat-default",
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
            organization_policy: Default::default(),
            ssf: None,
            oidc_keys: HashMap::new(),
            oidc_audience: None,
            oidc_issuers: HashMap::new(),
            rate_limit_per_min: 120,
            trust_proxy: false,
            http_client: default_http_client(),
            custom_storage_cipher: None,
            custom_storage_origins: HashSet::new(),
            audit_log: Arc::new(CryptoAuditLog::default()),
            static_site_dir: None,
        }
    }
}

fn public_jwk_alg_name(jwk: &PublicJwk) -> Option<String> {
    match jwk {
        PublicJwk::Ec { crv, .. } if crv == "P-256" => Some("ES256".to_string()),
        PublicJwk::Akp { alg, .. } if !alg.trim().is_empty() => Some(alg.clone()),
        _ => None,
    }
}

fn did_alg_name(did: &DidJwk) -> Option<String> {
    did.decode_public_jwk()
        .ok()
        .and_then(|jwk| public_jwk_alg_name(&jwk))
}

fn active_profile_label(opts: &RouterOptions) -> &'static str {
    opts.audit_profile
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
    Json(serde_json::json!({ "issuer": state.relay_key.did() }))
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
        .attest(state.relay_key.did().as_str(), nonce, ms)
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
        let mut guard = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

fn sign_webhook_hmac_hex(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    hex::encode(mac.finalize().into_bytes())
}

mod admin;
mod blobs;
mod identity;
mod inbox;
mod manifests;
mod threads_and_forms;

pub use self::admin::CryptoAlgorithmTelemetry;
use self::admin::*;
pub use self::blobs::normalize_custom_storage_origin;
use self::blobs::*;
use self::identity::*;
use self::inbox::*;
use self::manifests::*;
use self::threads_and_forms::*;

pub fn build_router(state: AppState) -> Router {
    build_router_with_options(state, RouterOptions::default())
}

pub fn build_router_with_options(state: AppState, options: RouterOptions) -> Router {
    let rate_limit_state = state.clone();
    let limiter = Arc::new(RateLimiter::new(options.rate_limit_per_min.max(1), 60_000));
    let delegated_sessions = Arc::new(DelegatedSessionStore);
    let online_forms = Arc::new(OnlineFormStore::default());
    let status_lists = Arc::new(StatusListStore::default());
    let has_static_site = options.static_site_dir.is_some();
    let options = Arc::new(options);
    let fallback_blob_router = Router::new()
        .route(
            "/api/delivery/v1/blobs/{blob_id}",
            put(put_fallback_blob)
                .get(get_fallback_blob)
                .delete(delete_fallback_blob),
        )
        .layer(DefaultBodyLimit::max(MAX_FALLBACK_BLOB_BYTES + 1024 * 1024));

    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/internal/maintenance/storage",
            post(post_internal_maintenance_storage),
        )
        .route("/internal/admin/takedown", post(post_admin_takedown))
        .route(
            "/internal/admin/dispute-restore",
            post(post_admin_dispute_restore),
        )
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
        .route(
            "/internal/admin/crypto-readiness",
            get(get_admin_crypto_readiness),
        )
        .route(
            "/internal/admin/crypto-posture",
            get(get_admin_crypto_posture),
        )
        .route(
            "/api/delivery/v1/admin/crypto-posture",
            get(get_admin_crypto_posture),
        )
        .route("/api/delivery/v1/self/export", get(get_self_export))
        .route("/api/delivery/v1/self", axum::routing::delete(delete_self))
        .route("/api/delivery/v1/ssf/push", post(post_signal))
        .route("/api/delivery/v1/receipt-issuer", get(get_receipt_issuer))
        .route("/api/delivery/v1/attestation", get(get_attestation))
        .route("/api/delivery/v1/challenge", get(get_challenge))
        .route("/api/delivery/v1/auth/session", post(post_auth_session))
        .route(
            "/api/delivery/v1/forms/{id}",
            get(get_online_form).put(put_online_form),
        )
        .route(
            "/api/delivery/v1/status-lists/{owner_bucket}/{list_id}",
            get(get_status_list).put(put_status_list),
        )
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
        .route("/api/delivery/v1/aliases/resolve", get(get_resolve_alias));

    if has_static_site {
        router = router.fallback(serve_static_site);
    }

    router
        .layer(middleware::from_fn_with_state(
            rate_limit_state,
            api_rate_limit,
        ))
        .layer(middleware::from_fn(cors_and_security_headers))
        .layer(Extension(limiter))
        .layer(Extension(delegated_sessions))
        .layer(Extension(online_forms))
        .layer(Extension(status_lists))
        .layer(Extension(Arc::new(CryptoAlgorithmTelemetry::default())))
        .layer(Extension(options))
        .with_state(state)
}

#[cfg(test)]
#[path = "router/tests.rs"]
mod tests;
