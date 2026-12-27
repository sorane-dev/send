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
    let sealed_res = if let Some(ref pub_jwk) = opts.audit_public_jwk {
        send_relay_core::compliance::seal_access_network_info_with_public_jwk(
            &net,
            pub_jwk,
            &opts.agility_policy,
        )
    } else {
        seal_access_network_info(&net, opts.access_log_enc_key.as_deref())
    };
    if let Ok(sealed) = sealed_res {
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
    #[serde(default)]
    dispute_hold: bool,
    #[serde(default)]
    restore_after_ms: Option<u64>,
    #[serde(default)]
    waiting_period_ms: Option<u64>,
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
    let now = now_ms();
    let active_holds = opts
        .compliance
        .get_active_legal_holds(req.target_kind, &target_id, now);
    let mut deleted = false;
    if !req.dispute_hold && active_holds.is_empty() {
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
    }
    let restore_after_ms = if req.dispute_hold {
        req.restore_after_ms.or_else(|| {
            req.waiting_period_ms
                .filter(|&w| w > 0)
                .map(|w| now.saturating_add(w))
        })
    } else {
        None
    };
    opts.compliance.put_suspension(SuspensionRecord {
        target_kind: req.target_kind,
        target_id: target_id.clone(),
        reason_code: reason_code.clone(),
        legal_basis: req.legal_basis,
        case_ref: req.case_ref.clone(),
        appeal_url: req.appeal_url.or_else(|| opts.appeal_url.clone()),
        takedown: true,
        dispute_hold: req.dispute_hold,
        restore_after_ms,
        created_at: now,
        expires_at: None,
    });
    let action = if req.dispute_hold {
        "dispute_hold"
    } else {
        "takedown"
    };
    let audit = opts.compliance.append_admin_audit(
        action.into(),
        actor,
        Some(req.target_kind),
        Some(target_id),
        req.case_ref,
        Some(serde_json::json!({
            "reason_code": reason_code,
            "deleted": deleted,
            "dispute_hold": req.dispute_hold,
            "restore_after_ms": restore_after_ms,
        })),
        now,
    );
    Json(serde_json::json!({
        "ok": true,
        "deleted": deleted,
        "dispute_hold": req.dispute_hold,
        "restore_after_ms": restore_after_ms,
        "audit_seq": audit.seq,
        "entry_hash": audit.entry_hash,
    }))
    .into_response()
}

#[derive(Deserialize)]
struct AdminDisputeRestoreReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    case_ref: String,
}

async fn post_admin_dispute_restore(
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    Json(req): Json<AdminDisputeRestoreReq>,
) -> Response {
    let actor = match require_admin_auth(&opts, &headers) {
        Ok(a) => a,
        Err(resp) => return resp,
    };
    let target_id = req.target_id.trim().to_owned();
    let case_ref = req.case_ref.trim().to_owned();
    if target_id.is_empty() || case_ref.is_empty() {
        return err_json(StatusCode::BAD_REQUEST, "invalid_dispute_restore_request");
    }
    let now = now_ms();
    let Some(existing) = opts
        .compliance
        .get_suspension(req.target_kind, &target_id, now)
    else {
        return err_json(StatusCode::CONFLICT, "not_under_dispute_hold");
    };
    if !existing.dispute_hold {
        return err_json(StatusCode::CONFLICT, "not_under_dispute_hold");
    }
    if let Some(restore_after) = existing.restore_after_ms
        && now < restore_after
    {
        return (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "dispute_hold_waiting_period_active",
                "restore_after_ms": restore_after,
            })),
        )
            .into_response();
    }
    let restored = opts
        .compliance
        .delete_suspension(req.target_kind, &target_id);
    let audit = opts.compliance.append_admin_audit(
        "dispute_restore".into(),
        actor,
        Some(req.target_kind),
        Some(target_id),
        Some(case_ref),
        Some(serde_json::json!({
            "restored": restored,
            "previous_reason_code": existing.reason_code,
        })),
        now,
    );
    Json(serde_json::json!({
        "ok": true,
        "restored": restored,
        "audit_seq": audit.seq,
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
        dispute_hold: false,
        restore_after_ms: None,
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

/// Live in-memory observer tracking cryptographic algorithm usage across relay traffic
/// for NSA / OMB M-26-15 PQC readiness and sunsetting validation.
#[derive(Default)]
pub struct CryptoAlgorithmTelemetry {
    counts:
        Mutex<std::collections::BTreeMap<&'static str, std::collections::BTreeMap<String, u64>>>,
}

impl CryptoAlgorithmTelemetry {
    pub fn record(&self, category: &'static str, alg: &str) {
        if let Ok(mut guard) = self.counts.lock() {
            let entry = guard.entry(category).or_default();
            *entry.entry(alg.to_string()).or_insert(0) += 1;
        }
    }

    pub fn snapshot_json(&self, policy: &send_crypto::agility::AgilityPolicy) -> serde_json::Value {
        use send_crypto::agility::{CryptoFamily, LifecycleState, algorithm_families_and_level};
        let categories = ["kem", "signing", "aead", "kdf", "hash"];
        let guard = self.counts.lock().unwrap_or_else(|e| e.into_inner());
        let mut total: u64 = 0;
        let mut verify_only: u64 = 0;
        let mut denied: u64 = 0;
        let mut quantum_vulnerable: u64 = 0;
        let mut by_category = serde_json::Map::new();
        for cat in categories {
            let mut cat_map = serde_json::Map::new();
            if let Some(algs) = guard.get(cat) {
                for (alg, &count) in algs {
                    cat_map.insert(alg.clone(), serde_json::json!(count));
                    total += count;
                    let (_, level) = algorithm_families_and_level(alg);
                    if level == 0 {
                        quantum_vulnerable += count;
                    }
                    match policy.effective_algorithm_state(alg) {
                        LifecycleState::VerifyOnly => verify_only += count,
                        LifecycleState::Denied => denied += count,
                        _ => {}
                    }
                }
            }
            by_category.insert(cat.to_string(), serde_json::Value::Object(cat_map));
        }

        let all_families = [
            (CryptoFamily::Sha2, "sha2"),
            (CryptoFamily::Sha3, "sha3"),
            (CryptoFamily::Blake3, "blake3"),
            (CryptoFamily::Aes, "aes"),
            (CryptoFamily::Camellia, "camellia"),
            (CryptoFamily::ChaCha20, "chacha20"),
            (CryptoFamily::EcdsaP256, "ecdsaP256"),
            (CryptoFamily::EcdhP256, "ecdhP256"),
            (CryptoFamily::X25519, "x25519"),
            (CryptoFamily::MlKem, "mlKem"),
            (CryptoFamily::MlDsa, "mlDsa"),
            (CryptoFamily::FnDsa, "fnDsa"),
            (CryptoFamily::SlhDsa, "slhDsa"),
        ];
        let mut sunset_ready: Vec<&str> = Vec::new();
        for (fam, name) in all_families {
            if policy.family_state(fam) == LifecycleState::VerifyOnly {
                let mut seen = false;
                for algs in guard.values() {
                    for (alg, &count) in algs {
                        if count > 0 {
                            let (fams, _) = algorithm_families_and_level(alg);
                            if fams.contains(&fam) {
                                seen = true;
                                break;
                            }
                        }
                    }
                    if seen {
                        break;
                    }
                }
                if !seen {
                    sunset_ready.push(name);
                }
            }
        }

        serde_json::json!({
            "total_observations": total,
            "by_category": by_category,
            "verify_only_observations": verify_only,
            "denied_observations": denied,
            "quantum_vulnerable_observations": quantum_vulnerable,
            "sunset_ready_families": sunset_ready,
        })
    }
}

fn lifecycle_state_str(st: send_crypto::agility::LifecycleState) -> &'static str {
    use send_crypto::agility::LifecycleState;
    match st {
        LifecycleState::Preferred => "preferred",
        LifecycleState::Allowed => "allowed",
        LifecycleState::VerifyOnly => "verify-only",
        LifecycleState::Denied => "denied",
    }
}

#[derive(Deserialize)]
struct CryptoPostureQuery {
    format: Option<String>,
}

async fn get_admin_crypto_posture(
    Extension(opts): Extension<Arc<RouterOptions>>,
    Query(q): Query<CryptoPostureQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(resp) = require_admin_auth(&opts, &headers) {
        return resp;
    }
    let Ok(snapshot) = opts.audit_log.snapshot(now_ms()) else {
        return err_json(StatusCode::SERVICE_UNAVAILABLE, "crypto_audit_unavailable");
    };
    if q.format.as_deref() == Some("jsonl") {
        return (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "application/x-ndjson; charset=utf-8")],
            snapshot.to_jsonl(),
        )
            .into_response();
    }
    Json(serde_json::json!({
        "ok": true,
        "profile": active_profile_label(&opts),
        "summary": snapshot.summarize(),
        "events": snapshot.list_events(),
    }))
    .into_response()
}

async fn get_admin_crypto_readiness(
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(telemetry): Extension<Arc<CryptoAlgorithmTelemetry>>,
    headers: HeaderMap,
) -> Response {
    use send_crypto::agility::CryptoFamily;
    if let Err(resp) = require_admin_auth(&opts, &headers) {
        return resp;
    }
    let p = &opts.agility_policy;
    let snap = telemetry.snapshot_json(p);
    let qv = snap["quantum_vulnerable_observations"]
        .as_u64()
        .unwrap_or(0);
    Json(serde_json::json!({
        "ok": true,
        "active_policy": {
            "families": {
                "sha2": lifecycle_state_str(p.family_state(CryptoFamily::Sha2)),
                "sha3": lifecycle_state_str(p.family_state(CryptoFamily::Sha3)),
                "blake3": lifecycle_state_str(p.family_state(CryptoFamily::Blake3)),
                "aes": lifecycle_state_str(p.family_state(CryptoFamily::Aes)),
                "camellia": lifecycle_state_str(p.family_state(CryptoFamily::Camellia)),
                "chacha20": lifecycle_state_str(p.family_state(CryptoFamily::ChaCha20)),
                "ecdsaP256": lifecycle_state_str(p.family_state(CryptoFamily::EcdsaP256)),
                "ecdhP256": lifecycle_state_str(p.family_state(CryptoFamily::EcdhP256)),
                "x25519": lifecycle_state_str(p.family_state(CryptoFamily::X25519)),
                "mlKem": lifecycle_state_str(p.family_state(CryptoFamily::MlKem)),
                "mlDsa": lifecycle_state_str(p.family_state(CryptoFamily::MlDsa)),
                "fnDsa": lifecycle_state_str(p.family_state(CryptoFamily::FnDsa)),
                "slhDsa": lifecycle_state_str(p.family_state(CryptoFamily::SlhDsa)),
            },
            "minQuantumSecurityLevel": p.min_quantum_security_level,
        },
        "telemetry": snap,
        "quantum_vulnerable_observations": qv,
        "external_standard_dependencies": [
            {
                "id": "webauthn-passkey-p256",
                "component": "WebAuthn / FIDO2 Passkey Assertion & PRF",
                "algorithm": "ES256 (ECDSA P-256)",
                "status": "external-standard-fixed",
                "mitigation": "Client-side Vault wrapping uses 256-bit symmetric AES-256-GCM/Camellia-256-GCM with optional PQC recovery key; track FIDO2/WebAuthn PQC authenticator rollout."
            },
            {
                "id": "tls-server-certificate-chain",
                "component": "Edge / Transport PKI Certificates",
                "algorithm": "TLS 1.3 + X25519MLKEM768 hybrid KEX (classical leaf/CA certs until WebPKI PQC)",
                "status": "external-standard-fixed",
                "mitigation": "End-to-end COSE envelopes use ML-KEM-1024 / X-Wing + ML-DSA-87 / SLH-DSA-256f independently of transport PKI."
            }
        ],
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

fn succession_allowed(opts: &RouterOptions, cert: &KeySuccessionCert) -> bool {
    let state = |did| {
        opts.agility_policy
            .effective_algorithm_state(&did_alg_name(did).unwrap_or_default())
    };
    state(&cert.old_did).can_verify() && state(&cert.new_did).can_mint()
}

fn manifest_allowed(opts: &RouterOptions, manifest: &EndpointManifest) -> bool {
    let state = opts
        .agility_policy
        .effective_algorithm_state(&did_alg_name(&manifest.subject_did).unwrap_or_default());
    match &manifest.successor {
        Some(cert) => state.can_verify() && succession_allowed(opts, cert),
        None => state.can_mint(),
    }
}

async fn put_manifest(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    Extension(telemetry): Extension<Arc<CryptoAlgorithmTelemetry>>,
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
    let ms = now_ms();
    let prof_label = active_profile_label(&opts);
    let subj_alg = did_alg_name(&manifest.subject_did);
    if verify_signed_manifest(&manifest, sec).is_err() {
        opts.audit_log.record(
            CryptoAuditEvent::new(ms, "manifest_put", "denied", prof_label)
                .with_alg(subj_alg)
                .with_error("invalid_manifest_signature")
                .with_bucket(&key_hash_str),
        );
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest_signature");
    }
    if !manifest_allowed(&opts, &manifest) {
        opts.audit_log.record(
            CryptoAuditEvent::new(ms, "manifest_put", "denied", prof_label)
                .with_alg(subj_alg)
                .with_error("manifest_policy_denied")
                .with_bucket(&key_hash_str),
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "invalid_manifest", "reason": "manifest_policy_denied",
                "detail": "Signing algorithm denied by active agility policy"
            })),
        )
            .into_response();
    }
    let Ok(actual_hash) = key_hash_from_did(&manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_subject_did");
    };
    if actual_hash != key_hash {
        opts.audit_log.record(
            CryptoAuditEvent::new(ms, "manifest_put", "denied", prof_label)
                .with_alg(subj_alg)
                .with_error("key_hash_mismatch")
                .with_bucket(&key_hash_str),
        );
        return err_json(StatusCode::BAD_REQUEST, "key_hash_mismatch");
    }
    if let Err(resp) = store_manifest_checked(&state, &key_hash, &manifest).await {
        opts.audit_log.record(
            CryptoAuditEvent::new(ms, "manifest_put", "denied", prof_label)
                .with_alg(subj_alg)
                .with_error(
                    resp.extensions()
                        .get::<ManifestRejection>()
                        .map_or("manifest_store_rejected", |r| r.0),
                )
                .with_bucket(&key_hash_str),
        );
        return resp;
    }
    opts.audit_log.record(
        CryptoAuditEvent::new(ms, "manifest_put", "allowed", prof_label)
            .with_alg(subj_alg)
            .with_bucket(&key_hash_str),
    );
    // Record live manifest crypto algorithms for NSA / OMB M-26-15 readiness reporting.
    if let Ok(root_jwk) = manifest.subject_did.decode_public_jwk() {
        let root_alg = match root_jwk {
            PublicJwk::Ec { crv, .. } if crv == "P-256" => "ES256".to_string(),
            PublicJwk::Akp { alg, .. } => alg,
            _ => "unknown".to_string(),
        };
        telemetry.record("signing", &root_alg);
    }
    for ek in &manifest.encryption_keys {
        if ek.status != Some(send_types::EncryptionKeyStatus::Retiring) {
            telemetry.record("kem", &ek.alg);
        }
    }
    let caps = manifest.crypto_capabilities.as_ref();
    let aeads = caps.and_then(|c| c.aead.as_deref()).unwrap_or(&[]);
    if aeads.is_empty() {
        telemetry.record("aead", "AES-256-GCM");
    } else {
        for a in aeads {
            telemetry.record("aead", a);
        }
    }
    let kdfs = caps.and_then(|c| c.kdf.as_deref()).unwrap_or(&[]);
    if kdfs.is_empty() {
        telemetry.record("kdf", "hkdf-sha256");
    } else {
        for k in kdfs {
            telemetry.record("kdf", k);
        }
    }
    let hashes = caps.and_then(|c| c.hash.as_deref()).unwrap_or(&[]);
    if hashes.is_empty() {
        telemetry.record("hash", "sha-256");
    } else {
        for h in hashes {
            telemetry.record("hash", h);
        }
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

#[derive(Clone, Copy)]
struct ManifestRejection(&'static str);

fn manifest_rejection(status: StatusCode, code: &'static str) -> Response {
    let mut response = err_json(status, code);
    response.extensions_mut().insert(ManifestRejection(code));
    response
}

// Multiple verified aliases can refer to the same already registered manifest.
// Only a byte-equivalent signed record may be reused. PUT still requires a new sequence.
async fn ensure_binding_manifest(
    state: &AppState,
    key_hash: &KeyHash,
    manifest: &EndpointManifest,
) -> Result<(), Response> {
    match state.store.get_manifest(key_hash).await {
        Ok(Some(existing)) if &existing == manifest => Ok(()),
        Ok(_) => store_manifest_checked(state, key_hash, manifest).await,
        Err(_) => Err(manifest_rejection(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
        )),
    }
}

async fn store_manifest_checked(
    state: &AppState,
    key_hash: &KeyHash,
    manifest: &EndpointManifest,
) -> Result<(), Response> {
    if let Ok(Some(existing)) = state.store.get_manifest(key_hash).await {
        if existing.subject_did != manifest.subject_did {
            return Err(manifest_rejection(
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
                return Err(manifest_rejection(
                    StatusCode::CONFLICT,
                    "manifest_already_succeeded",
                ));
            }
        }
    }
    match state.store.put_manifest(key_hash, manifest).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(manifest_rejection(
            StatusCode::CONFLICT,
            "stale_manifest_seq",
        )),
        Err(_) => Err(manifest_rejection(
            StatusCode::INTERNAL_SERVER_ERROR,
            "store_error",
        )),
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
    Extension(opts): Extension<Arc<RouterOptions>>,
    State(state): State<AppState>,
    Path(key_hash): Path<KeyHash>,
    Json(req): Json<ManifestSuccessionReq>,
) -> Response {
    if verify_key_succession(&req.cert).is_err() || !succession_allowed(&opts, &req.cert) {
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
    if verify_signed_manifest(&req.new_manifest, sec).is_err()
        || !manifest_allowed(&opts, &req.new_manifest)
    {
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

    opts.audit_log.record(
        CryptoAuditEvent::new(
            ms,
            "manifest_succeed",
            "allowed",
            active_profile_label(&opts),
        )
        .with_alg(did_alg_name(&req.cert.new_did))
        .with_bucket(&key_hash.to_string()),
    );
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

fn verify_vc_jwt_with_keys(
    jwt: &str,
    oidc_keys: &HashMap<String, Vec<serde_json::Value>>,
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
    let alg = header
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or("unsupported_jwt_alg")?;
    if !matches!(alg, "ES256" | "RS256" | "ML-DSA-65" | "ML-DSA-87") {
        return Err("unsupported_jwt_alg");
    }
    let kid = header.get("kid").and_then(|v| v.as_str());
    let payload_val: serde_json::Value =
        serde_json::from_slice(&payload_bytes).map_err(|_| "malformed_jwt")?;
    let claims = payload_val.as_object().cloned().ok_or("malformed_jwt")?;
    let iss = claims
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or("missing_issuer")?
        .to_owned();
    let raw_keys: Vec<serde_json::Value> = if let Some(keys) = oidc_keys.get(&iss)
        && !keys.is_empty()
    {
        keys.clone()
    } else if let Some(keys) = trusted_issuer_jwks.get(&iss)
        && !keys.is_empty()
    {
        keys.iter()
            .filter_map(|k| serde_json::to_value(k).ok())
            .collect()
    } else {
        return Err("untrusted_issuer");
    };
    if raw_keys.is_empty() {
        return Err("untrusted_issuer");
    }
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
    let verified = raw_keys.iter().any(|k| {
        if let Some(h_kid) = kid
            && let Some(k_kid) = k.get("kid").and_then(|v| v.as_str())
            && k_kid != h_kid
        {
            return false;
        }
        match alg {
            "ES256" => {
                k.get("kty").and_then(|v| v.as_str()) == Some("EC")
                    && k.get("crv").and_then(|v| v.as_str()) == Some("P-256")
                    && serde_json::from_value::<PublicJwk>(k.clone()).is_ok_and(|jwk| {
                        verify_es256_jwk(&jwk, signing_input.as_bytes(), &sig_bytes).is_ok()
                    })
            }
            "RS256" => {
                use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
                if k.get("kty").and_then(|v| v.as_str()) != Some("RSA") {
                    return false;
                }
                let decode = |field: &str| {
                    k.get(field)
                        .and_then(|v| v.as_str())
                        .and_then(|s| Base64UrlUnpadded::decode_vec(s).ok())
                };
                let (Some(n), Some(e)) = (decode("n"), decode("e")) else {
                    return false;
                };
                RsaPublicKeyComponents { n, e }
                    .verify(
                        &RSA_PKCS1_2048_8192_SHA256,
                        signing_input.as_bytes(),
                        &sig_bytes,
                    )
                    .is_ok()
            }
            "ML-DSA-65" => {
                k.get("kty").and_then(|v| v.as_str()) == Some("AKP")
                    && k.get("alg").and_then(|v| v.as_str()) == Some("ML-DSA-65")
                    && serde_json::from_value::<PublicJwk>(k.clone()).is_ok_and(|jwk| {
                        verify_ml_dsa_65_jwk(&jwk, signing_input.as_bytes(), &sig_bytes).is_ok()
                    })
            }
            "ML-DSA-87" => {
                k.get("kty").and_then(|v| v.as_str()) == Some("AKP")
                    && k.get("alg").and_then(|v| v.as_str()) == Some("ML-DSA-87")
                    && serde_json::from_value::<PublicJwk>(k.clone()).is_ok_and(|jwk| {
                        verify_ml_dsa_87_jwk(&jwk, signing_input.as_bytes(), &sig_bytes).is_ok()
                    })
            }
            _ => false,
        }
    });
    if !verified {
        return Err("invalid_issuer_signature");
    }
    Ok((iss, claims))
}

#[cfg(test)]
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
    let header: serde_json::Value =
        serde_json::from_slice(&header_bytes).map_err(|_| "malformed_jwt")?;
    if header.get("alg").and_then(|v| v.as_str()) != Some("ES256") {
        return Err("unsupported_jwt_alg");
    }
    verify_vc_jwt_with_keys(jwt, &HashMap::new(), trusted_issuer_jwks, now_sec)
}

#[cfg(test)]
fn verify_sd_jwt_presentation(
    sd_jwt: &str,
    expected_holder_did: &DidJwk,
    expected_audiences: &[&str],
    trusted_issuer_jwks: &HashMap<String, Vec<PublicJwk>>,
    accepted_vc_types: &[String],
    now_sec: u64,
) -> Result<VerifiedSdJwt, &'static str> {
    verify_sd_jwt_presentation_with_keys(
        sd_jwt,
        expected_holder_did,
        expected_audiences,
        &HashMap::new(),
        trusted_issuer_jwks,
        accepted_vc_types,
        now_sec,
    )
}

fn verify_sd_jwt_presentation_with_keys(
    sd_jwt: &str,
    expected_holder_did: &DidJwk,
    expected_audiences: &[&str],
    oidc_keys: &HashMap<String, Vec<serde_json::Value>>,
    trusted_issuer_jwks: &HashMap<String, Vec<PublicJwk>>,
    accepted_vc_types: &[String],
    now_sec: u64,
) -> Result<VerifiedSdJwt, &'static str> {
    if oidc_keys.is_empty() && trusted_issuer_jwks.is_empty() {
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
        verify_vc_jwt_with_keys(issuer_jwt, oidc_keys, trusted_issuer_jwks, now_sec)?;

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

async fn post_signal(
    State(state): State<AppState>,
    Extension(opts): Extension<Arc<RouterOptions>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(config) = opts.ssf.as_ref() else {
        return err_json(StatusCode::NOT_FOUND, "not_found");
    };
    crate::signals::receive(
        config,
        state.store.as_ref(),
        &headers,
        &body,
        now_ms() / 1000,
    )
    .await
}

async fn disabled(state: &AppState, rec: &AliasBindingRecord) -> bool {
    if rec.attestation.kind != "oidc" {
        return false;
    }
    let (Some(issuer), Some(sub)) = (&rec.attestation.issuer, &rec.oidc_subject) else {
        return false;
    };
    match state.store.account_signal(issuer, sub).await {
        Ok(signal) => signal.is_some_and(|s| s.disabled),
        Err(_) => true,
    }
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
    if let Some(rec) = &binding
        && disabled(state, rec).await
    {
        return Ok(Some(TrustLevel::SelfAsserted));
    }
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
                    "detail": "The signed recipient policy requires PQC encryption (X-Wing or ML-KEM-1024) for every key wrap.",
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
    let verified = verify_sd_jwt_presentation_with_keys(
        presentation,
        &auth.did,
        &aud_refs,
        &opts.oidc_keys,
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
    opts.audit_log.record(
        CryptoAuditEvent::new(ms, "blob_put", "allowed", active_profile_label(&opts))
            .with_alg(did_alg_name(&auth.did))
            .with_bucket(&caller.to_string()),
    );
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
            opts.audit_log.record(
                CryptoAuditEvent::new(
                    now_ms(),
                    "blob_delete",
                    "allowed",
                    active_profile_label(&opts),
                )
                .with_alg(did_alg_name(&auth.did))
                .with_bucket(&auth.bucket.to_string()),
            );
            Json(serde_json::json!({
                "ok": true,
                "blob_id": blob_id,
                "deleted": true,
            }))
            .into_response()
        }
        Ok(BlobAckOutcome::Retained) => {
            opts.audit_log.record(
                CryptoAuditEvent::new(
                    now_ms(),
                    "blob_delete",
                    "allowed",
                    active_profile_label(&opts),
                )
                .with_alg(did_alg_name(&auth.did))
                .with_bucket(&auth.bucket.to_string()),
            );
            Json(serde_json::json!({
                "ok": true,
                "blob_id": blob_id,
                "deleted": false,
                "retained": true,
            }))
            .into_response()
        }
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
    recipient_receipts: HashMap<EnvelopeId, serde_json::Value>,
    #[serde(default)]
    recipient_receipt: Option<serde_json::Value>,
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
    if verify_signed_manifest(&req.manifest, sec).is_err()
        || !manifest_allowed(&opts, &req.manifest)
    {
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
    if let Err(resp) = ensure_binding_manifest(&state, &key_hash, &req.manifest).await {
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
                oidc_subject: None,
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
    opts.audit_log.record(
        CryptoAuditEvent::new(ms, "oidc_bind", "allowed", active_profile_label(&opts))
            .with_alg(did_alg_name(&record.did))
            .with_bucket(&key_hash.to_string()),
    );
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
    #[serde(default, alias = "alias")]
    alias_key: Option<String>,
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
    if verify_signed_manifest(&req.manifest, sec).is_err()
        || !manifest_allowed(&opts, &req.manifest)
    {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    }
    if auth.did != req.manifest.subject_did {
        return err_json(StatusCode::FORBIDDEN, "manifest_owner_mismatch");
    }
    let Ok(key_hash) = key_hash_from_did(&req.manifest.subject_did) else {
        return err_json(StatusCode::BAD_REQUEST, "invalid_manifest");
    };
    let Some((issuer, claims)) = crate::signals::oidc(&req.id_token, &opts, sec) else {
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
    match state.store.account_signal(&issuer, sub).await {
        Ok(Some(signal)) if signal.disabled => {
            return err_json(StatusCode::FORBIDDEN, "oidc_account_disabled");
        }
        Err(_) => return err_json(StatusCode::SERVICE_UNAVAILABLE, "signal_store_error"),
        _ => {}
    }
    let requested_alias = req.alias_key.as_deref().and_then(normalize_alias_key);
    if req.alias_key.is_some() && requested_alias.is_none() {
        return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
    }
    let subject = if req.provider == "google"
        && let Some(ref em) = email
    {
        format!("google:email:{em}")
    } else if req.provider == "gbizid" {
        let acct_type = extract_gbiz_account_type(&claims);
        if acct_type.is_none()
            && (claims.contains_key("corporate_number")
                || requested_alias
                    .as_deref()
                    .is_some_and(|a| a.starts_with("corp:jp:")))
        {
            opts.audit_log.record(
                CryptoAuditEvent::new(ms, "oidc_bind", "denied", active_profile_label(&opts))
                    .with_alg(did_alg_name(&req.manifest.subject_did))
                    .with_error("gbizid_account_type_required")
                    .with_bucket(&key_hash.to_string()),
            );
            return err_json(StatusCode::FORBIDDEN, "gbizid_account_type_required");
        }
        if acct_type == Some(GbizAccountType::Entry) {
            opts.audit_log.record(
                CryptoAuditEvent::new(ms, "oidc_bind", "denied", active_profile_label(&opts))
                    .with_alg(did_alg_name(&req.manifest.subject_did))
                    .with_error("gbizid_entry_not_allowed")
                    .with_bucket(&key_hash.to_string()),
            );
            return err_json(StatusCode::FORBIDDEN, "gbizid_entry_not_allowed");
        }
        if acct_type == Some(GbizAccountType::Member)
            && !requested_alias
                .as_deref()
                .and_then(parse_corporate_alias_key)
                .is_some_and(|(_, dept)| dept.is_some())
        {
            opts.audit_log.record(
                CryptoAuditEvent::new(ms, "oidc_bind", "denied", active_profile_label(&opts))
                    .with_alg(did_alg_name(&req.manifest.subject_did))
                    .with_error("gbizid_member_requires_department")
                    .with_bucket(&key_hash.to_string()),
            );
            return err_json(StatusCode::FORBIDDEN, "gbizid_member_requires_department");
        }
        if let Some(corp_no) = claims.get("corporate_number").and_then(|v| v.as_str()) {
            let Some((norm_corp, None)) = parse_corporate_alias_key(&format!("corp:jp:{corp_no}"))
            else {
                return err_json(StatusCode::FORBIDDEN, "invalid_corporate_number");
            };
            if let Some(ref want) = requested_alias {
                if let Some((want_corp, want_dept)) = parse_corporate_alias_key(want) {
                    if want_corp != norm_corp {
                        return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
                    }
                    if let Some(d) = want_dept {
                        format!("corp:jp:{norm_corp}#{d}")
                    } else {
                        format!("corp:jp:{norm_corp}")
                    }
                } else {
                    return err_json(StatusCode::FORBIDDEN, "alias_key_mismatch");
                }
            } else {
                format!("corp:jp:{norm_corp}")
            }
        } else {
            format!(
                "{}:sub:{}:{}",
                req.provider,
                Base64UrlUnpadded::encode_string(issuer.as_bytes()),
                Base64UrlUnpadded::encode_string(sub.as_bytes())
            )
        }
    } else {
        format!(
            "{}:sub:{}:{}",
            req.provider,
            Base64UrlUnpadded::encode_string(issuer.as_bytes()),
            Base64UrlUnpadded::encode_string(sub.as_bytes())
        )
    };
    if subject.starts_with("corp:jp:") {
        match opts
            .organization_policy
            .allows(&subject, &issuer, sub)
            .await
        {
            Some(true) => {}
            Some(false) => {
                return err_json(
                    StatusCode::FORBIDDEN,
                    "organization_alias_authorization_required",
                );
            }
            None => {
                return err_json(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "organization_alias_authorization_unavailable",
                );
            }
        }
    }
    if let Err(resp) = ensure_binding_manifest(&state, &key_hash, &req.manifest).await {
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
                oidc_subject: Some(sub.into()),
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
    opts.audit_log.record(
        CryptoAuditEvent::new(ms, "oidc_bind", "allowed", active_profile_label(&opts))
            .with_alg(did_alg_name(&record.did))
            .with_bucket(&key_hash.to_string()),
    );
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
            if disabled(&state, &alias).await {
                return err_json(StatusCode::NOT_FOUND, "account_not_found");
            }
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
        if verify_signed_manifest(manifest, sec).is_err() || !manifest_allowed(&opts, manifest) {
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
            let Ok(verified) = verify_sd_jwt_presentation_with_keys(
                sd_jwt,
                &auth_did,
                &aud_refs,
                &opts.oidc_keys,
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
            if let Some((expected, dept)) = parse_corporate_alias_key(&alias_key) {
                let exact = verified.claims.get("alias_key").and_then(|v| v.as_str())
                    == Some(alias_key.as_str());
                let corp = [
                    "corporate_number",
                    "company_number",
                    "corp_id",
                    "legal_entity_id",
                ]
                .iter()
                .find_map(|key| verified.claims.get(*key).filter(|v| !v.is_null()));
                let matches = match corp {
                    Some(value) => value
                        .as_str()
                        .and_then(|s| parse_corporate_alias_key(&format!("corp:jp:{s}")))
                        .is_some_and(|(n, d)| n == expected && d.is_none()),
                    None => exact,
                };
                if !matches || (dept.is_some() && !exact) {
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
            let self_assertable = alias_key.starts_with("local:")
                || alias_key.starts_with("note:")
                || is_blind_alias(&alias_key);
            if req
                .trust_level
                .is_some_and(|level| level != TrustLevel::SelfAsserted)
                || req.kb_jwt.is_some()
                || req.attestation.is_some()
                || !self_assertable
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
        && let Err(resp) = ensure_binding_manifest(&state, &auth_bucket, manifest).await
    {
        return resp;
    }

    let record = AliasBindingRecord {
        oidc_subject: None,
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
    if disabled(&state, &rec).await {
        return err_json(StatusCode::NOT_FOUND, "alias_not_found");
    }
    let manifest = state.store.get_manifest(&rec.key_hash).await.ok().flatten();
    let verified = rec.attestation.verification_version == Some(2)
        && rec.trust_level != TrustLevel::SelfAsserted;
    let mut body = serde_json::Map::new();
    body.insert("alias_key".into(), serde_json::json!(rec.alias_key));
    body.insert("did".into(), serde_json::json!(rec.did));
    body.insert("key_hash".into(), serde_json::json!(rec.key_hash));
    body.insert(
        "trust_level".into(),
        serde_json::json!(if verified {
            rec.trust_level
        } else {
            TrustLevel::SelfAsserted
        }),
    );
    if verified {
        body.insert("verified_name".into(), serde_json::json!(rec.display_name));
        if let Some(ref domain) = rec.org_domain {
            body.insert("org_domain".into(), serde_json::json!(domain));
        }
    }
    if let Some(ref tid) = rec.tenant_id {
        body.insert("tenant_id".into(), serde_json::json!(tid));
    }
    body.insert("attestation".into(), serde_json::json!(rec.attestation));
    body.insert("updated_at".into(), serde_json::json!(rec.updated_at));
    body.insert("manifest".into(), serde_json::json!(manifest));
    Json(serde_json::Value::Object(body)).into_response()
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

const ONLINE_FORM_TOKEN_MAX_BYTES: usize = 64 * 1024;
const ONLINE_FORMS_PER_PUBLISHER: usize = 64;
const ONLINE_FORM_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone)]
struct PublishedOnlineForm {
    did: String,
    token: String,
    expires_at: u64,
}

#[derive(Default)]
struct OnlineFormStore {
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

fn parse_online_form_id(id: &str) -> Option<(String, String)> {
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

async fn get_online_form(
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

async fn put_online_form(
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
    let Some(encoded_cose) = token.strip_prefix("sorane-spot:") else {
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
    let form_relay = form.get("relay").and_then(|v| v.as_str()).unwrap_or("");
    let valid_recipient = verified.kid.as_deref() == Some(expected_kid.as_str())
        && form.get("schema").and_then(|v| v.as_str()) == Some("sorane.spot.form.v2")
        && form.get("receiverDid").and_then(|v| v.as_str()) == Some(auth.did.as_str())
        && form.get("procedure").is_some_and(|v| v.is_object())
        && manifest.subject_did.as_str() == auth.did.as_str()
        && manifest.relays.len() == 1
        && manifest.relays[0].url == form_relay
        && matches!(
            manifest.relays[0].provider.as_str(),
            "cloudflare" | "custom"
        );
    if !valid_recipient {
        return err_json(StatusCode::BAD_REQUEST, "invalid_form_recipient");
    }
    let ms = now_ms();
    let now_sec = ms / 1000;
    let form_expires_ms = match form.get("expiresAt") {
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

fn static_content_type(path: &std::path::Path) -> &'static str {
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

async fn serve_static_site(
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

const STATUS_LISTS_PER_OWNER: usize = 32;
const STATUS_LIST_MAX_BYTES: usize = 256 * 1024;
const STATUS_LIST_MAX_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
const STATUS_LIST_JWT_CT: &str = "application/statuslist+jwt";
const STATUS_LIST_CWT_CT: &str = "application/statuslist+cwt";

#[derive(Clone)]
struct PublishedStatusList {
    content_type: String,
    body: Vec<u8>,
    sha256: String,
    expires_at: u64,
}

#[derive(Default)]
struct StatusListStore {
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

fn valid_status_list_key(owner_bucket: &str, list_id: &str) -> bool {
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

async fn get_status_list(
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

async fn put_status_list(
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
