// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) fn require_admin_auth(
    opts: &RouterOptions,
    headers: &HeaderMap,
) -> Result<String, Response> {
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

pub(super) fn check_suspended_response(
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

pub(super) fn record_access_audit_rust(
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
pub(super) struct AdminTakedownReq {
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

pub(super) async fn post_admin_takedown(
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
pub(super) struct AdminDisputeRestoreReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    case_ref: String,
}

pub(super) async fn post_admin_dispute_restore(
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
pub(super) struct AdminSuspendReq {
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

pub(super) async fn post_admin_suspend(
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
pub(super) struct AdminUnsuspendReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
}

pub(super) async fn delete_admin_suspend(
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
pub(super) struct AdminLegalHoldReq {
    target_kind: ComplianceTargetKind,
    target_id: String,
    case_ref: String,
    #[serde(default)]
    hold_days: Option<u64>,
}

pub(super) async fn post_admin_legal_hold(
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
pub(super) struct AdminDisclosureReq {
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

pub(super) async fn post_admin_disclosure_export(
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

pub(super) async fn get_admin_audit_log(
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

pub(super) fn lifecycle_state_str(st: send_crypto::agility::LifecycleState) -> &'static str {
    use send_crypto::agility::LifecycleState;
    match st {
        LifecycleState::Preferred => "preferred",
        LifecycleState::Allowed => "allowed",
        LifecycleState::VerifyOnly => "verify-only",
        LifecycleState::Denied => "denied",
    }
}

#[derive(Deserialize)]
pub(super) struct CryptoPostureQuery {
    format: Option<String>,
}

pub(super) async fn get_admin_crypto_posture(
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

pub(super) async fn get_admin_crypto_readiness(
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
