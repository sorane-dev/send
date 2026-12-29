// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[derive(Deserialize)]
pub(super) struct ChallengeQuery {
    recipient_bucket: KeyHash,
    purpose: Option<String>,
}

pub(super) async fn get_challenge(
    State(state): State<AppState>,
    Query(q): Query<ChallengeQuery>,
) -> Response {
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
pub(super) struct SessionReq {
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

pub(super) async fn post_auth_session(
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

pub(super) fn succession_allowed(opts: &RouterOptions, cert: &KeySuccessionCert) -> bool {
    let state = |did| {
        opts.agility_policy
            .effective_algorithm_state(&did_alg_name(did).unwrap_or_default())
    };
    state(&cert.old_did).can_verify() && state(&cert.new_did).can_mint()
}

pub(super) fn manifest_allowed(opts: &RouterOptions, manifest: &EndpointManifest) -> bool {
    let state = opts
        .agility_policy
        .effective_algorithm_state(&did_alg_name(&manifest.subject_did).unwrap_or_default());
    match &manifest.successor {
        Some(cert) => state.can_verify() && succession_allowed(opts, cert),
        None => state.can_mint(),
    }
}

pub(super) async fn put_manifest(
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

pub(super) fn same_succession_cert(a: &KeySuccessionCert, b: &KeySuccessionCert) -> bool {
    a.old_did == b.old_did
        && a.new_did == b.new_did
        && a.issued_at == b.issued_at
        && a.old_sig == b.old_sig
        && a.new_sig == b.new_sig
}

#[derive(Clone, Copy)]
pub(super) struct ManifestRejection(&'static str);

pub(super) fn manifest_rejection(status: StatusCode, code: &'static str) -> Response {
    let mut response = err_json(status, code);
    response.extensions_mut().insert(ManifestRejection(code));
    response
}

// Multiple verified aliases can refer to the same already registered manifest.
// Only a byte-equivalent signed record may be reused. PUT still requires a new sequence.
pub(super) async fn ensure_binding_manifest(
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

pub(super) async fn store_manifest_checked(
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

pub(super) async fn get_manifest(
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
pub(super) struct ManifestSuccessionReq {
    cert: KeySuccessionCert,
    #[serde(default)]
    old_manifest: Option<EndpointManifest>,
    new_manifest: EndpointManifest,
    #[serde(default)]
    alias_keys: Vec<String>,
}

pub(super) async fn post_manifest_succeed(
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

pub(super) struct VerifiedSdJwt {
    pub(super) issuer: String,
    pub(super) claims: serde_json::Map<String, serde_json::Value>,
    pub(super) kb_nonce: String,
    pub(super) credential_digest: String,
}

pub(super) fn origin_from_url(raw: &str) -> Option<String> {
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    let origin = match parsed.port() {
        Some(p) => format!("{}://{host}:{p}", parsed.scheme()),
        None => format!("{}://{host}", parsed.scheme()),
    };
    Some(origin)
}

pub(super) fn verify_vc_jwt_with_keys(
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
pub(super) fn verify_es256_jwt_with_jwks(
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
pub(super) fn verify_sd_jwt_presentation(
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

pub(super) fn verify_sd_jwt_presentation_with_keys(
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

pub(super) fn intake_challenge_bucket(purpose: &str, bucket: &KeyHash) -> KeyHash {
    KeyHash(Digest32::from_bytes(
        Sha256::digest(format!(
            "sorane.delivery.{purpose}.v1:{}",
            bucket.0.to_hex()
        ))
        .into(),
    ))
}

pub(super) fn restricted_intake(manifest: &EndpointManifest) -> bool {
    manifest.submission_policy.as_ref().is_some_and(|policy| {
        policy.require_oid4vp
            || policy.min_trust_level.is_some()
            || policy.pow_difficulty.unwrap_or(0) != 0
            || policy.require_pqc_encryption == Some(true)
    })
}

pub(super) async fn permit_unproved_intake(state: &AppState, bucket: &KeyHash) -> bool {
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

pub(super) async fn post_signal(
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

pub(super) async fn disabled(state: &AppState, rec: &AliasBindingRecord) -> bool {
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

pub(super) async fn intake_trust(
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

pub(super) async fn enforce_intake_policy(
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
