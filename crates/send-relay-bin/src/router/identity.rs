// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) struct GitProfile {
    provider: String,
    host: String,
    username: String,
    display_name: String,
    subject: String,
}

pub(super) async fn fetch_git_profile(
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
pub(super) struct BindAccountReq {
    provider: String,
    access_token: String,
    #[serde(default)]
    host: Option<String>,
    manifest: EndpointManifest,
}

pub(super) async fn post_bind_account(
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
pub(super) struct BindOidcAccountReq {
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

pub(super) async fn post_bind_account_oidc(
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
pub(super) struct AccountQuery {
    subject: String,
}

pub(super) async fn get_account(
    State(state): State<AppState>,
    Query(q): Query<AccountQuery>,
) -> Response {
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
pub(super) struct BindAliasRequest {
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
pub(super) struct AliasQuery {
    #[serde(default)]
    alias: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct DeleteAliasBody {
    #[serde(default, alias = "alias")]
    alias_key: Option<String>,
}

pub(super) async fn post_bind_alias(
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

pub(super) async fn delete_bind_alias(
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

pub(super) async fn get_resolve_alias(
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
