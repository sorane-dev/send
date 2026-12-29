// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) fn is_valid_storage_id(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(super) fn storage_bucket_summary(rec: &StorageBucketRecord) -> serde_json::Value {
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

pub(super) fn is_valid_custom_bucket_name(bucket: &str) -> bool {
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

pub(super) fn s3_config_from_bucket(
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

pub(super) fn is_valid_storage_prefix(prefix: &str) -> bool {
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

pub(super) fn s3_key_for_blob(blob_id: &BlobId, prefix: Option<&str>) -> String {
    match prefix
        .map(|p| p.trim_matches('/'))
        .filter(|p| !p.is_empty())
    {
        Some(p) => format!("{p}/blobs/{}", blob_id.0),
        None => format!("blobs/{}", blob_id.0),
    }
}

pub(super) async fn resolve_s3_config(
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

pub(super) fn is_custom_storage_endpoint(opts: &RouterOptions, s3: &S3PresignConfig) -> bool {
    normalize_custom_storage_origin(&s3.endpoint)
        .is_ok_and(|origin| opts.custom_storage_origins.contains(&origin))
}

pub(super) async fn pinned_https_client(request_url: &str) -> Result<reqwest::Client, ()> {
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

pub(super) async fn s3_request_client(
    opts: &RouterOptions,
    s3: &S3PresignConfig,
    request_url: &str,
) -> Result<reqwest::Client, ()> {
    if !is_custom_storage_endpoint(opts, s3) {
        return Ok(opts.http_client.clone());
    }
    pinned_https_client(request_url).await
}

pub(super) async fn s3_delete_blob_best_effort(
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

pub(super) fn xml_escape(s: &str) -> String {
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

pub(super) fn extract_xml_tag<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(xml[start..end].trim())
}

#[derive(Deserialize)]
pub(super) struct PresignUploadReq {
    blob_id: BlobId,
    size_bytes: u64,
    #[serde(default)]
    sha256_base64: Option<String>,
    #[serde(default)]
    recipients: Vec<KeyHash>,
    #[serde(default)]
    storage_id: Option<String>,
}

pub(super) const MAX_BLOB_RECIPIENTS: usize = 16;

pub(super) fn is_valid_sha256_base64(value: &str) -> bool {
    value.len() == 44
        && value.ends_with('=')
        && value[..43]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
}

pub(super) async fn post_presign_upload(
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

pub(super) async fn get_presign_download(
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
pub(super) struct MultipartInitReq {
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
pub(super) struct MultipartPartSpec {
    part_number: u32,
    #[serde(default)]
    part_size_bytes: Option<u64>,
    #[serde(default)]
    sha256_base64: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct MultipartPartReq {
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
pub(super) struct MultipartCompletePart {
    part_number: u32,
    etag: String,
}

#[derive(Deserialize)]
pub(super) struct MultipartCompleteReq {
    blob_id: BlobId,
    upload_id: String,
    #[serde(default)]
    parts: Vec<MultipartCompletePart>,
    #[serde(default)]
    storage_id: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct MultipartAbortReq {
    blob_id: BlobId,
    upload_id: String,
    #[serde(default)]
    storage_id: Option<String>,
}

pub(super) async fn post_multipart_init(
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

pub(super) async fn post_multipart_part_url(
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

pub(super) async fn post_multipart_complete(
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

pub(super) async fn post_multipart_abort(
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
pub(super) struct StorageBucketCreateReq {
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

pub(super) fn default_s3_region() -> String {
    "auto".into()
}

pub(super) fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
pub(super) struct StorageBucketIdReq {
    storage_id: Option<String>,
}

pub(super) async fn get_storage_buckets(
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

pub(super) async fn post_storage_bucket(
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

pub(super) async fn patch_storage_bucket(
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

pub(super) async fn delete_storage_bucket_body(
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

pub(super) async fn get_storage_bucket_by_id(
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

pub(super) async fn delete_storage_bucket_by_id(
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

pub(super) async fn put_fallback_blob(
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

pub(super) async fn get_fallback_blob(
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

pub(super) async fn delete_fallback_blob(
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
