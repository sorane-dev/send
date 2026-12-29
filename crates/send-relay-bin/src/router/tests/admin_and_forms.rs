use super::*;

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
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
async fn admin_crypto_readiness_tracks_live_manifest_telemetry_and_external_deps() {
    let dir = std::env::temp_dir().join(format!(
        "send-crypto-readiness-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let store = Arc::new(SqliteRelayStore::open(&dir).unwrap());
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key: Arc::new(SigningKeyPair::generate_es256().unwrap()),
        s3_presign: None,
        max_blob_bytes_per_key: 16 * 1024 * 1024,
        relay_public_url: "https://relay.example.test".into(),
        blind_read_token: None,
        notification_hosts: HashSet::new(),
    };
    let opts = RouterOptions {
        admin_auth_token: Some("rust-admin-secret".into()),
        ..Default::default()
    };
    let app = build_router_with_options(state, opts);

    // 1. Unauthorized without bearer token
    let (st_unauth, _) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/internal/admin/crypto-readiness")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);

    // 2. Publish a classical ES256 + X-Wing manifest
    let classical_root = Es256SigningKeyPair::generate().unwrap();
    let classical_manifest = make_signed_manifest(&classical_root, 1, vec![], None, None);
    let classical_kh = key_hash_from_did(&classical_root.did).unwrap();
    let (st_put, _) = call_json(
        &app,
        Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/manifests/{classical_kh}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::to_string(&classical_manifest).unwrap(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_put, StatusCode::OK);

    // 3. Query /internal/admin/crypto-readiness
    let (st_ok, body) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/internal/admin/crypto-readiness")
            .header("authorization", "Bearer rust-admin-secret")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);
    assert_eq!(body["ok"], true);
    assert_eq!(body["telemetry"]["by_category"]["signing"]["ES256"], 1);
    assert_eq!(body["quantum_vulnerable_observations"], 1);
    assert!(
        body["external_standard_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["id"] == "webauthn-passkey-p256")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn shelter_box_static_site_and_online_forms_flow() {
    use sha2::Digest;

    let tmp_root = std::env::temp_dir().join(format!(
        "sorane-shelter-box-test-{}-{}",
        std::process::id(),
        now_ms()
    ));
    std::fs::create_dir_all(tmp_root.join("app")).unwrap();
    std::fs::create_dir_all(tmp_root.join("spot")).unwrap();
    std::fs::write(tmp_root.join("app/index.html"), b"<h1>Shelter App</h1>").unwrap();
    std::fs::write(tmp_root.join("spot/index.html"), b"<h1>Spot Form</h1>").unwrap();
    std::fs::write(tmp_root.join("spot/app.js"), b"console.log('ok');").unwrap();
    std::fs::write(tmp_root.join(".secret"), b"must-not-serve").unwrap();

    let store: Arc<dyn RelayStore> = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
    let relay_url = "https://shelter.example.jp/api/delivery/v1".to_string();
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: 10 * 1024 * 1024,
        relay_public_url: relay_url.clone(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    };
    let app = build_router_with_options(
        state,
        RouterOptions {
            static_site_dir: Some(tmp_root.clone()),
            ..RouterOptions::default()
        },
    );

    // 1. Directory without trailing slash redirects (308), directory with slash serves index.html
    let redir = app
        .clone()
        .oneshot(Request::builder().uri("/spot").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(redir.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(redir.headers().get(header::LOCATION).unwrap(), "/spot/");

    let ok_html = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/spot/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_html.status(), StatusCode::OK);
    assert_eq!(
        ok_html.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/html; charset=utf-8"
    );
    assert_eq!(
        ok_html
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );
    let body = ok_html.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body.as_ref(), b"<h1>Spot Form</h1>");

    let ok_js = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/spot/app.js")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_js.status(), StatusCode::OK);
    assert_eq!(
        ok_js.headers().get(header::CONTENT_TYPE).unwrap(),
        "text/javascript; charset=utf-8"
    );

    // 2. Hidden files, path traversal, API paths, and POST must never serve static files
    for blocked in ["/.secret", "/spot/../.secret", "/api/delivery/v1/nope"] {
        let r = app
            .clone()
            .oneshot(Request::builder().uri(blocked).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            r.status(),
            StatusCode::NOT_FOUND,
            "path {blocked} must be 404"
        );
    }
    let bad_method = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/spot/")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);

    // 3. Publish and fetch signed online form at /api/delivery/v1/forms/{id}
    let owner = Es256SigningKeyPair::generate().unwrap();
    let other = Es256SigningKeyPair::generate().unwrap();
    let owner_kh = key_hash_from_did(&owner.did).unwrap();
    let owner_enc = EncryptionPrivateKey::generate_xwing("#enc-1");
    let now_sec = now_ms() / 1000;
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: owner.did.clone(),
            seq: 1,
            updated_at: now_sec,
            expires_at: now_sec + 3600,
            signing_keys: vec![],
            encryption_keys: vec![ManifestEncryptionKey {
                id: "#enc-1".into(),
                alg: "X-Wing".into(),
                public_key_jwk: owner_enc.public_jwk().clone(),
                role: None,
                status: None,
                decrypt_only_until: None,
                holder_label: None,
            }],
            relays: vec![RelayEndpoint {
                provider: "custom".into(),
                url: relay_url.clone(),
                priority: 1,
            }],
            submission_policy: None,
            crypto_capabilities: None,
            successor: None,
            proof: None,
        },
        &owner,
    )
    .unwrap();
    let (st_m, _) = call_json(
        &app,
        Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/manifests/{owner_kh}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&manifest).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_m, StatusCode::OK);

    let form_json = serde_json::json!({
        "schema": "sorane.spot.form.v2",
        "rosterId": "rst_shelter_1",
        "receiverDid": owner.did.as_str(),
        "relay": relay_url,
        "title": "避難所登録",
        "procedure": { "id": "shelter-evacuee-bcp-v1", "version": "1.0.0" },
        "fields": [{ "id": "full_name", "label": "氏名", "type": "text", "required": true }]
    });
    let signed_form = sign_cose_sign1(
        serde_json::to_vec(&form_json).unwrap().as_slice(),
        &owner,
        &format!("{}#root", owner.did.as_str()),
        &[],
        vec![],
    )
    .unwrap();
    let token = format!(
        "sorane-spot:{}",
        Base64UrlUnpadded::encode_string(&signed_form)
    );
    let token_digest = sha2::Sha256::digest(token.as_bytes());
    let mut id_bytes = [0u8; 64];
    id_bytes[..32].copy_from_slice(&hex::decode(owner_kh.to_string()).unwrap());
    id_bytes[32..].copy_from_slice(&token_digest);
    let form_id = Base64UrlUnpadded::encode_string(&id_bytes);

    // Non-owner PUT must fail with 403
    let other_hdrs = auth_headers(&app, &other).await;
    let mut bad_put = Request::builder()
        .method("PUT")
        .uri(format!("/api/delivery/v1/forms/{form_id}"))
        .header("content-type", "text/plain; charset=utf-8");
    for (k, v) in other_hdrs {
        bad_put = bad_put.header(k, v);
    }
    let (st_bad, _) = call_json(&app, bad_put.body(Body::from(token.clone())).unwrap()).await;
    assert_eq!(st_bad, StatusCode::FORBIDDEN);

    // Owner PUT succeeds (201) and GET returns stored form + expires_at
    let owner_hdrs = auth_headers(&app, &owner).await;
    let mut ok_put = Request::builder()
        .method("PUT")
        .uri(format!("/api/delivery/v1/forms/{form_id}"))
        .header("content-type", "text/plain; charset=utf-8");
    for (k, v) in owner_hdrs {
        ok_put = ok_put.header(k, v);
    }
    let (st_put, put_j) = call_json(&app, ok_put.body(Body::from(token.clone())).unwrap()).await;
    assert_eq!(st_put, StatusCode::CREATED);
    assert_eq!(put_j["id"], form_id);

    let (st_get, get_j) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/forms/{form_id}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_get, StatusCode::OK);
    assert_eq!(get_j["did"], owner.did.as_str());
    assert_eq!(get_j["token"], token);
    assert!(get_j["expires_at"].as_u64().unwrap() > now_ms());

    let _ = std::fs::remove_dir_all(&tmp_root);
}

#[tokio::test]
async fn status_list_publish_and_public_fetch_flow() {
    let store: Arc<dyn RelayStore> = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let app = build_router_with_options(
        AppState {
            store: store.clone(),
            stream_hub: StreamHub::new(),
            relay_key: Arc::new(SigningKeyPair::generate_es256().unwrap()),
            s3_presign: None,
            max_blob_bytes_per_key: 10 * 1024 * 1024,
            relay_public_url: "https://municipality.example.jp/api/delivery/v1".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        },
        RouterOptions::default(),
    );

    let owner = Es256SigningKeyPair::generate().unwrap();
    let other = Es256SigningKeyPair::generate().unwrap();
    let owner_kh = key_hash_from_did(&owner.did).unwrap();
    let list_id = "risai-2026";
    let uri = format!("/api/delivery/v1/status-lists/{owner_kh}/{list_id}");
    let now_sec = now_ms() / 1000;

    let make_sl_jwt = |kp: &Es256SigningKeyPair, lst: &str| {
        let hdr = Base64UrlUnpadded::encode_string(
            serde_json::json!({
                "alg": "ES256",
                "typ": "statuslist+jwt",
                "kid": format!("{}#root", kp.did.as_str()),
            })
            .to_string()
            .as_bytes(),
        );
        let payload = Base64UrlUnpadded::encode_string(
            serde_json::json!({
                "iss": kp.did.as_str(),
                "sub": format!("https://municipality.example.jp{uri}"),
                "iat": now_sec,
                "exp": now_sec + 3600,
                "status_list": { "bits": 1, "lst": lst },
            })
            .to_string()
            .as_bytes(),
        );
        let signing_input = format!("{hdr}.{payload}");
        let sig = kp.sign(signing_input.as_bytes()).unwrap();
        format!("{signing_input}.{}", Base64UrlUnpadded::encode_string(&sig))
    };

    let jwt_v1 = make_sl_jwt(&owner, "eJxjYGBgAAAABAAB");

    // 1. Non-owner PUT -> 403
    let other_hdrs = auth_headers(&app, &other).await;
    let mut bad_owner_req = Request::builder()
        .method("PUT")
        .uri(&uri)
        .header("content-type", "application/statuslist+jwt");
    for (k, v) in other_hdrs {
        bad_owner_req = bad_owner_req.header(k, v);
    }
    let (st_owner, _) = call_json(
        &app,
        bad_owner_req.body(Body::from(jwt_v1.clone())).unwrap(),
    )
    .await;
    assert_eq!(st_owner, StatusCode::FORBIDDEN);

    // 2. Tampered JWT signature -> 400 (deterministically flip a byte so it never collides)
    let jwt_parts: Vec<&str> = jwt_v1.split('.').collect();
    let mut bad_sig_bytes = Base64UrlUnpadded::decode_vec(jwt_parts[2]).unwrap();
    bad_sig_bytes[0] ^= 0x01;
    let tampered = format!(
        "{}.{}.{}",
        jwt_parts[0],
        jwt_parts[1],
        Base64UrlUnpadded::encode_string(&bad_sig_bytes)
    );
    let owner_hdrs = auth_headers(&app, &owner).await;
    let mut bad_sig_req = Request::builder()
        .method("PUT")
        .uri(&uri)
        .header("content-type", "application/statuslist+jwt");
    for (k, v) in owner_hdrs {
        bad_sig_req = bad_sig_req.header(k, v);
    }
    let (st_sig, _) = call_json(&app, bad_sig_req.body(Body::from(tampered)).unwrap()).await;
    assert_eq!(st_sig, StatusCode::BAD_REQUEST);

    // 3. Valid owner PUT -> 201 Created
    let owner_hdrs = auth_headers(&app, &owner).await;
    let mut ok_put = Request::builder()
        .method("PUT")
        .uri(&uri)
        .header("content-type", "application/statuslist+jwt");
    for (k, v) in owner_hdrs {
        ok_put = ok_put.header(k, v);
    }
    let (st_put, put_j) = call_json(&app, ok_put.body(Body::from(jwt_v1.clone())).unwrap()).await;
    assert_eq!(st_put, StatusCode::CREATED);
    assert_eq!(put_j["ok"], true);
    assert_eq!(put_j["content_type"], "application/statuslist+jwt");

    // 4. Unauthenticated public GET returns exact JWT + Cache-Control + nosniff
    let resp_v1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_v1.status(), StatusCode::OK);
    assert_eq!(
        resp_v1.headers().get("content-type").unwrap(),
        "application/statuslist+jwt"
    );
    assert_eq!(
        resp_v1.headers().get("cache-control").unwrap(),
        "public, max-age=300"
    );
    assert_eq!(
        resp_v1.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    let body_v1 = axum::body::to_bytes(resp_v1.into_body(), 1024 * 64)
        .await
        .unwrap();
    assert_eq!(std::str::from_utf8(&body_v1).unwrap(), jwt_v1);

    // 5. Updating the same list_id (e.g. after reinspection revocation) replaces stored list
    let jwt_v2 = make_sl_jwt(&owner, "eJxjZGBgAAAABQAC");
    let owner_hdrs2 = auth_headers(&app, &owner).await;
    let mut put_v2 = Request::builder()
        .method("PUT")
        .uri(&uri)
        .header("content-type", "application/statuslist+jwt");
    for (k, v) in owner_hdrs2 {
        put_v2 = put_v2.header(k, v);
    }
    let (st_put2, _) = call_json(&app, put_v2.body(Body::from(jwt_v2.clone())).unwrap()).await;
    assert_eq!(st_put2, StatusCode::CREATED);

    let resp_v2 = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(&uri)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp_v2.status(), StatusCode::OK);
    let body_v2 = axum::body::to_bytes(resp_v2.into_body(), 1024 * 64)
        .await
        .unwrap();
    assert_eq!(std::str::from_utf8(&body_v2).unwrap(), jwt_v2);
}
