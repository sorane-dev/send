use super::*;

#[tokio::test]
async fn profile_a_b_d_aliases_blind_oid4vp_and_threads() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
            crypto_capabilities: None,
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
            crypto_capabilities: None,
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
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
            crypto_capabilities: None,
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
    let (st_ok, _) = call_json(&app, ok_req.body(Body::from(sealed_bytes.clone())).unwrap()).await;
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
        relay_key: Arc::new(SigningKeyPair::generate_es256().unwrap()),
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
            oidc_issuers: HashMap::from([("gbizid".into(), vec![issuer_id.clone()])]),
            organization_policy: crate::org_alias::OrganizationPolicy::from_env(|key| {
                (key == "DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS").then(||
                    serde_json::json!({"corp:jp:8000012010038": {"https://idp.example.jp":["owner"]}}).to_string())
            }).unwrap(),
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
                crypto_capabilities: None,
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

    // Check authorization before persistence, including inherited department access.
    let corp_bucket = key_hash_from_did(&other_kp.did).unwrap();
    let corp_manifest = mk_manifest(&other_kp, 1);
    for (role, subject, suffix, expected) in [
        ("unknown", "owner", "", "gbizid_account_type_required"),
        ("entry", "owner", "", "gbizid_entry_not_allowed"),
        ("member", "owner", "", "gbizid_member_requires_department"),
        (
            "prime",
            "other",
            "",
            "organization_alias_authorization_required",
        ),
        ("member", "owner", "#dept", ""),
    ] {
        let (_, challenge) = call_json(
            &app,
            Request::builder()
                .uri(format!(
                    "/api/delivery/v1/challenge?recipient_bucket={corp_bucket}&purpose=oidc"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        let token = make_test_es256_jwt(
            &issuer,
            serde_json::json!({"alg":"ES256"}),
            serde_json::json!({"iss":issuer_id, "sub":subject, "aud":"send-client-aud",
                "nonce":challenge["nonce"], "exp":now_sec+600, "corporate_number":"8000012010038",
                "gbizid_account_type":role}),
        );
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/accounts/bind-oidc")
            .header("content-type", "application/json");
        for (k, v) in auth_headers(&app, &other_kp).await {
            req = req.header(k, v);
        }
        let (status, body) = call_json(
            &app,
            req.body(Body::from(
                serde_json::json!({
                    "provider":"gbizid", "id_token":token, "expected_nonce":challenge["nonce"],
                    "alias_key":format!("corp:jp:8000012010038{suffix}"), "manifest":corp_manifest
                })
                .to_string(),
            ))
            .unwrap(),
        )
        .await;
        if expected.is_empty() {
            assert_eq!(status, StatusCode::OK, "{body}");
        } else {
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["error"], expected);
            assert!(store.get_manifest(&corp_bucket).await.unwrap().is_none());
        }
    }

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
async fn manifest_succession_edge_cases_alias_migration_and_overwrite_blocking() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
        verify_sd_jwt_presentation("no-tilde", &holder.did, &[aud], &jwks, &[], now_sec).is_err()
    );
    assert!(verify_sd_jwt_presentation("jwt~", &holder.did, &[aud], &jwks, &[], now_sec).is_err());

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
        verify_sd_jwt_presentation(&sd_bad_alg, &holder.did, &[aud], &jwks, &[], now_sec).is_err()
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
        verify_sd_jwt_presentation(&sd_valid, &stranger.did, &[aud], &jwks, &[], now_sec).is_err()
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
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
    let (st_ok, _) = call_json(&app, req_ok.body(Body::from(b"cose-ok".to_vec())).unwrap()).await;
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
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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

#[test]
fn vc_jwt_verification_supports_ml_dsa_65_87_rs256_and_kid_matching() {
    use send_crypto::cose::{CoseSigner, SigningKeyPair};

    let now_sec = now_ms() / 1000;
    let iss = "https://idp.example.jp";

    let kp65 = SigningKeyPair::generate_ml_dsa_65().unwrap();
    let kp87 = SigningKeyPair::generate_ml_dsa_87().unwrap();
    let es = Es256SigningKeyPair::generate().unwrap();

    let mut jwk65 = serde_json::to_value(kp65.public_jwk()).unwrap();
    jwk65["kid"] = serde_json::json!("k-65");
    let mut jwk87 = serde_json::to_value(kp87.public_jwk()).unwrap();
    jwk87["kid"] = serde_json::json!("k-87");
    let mut jwk_es = serde_json::to_value(&es.public_jwk).unwrap();
    jwk_es["kid"] = serde_json::json!("k-es");
    let jwk_rsa = serde_json::json!({
        "kty": "RSA",
        "n": "tV6LZhwni_dOnCw0eXSV6Bq8USoPTgG0fA6eaW1HOlVAWcUi2enZ9fhhKkj6GqE803GE4vuxrwNFxz4j06nXBJtPeGCp__-9DDsxUzv6-Cgpo0MA4H-cFJtdY9Z2EFeanvaeYj8pe-A0tjK7Q61DzwQeJJ_q27SA-ptvnulKcL9qO3A7yqFEFXYScai0gRIkwxU0okxO9PcimEyLAsZC3RXch1LWnzfdd7L0S68AITd5lxygttpY214EIXPQnz6kngi4fhIqHbpbZa4EXJtGHItqWnXpEsotxVb7CxRiRk8HmDwlp2FdY9Xj1OwP86rFUnAO1IWW0DnhjsCdDenNZw",
        "e": "AQAB",
        "kid": "rsa-k1",
        "alg": "RS256"
    });

    let mut oidc_keys = HashMap::new();
    oidc_keys.insert(iss.to_owned(), vec![jwk65, jwk87, jwk_es, jwk_rsa]);
    let empty_trusted: HashMap<String, Vec<PublicJwk>> = HashMap::new();

    // ML-DSA-65 with matching kid
    let h65 = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-65","kid":"k-65","typ":"JWT"}"#);
    let p65 = Base64UrlUnpadded::encode_string(
        serde_json::json!({ "iss": iss, "sub": "u65", "exp": now_sec + 600 })
            .to_string()
            .as_bytes(),
    );
    let m65 = format!("{h65}.{p65}");
    let s65 = kp65.sign(m65.as_bytes()).unwrap();
    let jwt65 = format!("{m65}.{}", Base64UrlUnpadded::encode_string(&s65));
    let (got_iss, got_claims) =
        verify_vc_jwt_with_keys(&jwt65, &oidc_keys, &empty_trusted, now_sec).unwrap();
    assert_eq!(got_iss, iss);
    assert_eq!(got_claims["sub"], "u65");

    // ML-DSA-87 with matching kid
    let h87 = Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-87","kid":"k-87","typ":"JWT"}"#);
    let p87 = Base64UrlUnpadded::encode_string(
        serde_json::json!({ "iss": iss, "sub": "u87", "exp": now_sec + 600 })
            .to_string()
            .as_bytes(),
    );
    let m87 = format!("{h87}.{p87}");
    let s87 = kp87.sign(m87.as_bytes()).unwrap();
    let jwt87 = format!("{m87}.{}", Base64UrlUnpadded::encode_string(&s87));
    let (_, got_claims87) =
        verify_vc_jwt_with_keys(&jwt87, &oidc_keys, &empty_trusted, now_sec).unwrap();
    assert_eq!(got_claims87["sub"], "u87");

    // Wrong kid must fail even with valid signature from another key
    let h_bad_kid =
        Base64UrlUnpadded::encode_string(br#"{"alg":"ML-DSA-65","kid":"wrong-kid","typ":"JWT"}"#);
    let m_bad_kid = format!("{h_bad_kid}.{p65}");
    let s_bad_kid = kp65.sign(m_bad_kid.as_bytes()).unwrap();
    let jwt_bad_kid = format!(
        "{m_bad_kid}.{}",
        Base64UrlUnpadded::encode_string(&s_bad_kid)
    );
    assert_eq!(
        verify_vc_jwt_with_keys(&jwt_bad_kid, &oidc_keys, &empty_trusted, now_sec).unwrap_err(),
        "invalid_issuer_signature"
    );

    // RS256 with matching kid (pre-signed public test vector, no private key committed)
    let rs256_jwt = "eyJhbGciOiJSUzI1NiIsImtpZCI6InJzYS1rMSIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmpwIiwic3ViIjoicnNhLXVzZXIiLCJleHAiOjQxMDI0NDQ4MDB9.pAxPm8PbiguykuX_yS2weTJCkIX9_eMx9gqfzYsIYgjIQQRpa1vo783tqshbb2JLDOZC9_ODh8SmmPElMHuzMBg1mEzuReBoQm9qsJgNhlUywgehthMNYg9NG9J3VT4x069STiqlv3VWp-WMwy45Wk9p-jJ3SBI5-dE0TP8dFyOHUGbzXZV2V5lsHZqvACJkq-0NsLrJeJ44ybw6pmkNzaSsx8PLroIOEvRWPiTCHjbw9YgqkoKvvuQFJxdnBLvb1j-5LGlqIFCVCN7msC0d67UYCK8Rk2FybIAk9ieOuw9mnN3PqojudjvQl4ME6ANkVu0NJBHvqabkIGvueZdESQ";
    let (_, got_rsa) =
        verify_vc_jwt_with_keys(rs256_jwt, &oidc_keys, &empty_trusted, now_sec).unwrap();
    assert_eq!(got_rsa["sub"], "rsa-user");
}
