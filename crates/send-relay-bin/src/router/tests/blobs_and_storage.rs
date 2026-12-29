use super::*;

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

#[tokio::test]
async fn phase4_multipart_fallback_blob_and_webhook_dispatch() {
    let s3_endpoint = spawn_mock_s3_server().await;
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
async fn openapi_multipart_routes_and_storage_buckets_root_only_enforcement() {
    use send_crypto::delegation::issue_delegation_credential;
    use send_types::{
        ActorType, AgentDelegationSubject, DelegationConstraints, ManifestSigningKey,
    };

    let s3_endpoint = spawn_mock_s3_server().await;
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
            crypto_capabilities: None,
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
        relay_key: Arc::new(SigningKeyPair::generate_es256().unwrap()),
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

#[tokio::test]
async fn storage_buckets_full_crud_and_s3_resolution() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
