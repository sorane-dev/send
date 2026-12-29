use super::*;

#[tokio::test]
async fn full_relay_e2e_sqlite_binary_cose_receipts_ssrf_and_presign() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
            crypto_capabilities: None,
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
    let raw_cose = Base64UrlUnpadded::decode_vec(env_str.strip_prefix("sdd1:").unwrap()).unwrap();
    let opened =
        open_delivery_envelope(&raw_cose, &[&rec_xwing], &recipient.did, None, now_sec).unwrap();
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
    // A valid signature alone cannot establish recipient acknowledgement.
    for kind in [
        "SubmissionReceiptCredential",
        "RelayDeliveryReceiptCredential",
        "UnknownCredential",
    ] {
        let receipt = issue_receipt_credential(
            kind,
            rec_vc.credential_subject.clone(),
            &recipient,
            &now_iso(now_ms()),
            None,
        )
        .unwrap();
        let mut request = Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/inbox/ack")
            .header("content-type", "application/json");
        for (key, value) in auth_headers(&app, &recipient).await {
            request = request.header(key, value);
        }
        let (status, body) = call_json(
            &app,
            request
                .body(Body::from(
                    serde_json::json!({
                        "envelope_ids": [env_id], "recipient_receipts": {env_id.0.to_hex(): receipt}
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"], "invalid_recipient_receipt");
    }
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
async fn phase4_ws_token_rejection_sub_cap_and_oid4vp_push_gate() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
            crypto_capabilities: None,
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
    let (st_ok, _) = call_json(&app, req_ok.body(Body::from(cose_bytes.clone())).unwrap()).await;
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

#[tokio::test]
async fn submit_inbox_ack_notifications_ephemeral_sse_and_ws_scope_denial() {
    use send_crypto::delegation::issue_delegation_credential;
    use send_types::{
        ActorType, AgentDelegationSubject, DelegationConstraints, ManifestSigningKey,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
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
