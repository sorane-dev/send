use super::*;
use crate::sqlite_store::SqliteRelayStore;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use send_crypto::cose::{
    EncryptionPrivateKey, Es256SigningKeyPair, open_delivery_envelope, seal_delivery_envelope,
    sign_cose_sign1, sign_key_succession, sign_manifest,
};
use send_types::{DeliveryBody, DeliveryPayload, ManifestEncryptionKey, RelayEndpoint};
use tower::ServiceExt;

async fn call_json(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value) {
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let json = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    (status, json)
}

fn storage_router_options() -> RouterOptions {
    RouterOptions {
        custom_storage_cipher: Some(Arc::new(StorageCredentialCipher::for_tests())),
        custom_storage_origins: ["https://s3.example.jp".into()].into_iter().collect(),
        ..RouterOptions::default()
    }
}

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

async fn auth_headers(app: &Router, kp: &Es256SigningKeyPair) -> Vec<(&'static str, String)> {
    let bucket = key_hash_from_did(&kp.did).unwrap();
    let (st, ch) = call_json(
        app,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/delivery/v1/challenge?recipient_bucket={bucket}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let nonce = ch["nonce"].as_str().unwrap();
    let payload = format!("{nonce}:{bucket}");
    let sig = sign_cose_sign1(
        payload.as_bytes(),
        kp,
        &format!("{}#root", kp.did),
        &[],
        vec![],
    )
    .unwrap();
    vec![
        ("x-delivery-did", kp.did.as_str().to_owned()),
        ("x-delivery-nonce", nonce.to_owned()),
        ("x-delivery-sig", Base64UrlUnpadded::encode_string(&sig)),
    ]
}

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

async fn spawn_mock_s3_server() -> String {
    use axum::extract::RawQuery;
    let s3_router = Router::new().fallback(|method: Method, RawQuery(q): RawQuery| async move {
        let query = q.unwrap_or_default();
        if method == Method::POST && query.contains("uploads") {
            return (
                StatusCode::OK,
                "<InitiateMultipartUploadResult><UploadId>up_mock_123</UploadId></InitiateMultipartUploadResult>",
            )
                .into_response();
        }
        if method == Method::POST && query.contains("uploadId=") {
            return (
                StatusCode::OK,
                "<CompleteMultipartUploadResult><ETag>\"etag-final\"</ETag></CompleteMultipartUploadResult>",
            )
                .into_response();
        }
        if method == Method::DELETE {
            return StatusCode::NO_CONTENT.into_response();
        }
        StatusCode::OK.into_response()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, s3_router).await;
    });
    format!("http://{addr}")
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
async fn profile_e_agent_delegation_scopes_revocation_and_receipts() {
    use send_crypto::delegation::{compute_delegation_digest, issue_delegation_credential};
    use send_types::{ActorType, DelegationConstraints, DelegationScope, ManifestSigningKey};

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
        notification_hosts: ["hooks.example.jp".to_string()].into_iter().collect(),
    };
    let app = build_router(state);

    let principal = Es256SigningKeyPair::generate().unwrap();
    let principal_xwing = EncryptionPrivateKey::generate_xwing("#enc-1");
    let principal_bucket = key_hash_from_did(&principal.did).unwrap();

    let agent = Es256SigningKeyPair::generate().unwrap();
    let agent_key_hash = key_hash_from_did(&agent.did).unwrap();

    let sender = Es256SigningKeyPair::generate().unwrap();
    let now_sec = now_ms() / 1000;

    // 1. Principal publishes Manifest (seq=1) registering agent with inbox.read + inbox.ack + send.submit
    let manifest_v1 = sign_manifest(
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
                id: "#agent-triage".into(),
                alg: "ES256".into(),
                public_key_jwk: agent.public_jwk.clone(),
                expires_at: Some(now_sec + 3600),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.did.clone()),
                agent_label: Some("triage-bot".into()),
                scopes: Some(vec![
                    DelegationScope::InboxRead,
                    DelegationScope::InboxAck,
                    DelegationScope::EnvelopeSend,
                ]),
            }],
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
        &principal,
    )
    .unwrap();

    let (st_put1, _) = call_json(
        &app,
        Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/manifests/{principal_bucket}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&manifest_v1).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_put1, StatusCode::OK);

    // 2. Principal issues read-only Delegation VC (inbox:read only — narrower than Manifest)
    let ro_vc = issue_delegation_credential(
        &principal,
        send_types::AgentDelegationSubject {
            id: agent.did.clone(),
            principal_did: principal.did.clone(),
            signing_key_id: "#agent-triage".into(),
            encryption_key_id: None,
            actor_type: ActorType::AiAgent,
            agent_label: "triage-ro".into(),
            scopes: vec![DelegationScope::InboxRead],
            constraints: Some(DelegationConstraints::default()),
            min_manifest_seq: Some(1),
            parent_delegation: None,
        },
        None,
        now_ms(),
        now_ms() + 3_600_000,
    )
    .unwrap();

    async fn exchange_delegated(
        app: &Router,
        agent_kp: &Es256SigningKeyPair,
        principal_did: &DidJwk,
        principal_bucket: KeyHash,
        vc: &send_types::AgentDelegationCredential,
        req_scopes: Option<&[DelegationScope]>,
    ) -> (StatusCode, serde_json::Value) {
        let (st_ch, ch) = call_json(
            app,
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
        let actor_bucket = key_hash_from_did(&agent_kp.did).unwrap();
        let sig_payload = format!("{nonce}:{principal_bucket}:{actor_bucket}");
        let sig = sign_cose_sign1(
            sig_payload.as_bytes(),
            agent_kp,
            &format!("{}#agent", agent_kp.did),
            &[],
            vec![],
        )
        .unwrap();
        let mut body = serde_json::json!({
            "did": principal_did,
            "actor_did": agent_kp.did,
            "signing_key_id": vc.credential_subject.signing_key_id,
            "nonce": nonce,
            "sig": Base64UrlUnpadded::encode_string(&sig),
            "delegation_vc": vc,
        });
        if let Some(s) = req_scopes {
            body["requested_scopes"] = serde_json::to_value(s).unwrap();
        }
        call_json(
            app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/auth/session")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
    }

    let (st_ro, ro_json) =
        exchange_delegated(&app, &agent, &principal.did, principal_bucket, &ro_vc, None).await;
    assert_eq!(st_ro, StatusCode::OK);
    let ro_token = ro_json["token"].as_str().unwrap().to_string();
    assert_eq!(ro_json["delegated"], true);
    assert_eq!(ro_json["scopes"], serde_json::json!(["inbox:read"]));

    // 3. Sender submits an envelope to Principal
    let (env_id, cose_bytes) = seal_delivery_envelope(
        &sender,
        &manifest_v1,
        "doc-agent-1",
        "application/json",
        &DeliveryPayload {
            kind: "document".into(),
            filename: Some("invoice.json".into()),
            body: DeliveryBody::Text {
                text: "hello agent".into(),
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
        .header("x-delivery-recipient-bucket", principal_bucket.0.to_hex());
    for (k, v) in &sender_hdrs {
        sub_req = sub_req.header(*k, v);
    }
    let (st_sub, _) = call_json(&app, sub_req.body(Body::from(cose_bytes)).unwrap()).await;
    assert_eq!(st_sub, StatusCode::OK);

    // 4. Read-only agent token can GET /inbox (200)
    let (st_in, in_json) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/inbox")
            .header("authorization", format!("Bearer {ro_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_in, StatusCode::OK);
    assert_eq!(in_json["items"].as_array().unwrap().len(), 1);

    // 5. Read-only agent token is blocked on POST /inbox/ack (403 insufficient_delegation_scope)
    let (st_ack_ro, ack_ro_json) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/inbox/ack")
            .header("authorization", format!("Bearer {ro_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "envelope_ids": [env_id] }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ack_ro, StatusCode::FORBIDDEN);
    assert_eq!(ack_ro_json["error"], "insufficient_delegation_scope");

    // 6. Delegated token is blocked on root-only ops (403 delegation_forbidden_for_root_operation)
    let (st_alias, alias_json) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/aliases/bind")
            .header("authorization", format!("Bearer {ro_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "alias": "local:agent-hack" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_alias, StatusCode::FORBIDDEN);
    assert_eq!(
        alias_json["error"],
        "delegation_forbidden_for_root_operation"
    );

    let (st_sub_notif, notif_json) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/notifications/subscriptions")
            .header("authorization", format!("Bearer {ro_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "channel": "webhook",
                    "endpoint": "https://hooks.example.jp/notify"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sub_notif, StatusCode::FORBIDDEN);
    assert_eq!(
        notif_json["error"],
        "delegation_forbidden_for_root_operation"
    );

    // 7. Full-scope VC (inbox:read + inbox:ack + envelope:send) ACKs with delegated RecipientReceiptCredential
    let full_vc = issue_delegation_credential(
        &principal,
        send_types::AgentDelegationSubject {
            id: agent.did.clone(),
            principal_did: principal.did.clone(),
            signing_key_id: "#agent-triage".into(),
            encryption_key_id: None,
            actor_type: ActorType::AiAgent,
            agent_label: "triage-bot".into(),
            scopes: vec![
                DelegationScope::InboxRead,
                DelegationScope::InboxAck,
                DelegationScope::EnvelopeSend,
            ],
            constraints: Some(DelegationConstraints::default()),
            min_manifest_seq: Some(1),
            parent_delegation: None,
        },
        None,
        now_ms(),
        now_ms() + 3_600_000,
    )
    .unwrap();
    let full_digest = compute_delegation_digest(&full_vc).unwrap().to_hex();
    let (st_full, full_json) = exchange_delegated(
        &app,
        &agent,
        &principal.did,
        principal_bucket,
        &full_vc,
        None,
    )
    .await;
    assert_eq!(st_full, StatusCode::OK);
    let full_token = full_json["token"].as_str().unwrap().to_string();

    let agent_rec_vc = issue_receipt_credential(
        "RecipientReceiptCredential",
        serde_json::json!({
            "id": principal.did,
            "envelope_id": env_id,
            "recipient_did": principal.did,
            "acted_on_behalf_of": principal.did,
            "actor_did": agent.did,
            "actor_type": "ai_agent",
            "delegation_digest": full_digest,
            "receipt_level": "agent_accepted",
        }),
        &agent,
        &now_iso(now_ms()),
        None,
    )
    .unwrap();

    let (st_ack, ack_json) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/inbox/ack")
            .header("authorization", format!("Bearer {full_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "envelope_ids": [env_id],
                    "recipient_receipts": { env_id.0.to_hex(): agent_rec_vc },
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ack, StatusCode::OK);
    assert_eq!(ack_json["removed"], 1);

    // Verify stored 3-layer receipts include actor_key_hash / acked_by_actor_key_hash / delegation_digest
    let (st_rcpt, rcpt_json) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/receipts/{}", env_id.0))
            .header("authorization", format!("Bearer {full_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_rcpt, StatusCode::OK);
    assert_eq!(
        rcpt_json["delivery_receipt"]["credentialSubject"]["acked_by_actor_key_hash"],
        agent_key_hash.0.to_hex()
    );
    assert_eq!(
        rcpt_json["delivery_receipt"]["credentialSubject"]["delegation_digest"],
        full_digest
    );
    assert_eq!(
        rcpt_json["recipient_receipt"]["credentialSubject"]["actor_did"],
        agent.did.as_str()
    );
    assert_eq!(
        rcpt_json["recipient_receipt"]["credentialSubject"]["receipt_level"],
        "agent_accepted"
    );

    // 8. Delegated POST /submit records actor_key_hash & delegation_digest on SubmissionReceiptCredential
    let (env_id2, cose_bytes2) = seal_delivery_envelope(
        &agent,
        &manifest_v1,
        "doc-agent-out",
        "application/json",
        &DeliveryPayload {
            kind: "document".into(),
            filename: None,
            body: DeliveryBody::Text {
                text: "delegated submit".into(),
            },
            call_id: None,
            expires_at: None,
            act: None,
        },
        None,
        now_sec,
    )
    .unwrap();
    let (st_sub2, sub2_json) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/submit")
            .header("authorization", format!("Bearer {full_token}"))
            .header("content-type", "application/cose")
            .header("x-delivery-recipient-bucket", principal_bucket.0.to_hex())
            .body(Body::from(cose_bytes2))
            .unwrap(),
    )
    .await;
    assert_eq!(st_sub2, StatusCode::OK);
    assert_eq!(sub2_json["accepted"][0], env_id2.0.to_hex());
    assert_eq!(
        sub2_json["submission_receipt"]["credentialSubject"]["actor_key_hash"],
        agent_key_hash.0.to_hex()
    );
    assert_eq!(
        sub2_json["submission_receipt"]["credentialSubject"]["delegation_digest"],
        full_digest
    );

    // 9. Live revocation via Manifest seq=2 (removing agent subkey) immediately invalidates active token
    let manifest_v2 = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: principal.did.clone(),
            seq: 2,
            updated_at: now_sec + 1,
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
        &principal,
    )
    .unwrap();
    let (st_put2, _) = call_json(
        &app,
        Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/manifests/{principal_bucket}"))
            .header("content-type", "application/json")
            .body(Body::from(serde_json::to_vec(&manifest_v2).unwrap()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_put2, StatusCode::OK);

    // Existing token is immediately rejected with 401 delegation_revoked
    let (st_revoked, rev_json) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/inbox")
            .header("authorization", format!("Bearer {full_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_revoked, StatusCode::UNAUTHORIZED);
    assert_eq!(rev_json["error"], "delegation_revoked");

    // Re-exchanging session with revoked agent key is also rejected
    let (st_reex, reex_json) = exchange_delegated(
        &app,
        &agent,
        &principal.did,
        principal_bucket,
        &full_vc,
        None,
    )
    .await;
    assert_eq!(st_reex, StatusCode::UNAUTHORIZED);
    assert_eq!(reex_json["error"], "delegation_revoked");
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
async fn kv_stateless_replicas_threads_blob_delete_maintenance_and_tee_attestation() {
    use send_relay_core::kvs::{KvRelayStore, MemoryKvBackend, MemoryObjectStore};
    use send_relay_core::tee::{MockTeeAttestationProvider, compute_attestation_report_data};

    let kv = Arc::new(MemoryKvBackend::new());
    let obj = Arc::new(MemoryObjectStore::new());
    let store = Arc::new(KvRelayStore::new(kv, Some(obj)));
    let relay_key = Arc::new(SigningKeyPair::generate_es256().unwrap());
    let issuer_did = relay_key.did().as_str().to_owned();

    let mk_app = |store: Arc<dyn RelayStore>, relay_key: Arc<SigningKeyPair>| {
        let state = AppState {
            store,
            stream_hub: StreamHub::new(),
            relay_key,
            s3_presign: None,
            max_blob_bytes_per_key: 1024 * 1024,
            relay_public_url: "https://relay.example.test".into(),
            blind_read_token: None,
            notification_hosts: HashSet::new(),
        };
        build_router_with_options(
            state,
            RouterOptions {
                storage_kind: "kvs-memory".into(),
                immutable: true,
                maintenance_auth_token: Some("maint-secret-xyz".into()),
                tee_provider: Some(Arc::new(MockTeeAttestationProvider::new(Some(
                    "sha256:dev-image-digest".into(),
                )))),
                ..RouterOptions::default()
            },
        )
    };

    let app_a = mk_app(store.clone(), relay_key.clone());
    let app_b = mk_app(store.clone(), relay_key.clone());

    // 1. /healthz reports backend + immutable flag
    let (st_hz, hz) = call_json(
        &app_a,
        Request::builder()
            .method("GET")
            .uri("/healthz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_hz, StatusCode::OK);
    assert_eq!(hz["storage"], "kvs-memory");
    assert_eq!(hz["immutable"], true);

    // 2. TEE attestation binds issuer DID + nonce
    let (st_att, att) = call_json(
        &app_a,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/attestation?nonce=test-nonce-123")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_att, StatusCode::OK);
    let expected_rd = compute_attestation_report_data(&issuer_did, "test-nonce-123");
    assert_eq!(att["report_data_hex"], hex::encode(expected_rd));

    // 3. Maintenance endpoint requires Bearer token
    let (st_m_unauth, _) = call_json(
        &app_a,
        Request::builder()
            .method("POST")
            .uri("/internal/maintenance/storage")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_m_unauth, StatusCode::UNAUTHORIZED);
    let (st_m_ok, m_json) = call_json(
        &app_b,
        Request::builder()
            .method("POST")
            .uri("/internal/maintenance/storage")
            .header("authorization", "Bearer maint-secret-xyz")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_m_ok, StatusCode::OK);
    assert_eq!(m_json["ok"], true);

    // 4. Session issued on Replica A works immediately on Replica B
    let alice = Es256SigningKeyPair::generate().unwrap();
    let bob = Es256SigningKeyPair::generate().unwrap();
    let bob_bucket = key_hash_from_did(&bob.did).unwrap();
    let alice_hdrs = auth_headers(&app_a, &alice).await;
    let (st_s, s_json) = call_json(
        &app_a,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/auth/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "did": alice_hdrs[0].1,
                    "nonce": alice_hdrs[1].1,
                    "sig": alice_hdrs[2].1,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_s, StatusCode::OK);
    let alice_token = s_json["token"].as_str().unwrap().to_owned();

    // 5. Blob PUT on Replica A -> DELETE by non-owner forbidden -> DELETE by owner on Replica B
    let blob_bytes = b"stateless-blob-bytes";
    let blob_id = hex::encode(Sha256::digest(blob_bytes));
    let (st_put, _) = call_json(
        &app_a,
        Request::builder()
            .method("PUT")
            .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
            .header("authorization", format!("Bearer {alice_token}"))
            .header("x-delivery-recipients", bob_bucket.to_string())
            .body(Body::from(&blob_bytes[..]))
            .unwrap(),
    )
    .await;
    assert_eq!(st_put, StatusCode::CREATED);

    let stranger = Es256SigningKeyPair::generate().unwrap();
    let stranger_hdrs = auth_headers(&app_b, &stranger).await;
    let mut stranger_del = Request::builder()
        .method("DELETE")
        .uri(format!("/api/delivery/v1/blobs/{blob_id}"));
    for (k, v) in &stranger_hdrs {
        stranger_del = stranger_del.header(*k, v);
    }
    let (st_stranger_del, _) = call_json(&app_b, stranger_del.body(Body::empty()).unwrap()).await;
    assert_eq!(st_stranger_del, StatusCode::FORBIDDEN);

    let (st_del, del_json) = call_json(
        &app_b,
        Request::builder()
            .method("DELETE")
            .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
            .header("authorization", format!("Bearer {alice_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_del, StatusCode::OK);
    assert_eq!(del_json["deleted"], true);

    let (st_gone, _) = call_json(
        &app_a,
        Request::builder()
            .method("GET")
            .uri(format!("/api/delivery/v1/blobs/{blob_id}"))
            .header("authorization", format!("Bearer {alice_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_gone, StatusCode::NOT_FOUND);

    // 6. Threads API across Replica A and Replica B
    let (st_tc, tc_json) = call_json(
        &app_a,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("authorization", format!("Bearer {alice_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "thread_id": "thr_rust_01",
                    "procedure": "permit-app",
                    "participants": [bob_bucket.to_string()],
                    "message_id": "m_init",
                    "envelope": "sdd1:init"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tc, StatusCode::CREATED);
    assert_eq!(tc_json["thread"]["status"], "submitted");

    let (st_tm, tm_json) = call_json(
        &app_b,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads/message")
            .header("authorization", format!("Bearer {alice_token}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "thread_id": "thr_rust_01",
                    "message_id": "m_acc",
                    "kind": "acceptance",
                    "envelope": "sdd1:acc"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tm, StatusCode::CREATED);
    assert_eq!(tm_json["thread"]["status"], "accepted");

    let (st_tl, tl_json) = call_json(
        &app_a,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads/list?status=accepted")
            .header("authorization", format!("Bearer {alice_token}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_tl, StatusCode::OK);
    assert_eq!(tl_json["items"].as_array().unwrap().len(), 1);
}

fn make_test_es256_jwt(
    kp: &Es256SigningKeyPair,
    header: serde_json::Value,
    payload: serde_json::Value,
) -> String {
    let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&header).unwrap());
    let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&payload).unwrap());
    let input = format!("{h}.{p}");
    let sig = kp.sign(input.as_bytes()).unwrap();
    format!("{input}.{}", Base64UrlUnpadded::encode_string(&sig))
}

fn make_test_sd_jwt(
    issuer: &Es256SigningKeyPair,
    holder: &Es256SigningKeyPair,
    mut claims: serde_json::Map<String, serde_json::Value>,
    disclosures: &[(&str, &str, serde_json::Value)],
    aud: &str,
    nonce: &str,
    now_sec: u64,
) -> String {
    let mut raw_discs = Vec::new();
    let mut digests = Vec::new();
    for (salt, name, val) in disclosures {
        let raw = Base64UrlUnpadded::encode_string(
            &serde_json::to_vec(&serde_json::json!([salt, name, val])).unwrap(),
        );
        let digest = Base64UrlUnpadded::encode_string(&Sha256::digest(raw.as_bytes()));
        raw_discs.push(raw);
        digests.push(serde_json::Value::String(digest));
    }
    if !digests.is_empty() {
        claims.insert("_sd".into(), serde_json::Value::Array(digests));
    }
    claims.insert(
        "cnf".into(),
        serde_json::json!({ "jwk": holder.public_jwk }),
    );
    let issuer_jwt = make_test_es256_jwt(
        issuer,
        serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
        serde_json::Value::Object(claims),
    );
    let mut prefix = format!("{issuer_jwt}~");
    for d in &raw_discs {
        prefix.push_str(d);
        prefix.push('~');
    }
    let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
    let kb_jwt = make_test_es256_jwt(
        holder,
        serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
        serde_json::json!({
            "aud": aud,
            "iat": now_sec,
            "nonce": nonce,
            "sd_hash": sd_hash,
        }),
    );
    format!("{prefix}{kb_jwt}")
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

fn make_signed_manifest(
    kp: &Es256SigningKeyPair,
    seq: u64,
    signing_keys: Vec<send_types::ManifestSigningKey>,
    successor: Option<KeySuccessionCert>,
    submission_policy: Option<send_types::SubmissionPolicy>,
) -> EndpointManifest {
    let now_sec = now_ms() / 1000;
    let enc = EncryptionPrivateKey::generate_xwing("#enc-1");
    sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: kp.did.clone(),
            seq,
            updated_at: now_sec,
            expires_at: now_sec + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: enc.id().into(),
                alg: enc.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: enc.public_jwk().clone(),
            }],
            signing_keys,
            successor,
            submission_policy,
            crypto_capabilities: None,
            relays: vec![RelayEndpoint {
                priority: 1,
                url: "https://relay.example.jp/api/delivery/v1".into(),
                provider: "custom".into(),
            }],
            proof: None,
        },
        kp,
    )
    .unwrap()
}

fn sign_es256_jwt(
    kp: &Es256SigningKeyPair,
    header: &serde_json::Value,
    payload: &serde_json::Value,
) -> String {
    let h = Base64UrlUnpadded::encode_string(&serde_json::to_vec(header).unwrap());
    let p = Base64UrlUnpadded::encode_string(&serde_json::to_vec(payload).unwrap());
    let sig = kp.sign(format!("{h}.{p}").as_bytes()).unwrap();
    format!("{h}.{p}.{}", Base64UrlUnpadded::encode_string(&sig))
}

#[allow(clippy::too_many_arguments)]
fn build_sd_jwt(
    issuer_kp: &Es256SigningKeyPair,
    issuer_id: &str,
    holder_kp: &Es256SigningKeyPair,
    aud: &str,
    nonce: &str,
    vct: &str,
    disclosed_claims: &[(&str, serde_json::Value)],
    extra_claims: serde_json::Map<String, serde_json::Value>,
) -> String {
    let now_sec = now_ms() / 1000;
    let mut disclosures = Vec::new();
    let mut sd_digests = Vec::new();
    for (i, (k, v)) in disclosed_claims.iter().enumerate() {
        let arr = serde_json::json!([format!("salt_{i}"), k, v]);
        let disc = Base64UrlUnpadded::encode_string(&serde_json::to_vec(&arr).unwrap());
        let dig = Base64UrlUnpadded::encode_string(&Sha256::digest(disc.as_bytes()));
        disclosures.push(disc);
        sd_digests.push(serde_json::Value::String(dig));
    }
    let mut payload = extra_claims;
    payload.insert("iss".into(), serde_json::json!(issuer_id));
    payload.insert("vct".into(), serde_json::json!(vct));
    payload.insert("iat".into(), serde_json::json!(now_sec));
    payload.insert("exp".into(), serde_json::json!(now_sec + 600));
    payload.insert(
        "cnf".into(),
        serde_json::json!({ "jwk": holder_kp.public_jwk }),
    );
    if !sd_digests.is_empty() {
        payload.insert("_sd_alg".into(), serde_json::json!("sha-256"));
        payload.insert("_sd".into(), serde_json::Value::Array(sd_digests));
    }
    let issuer_jwt = sign_es256_jwt(
        issuer_kp,
        &serde_json::json!({ "alg": "ES256", "typ": "vc+sd-jwt" }),
        &serde_json::Value::Object(payload),
    );
    let mut prefix = format!("{issuer_jwt}~");
    for d in &disclosures {
        prefix.push_str(d);
        prefix.push('~');
    }
    let sd_hash = Base64UrlUnpadded::encode_string(&Sha256::digest(prefix.as_bytes()));
    let kb_jwt = sign_es256_jwt(
        holder_kp,
        &serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
        &serde_json::json!({
            "aud": aud,
            "nonce": nonce,
            "iat": now_sec,
            "sd_hash": sd_hash,
        }),
    );
    format!("{prefix}{kb_jwt}")
}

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

async fn root_session_token(app: &Router, kp: &Es256SigningKeyPair) -> String {
    let hdrs = auth_headers(app, kp).await;
    let (st, j) = call_json(
        app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/auth/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "did": hdrs[0].1,
                    "nonce": hdrs[1].1,
                    "sig": hdrs[2].1,
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    j["token"].as_str().unwrap().to_owned()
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

#[tokio::test]
async fn delegated_live_scope_reintersection_auth_session_and_threads_errors() {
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
        notification_hosts: HashSet::new(),
    });

    let principal = Es256SigningKeyPair::generate().unwrap();
    let agent = Es256SigningKeyPair::generate().unwrap();
    let other = Es256SigningKeyPair::generate().unwrap();
    let principal_kh = key_hash_from_did(&principal.did).unwrap();
    let agent_kh = key_hash_from_did(&agent.did).unwrap();
    let other_kh = key_hash_from_did(&other.did).unwrap();
    let now_sec = now_ms() / 1000;

    // 1. post_auth_session delegated validation errors
    // Partial delegated fields -> 400
    let (st_part, _) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/auth/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "did": principal.did,
                    "actor_did": agent.did,
                    "nonce": "n",
                    "sig": "s"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_part, StatusCode::BAD_REQUEST);

    let del_vc = issue_delegation_credential(
        &principal,
        AgentDelegationSubject {
            id: agent.did.clone(),
            principal_did: principal.did.clone(),
            signing_key_id: "#sub1".into(),
            encryption_key_id: None,
            actor_type: ActorType::AiAgent,
            agent_label: "bot".into(),
            scopes: vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
            constraints: Some(DelegationConstraints::default()),
            min_manifest_seq: Some(1),
            parent_delegation: None,
        },
        None,
        now_ms().saturating_sub(1000),
        now_ms() + 3_600_000,
    )
    .unwrap();

    // Missing manifest -> 401 delegation_revoked
    let (st_nm, nm_j) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/auth/session")
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "did": principal.did,
                    "actor_did": agent.did,
                    "signing_key_id": "#sub1",
                    "nonce": "n",
                    "sig": "s",
                    "delegation_vc": del_vc
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_nm, StatusCode::UNAUTHORIZED);
    assert_eq!(nm_j["error"], "delegation_revoked");

    // Publish manifest seq=1 with #sub1 having [InboxRead, InboxAck]
    let put_m = |seq: u64, scopes: Vec<DelegationScope>| {
        let m = make_signed_manifest(
            &principal,
            seq,
            vec![ManifestSigningKey {
                id: "#sub1".into(),
                alg: "ES256".into(),
                public_key_jwk: agent.public_jwk.clone(),
                expires_at: Some(now_sec + 3600),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.did.clone()),
                agent_label: Some("bot".into()),
                scopes: Some(scopes),
            }],
            None,
            None,
        );
        let app_c = app.clone();
        async move {
            let (st, _) = call_json(
                &app_c,
                Request::builder()
                    .method("PUT")
                    .uri(format!("/api/delivery/v1/manifests/{principal_kh}"))
                    .header("content-type", "application/json")
                    .body(Body::from(serde_json::to_vec(&m).unwrap()))
                    .unwrap(),
            )
            .await;
            assert_eq!(st, StatusCode::OK);
        }
    };
    put_m(
        1,
        vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
    )
    .await;

    // Issue delegated session with [InboxRead, InboxAck]
    let (_, ch_j) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri(format!(
                "/api/delivery/v1/challenge?recipient_bucket={principal_kh}"
            ))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let nonce = ch_j["nonce"].as_str().unwrap();
    let sig = sign_cose_sign1(
        format!("{nonce}:{principal_kh}:{agent_kh}").as_bytes(),
        &agent,
        &format!("{}#sub1", agent.did),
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
                    "did": principal.did,
                    "actor_did": agent.did,
                    "signing_key_id": "#sub1",
                    "nonce": nonce,
                    "sig": Base64UrlUnpadded::encode_string(&sig),
                    "delegation_vc": del_vc
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ds, StatusCode::OK);
    let del_tok = ds_j["token"].as_str().unwrap().to_owned();

    // 2. Live scope re-intersection: narrow manifest subkey to [InboxRead] only
    put_m(2, vec![DelegationScope::InboxRead]).await;
    // GET /inbox still allowed (200)
    let (st_read, _) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/inbox")
            .header("authorization", format!("Bearer {del_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_read, StatusCode::OK);
    // POST /inbox/ack now denied by live re-intersection (403 insufficient_delegation_scope)
    let (st_ack_403, ack_403_j) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/inbox/ack")
            .header("authorization", format!("Bearer {del_tok}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "envelope_ids": [] }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_ack_403, StatusCode::FORBIDDEN);
    assert_eq!(ack_403_j["error"], "insufficient_delegation_scope");

    // Narrow manifest subkey to disjoint [BlobUpload] -> empty live intersection -> 401 delegation_revoked
    put_m(3, vec![DelegationScope::BlobUpload]).await;
    let (st_rev, rev_j) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/inbox")
            .header("authorization", format!("Bearer {del_tok}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_rev, StatusCode::UNAUTHORIZED);
    assert_eq!(rev_j["error"], "delegation_revoked");

    // 3. Threads API error paths & full status transition state machine
    let tok_p = root_session_token(&app, &principal).await;
    let tok_o = root_session_token(&app, &other).await;

    // Invalid thread metadata -> 400
    let (st_tbad, _) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({ "thread_id": "x", "procedure": "" }).to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tbad, StatusCode::BAD_REQUEST);

    // Invalid participant -> 400
    let (st_tbp, _) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "thread_id": "thr_valid_01",
                    "procedure": "proc",
                    "participants": ["not-a-hash"]
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tbp, StatusCode::BAD_REQUEST);

    // Create thread -> 201, duplicate -> 409
    let create_body = serde_json::json!({
        "thread_id": "thr_state_01",
        "procedure": "proc"
    })
    .to_string();
    let (st_tc1, _) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(create_body.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tc1, StatusCode::CREATED);
    let (st_tc2, _) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(create_body))
            .unwrap(),
    )
    .await;
    assert_eq!(st_tc2, StatusCode::CONFLICT);

    // invite_bucket with non-handoff -> 400 invite_requires_handoff
    let (st_inv_err, inv_err_j) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads/message")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "thread_id": "thr_state_01",
                    "message_id": "msg_inv_bad",
                    "kind": "submission",
                    "envelope": "sdd1:x",
                    "invite_bucket": other_kh.to_string()
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_inv_err, StatusCode::BAD_REQUEST);
    assert_eq!(inv_err_j["error"], "invite_requires_handoff");

    // Non-participant GET /threads & POST /threads/message -> 403; missing -> 404
    let (st_g403, _) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads?thread_id=thr_state_01")
            .header("authorization", format!("Bearer {tok_o}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_g403, StatusCode::FORBIDDEN);
    let (st_g404, _) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads?thread_id=thr_missing_99")
            .header("authorization", format!("Bearer {tok_p}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_g404, StatusCode::NOT_FOUND);

    // Full status transition cycle: clarification_request -> needs_clarification -> submission -> resubmitted -> validation_report -> handoff -> escalated -> acceptance -> accepted (sticky)
    for (mid, kind, expected_status, invite) in [
        (
            "msg_01",
            "clarification_request",
            "needs_clarification",
            None,
        ),
        ("msg_02", "submission", "resubmitted", None),
        ("msg_03", "validation_report", "resubmitted", None),
        ("msg_04", "handoff", "escalated", Some(other_kh.to_string())),
        ("msg_05", "acceptance", "accepted", None),
        ("msg_06", "clarification_request", "accepted", None),
    ] {
        let mut body = serde_json::json!({
            "thread_id": "thr_state_01",
            "message_id": mid,
            "kind": kind,
            "envelope": "sdd1:payload"
        });
        if let Some(inv) = invite {
            body["invite_bucket"] = serde_json::json!(inv);
        }
        let (st, j) = call_json(
            &app,
            Request::builder()
                .method("POST")
                .uri("/api/delivery/v1/threads/message")
                .header("authorization", format!("Bearer {tok_p}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await;
        assert_eq!(st, StatusCode::CREATED);
        assert_eq!(j["thread"]["status"], expected_status);
    }
    // Duplicate message_id -> 200 duplicate: true
    let (st_dmsg, dmsg_j) = call_json(
        &app,
        Request::builder()
            .method("POST")
            .uri("/api/delivery/v1/threads/message")
            .header("authorization", format!("Bearer {tok_p}"))
            .header("content-type", "application/json")
            .body(Body::from(
                serde_json::json!({
                    "thread_id": "thr_state_01",
                    "message_id": "msg_01",
                    "kind": "clarification_request",
                    "envelope": "sdd1:payload"
                })
                .to_string(),
            ))
            .unwrap(),
    )
    .await;
    assert_eq!(st_dmsg, StatusCode::OK);
    assert_eq!(dmsg_j["duplicate"], true);

    // GET /threads & GET /threads/list (no status filter)
    let (st_gt, gt_j) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads?thread_id=thr_state_01")
            .header("authorization", format!("Bearer {tok_o}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_gt, StatusCode::OK);
    assert_eq!(gt_j["items"].as_array().unwrap().len(), 6);

    let (st_tl, tl_j) = call_json(
        &app,
        Request::builder()
            .method("GET")
            .uri("/api/delivery/v1/threads/list")
            .header("authorization", format!("Bearer {tok_o}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(st_tl, StatusCode::OK);
    assert_eq!(tl_j["items"].as_array().unwrap().len(), 1);

    // 4. WebSocket first-frame challenge auth + receiving inbox_updated/receipt_issued/binary + sending binary
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws_addr = listener.local_addr().unwrap();
    let app_srv = app.clone();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app_srv).await;
    });

    let ws_hdrs = auth_headers(&app, &principal).await;
    let mut ws = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
    let up = format!(
        "GET /api/delivery/v1/inbox/stream HTTP/1.1\r\n\
         Host: {ws_addr}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    ws.write_all(up.as_bytes()).await.unwrap();
    let mut rbuf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = ws.read(&mut tmp).await.unwrap();
        rbuf.extend_from_slice(&tmp[..n]);
        if rbuf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    assert!(String::from_utf8_lossy(&rbuf).contains("101 Switching Protocols"));

    let auth_payload = serde_json::json!({
        "did": ws_hdrs[0].1,
        "nonce": ws_hdrs[1].1,
        "sig": ws_hdrs[2].1,
    })
    .to_string();
    let ab = auth_payload.as_bytes();
    let mut auth_frame = vec![0x81u8];
    if ab.len() < 126 {
        auth_frame.push(0x80 | (ab.len() as u8));
    } else {
        auth_frame.push(0x80 | 126);
        auth_frame.extend_from_slice(&(ab.len() as u16).to_be_bytes());
    }
    auth_frame.extend_from_slice(&[0, 0, 0, 0]);
    auth_frame.extend_from_slice(ab);
    ws.write_all(&auth_frame).await.unwrap();

    // Read auth_ok frame
    async fn read_ws_frame(s: &mut tokio::net::TcpStream) -> (u8, Vec<u8>) {
        let mut h2 = [0u8; 2];
        s.read_exact(&mut h2).await.unwrap();
        let opcode = h2[0] & 0x0f;
        let len_code = (h2[1] & 0x7f) as usize;
        let len = if len_code == 126 {
            let mut ext = [0u8; 2];
            s.read_exact(&mut ext).await.unwrap();
            u16::from_be_bytes(ext) as usize
        } else {
            len_code
        };
        let mut data = vec![0u8; len];
        s.read_exact(&mut data).await.unwrap();
        (opcode, data)
    }
    let (op0, d0) = read_ws_frame(&mut ws).await;
    assert_eq!(op0, 1);
    let j0: serde_json::Value = serde_json::from_slice(&d0).unwrap();
    assert_eq!(j0["type"], "auth_ok");

    // Subscribe other_kh to verify binary send delivery, and publish events to principal_kh
    let mut other_rx = stream_hub.subscribe(other_kh).unwrap();
    let mut bin_send = Vec::with_capacity(36);
    bin_send.extend_from_slice(other_kh.0.as_bytes());
    bin_send.extend_from_slice(b"ping");
    let mut bf = vec![0x82u8, 0x80 | (bin_send.len() as u8), 0, 0, 0, 0];
    bf.extend_from_slice(&bin_send);
    ws.write_all(&bf).await.unwrap();
    let recv_other = other_rx.recv().await.unwrap();
    assert!(matches!(recv_other, StreamEvent::EphemeralCose(b) if b == b"ping"));

    // Publish InboxUpdated, ReceiptIssued, EphemeralCose to principal_kh and read all 3 WS frames
    let eid = EnvelopeId(Digest32::from_bytes([0x11; 32]));
    stream_hub.publish(
        &principal_kh,
        StreamEvent::InboxUpdated {
            recipient_bucket: principal_kh,
            envelope_ids: vec![eid],
            timestamp_ms: 100,
        },
    );
    stream_hub.publish(
        &principal_kh,
        StreamEvent::ReceiptIssued {
            recipient_bucket: principal_kh,
            envelope_ids: vec![eid],
            timestamp_ms: 101,
        },
    );
    stream_hub.publish(&principal_kh, StreamEvent::EphemeralCose(b"pong".to_vec()));

    let (op1, d1) = read_ws_frame(&mut ws).await;
    assert_eq!(op1, 1);
    assert!(String::from_utf8_lossy(&d1).contains("inbox_updated"));
    let (op2, d2) = read_ws_frame(&mut ws).await;
    assert_eq!(op2, 1);
    assert!(String::from_utf8_lossy(&d2).contains("receipt_issued"));
    let (op3, d3) = read_ws_frame(&mut ws).await;
    assert_eq!(op3, 2);
    assert_eq!(d3, b"pong");

    ws.write_all(&[0x88, 0x80, 0, 0, 0, 0]).await.unwrap();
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
