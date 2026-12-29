use super::*;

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
