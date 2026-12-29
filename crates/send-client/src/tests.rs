// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use crate::client::now_ms;
use send_relay_bin::router::{AppState, build_router};
use send_relay_bin::sqlite_store::SqliteRelayStore;
use send_relay_core::store::MAX_BLOB_BYTES_PER_KEY;
use send_relay_core::stream::StreamHub;
use std::sync::Arc;

#[tokio::test]
async fn client_e2e_against_real_relay_on_tcp_loopback() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_base = format!("http://{addr}/api/delivery/v1");

    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: relay_base.clone(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    };
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = SendClient::new(&relay_base);
    let alice = IdentityBundle::generate().unwrap();
    let bob = IdentityBundle::generate().unwrap();

    client.publish_manifest(&alice, 1).await.unwrap();
    client.publish_manifest(&bob, 1).await.unwrap();

    let bob_bucket = bob.key_hash().unwrap();
    let sent = client
        .send_text(&alice, &bob_bucket, "hello strict rust e2e")
        .await
        .unwrap();
    assert!(sent.submission_receipt.is_some());

    let inbox = client.fetch_inbox(&bob).await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].envelope_id, sent.envelope_id);
    assert_eq!(&inbox[0].sender_did, alice.did());
    assert!(matches!(
        inbox[0].payload.body,
        DeliveryBody::Text { ref text } if text == "hello strict rust e2e"
    ));

    let ack = client.ack_envelope(&bob, &sent.envelope_id).await.unwrap();
    assert_eq!(ack["removed"], 1);

    let inbox_after = client.fetch_inbox(&bob).await.unwrap();
    assert!(inbox_after.is_empty());

    // Profile A via SendClient
    let bound = client
        .bind_alias(&alice, "local:alice-cli", Some("Alice CLI"))
        .await
        .unwrap();
    assert_eq!(bound.alias_key, "local:alice-cli");
    let resolved = client.resolve_alias("local:alice-cli", None).await.unwrap();
    assert_eq!(&resolved.did, alice.did());
}

#[tokio::test]
async fn multi_relay_failover_routes_to_healthy_secondary_relay() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let secondary_base = format!("http://{addr}/api/delivery/v1");

    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: secondary_base.clone(),
        blind_read_token: None,
        notification_hosts: std::collections::HashSet::new(),
    };
    let app = build_router(state);
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    // Allocate an unused port for dead primary relay
    let dead_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_addr = dead_listener.local_addr().unwrap();
    drop(dead_listener);
    let dead_primary_base = format!("http://{dead_addr}/api/delivery/v1");

    let alice = IdentityBundle::generate().unwrap();
    let bob = IdentityBundle::generate().unwrap();
    let bob_bucket = bob.key_hash().unwrap();

    // Bob publishes manifest on secondary with dead primary at priority 1, healthy secondary at priority 2
    let now = now_sec();
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: bob.signing.did().clone(),
            seq: 1,
            updated_at: now,
            expires_at: now + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: bob.encryption.id().into(),
                alg: bob.encryption.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: bob.encryption.public_jwk().clone(),
            }],
            signing_keys: vec![],
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays: vec![
                RelayEndpoint {
                    priority: 1,
                    url: dead_primary_base,
                    provider: "dead-primary".into(),
                },
                RelayEndpoint {
                    priority: 2,
                    url: secondary_base.clone(),
                    provider: "healthy-secondary".into(),
                },
            ],
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();

    let client = SendClient::new(&secondary_base);
    let resp = reqwest::Client::new()
        .put(format!("{secondary_base}/manifests/{bob_bucket}"))
        .json(&manifest)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());

    let sent = client
        .send_text(&alice, &bob_bucket, "failover ok")
        .await
        .unwrap();
    let inbox = client.fetch_inbox(&bob).await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].envelope_id, sent.envelope_id);
    assert!(matches!(
        inbox[0].payload.body,
        DeliveryBody::Text { ref text } if text == "failover ok"
    ));
}

#[tokio::test]
async fn pull_quarantine_ssrf_and_2pass_streaming() {
    let client = SendClient::new("https://relay.example.jp/api/delivery/v1");
    let recipient = IdentityBundle::generate().unwrap();

    let (mut blob_ref, chunks) = encrypt_blob_2pass(
        &[b"chunk-one-", b"chunk-two"],
        "doc-2pass",
        "report.bin",
        "application/octet-stream",
        10,
    )
    .unwrap();
    assert_eq!(chunks.len(), 2);
    assert_eq!(blob_ref.size, 19);

    // Verify decryption of 2-pass chunks
    let mut dec = ChunkDecryptor::from_ref(&blob_ref, "doc-2pass").unwrap();
    let mut restored = Vec::new();
    for c in &chunks {
        restored.extend_from_slice(&dec.decrypt_chunk(c).unwrap());
    }
    dec.finish().unwrap();
    assert_eq!(restored, b"chunk-one-chunk-two");

    // Quarantine non-interference: unverified sender blocked before URL check
    blob_ref.hosting_mode = Some(BlobHostingMode::SenderHosted);
    blob_ref.blob_url = Some("https://169.254.169.254/latest/meta-data/".into());
    let policy = PullPolicy {
        quarantine_unknown_senders: true,
        min_trust_level: TrustLevel::IdpVerified,
    };
    let err_q = client
        .download_blob_from_ref(
            &recipient,
            &blob_ref,
            "doc-2pass",
            Some(&policy),
            TrustLevel::SelfAsserted,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_q, ClientError::Quarantined));

    // Verified sender still blocked by SSRF guard on private/metadata IP
    let err_ssrf = client
        .download_blob_from_ref(
            &recipient,
            &blob_ref,
            "doc-2pass",
            Some(&policy),
            TrustLevel::VcAttested,
        )
        .await
        .unwrap_err();
    assert!(matches!(err_ssrf, ClientError::UnsafeUrl(_)));
}

#[tokio::test]
async fn discovery_well_known_and_matrix_binding_preserve_host_independent_bcp() {
    use axum::{Json, Router, routing::get};
    use send_crypto::cose::{sign_matrix_binding, sign_well_known_descriptor};

    // 1. Independent soraneSend Relay (host A)
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let relay_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_addr = relay_listener.local_addr().unwrap();
    let relay_base = format!("http://{relay_addr}/api/delivery/v1");
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: relay_base.clone(),
        blind_read_token: None,
        notification_hosts: std::collections::HashSet::new(),
    };
    tokio::spawn(async move {
        axum::serve(relay_listener, build_router(state))
            .await
            .unwrap();
    });

    let alice = IdentityBundle::generate().unwrap();
    let bob = IdentityBundle::generate().unwrap();
    let bob_relay_client = SendClient::new(&relay_base);
    bob_relay_client.publish_manifest(&bob, 1).await.unwrap();

    // 2. Separate Web Domain serving /.well-known/sorane-send.json (host B)
    let wk_signed = sign_well_known_descriptor(
        WellKnownSendDescriptor {
            departments: vec![],
            schema: "sorane.delivery.wellknown.v1".into(),
            did: bob.signing.did().clone(),
            key_hash: bob.key_hash().unwrap(),
            relays: vec![RelayEndpoint {
                priority: 1,
                url: relay_base.clone(),
                provider: "independent-relay".into(),
            }],
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();

    let wk_clone = wk_signed.clone();
    let wk_app = Router::new().route(
        "/.well-known/sorane-send.json",
        get(move || {
            let payload = wk_clone.clone();
            async move { Json(payload) }
        }),
    );
    let wk_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let wk_addr = wk_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(wk_listener, wk_app).await.unwrap();
    });

    // 3. Alice discovers Bob via .well-known, verifies proof, then sends E2EE directly to independent relay
    let discovery_client = SendClient::new("https://unused-default.example");
    assert!(matches!(
        discovery_client.resolve_well_known("127.0.0.1").await,
        Err(ClientError::UnsafeUrl(_))
    ));

    let resolved = discovery_client
        .fetch_and_verify_well_known_url(&format!("http://{wk_addr}/.well-known/sorane-send.json"))
        .await
        .unwrap();
    assert_eq!(resolved.key_hash, bob.key_hash().unwrap());

    let alice_client = SendClient::new(&resolved.relays[0].url);
    let sent = alice_client
        .send_text(&alice, &resolved.key_hash, "bcp via well-known")
        .await
        .unwrap();
    let inbox = bob_relay_client.fetch_inbox(&bob).await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].envelope_id, sent.envelope_id);

    // 4. Matrix bidirectional binding verification & tamper rejection
    let mx_binding = sign_matrix_binding(
        MatrixEndpointBinding {
            schema: "dev.sorane.send.endpoint.v1".into(),
            matrix_id: "@bob:matrix.example.org".into(),
            did: bob.signing.did().clone(),
            key_hash: bob.key_hash().unwrap(),
            relays: vec![RelayEndpoint {
                priority: 1,
                url: relay_base,
                provider: "independent-relay".into(),
            }],
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();
    SendClient::verify_matrix_endpoint(&mx_binding).unwrap();

    // Rogue Matrix Homeserver swapping key_hash is rejected
    let mut tampered = mx_binding.clone();
    tampered.key_hash = alice.key_hash().unwrap();
    assert!(SendClient::verify_matrix_endpoint(&tampered).is_err());
}

#[tokio::test]
async fn tofu_vault_blocks_hijack_and_matrix_profile_fetch_works() {
    use axum::{Json, Router, routing::get};
    use send_crypto::cose::{sign_key_succession, sign_matrix_binding};

    let alice = IdentityBundle::generate().unwrap();
    let bob = IdentityBundle::generate().unwrap();
    let bob_new = IdentityBundle::generate().unwrap();
    let attacker = IdentityBundle::generate().unwrap();

    let mx_binding = sign_matrix_binding(
        MatrixEndpointBinding {
            schema: "dev.sorane.send.endpoint.v1".into(),
            matrix_id: "@bob:matrix.example.org".into(),
            did: bob.signing.did().clone(),
            key_hash: bob.key_hash().unwrap(),
            relays: vec![RelayEndpoint {
                priority: 1,
                url: "https://relay.example.jp/api/delivery/v1".into(),
                provider: "independent".into(),
            }],
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();

    let payload_clone = mx_binding.clone();
    let hs_app = Router::new().route(
        "/_matrix/client/v3/profile/@bob:matrix.example.org/dev.sorane.send.endpoint",
        get(move || {
            let p = payload_clone.clone();
            async move { Json(p) }
        }),
    );
    let hs_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hs_addr = hs_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(hs_listener, hs_app).await.unwrap();
    });

    let client = SendClient::new("https://unused.example");
    assert!(matches!(
        client.resolve_matrix_id("@bob:127.0.0.1").await,
        Err(ClientError::UnsafeUrl(_))
    ));

    let fetched = client
        .fetch_and_verify_matrix_profile(&format!("http://{hs_addr}"), "@bob:matrix.example.org")
        .await
        .unwrap();
    assert_eq!(fetched.key_hash, bob.key_hash().unwrap());

    // TOFU pins Bob's KeyHash on first use
    let mut vault = TofuVault::new();
    vault
        .pin_or_verify(
            "matrix:@bob:matrix.example.org",
            fetched.did.clone(),
            fetched.key_hash,
            fetched.relays.clone(),
        )
        .unwrap();

    // Hijack attempt (attacker replaces key_hash on Matrix/domain) is blocked!
    let err = vault
        .pin_or_verify(
            "matrix:@bob:matrix.example.org",
            attacker.signing.did().clone(),
            attacker.key_hash().unwrap(),
            vec![],
        )
        .unwrap_err();
    assert!(matches!(err, ClientError::TofuKeyMismatch { .. }));

    // Authorized rotation via KeySuccessionCert succeeds and updates pinned DID
    let cert = sign_key_succession(&bob.signing, &bob_new.signing, 1_800_000_000).unwrap();
    let updated = vault
        .apply_key_succession("matrix:@bob:matrix.example.org", &cert)
        .unwrap();
    assert_eq!(&updated.did, bob_new.did());
    let _ = alice;
}

#[tokio::test]
async fn webfinger_contact_card_and_send_uri_tofu_work() {
    use axum::{Router, routing::get};
    use send_crypto::cose::{sign_contact_card, sign_well_known_descriptor};
    use send_types::WebFingerLink;

    let bob = IdentityBundle::generate().unwrap();
    let bob_kh = bob.key_hash().unwrap();
    let relays = vec![RelayEndpoint {
        priority: 1,
        url: "https://send.sorane.dev".into(),
        provider: "cloudflare".into(),
    }];

    let desc = sign_well_known_descriptor(
        WellKnownSendDescriptor {
            departments: vec![],
            schema: String::new(),
            did: bob.signing.did().clone(),
            key_hash: bob_kh,
            relays: relays.clone(),
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let wf_resp = WebFingerResponse {
        subject: "acct:bob@example.org".into(),
        aliases: vec![],
        links: vec![WebFingerLink {
            rel: "https://sorane.dev/ns/send-endpoint".into(),
            media_type: Some("application/json".into()),
            href: Some(format!("http://{addr}/well-known/sorane-send.json")),
        }],
    };

    let app = Router::new()
        .route(
            "/.well-known/webfinger",
            get({
                let wf = wf_resp.clone();
                move || async move { axum::Json(wf) }
            }),
        )
        .route(
            "/well-known/sorane-send.json",
            get(move || async move { axum::Json(desc) }),
        );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = SendClient::new("https://send.sorane.dev");
    let mut vault = TofuVault::new();

    // 1. WebFinger resolution (loopback test mode)
    let resolved_desc = client
        .fetch_webfinger_from_url(&format!("http://{addr}/.well-known/webfinger"), false)
        .await
        .unwrap();
    assert_eq!(resolved_desc.key_hash, bob_kh);

    // 2. SignedContactCard import + TOFU pin
    let card = sign_contact_card(
        SignedContactCard {
            schema: String::new(),
            did: bob.signing.did().clone(),
            key_hash: bob_kh,
            display_name: Some("Bob".into()),
            relays: relays.clone(),
            encryption_keys: vec![],
            issued_at: 1_800_000_000,
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();
    let entry = client
        .import_contact_card(&mut vault, "acct:bob@example.org", &card)
        .unwrap();
    assert_eq!(entry.key_hash, bob_kh);

    // 3. send://v1/ URI resolution + TOFU pin
    let uri = SendUri {
        key_hash: bob_kh,
        did: Some(bob.signing.did().clone()),
        relays: vec!["https://send.sorane.dev".into()],
        display_name: Some("Bob".into()),
    }
    .format();
    let uri_entry = client.resolve_with_tofu(&mut vault, &uri).await.unwrap();
    assert_eq!(uri_entry.key_hash, bob_kh);
}

#[tokio::test]
async fn profile_e_delegated_client_session_inbox_ack_and_revocation() {
    use send_crypto::delegation::issue_delegation_credential;
    use send_types::{
        ActorType, DelegationConstraints, EncryptionKeyRole, EncryptionKeyStatus,
        ManifestSigningKey,
    };

    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay_base = format!("http://{addr}/api/delivery/v1");

    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: relay_base.clone(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    };
    tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = SendClient::new(&relay_base);
    let principal = IdentityBundle::generate().unwrap();
    let mut agent = IdentityBundle::generate().unwrap();
    agent.encryption = EncryptionPrivateKey::generate_xwing("#enc-agent-1");
    let sender = IdentityBundle::generate().unwrap();

    let now = now_sec();
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: principal.signing.did().clone(),
            seq: 1,
            updated_at: now,
            expires_at: now + 3600,
            encryption_keys: vec![
                ManifestEncryptionKey {
                    id: principal.encryption.id().into(),
                    alg: principal.encryption.alg_name().into(),
                    status: None,
                    decrypt_only_until: None,
                    holder_label: Some("principal-root".into()),
                    role: Some(EncryptionKeyRole::Primary),
                    public_key_jwk: principal.encryption.public_jwk().clone(),
                },
                ManifestEncryptionKey {
                    id: agent.encryption.id().into(),
                    alg: agent.encryption.alg_name().into(),
                    status: Some(EncryptionKeyStatus::Active),
                    decrypt_only_until: None,
                    holder_label: Some("triage-agent".into()),
                    role: Some(EncryptionKeyRole::AgentDelegate),
                    public_key_jwk: agent.encryption.public_jwk().clone(),
                },
            ],
            signing_keys: vec![ManifestSigningKey {
                id: "#agent-triage".into(),
                alg: agent.signing_alg().into(),
                public_key_jwk: agent.signing.public_jwk().clone(),
                expires_at: Some(now + 3600),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.signing.did().clone()),
                agent_label: Some("triage-agent".into()),
                scopes: Some(vec![DelegationScope::InboxRead, DelegationScope::InboxAck]),
            }],
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays: vec![RelayEndpoint {
                priority: 1,
                url: relay_base.clone(),
                provider: "sorane-rust".into(),
            }],
            proof: None,
        },
        &principal.signing,
    )
    .unwrap();
    client.publish_signed_manifest(&manifest).await.unwrap();
    client.publish_manifest(&sender, 1).await.unwrap();

    let vc = issue_delegation_credential(
        &principal.signing,
        send_types::AgentDelegationSubject {
            id: agent.signing.did().clone(),
            principal_did: principal.signing.did().clone(),
            signing_key_id: "#agent-triage".into(),
            encryption_key_id: Some("#enc-agent-1".into()),
            actor_type: ActorType::AiAgent,
            agent_label: "triage-agent".into(),
            scopes: vec![DelegationScope::InboxRead, DelegationScope::InboxAck],
            constraints: Some(DelegationConstraints::default()),
            min_manifest_seq: Some(1),
            parent_delegation: None,
        },
        None,
        now_ms(),
        now_ms() + 3_600_000,
    )
    .unwrap();

    // Sender delivers to Principal (sealed to Principal + agent_delegate X-Wing keys)
    let sent = client
        .send_text(
            &sender,
            &principal.key_hash().unwrap(),
            "for delegated agent",
        )
        .await
        .unwrap();

    // Agent exchanges delegated session, fetches & decrypts using its own agent_delegate key, and ACKs
    let session = client
        .exchange_delegated_session(&agent.signing, principal.signing.did(), &vc, None)
        .await
        .unwrap();
    assert!(session.delegated);
    assert_eq!(session.scopes.len(), 2);

    let items = client
        .fetch_inbox_with_token(&session.token, &agent.encryption, principal.signing.did())
        .await
        .unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].envelope_id, sent.envelope_id);

    let ack = client
        .ack_envelope_as_agent(
            &session.token,
            &agent.signing,
            principal.signing.did(),
            &session.delegation_digest,
            &sent.envelope_id,
        )
        .await
        .unwrap();
    assert_eq!(ack["removed"], 1);

    // Principal revokes agent via seq=2 -> subsequent fetch fails with 401
    client.publish_manifest(&principal, 2).await.unwrap();
    let revoked_err = client
        .fetch_inbox_with_token(&session.token, &agent.encryption, principal.signing.did())
        .await
        .unwrap_err();
    assert!(matches!(
        revoked_err,
        ClientError::RelayStatus { status: 401, .. }
    ));
}

#[tokio::test]
async fn encrypted_vault_tofu_key_hash_rotation_and_tampered_manifest_rejection() {
    use axum::{Router, routing::get};
    use send_crypto::cose::sign_key_succession;
    use send_crypto::mdoc::{DcqlClaimSpec, build_dcql_query};

    // 1. Encrypted IdentityBundle & TofuVault roundtrip with 0600 permissions
    let dir = std::env::temp_dir().join(format!("sorane_vault_test_{}", random_hex(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let id_path = dir.join("identity.vault.json");
    let tofu_path = dir.join("tofu.vault.json");

    let alice = IdentityBundle::generate().unwrap();
    let alice_next = IdentityBundle::generate().unwrap();
    alice
        .save_encrypted_to_file(&id_path, "strong-passphrase-123")
        .unwrap();
    let restored_id =
        IdentityBundle::load_encrypted_from_file(&id_path, "strong-passphrase-123").unwrap();
    assert_eq!(restored_id.signing.did(), alice.signing.did());
    assert!(IdentityBundle::load_encrypted_from_file(&id_path, "wrong").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&id_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    // 2. TofuVault::apply_key_succession updates BOTH did and key_hash
    let mut vault = TofuVault::new();
    vault
        .pin_or_verify(
            "alice@example.org",
            alice.signing.did().clone(),
            alice.key_hash().unwrap(),
            vec![],
        )
        .unwrap();
    let cert = sign_key_succession(&alice.signing, &alice_next.signing, now_sec()).unwrap();
    let updated = vault
        .apply_key_succession("alice@example.org", &cert)
        .unwrap();
    assert_eq!(&updated.did, alice_next.did());
    assert_eq!(updated.key_hash, alice_next.key_hash().unwrap());

    vault
        .save_encrypted_to_file(&tofu_path, "vault-pass-456")
        .unwrap();
    let loaded_vault = TofuVault::load_encrypted_from_file(&tofu_path, "vault-pass-456").unwrap();
    assert_eq!(
        loaded_vault.get("alice@example.org").unwrap().key_hash,
        alice_next.key_hash().unwrap()
    );
    let _ = std::fs::remove_dir_all(&dir);

    // 3. get_manifest rejects tampered signatures
    let valid_manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: alice.signing.did().clone(),
            seq: 1,
            updated_at: now_sec(),
            expires_at: now_sec() + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: alice.encryption.id().into(),
                alg: alice.encryption.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: alice.encryption.public_jwk().clone(),
            }],
            signing_keys: vec![],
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
        &alice.signing,
    )
    .unwrap();
    let mut tampered = valid_manifest.clone();
    tampered.relays[0].url = "https://attacker.example/api/delivery/v1".into();
    let tampered_json = serde_json::to_string(&tampered).unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/api/delivery/v1/manifests/{key_hash}",
        get(move || {
            let body = tampered_json.clone();
            async move { ([(CONTENT_TYPE, "application/json")], body) }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let client = SendClient::new(format!("http://{addr}/api/delivery/v1"));
    assert!(matches!(
        client.get_manifest(&alice.key_hash().unwrap()).await,
        Err(ClientError::Crypto(_))
    ));

    // 4. send_oid4vp_request enforces My Number statutory guard before network I/O
    let basis = StatutoryBasis {
        law_name: "番号法".into(),
        provision: "第9条".into(),
        purpose: "税務手続".into(),
        authorized_verifier_id: "jp:gov:nta".into(),
    };
    let dcql = build_dcql_query(
        "id1",
        "org.iso.18013.5.1.jp.MyNumberCard",
        &[DcqlClaimSpec {
            namespace: "org.iso.18013.5.1.jp".into(),
            claim_name: "individual_number".into(),
        }],
        Some(&basis),
    )
    .unwrap();
    let unsigned_req = Oid4vpRequestPayload {
        protocol: "openid4vp-v1-unsigned".into(),
        nonce: "n1".into(),
        client_id: "https://verifier.example.jp".into(),
        dcql_query_json: dcql,
        signed_request_jwt: None,
        ephemeral_public_jwk_json: None,
        statutory_basis: Some(basis),
    };
    assert!(matches!(
        client
            .send_oid4vp_request(&alice, &alice_next.key_hash().unwrap(), &unsigned_req)
            .await,
        Err(ClientError::Crypto(_))
    ));
}

#[tokio::test]
async fn client_oid4vp_request_response_extract_and_iaca_verification() {
    use send_crypto::mdoc::{
        DcqlClaimSpec, EphemeralP256JweKey, build_dcql_query, build_oid4vp_session_transcript,
        encrypt_jwe_compact_ecdh_es, jwk_thumbprint_sha256, sign_oid4vp_request_jwt,
    };
    use send_crypto::x509::issue_test_p256_x509_cert;
    use sha2::{Digest, Sha256};

    fn cbor_head(major: u8, n: u64) -> Vec<u8> {
        let m = major << 5;
        if n <= 23 {
            vec![m | (n as u8)]
        } else if n <= 0xff {
            vec![m | 24, n as u8]
        } else if n <= 0xffff {
            let b = (n as u16).to_be_bytes();
            vec![m | 25, b[0], b[1]]
        } else {
            let b = (n as u32).to_be_bytes();
            vec![m | 26, b[0], b[1], b[2], b[3]]
        }
    }
    let cbor_uint = |n: u64| cbor_head(0, n);
    let cbor_neg = |n: i64| cbor_head(1, (-1 - n) as u64);
    let cbor_bytes = |b: &[u8]| [cbor_head(2, b.len() as u64), b.to_vec()].concat();
    let cbor_text = |s: &str| [cbor_head(3, s.len() as u64), s.as_bytes().to_vec()].concat();
    let cbor_array = |items: &[Vec<u8>]| {
        let mut out = cbor_head(4, items.len() as u64);
        for it in items {
            out.extend_from_slice(it);
        }
        out
    };
    let cbor_map = |entries: &[(Vec<u8>, Vec<u8>)]| {
        let mut out = cbor_head(5, entries.len() as u64);
        for (k, v) in entries {
            out.extend_from_slice(k);
            out.extend_from_slice(v);
        }
        out
    };
    let cbor_tag = |tag: u64, inner: &[u8]| [cbor_head(6, tag), inner.to_vec()].concat();

    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_base = format!("http://{}/api/delivery/v1", listener.local_addr().unwrap());
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: relay_base.clone(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    };
    let srv = tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = SendClient::new(&relay_base);
    let verifier = IdentityBundle::generate_es256().unwrap();
    let holder = IdentityBundle::generate().unwrap();
    client.publish_manifest(&verifier, 1).await.unwrap();
    client.publish_manifest(&holder, 1).await.unwrap();

    let claims = vec![DcqlClaimSpec {
        namespace: "org.iso.18013.5.1".into(),
        claim_name: "family_name".into(),
    }];
    let dcql = build_dcql_query("mdl", "org.iso.18013.5.1.mDL", &claims, None).unwrap();
    let eph = EphemeralP256JweKey::generate("eph-client").unwrap();
    let now = now_sec();
    let SigningKeyPair::Es256(ref verifier_es) = verifier.signing else {
        panic!();
    };
    let jwt = sign_oid4vp_request_jwt(
        verifier_es,
        verifier.signing.did().as_str(),
        "nonce-client-1",
        &dcql,
        &eph.public_jwk,
        None,
        now - 10,
        now + 600,
    )
    .unwrap();

    // 1. Valid signed OID4VP request succeeds
    let signed_req = Oid4vpRequestPayload {
        protocol: "openid4vp-v1-signed".into(),
        nonce: "nonce-client-1".into(),
        client_id: verifier.signing.did().as_str().into(),
        dcql_query_json: dcql.clone(),
        signed_request_jwt: Some(jwt.clone()),
        ephemeral_public_jwk_json: Some(serde_json::to_string(&eph.public_jwk).unwrap()),
        statutory_basis: None,
    };
    client
        .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &signed_req)
        .await
        .unwrap();

    // 2. Outer vs inner DCQL mismatch rejected before network call
    let other_dcql = build_dcql_query(
        "mdl",
        "org.iso.18013.5.1.mDL",
        &[DcqlClaimSpec {
            namespace: "org.iso.18013.5.1".into(),
            claim_name: "given_name".into(),
        }],
        None,
    )
    .unwrap();
    let mismatch_req = Oid4vpRequestPayload {
        dcql_query_json: other_dcql,
        ..signed_req
    };
    assert!(matches!(
        client
            .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &mismatch_req)
            .await,
        Err(ClientError::Malformed(_))
    ));

    // 3. Valid unsigned benign OID4VP request succeeds
    let unsigned_ok = Oid4vpRequestPayload {
        protocol: "openid4vp-v1-unsigned".into(),
        nonce: "nonce-client-2".into(),
        client_id: verifier.signing.did().as_str().into(),
        dcql_query_json: dcql,
        signed_request_jwt: None,
        ephemeral_public_jwk_json: None,
        statutory_basis: None,
    };
    client
        .send_oid4vp_request(&verifier, &holder.key_hash().unwrap(), &unsigned_ok)
        .await
        .unwrap();

    // 4. Build IACA-backed DeviceResponse, send via send_oid4vp_response, verify both JWE and plain
    let iaca = Es256SigningKeyPair::generate().unwrap();
    let ds = Es256SigningKeyPair::generate().unwrap();
    let device = Es256SigningKeyPair::generate().unwrap();
    let iaca_der = issue_test_p256_x509_cert(
        "Client-IACA",
        "Client-IACA",
        &iaca,
        &iaca,
        true,
        "250101000000Z",
        "350101000000Z",
    )
    .unwrap();
    let ds_der = issue_test_p256_x509_cert(
        "Client-DS",
        "Client-IACA",
        &ds,
        &iaca,
        false,
        "250101000000Z",
        "350101000000Z",
    )
    .unwrap();

    let mut session = Oid4vpVerifierSession::create(
        "client-sess-1",
        verifier.signing.did().as_str(),
        holder.signing.did().as_str(),
        "https://verifier.example",
        verifier.signing.did().as_str(),
        "aabb11",
        claims.clone(),
        None,
        now + 600,
    )
    .unwrap();

    let build_dr = |transcript: &[u8]| {
        let send_types::PublicJwk::Ec { x, y, .. } = &device.public_jwk else {
            panic!();
        };
        let cose_key = cbor_map(&[
            (cbor_uint(1), cbor_uint(2)),
            (cbor_neg(-1), cbor_uint(1)),
            (
                cbor_neg(-2),
                cbor_bytes(&Base64UrlUnpadded::decode_vec(x).unwrap()),
            ),
            (
                cbor_neg(-3),
                cbor_bytes(&Base64UrlUnpadded::decode_vec(y).unwrap()),
            ),
        ]);
        let item_inner = cbor_map(&[
            (cbor_text("digestID"), cbor_uint(0)),
            (cbor_text("random"), cbor_bytes(&[7, 8, 9])),
            (cbor_text("elementIdentifier"), cbor_text("family_name")),
            (cbor_text("elementValue"), cbor_text("Sorane")),
        ]);
        let item = cbor_tag(24, &cbor_bytes(&item_inner));
        let d0: [u8; 32] = Sha256::digest(&item).into();
        let mso = cbor_map(&[
            (cbor_text("version"), cbor_text("1.0")),
            (cbor_text("digestAlgorithm"), cbor_text("SHA-256")),
            (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
            (
                cbor_text("valueDigests"),
                cbor_map(&[(
                    cbor_text("org.iso.18013.5.1"),
                    cbor_map(&[(cbor_uint(0), cbor_bytes(&d0))]),
                )]),
            ),
            (
                cbor_text("deviceKeyInfo"),
                cbor_map(&[(cbor_text("deviceKey"), cose_key)]),
            ),
            (
                cbor_text("validityInfo"),
                cbor_map(&[
                    (cbor_text("validFrom"), cbor_text("2025-01-01T00:00:00Z")),
                    (cbor_text("validUntil"), cbor_text("2035-01-01T00:00:00Z")),
                ]),
            ),
        ]);
        let mso_wrapped = cbor_tag(24, &cbor_bytes(&mso));
        let prot = cbor_map(&[(cbor_uint(1), cbor_neg(-7))]);
        let issuer_sig = ds
            .sign(&cbor_array(&[
                cbor_text("Signature1"),
                cbor_bytes(&prot),
                cbor_bytes(&[]),
                cbor_bytes(&mso_wrapped),
            ]))
            .unwrap();
        let issuer_auth = cbor_tag(
            18,
            &cbor_array(&[
                cbor_bytes(&prot),
                cbor_map(&[(cbor_uint(33), cbor_bytes(&ds_der))]),
                cbor_bytes(&mso_wrapped),
                cbor_bytes(&issuer_sig),
            ]),
        );
        let dev_ns = cbor_tag(24, &cbor_bytes(&cbor_map(&[])));
        let dev_auth_payload = cbor_tag(
            24,
            &cbor_bytes(&cbor_array(&[
                cbor_text("DeviceAuthentication"),
                transcript.to_vec(),
                cbor_text("org.iso.18013.5.1.mDL"),
                dev_ns.clone(),
            ])),
        );
        let dev_sig = device
            .sign(&cbor_array(&[
                cbor_text("Signature1"),
                cbor_bytes(&prot),
                cbor_bytes(&[]),
                cbor_bytes(&dev_auth_payload),
            ]))
            .unwrap();
        let device_sig = cbor_tag(
            18,
            &cbor_array(&[
                cbor_bytes(&prot),
                cbor_map(&[]),
                vec![0xf6],
                cbor_bytes(&dev_sig),
            ]),
        );
        cbor_map(&[
            (cbor_text("version"), cbor_text("1.0")),
            (
                cbor_text("documents"),
                cbor_array(&[cbor_map(&[
                    (cbor_text("docType"), cbor_text("org.iso.18013.5.1.mDL")),
                    (
                        cbor_text("issuerSigned"),
                        cbor_map(&[
                            (
                                cbor_text("nameSpaces"),
                                cbor_map(&[(cbor_text("org.iso.18013.5.1"), cbor_array(&[item]))]),
                            ),
                            (cbor_text("issuerAuth"), issuer_auth),
                        ]),
                    ),
                    (
                        cbor_text("deviceSigned"),
                        cbor_map(&[
                            (cbor_text("nameSpaces"), dev_ns),
                            (
                                cbor_text("deviceAuth"),
                                cbor_map(&[(cbor_text("deviceSignature"), device_sig)]),
                            ),
                        ]),
                    ),
                ])]),
            ),
        ])
    };

    let tp = jwk_thumbprint_sha256(&session.ephemeral_jwe_key.public_jwk).unwrap();
    let t_enc = build_oid4vp_session_transcript(
        &session.client_id,
        &session.bound_nonce,
        Some(&tp),
        &session.expected_origin,
    )
    .unwrap();
    let dr_enc = build_dr(&t_enc);
    let jwe_json = encrypt_jwe_compact_ecdh_es(
        &session.ephemeral_jwe_key.public_jwk,
        serde_json::json!({
            "vp_token": { "mdl": [Base64UrlUnpadded::encode_string(&dr_enc)] }
        })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let resp_payload = Oid4vpResponsePayload {
        protocol: "openid4vp-v1-signed".into(),
        credential_json: serde_json::json!({ "data": { "response": jwe_json } }).to_string(),
    };
    client
        .send_oid4vp_response(&holder, &verifier.key_hash().unwrap(), &resp_payload)
        .await
        .unwrap();

    let docs = SendClient::verify_oid4vp_session_response_with_iaca_roots(
        &mut session,
        holder.signing.did().as_str(),
        &resp_payload,
        std::slice::from_ref(&iaca_der),
        "mdl",
        1_780_272_000,
        Some("2026-06-01T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(docs.len(), 1);

    // Also test raw CBOR JWE, unencrypted string vp_token, and malformed credential_json
    let mut session2 = Oid4vpVerifierSession::create(
        "client-sess-2",
        verifier.signing.did().as_str(),
        holder.signing.did().as_str(),
        "https://verifier.example",
        verifier.signing.did().as_str(),
        "ccdd22",
        claims,
        None,
        now + 600,
    )
    .unwrap();
    let t_plain = build_oid4vp_session_transcript(
        &session2.client_id,
        &session2.bound_nonce,
        None,
        &session2.expected_origin,
    )
    .unwrap();
    let dr_plain = build_dr(&t_plain);
    let plain_resp = Oid4vpResponsePayload {
        protocol: "openid4vp-v1-unsigned".into(),
        credential_json: serde_json::json!({
            "data": { "vp_token": { "mdl": Base64UrlUnpadded::encode_string(&dr_plain) } }
        })
        .to_string(),
    };
    let docs2 = SendClient::verify_oid4vp_session_response_with_iaca_roots(
        &mut session2,
        holder.signing.did().as_str(),
        &plain_resp,
        &[iaca_der],
        "mdl",
        1_780_272_000,
        Some("2026-06-01T00:00:00Z"),
    )
    .unwrap();
    assert_eq!(docs2.len(), 1);

    let jwe_raw =
        encrypt_jwe_compact_ecdh_es(&session2.ephemeral_jwe_key.public_jwk, b"raw-cbor").unwrap();
    assert_eq!(
        SendClient::extract_oid4vp_device_response_cbor(
            &serde_json::json!({"data":{"response": jwe_raw}}).to_string(),
            &session2,
            "mdl"
        )
        .unwrap(),
        b"raw-cbor"
    );
    assert!(SendClient::extract_oid4vp_device_response_cbor("{}", &session2, "mdl").is_err());
    assert!(
        SendClient::extract_oid4vp_device_response_cbor(r#"{"data":{}}"#, &session2, "mdl")
            .is_err()
    );
    assert!(
        SendClient::extract_oid4vp_device_response_cbor(
            r#"{"data":{"vp_token":{"mdl":"!!!"}}}"#,
            &session2,
            "mdl"
        )
        .is_err()
    );

    srv.abort();
}

#[tokio::test]
async fn client_receipts_key_succession_delegated_send_and_relay_tofu() {
    use send_crypto::cose::sign_key_succession;
    use send_crypto::delegation::{compute_delegation_digest, issue_delegation_credential};
    use send_types::{ActorClaim, ActorType, DelegationConstraints, ManifestSigningKey};

    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(Es256SigningKeyPair::generate().unwrap().into());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let relay_base = format!("http://{}/api/delivery/v1", listener.local_addr().unwrap());
    let state = AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: relay_base.clone(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    };
    let srv = tokio::spawn(async move {
        axum::serve(listener, build_router(state)).await.unwrap();
    });

    let client = SendClient::new(&relay_base);
    let principal = IdentityBundle::generate().unwrap();
    let principal_next = IdentityBundle::generate().unwrap();
    let agent = IdentityBundle::generate().unwrap();
    let recipient = IdentityBundle::generate().unwrap();

    let now = now_sec();
    let manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: principal.signing.did().clone(),
            seq: 1,
            updated_at: now,
            expires_at: now + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: principal.encryption.id().into(),
                alg: principal.encryption.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: principal.encryption.public_jwk().clone(),
            }],
            signing_keys: vec![ManifestSigningKey {
                id: "#agent-send".into(),
                alg: agent.signing_alg().into(),
                public_key_jwk: agent.signing.public_jwk().clone(),
                expires_at: Some(now + 3600),
                actor_type: Some(ActorType::AiAgent),
                actor_did: Some(agent.signing.did().clone()),
                agent_label: Some("sender-bot".into()),
                scopes: Some(vec![DelegationScope::EnvelopeSend]),
            }],
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays: vec![RelayEndpoint {
                priority: 1,
                url: relay_base.clone(),
                provider: "custom".into(),
            }],
            proof: None,
        },
        &principal.signing,
    )
    .unwrap();
    client.publish_signed_manifest(&manifest).await.unwrap();
    client.publish_manifest(&recipient, 1).await.unwrap();

    let vc = issue_delegation_credential(
        &principal.signing,
        send_types::AgentDelegationSubject {
            id: agent.signing.did().clone(),
            principal_did: principal.signing.did().clone(),
            signing_key_id: "#agent-send".into(),
            encryption_key_id: None,
            actor_type: ActorType::AiAgent,
            agent_label: "sender-bot".into(),
            scopes: vec![DelegationScope::EnvelopeSend],
            constraints: Some(DelegationConstraints::default()),
            min_manifest_seq: Some(1),
            parent_delegation: None,
        },
        None,
        now_ms() - 1000,
        now_ms() + 3_600_000,
    )
    .unwrap();
    let vc_digest = compute_delegation_digest(&vc).unwrap();
    let sess = client
        .exchange_delegated_session(
            &agent.signing,
            principal.signing.did(),
            &vc,
            Some(&[DelegationScope::EnvelopeSend]),
        )
        .await
        .unwrap();

    // send_delegated_payload + get_receipts
    let del_payload = DeliveryPayload {
        kind: "text".into(),
        filename: None,
        body: DeliveryBody::Text {
            text: "delegated hello".into(),
        },
        call_id: None,
        expires_at: None,
        act: Some(ActorClaim {
            actor_did: agent.signing.did().clone(),
            actor_type: ActorType::AiAgent,
            on_behalf_of: principal.signing.did().clone(),
            signing_key_id: "#agent-send".into(),
            delegation_digest: vc_digest,
            delegation_vc: Some(vc),
            human_approval: None,
            runtime: None,
        }),
    };
    let signer = DelegatedSigner {
        principal_did: principal.signing.did(),
        signing_key_id: "#agent-send",
        signing_key: &agent.signing,
    };
    let sent = client
        .send_delegated_payload(
            &sess.token,
            &signer,
            &recipient.key_hash().unwrap(),
            &del_payload,
            "text/plain",
        )
        .await
        .unwrap();
    assert!(sent.submission_receipt.is_some());

    client
        .ack_envelope(&recipient, &sent.envelope_id)
        .await
        .unwrap();
    let receipts = client
        .get_receipts(&recipient.signing, &sent.envelope_id)
        .await
        .unwrap();
    assert!(receipts.is_object());

    // Build KeySuccessionCert for TofuVault error-branch verification
    let cert = sign_key_succession(&principal.signing, &principal_next.signing, now).unwrap();

    // resolve_with_tofu via relay alias + TofuVault unencrypted save/load + error branches
    client
        .bind_alias(&recipient, "local:recip-tofu", Some("Recip"))
        .await
        .unwrap();
    let mut vault = TofuVault::new();
    let entry = client
        .resolve_with_tofu(&mut vault, "local:recip-tofu")
        .await
        .unwrap();
    assert_eq!(&entry.did, recipient.did());

    let dir = std::env::temp_dir().join(format!("sorane_tofu_plain_{}", random_hex(8)));
    std::fs::create_dir_all(&dir).unwrap();
    let vpath = dir.join("tofu.json");
    vault.save_to_file(&vpath).unwrap();
    let loaded = TofuVault::load_from_file(&vpath).unwrap();
    assert_eq!(
        loaded.get("local:recip-tofu").unwrap().did,
        *recipient.did()
    );
    // apply_key_succession error paths: missing alias and mismatched old_did
    assert!(vault.apply_key_succession("unknown", &cert).is_err());
    assert!(matches!(
        vault.apply_key_succession("local:recip-tofu", &cert),
        Err(ClientError::TofuKeyMismatch { .. })
    ));
    let _ = std::fs::remove_dir_all(&dir);

    // send_inline roundtrip
    let inline = client
        .send_inline(
            &principal,
            &recipient.key_hash().unwrap(),
            b"inline-data",
            Some("f.bin"),
            "application/octet-stream",
        )
        .await
        .unwrap();
    let inbox = client.fetch_inbox(&recipient).await.unwrap();
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].envelope_id, inline.envelope_id);

    srv.abort();
}

#[tokio::test]
async fn client_mock_http_fallback_blobs_pagination_and_error_paths() {
    use axum::extract::Query;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::{Json, Router, routing::get, routing::post};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let alice = IdentityBundle::generate().unwrap();
    let bob = IdentityBundle::generate().unwrap();
    let bob_kh = bob.key_hash().unwrap();

    // Prepare single-blob (NIST AES-256-GCM vector: key=0^32, iv=0^12, pt=empty) and chunked-blob ciphertexts
    let single_ct = hex::decode("530f8afbc74536b9a963b4f1c4cb738b").unwrap();
    let single_blob_id: [u8; 32] = Sha256::digest(&single_ct).into();
    let empty_plain_sha: [u8; 32] = Sha256::digest(b"").into();
    let single_ref = BlobRef {
        blob_id: send_types::BlobId(send_types::Digest32::from_bytes(single_blob_id)),
        cipher_sha256: None,
        plain_sha256: send_types::PlainSha256(send_types::Digest32::from_bytes(empty_plain_sha)),
        blob_key: Base64UrlUnpadded::encode_string(&[0u8; 32]),
        blob_iv: Base64UrlUnpadded::encode_string(&[0u8; 12]),
        filename: "single.txt".into(),
        mime_type: "text/plain".into(),
        size: 0,
        chunk_size: None,
        chunk_count: None,
        hosting_mode: None,
        blob_url: None,
    };
    let (chunked_ref, chunk_list) = encrypt_blob_2pass(
        &[b"part-a-", b"part-b"],
        "doc-chunked",
        "two.bin",
        "application/octet-stream",
        7,
    )
    .unwrap();
    let chunked_ct: Vec<u8> = chunk_list.into_iter().flatten().collect();

    // Prepare two sealed envelopes for multi-page inbox pagination
    let bob_manifest = sign_manifest(
        EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: bob.signing.did().clone(),
            seq: 1,
            updated_at: now_sec(),
            expires_at: now_sec() + 3600,
            encryption_keys: vec![ManifestEncryptionKey {
                id: bob.encryption.id().into(),
                alg: bob.encryption.alg_name().into(),
                status: None,
                decrypt_only_until: None,
                holder_label: None,
                role: None,
                public_key_jwk: bob.encryption.public_jwk().clone(),
            }],
            signing_keys: vec![],
            successor: None,
            submission_policy: None,
            crypto_capabilities: None,
            relays: vec![],
            proof: None,
        },
        &bob.signing,
    )
    .unwrap();
    let make_env = |msg: &str| {
        let payload = DeliveryPayload {
            kind: "text".into(),
            filename: None,
            body: DeliveryBody::Text { text: msg.into() },
            call_id: None,
            expires_at: None,
            act: None,
        };
        seal_delivery_envelope(
            &alice.signing,
            &bob_manifest,
            "doc-p",
            "text/plain",
            &payload,
            None,
            now_sec(),
        )
        .unwrap()
    };
    let (eid1, env1) = make_env("page-1");
    let (eid2, env2) = make_env("page-2");
    let single_id = single_ref.blob_id.to_string();
    let chunked_id = chunked_ref.blob_id.to_string();
    let loop_calls = Arc::new(AtomicUsize::new(0));

    let app = Router::new()
        .route(
            "/api/delivery/v1/challenge",
            get(|| async { Json(serde_json::json!({"nonce": "mock-n"})) }),
        )
        .route(
            "/api/delivery/v1/blobs/{id}/presign-download",
            get({
                let single_id = single_id.clone();
                let chunked_id = chunked_id.clone();
                move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let single_id = single_id.clone();
                    let chunked_id = chunked_id.clone();
                    async move {
                        if id == single_id {
                            StatusCode::NOT_FOUND.into_response()
                        } else if id == chunked_id {
                            StatusCode::NOT_IMPLEMENTED.into_response()
                        } else {
                            (StatusCode::INTERNAL_SERVER_ERROR, "boom").into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/api/delivery/v1/blobs/{id}",
            get({
                let single_id = single_id.clone();
                let single_ct = single_ct.clone();
                let chunked_ct = chunked_ct.clone();
                move |axum::extract::Path(id): axum::extract::Path<String>| {
                    let single_id = single_id.clone();
                    let single_ct = single_ct.clone();
                    let chunked_ct = chunked_ct.clone();
                    async move {
                        if id == single_id {
                            single_ct.into_response()
                        } else {
                            chunked_ct.into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/api/delivery/v1/inbox",
            get({
                let env1_s = format!("sdd1:{}", Base64UrlUnpadded::encode_string(&env1));
                let env2_s = format!("sdd1:{}", Base64UrlUnpadded::encode_string(&env2));
                let eid1_s = eid1.to_string();
                let eid2_s = eid2.to_string();
                let loop_calls = loop_calls.clone();
                move |Query(q): Query<HashMap<String, String>>| {
                    let env1_s = env1_s.clone();
                    let env2_s = env2_s.clone();
                    let eid1_s = eid1_s.clone();
                    let eid2_s = eid2_s.clone();
                    let loop_calls = loop_calls.clone();
                    async move {
                        if let Some(c) = q.get("cursor") {
                            if c == "page2" {
                                return Json(serde_json::json!({
                                    "items": [{"envelope_id": eid2_s, "envelope": env2_s, "received_at": 2}],
                                    "next_cursor": null
                                }));
                            }
                            // Repeated cursor triggers loop guard
                            return Json(serde_json::json!({
                                "items": [],
                                "next_cursor": "stuck"
                            }));
                        }
                        let n = loop_calls.fetch_add(1, Ordering::SeqCst);
                        if n == 0 || n == 1 {
                            Json(serde_json::json!({
                                "items": [{"envelope_id": eid1_s, "envelope": env1_s, "received_at": 1}],
                                "next_cursor": "page2"
                            }))
                        } else {
                            Json(serde_json::json!({
                                "items": [],
                                "next_cursor": "stuck"
                            }))
                        }
                    }
                }
            }),
        )
        .route(
            "/api/delivery/v1/manifests/{kh}",
            get({
                let m = bob_manifest.clone();
                move || {
                    let m = m.clone();
                    async move { Json(m) }
                }
            })
            .put(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "put-err") }),
        )
        .route(
            "/api/delivery/v1/submit",
            post(|| async { (StatusCode::BAD_GATEWAY, "submit-err") }),
        )
        .route(
            "/api/delivery/v1/aliases/resolve",
            get(|| async { (StatusCode::NOT_FOUND, "no-alias") }),
        )
        .route(
            "/api/delivery/v1/aliases/bind",
            post(|| async { (StatusCode::CONFLICT, "taken") }),
        )
        .route(
            "/api/delivery/v1/inbox/ack",
            post(|| async { (StatusCode::FORBIDDEN, "denied") }),
        )
        .route(
            "/api/delivery/v1/receipts/{eid}",
            get(|| async { (StatusCode::NOT_FOUND, "none") }),
        )
        .route(
            "/api/delivery/v1/manifests/{kh}/succeed",
            post({
                let alice_kh = alice.key_hash().unwrap().to_string();
                move |axum::extract::Path(kh): axum::extract::Path<String>| {
                    let alice_kh = alice_kh.clone();
                    async move {
                        if kh == alice_kh {
                            Json(serde_json::json!({"ok": true})).into_response()
                        } else {
                            (StatusCode::BAD_REQUEST, "bad-cert").into_response()
                        }
                    }
                }
            }),
        )
        .route(
            "/bad-wk",
            get(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "wk-err") }),
        )
        .route(
            "/empty-wf",
            get(|| async {
                Json(WebFingerResponse {
                    subject: "acct:x@y".into(),
                    aliases: vec![],
                    links: vec![],
                })
            }),
        )
        .route(
            "/_matrix/client/v3/profile/@wrong:ex/dev.sorane.send.endpoint",
            get(|| async { (StatusCode::NOT_FOUND, "missing") }),
        );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base = format!("http://{addr}/api/delivery/v1");
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let client = SendClient::new(&base);

    // 1. RelayHosted fallback 404 (single blob) & 501 (chunked blob) + 500 error
    let plain_single = client
        .download_blob_from_ref(&bob, &single_ref, "doc", None, TrustLevel::SelfAsserted)
        .await
        .unwrap();
    assert!(plain_single.is_empty());

    let plain_chunked = client
        .download_blob_from_ref(
            &bob,
            &chunked_ref,
            "doc-chunked",
            None,
            TrustLevel::SelfAsserted,
        )
        .await
        .unwrap();
    assert_eq!(plain_chunked, b"part-a-part-b");

    let mut bad_blob = single_ref.clone();
    bad_blob.blob_id = send_types::BlobId(send_types::Digest32::from_bytes([0xff; 32]));
    assert!(matches!(
        client
            .download_blob_from_ref(&bob, &bad_blob, "doc", None, TrustLevel::SelfAsserted)
            .await,
        Err(ClientError::RelayStatus { status: 500, .. })
    ));

    // SenderHosted missing blob_url
    let mut missing_url = single_ref;
    missing_url.hosting_mode = Some(BlobHostingMode::SenderHosted);
    missing_url.blob_url = None;
    assert!(matches!(
        client
            .download_blob_from_ref(&bob, &missing_url, "doc", None, TrustLevel::SelfAsserted)
            .await,
        Err(ClientError::Malformed(_))
    ));

    // 2. Multi-page inbox pagination (both auth & bearer token) + cursor loop guard
    let page_items = client.fetch_inbox(&bob).await.unwrap();
    assert_eq!(page_items.len(), 2);
    let tok_items = client
        .fetch_inbox_with_token("tok", &bob.encryption, bob.signing.did())
        .await
        .unwrap();
    assert_eq!(tok_items.len(), 2);
    // 3rd call hits repeated cursor -> Malformed
    assert!(matches!(
        client.fetch_inbox(&bob).await,
        Err(ClientError::Malformed(_))
    ));

    // 3. get_manifest subject_did key_hash mismatch (asked for alice's key_hash, got bob's)
    assert!(matches!(
        client.get_manifest(&alice.key_hash().unwrap()).await,
        Err(ClientError::Malformed(_))
    ));

    // 4. Empty relays fallback in send_payload + RelayStatus 502 error
    assert!(matches!(
        client.send_text(&alice, &bob_kh, "fail").await,
        Err(ClientError::RelayStatus { status: 502, .. })
    ));

    // 5. Error status coverage across client endpoints
    assert!(matches!(
        client.publish_manifest(&alice, 1).await,
        Err(ClientError::RelayStatus { status: 500, .. })
    ));
    assert!(matches!(
        client.publish_signed_manifest(&bob_manifest).await,
        Err(ClientError::RelayStatus { status: 500, .. })
    ));
    assert!(matches!(
        client.resolve_alias("missing", Some("tok")).await,
        Err(ClientError::RelayStatus { status: 404, .. })
    ));
    assert!(matches!(
        client.bind_alias(&alice, "taken", None).await,
        Err(ClientError::RelayStatus { status: 409, .. })
    ));
    assert!(matches!(
        client.ack_envelope(&bob, &eid1).await,
        Err(ClientError::RelayStatus { status: 403, .. })
    ));
    assert!(matches!(
        client.get_receipts(&bob.signing, &eid1).await,
        Err(ClientError::RelayStatus { status: 404, .. })
    ));
    let cert =
        send_crypto::cose::sign_key_succession(&alice.signing, &bob.signing, now_sec()).unwrap();
    let succ_ok = client
        .submit_key_succession(&alice.signing, &cert)
        .await
        .unwrap();
    assert_eq!(succ_ok["ok"], true);
    assert!(matches!(
        client.submit_key_succession(&bob.signing, &cert).await,
        Err(ClientError::RelayStatus { status: 400, .. })
    ));

    // 6. Discovery & SendUri validation error branches
    assert!(matches!(
        client
            .fetch_and_verify_well_known_url(&format!("http://{addr}/bad-wk"))
            .await,
        Err(ClientError::RelayStatus { status: 500, .. })
    ));
    assert!(matches!(
        client
            .fetch_webfinger_from_url(&format!("http://{addr}/empty-wf"), false)
            .await,
        Err(ClientError::Malformed(_))
    ));
    assert!(matches!(
        client.resolve_webfinger("not-an-acct").await,
        Err(ClientError::Malformed(_))
    ));
    assert!(matches!(
        client.resolve_webfinger("acct:bob@127.0.0.1").await,
        Err(ClientError::Malformed(_))
    ));
    assert!(matches!(
        client.resolve_matrix_id("no-at-sign").await,
        Err(ClientError::Malformed(_))
    ));
    assert!(matches!(
        client.resolve_matrix_id("@no-colon").await,
        Err(ClientError::Malformed(_))
    ));
    assert!(matches!(
        client
            .fetch_and_verify_matrix_profile(&format!("http://{addr}"), "@wrong:ex")
            .await,
        Err(ClientError::RelayStatus { status: 404, .. })
    ));

    let mut vault = TofuVault::new();
    // SendUri without did -> Malformed; wrong did for key_hash -> Crypto; empty relays -> default
    let uri_no_did = SendUri {
        key_hash: bob_kh,
        did: None,
        relays: vec![],
        display_name: None,
    }
    .format();
    assert!(matches!(
        client.resolve_send_uri(&mut vault, &uri_no_did),
        Err(ClientError::Malformed(_))
    ));
    let uri_wrong_did = SendUri {
        key_hash: bob_kh,
        did: Some(alice.signing.did().clone()),
        relays: vec![],
        display_name: None,
    }
    .format();
    assert!(matches!(
        client.resolve_send_uri(&mut vault, &uri_wrong_did),
        Err(ClientError::Crypto(_))
    ));
    let uri_default_relays = SendUri {
        key_hash: bob_kh,
        did: Some(bob.signing.did().clone()),
        relays: vec![],
        display_name: None,
    }
    .format();
    let default_entry = client
        .resolve_send_uri(&mut vault, &uri_default_relays)
        .unwrap();
    assert_eq!(default_entry.relays[0].url, "https://send.sorane.dev");

    srv.abort();
}

#[test]
fn doctor_rejects_partial_success() {
    let report = DiagnosticReport::from_checks(
        "test".into(),
        vec![DiagnosticCheck {
            name: "healthz".into(),
            passed: true,
            latency_ms: 1,
            detail: String::new(),
        }],
    );
    assert!(!report.passed);
    assert_eq!(report.checks.iter().filter(|c| !c.passed).count(), 4);
}

#[tokio::test]
async fn doctor_diagnoses_pqc_relay_path_end_to_end() {
    let store = Arc::new(SqliteRelayStore::open(":memory:").unwrap());
    let relay_key = Arc::new(SigningKeyPair::generate_ml_dsa_65().unwrap());
    let app = build_router(AppState {
        store,
        stream_hub: StreamHub::new(),
        relay_key,
        s3_presign: None,
        max_blob_bytes_per_key: MAX_BLOB_BYTES_PER_KEY,
        relay_public_url: "http://127.0.0.1".into(),
        blind_read_token: None,
        notification_hosts: Default::default(),
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let client = SendClient::new(format!("http://{addr}/api/delivery/v1"));
    let report = client.diagnose_relay_path().await;
    assert!(report.passed, "diagnostic report failed: {report:?}");
    assert_eq!(report.checks.len(), 5);
    assert!(report.checks.iter().all(|c| c.passed));
    srv.abort();
}

#[tokio::test]
async fn client_blocks_well_known_injection_and_untrusted_relay_ssrf() {
    let client = SendClient::new("https://relay.example.com/api/delivery/v1");
    for bad in [
        "attacker.example/other?",
        "attacker.example#frag",
        "user@attacker.example",
        "attacker.example:8443",
        "",
    ] {
        assert!(
            matches!(
                client.resolve_well_known(bad).await,
                Err(ClientError::UnsafeUrl(_))
            ),
            "expected UnsafeUrl for {bad:?}"
        );
    }
}

#[test]
fn legacy_es256_identity_compat_and_pqc_receipt_bundle_verification() {
    // 1. Legacy ES256 keyfile format still deserializes cleanly into SigningKeyPair::Es256
    let legacy_es = Es256SigningKeyPair::generate().unwrap();
    let legacy_enc = EncryptionPrivateKey::generate_xwing("#enc-1");
    let legacy_json = serde_json::json!({
        "signing": legacy_es,
        "encryption": legacy_enc,
    });
    let loaded: IdentityBundle = serde_json::from_value(legacy_json).unwrap();
    assert_eq!(loaded.signing_alg(), "ES256");

    // 2. Default IdentityBundle::generate() is ML-DSA-65 + X-Wing
    let pqc_id = IdentityBundle::generate().unwrap();
    assert_eq!(pqc_id.signing_alg(), "ML-DSA-65");
    assert_eq!(pqc_id.encryption.alg_name(), "X-Wing");

    // 3. 3-layer PQC ReceiptEvidenceBundle verifies under gov-pqc-2027 and rejects tampering / ES256
    let relay = SigningKeyPair::generate_ml_dsa_65().unwrap();
    let recipient = IdentityBundle::generate_ml_dsa_65().unwrap();
    let eid = EnvelopeId(send_types::Digest32::from_bytes([0x42u8; 32]));
    let doc_sha = "a".repeat(64);
    let ts = "2026-12-22T00:00:00Z";

    let l1 = issue_receipt_credential(
        "SubmissionReceiptCredential",
        serde_json::json!({ "envelope_id": eid.0.to_hex(), "submitted_at": 1000 }),
        &relay,
        ts,
        None,
    )
    .unwrap();
    let l2 = issue_receipt_credential(
        "RelayDeliveryReceiptCredential",
        serde_json::json!({ "envelope_id": eid.0.to_hex(), "acked_at": 2000 }),
        &relay,
        ts,
        None,
    )
    .unwrap();
    let l3 = issue_receipt_credential(
        "RecipientReceiptCredential",
        serde_json::json!({
            "id": recipient.did(),
            "envelope_id": eid.0.to_hex(),
            "recipient_did": recipient.did(),
            "doc_sha256": doc_sha,
            "verified_at": 3000,
            "receipt_level": ReceiptLevel::PrincipalConfirmed,
        }),
        &recipient.signing,
        ts,
        None,
    )
    .unwrap();

    let bundle = ReceiptEvidenceBundle {
        schema: "sorane.delivery.receipt_bundle.v1".into(),
        envelope_id: eid,
        relay_base: "https://relay.example.jp/api/delivery/v1".into(),
        relay_issuer_did: relay.did().clone(),
        sender_did: None,
        recipient_did: Some(recipient.did().clone()),
        doc_sha256: Some(doc_sha.clone()),
        profile: Some("gov-pqc-2027".into()),
        collected_at: 4000,
        submission_receipt: Some(l1.clone()),
        delivery_receipt: Some(l2.clone()),
        recipient_receipt: Some(l3),
    };
    let ok = verify_receipt_evidence_bundle(
        &bundle,
        Some(relay.did()),
        Some(recipient.did()),
        Some(&doc_sha),
        Some("gov-pqc-2027"),
        None,
        false,
    )
    .unwrap();
    assert!(ok.valid && ok.all_three_layers_verified);

    // Wrong doc_sha256 must fail L3
    let bad_doc = verify_receipt_evidence_bundle(
        &bundle,
        Some(relay.did()),
        Some(recipient.did()),
        Some(&"b".repeat(64)),
        Some("gov-pqc-2027"),
        None,
        false,
    )
    .unwrap();
    assert!(!bad_doc.valid && !bad_doc.recipient.verified);

    // Classical ES256 L3 receipt must be rejected under gov-pqc-2027 (require_mint=true)
    let es_l3 = issue_receipt_credential(
        "RecipientReceiptCredential",
        serde_json::json!({
            "id": loaded.did(),
            "envelope_id": eid.0.to_hex(),
            "recipient_did": loaded.did(),
            "doc_sha256": doc_sha,
            "verified_at": 3000,
            "receipt_level": ReceiptLevel::PrincipalConfirmed,
        }),
        &loaded.signing,
        ts,
        None,
    )
    .unwrap();
    let es_bundle = ReceiptEvidenceBundle {
        recipient_did: Some(loaded.did().clone()),
        recipient_receipt: Some(es_l3),
        ..bundle
    };
    let es_gov = verify_receipt_evidence_bundle(
        &es_bundle,
        Some(relay.did()),
        Some(loaded.did()),
        Some(&doc_sha),
        Some("gov-pqc-2027"),
        None,
        false,
    )
    .unwrap();
    assert!(!es_gov.valid && !es_gov.recipient.verified);
    let es_compat = verify_receipt_evidence_bundle(
        &es_bundle,
        Some(relay.did()),
        Some(loaded.did()),
        Some(&doc_sha),
        Some("compat-default"),
        None,
        false,
    )
    .unwrap();
    assert!(es_compat.valid && es_compat.all_three_layers_verified);

    // Markdown certificate rendering across PASS / partial / FAIL + posture snapshot
    let bundle_sha = compute_receipt_bundle_sha256(&es_bundle).unwrap();
    assert_eq!(bundle_sha.len(), 64);
    let posture = serde_json::json!({
        "profile": "gov-pqc-2027",
        "pqc_enforced": true,
        "nested": { "ignored_in_scalar_table": true }
    });
    let md_pass = render_receipt_evidence_markdown(
        &es_bundle,
        &es_compat,
        &ReceiptCertificateOptions {
            title: Some("組織間テスト証明書"),
            organization: Some("Org A | テスト課"),
            bundle_sha256: Some(&bundle_sha),
            crypto_posture: Some(&posture),
            generated_at_iso: Some("2026-12-22T10:05:00Z"),
        },
    );
    assert!(md_pass.contains("schema: \"sorane.delivery.receipt_certificate.v1\""));
    assert!(md_pass.contains("3層すべて検証済み（PASS）"));
    assert!(md_pass.contains("Org A \\| テスト課"));
    assert!(md_pass.contains("## 3. 暗号ポスチャ監査スナップショット"));
    assert!(md_pass.contains("sorane-typeset --auto-fonts"));

    let md_fail = render_receipt_evidence_markdown(
        &es_bundle,
        &es_gov,
        &ReceiptCertificateOptions::default(),
    );
    assert!(md_fail.contains("> [!CAUTION]"));

    // Invalid pdf standard & missing binary error paths
    let bad_std = export_markdown_to_pdf_with_typeset(
        Path::new("/tmp/in.md"),
        Path::new("/tmp/out.pdf"),
        Some("pdf-x1a"),
        None,
    );
    assert!(bad_std.is_err());
    let missing_bin = export_markdown_to_pdf_with_typeset(
        Path::new("/tmp/in.md"),
        Path::new("/tmp/out.pdf"),
        Some("pdf-a2b"),
        Some("/nonexistent/sorane-typeset-bin"),
    );
    assert!(missing_bin.is_err());
}

#[test]
fn well_known_departments_webfinger_and_site_dir_export() {
    let org = IdentityBundle::generate_with_alg("ml-dsa-65").unwrap();
    let dept = IdentityBundle::generate_with_alg("ml-dsa-65").unwrap();
    let dept_kh = dept.key_hash().unwrap();
    let client = SendClient::new("https://relay.org-b.example/api/delivery/v1");
    let desc = client
        .build_signed_well_known_descriptor_with_departments(
            &org,
            Vec::new(),
            vec![OrganizationDepartmentEndpoint {
                department: "intake".into(),
                display_name: Some("総務受付".into()),
                key_hash: dept_kh,
                did: Some(dept.did().clone()),
                relays: vec![RelayEndpoint {
                    priority: 1,
                    url: "https://intake.org-b.example/api/delivery/v1".into(),
                    provider: "custom".into(),
                }],
            }],
        )
        .unwrap();
    verify_well_known_descriptor(&desc).unwrap();

    let (root_kh, root_relay, _) = SendClient::select_well_known_target(&desc, None).unwrap();
    assert_eq!(root_kh, org.key_hash().unwrap());
    assert_eq!(
        root_relay.as_deref(),
        Some("https://relay.org-b.example/api/delivery/v1")
    );
    let (sel_kh, sel_relay, sel_did) =
        SendClient::select_well_known_target(&desc, Some("intake")).unwrap();
    assert_eq!(sel_kh, dept_kh);
    assert_eq!(
        sel_relay.as_deref(),
        Some("https://intake.org-b.example/api/delivery/v1")
    );
    assert_eq!(sel_did.as_ref(), Some(dept.did()));
    assert!(SendClient::select_well_known_target(&desc, Some("missing")).is_err());

    let wf = SendClient::build_static_webfinger_document(
        "org-b.example",
        Some("intake@org-b.example"),
        Some(org.did()),
    )
    .unwrap();
    assert_eq!(wf.subject, "acct:intake@org-b.example");
    assert_eq!(
        wf.links[0].href.as_deref(),
        Some("https://org-b.example/.well-known/sorane-send.json")
    );
    assert!(SendClient::build_static_webfinger_document("bad/domain", None, None).is_err());

    let tmp = std::env::temp_dir().join(format!("sorane-wk-export-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let written = SendClient::export_well_known_site_dir(&tmp, &desc, Some(&wf)).unwrap();
    assert_eq!(written.len(), 2);
    assert!(tmp.join(".well-known/sorane-send.json").exists());
    assert!(tmp.join(".well-known/webfinger").exists());
    let _ = std::fs::remove_dir_all(&tmp);
}
