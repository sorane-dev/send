// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;
use send_crypto::cose::Es256SigningKeyPair;
use send_relay_core::audit::CryptoAuditEvent;
use send_relay_core::compliance::{
    AccessAuditEventType, AccessAuditRecord, ComplianceStore, ComplianceTargetKind,
    LegalHoldRecord, SuspensionRecord,
};
use send_relay_core::store::{
    DelegatedSessionRecord, DeliveryThreadMessage, DeliveryThreadMessageKind, DeliveryThreadRecord,
    DeliveryThreadStatus, ThreadAppendOutcome, ThreadCreateOutcome,
};
use send_types::{BlobId, DelegationScope, Digest32, EnvelopeId, KeyHash};
use std::collections::HashSet;

#[tokio::test]
async fn sqlite_store_blob_cleanup_threads_delegated_sessions_and_sys_keys() {
    let store = SqliteRelayStore::open(":memory:").unwrap();
    let owner = KeyHash(Digest32::from_bytes([0x11; 32]));
    let recip = KeyHash(Digest32::from_bytes([0x22; 32]));
    let blob_id = BlobId(Digest32::from_bytes([0x33; 32]));

    // Blob upload -> recipient ack -> blob_data deleted
    let out = store
        .reserve_blob(&blob_id, &owner, 4, 1024, &[recip], Some(9_000_000_000_000))
        .await
        .unwrap();
    assert!(matches!(out, BlobOutcome::Stored));
    store
        .put_blob_bytes(&blob_id, b"data".to_vec())
        .await
        .unwrap();
    assert_eq!(
        store.get_blob_bytes(&blob_id).await.unwrap().as_deref(),
        Some(b"data".as_slice())
    );
    let ack = store.ack_blob_recipient(&blob_id, &recip).await.unwrap();
    assert!(matches!(ack, BlobAckOutcome::Deleted));
    assert_eq!(store.get_blob_bytes(&blob_id).await.unwrap(), None);

    // Per-bucket CC envelope dedup: same EnvelopeId accepted in two distinct buckets
    let env_id = EnvelopeId(Digest32::from_bytes([0x44; 32]));
    let (acc1, dup1) = store
        .put_envelopes(&owner, vec![(env_id, b"env".to_vec())], 1000)
        .await
        .unwrap();
    assert_eq!(acc1, vec![env_id]);
    assert!(dup1.is_empty());
    let (acc2, dup2) = store
        .put_envelopes(&recip, vec![(env_id, b"env".to_vec())], 1000)
        .await
        .unwrap();
    assert_eq!(acc2, vec![env_id]);
    assert!(dup2.is_empty());

    // Threads CRUD + list
    let thr = DeliveryThreadRecord {
        thread_id: "thr_sql_01".into(),
        procedure: "proc".into(),
        participants: vec![owner, recip],
        status: DeliveryThreadStatus::Submitted,
        created_at: 1000,
        updated_at: 1000,
    };
    assert_eq!(
        store.create_thread(thr, None).await.unwrap(),
        ThreadCreateOutcome::Created
    );
    let append = store
        .append_thread_message(
            DeliveryThreadMessage {
                message_id: "m1".into(),
                thread_id: "thr_sql_01".into(),
                sender_bucket: recip,
                kind: DeliveryThreadMessageKind::Acceptance,
                envelope: "sdd1:ok".into(),
                created_at: 2000,
            },
            DeliveryThreadStatus::Accepted,
            None,
        )
        .await
        .unwrap();
    assert!(matches!(
        append,
        ThreadAppendOutcome::Appended {
            duplicate: false,
            ..
        }
    ));
    let listed = store
        .list_threads_for_participant(&owner, Some(DeliveryThreadStatus::Accepted))
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(
        store
            .list_thread_messages("thr_sql_01", 0)
            .await
            .unwrap()
            .len(),
        1
    );

    // Delegated session persistence + purge
    let kp = Es256SigningKeyPair::generate().unwrap();
    let rec = DelegatedSessionRecord {
        did: kp.did.clone(),
        bucket: owner,
        actor_did: kp.did.clone(),
        actor_bucket: recip,
        signing_key_id: "k1".into(),
        delegation_digest: Digest32::from_bytes([0x55; 32]),
        scopes: HashSet::from([DelegationScope::InboxRead]),
        expires_at_ms: 5000,
    };
    store
        .put_delegated_session("sdd_del_tok", rec)
        .await
        .unwrap();
    assert!(
        store
            .get_delegated_session("sdd_del_tok", 4000)
            .await
            .unwrap()
            .is_some()
    );
    let purged = store.purge_expired(6000).await.unwrap();
    assert!(purged.sessions >= 1);

    // Persistent relay signing key (idempotent init)
    let k1 = store
        .get_or_init_relay_signing_key("{\"k\":\"1\"}")
        .await
        .unwrap();
    let k2 = store
        .get_or_init_relay_signing_key("{\"k\":\"2\"}")
        .await
        .unwrap();
    assert_eq!(k1, "{\"k\":\"1\"}");
    assert_eq!(k2, "{\"k\":\"1\"}");
}

#[tokio::test]
async fn sqlite_store_passes_full_relay_store_contract() {
    use send_relay_core::store::{
        AccountBindingRecord, AliasBindOutcome, AliasDeleteOutcome, INBOX_PAGE_SIZE,
        MAX_ENVELOPES_PER_BUCKET, MAX_SUBS_PER_BUCKET, MAX_THREAD_MESSAGES,
        MAX_THREAD_PARTICIPANTS, NotificationChannel, NotificationSubscription,
        StorageBucketRecord, StoreError,
    };
    use send_types::{
        AliasAttestation, AliasBindingRecord, DeliveryReceiptCredential, EndpointManifest,
        TrustLevel,
    };

    let store = SqliteRelayStore::open(":memory:").unwrap();
    let kp1 = Es256SigningKeyPair::generate().unwrap();
    let kp2 = Es256SigningKeyPair::generate().unwrap();
    let did1 = kp1.did.clone();
    let did2 = kp2.did.clone();
    let b1 = KeyHash(Digest32::from_bytes([1u8; 32]));
    let b2 = KeyHash(Digest32::from_bytes([2u8; 32]));
    let b3 = KeyHash(Digest32::from_bytes([3u8; 32]));
    let now = 1_700_000_000_000u64;

    // 1. Manifests
    assert!(store.get_manifest(&b1).await.unwrap().is_none());
    let mut m1 = EndpointManifest {
        schema: "sorane.delivery.manifest.v2".into(),
        subject_did: did1.clone(),
        seq: 1,
        updated_at: 100,
        expires_at: 999_999,
        encryption_keys: vec![],
        signing_keys: vec![],
        successor: None,
        submission_policy: None,
        crypto_capabilities: None,
        relays: vec![],
        proof: None,
    };
    assert!(store.put_manifest(&b1, &m1).await.unwrap());
    assert!(!store.put_manifest(&b1, &m1).await.unwrap());
    m1.seq = 2;
    assert!(store.put_manifest(&b1, &m1).await.unwrap());
    m1.seq = 1;
    assert!(!store.put_manifest(&b1, &m1).await.unwrap());
    assert_eq!(store.get_manifest(&b1).await.unwrap().unwrap().seq, 2);

    // 2. Challenges
    assert!(!store.consume_challenge("missing", &b1, now).await.unwrap());
    store
        .put_challenge("c_wrong", &b1, now + 10_000)
        .await
        .unwrap();
    assert!(!store.consume_challenge("c_wrong", &b2, now).await.unwrap());
    store.put_challenge("c1", &b1, now + 10_000).await.unwrap();
    assert!(store.consume_challenge("c1", &b1, now).await.unwrap());
    assert!(!store.consume_challenge("c1", &b1, now).await.unwrap());
    store.put_challenge("c_exp", &b1, now + 500).await.unwrap();
    assert!(
        !store
            .consume_challenge("c_exp", &b1, now + 500)
            .await
            .unwrap()
    );

    // 3. Sessions & delegated sessions
    assert!(store.get_session("missing", now).await.unwrap().is_none());
    store
        .put_session("s1", &did1, &b1, now + 10_000)
        .await
        .unwrap();
    assert_eq!(
        store.get_session("s1", now).await.unwrap(),
        Some((did1.clone(), b1))
    );
    assert!(
        store
            .get_session("s1", now + 20_000)
            .await
            .unwrap()
            .is_none()
    );
    let drec = DelegatedSessionRecord {
        did: did1.clone(),
        bucket: b1,
        actor_did: did2.clone(),
        actor_bucket: b2,
        signing_key_id: "#k1".into(),
        delegation_digest: Digest32::from_bytes([9u8; 32]),
        scopes: HashSet::from([DelegationScope::InboxRead]),
        expires_at_ms: now + 10_000,
    };
    store
        .put_delegated_session("ds1", drec.clone())
        .await
        .unwrap();
    assert!(
        store
            .get_delegated_session("ds1", now)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .get_delegated_session("ds1", now + 20_000)
            .await
            .unwrap()
            .is_none()
    );
    store.put_delegated_session("ds2", drec).await.unwrap();
    store.delete_delegated_session("ds2").await.unwrap();
    assert!(
        store
            .get_delegated_session("ds2", now)
            .await
            .unwrap()
            .is_none()
    );

    // 4. Envelopes: pagination with same-timestamp cursor, duplicates, ack, quota
    let total = INBOX_PAGE_SIZE + 3;
    let mut items = Vec::new();
    for i in 0..total {
        let mut raw = [0u8; 32];
        raw[0] = (i + 1) as u8;
        items.push((EnvelopeId(Digest32::from_bytes(raw)), vec![i as u8; 4]));
    }
    items.push(items[0].clone()); // in-batch duplicate
    let (acc, dup) = store.put_envelopes(&b1, items, now).await.unwrap();
    assert_eq!(acc.len(), total);
    assert_eq!(dup.len(), 1);
    assert_eq!(store.count_inbox(&b1).await.unwrap(), total);

    let page1 = store.list_inbox(&b1, now, None).await.unwrap();
    assert_eq!(page1.len(), INBOX_PAGE_SIZE + 1);
    let c = &page1[INBOX_PAGE_SIZE - 1];
    let page2 = store
        .list_inbox(&b1, now, Some((c.received_at, c.envelope_id)))
        .await
        .unwrap();
    assert_eq!(page2.len(), 3);
    assert!(
        store
            .list_inbox(&b1, now + 1, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(store.ack_envelopes(&b1, &acc).await.unwrap().len(), total);
    assert_eq!(store.count_inbox(&b1).await.unwrap(), 0);

    // Inbox quota exceeded
    let qb = KeyHash(Digest32::from_bytes([0xCC; 32]));
    let batch: Vec<_> = (0..MAX_ENVELOPES_PER_BUCKET)
        .map(|i| {
            let mut raw = [0u8; 32];
            raw[0] = (i >> 8) as u8;
            raw[1] = (i & 0xff) as u8;
            (EnvelopeId(Digest32::from_bytes(raw)), vec![1])
        })
        .collect();
    store.put_envelopes(&qb, batch, now).await.unwrap();
    assert!(matches!(
        store
            .put_envelopes(
                &qb,
                vec![(EnvelopeId(Digest32::from_bytes([0xFE; 32])), vec![1])],
                now
            )
            .await,
        Err(StoreError::InboxQuotaExceeded)
    ));

    // 5. Blobs: reserve duplicate/conflict/quota, meta, CC ack retained->deleted, owner ack, delete
    let bid = BlobId(Digest32::from_bytes([0x60; 32]));
    assert!(store.get_blob_meta(&bid).await.unwrap().is_none());
    assert_eq!(
        store.ack_blob_recipient(&bid, &b1).await.unwrap(),
        BlobAckOutcome::NotFound
    );
    assert_eq!(
        store
            .reserve_blob(&bid, &b1, 60, 100, &[b2], Some(now + 10_000))
            .await
            .unwrap(),
        BlobOutcome::Stored
    );
    assert_eq!(
        store
            .reserve_blob(&bid, &b1, 60, 100, &[b3], Some(now + 10_000))
            .await
            .unwrap(),
        BlobOutcome::Duplicate
    );
    assert_eq!(
        store
            .reserve_blob(&bid, &b2, 60, 100, &[b3], None)
            .await
            .unwrap(),
        BlobOutcome::Conflict
    );
    let bid_q = BlobId(Digest32::from_bytes([0x61; 32]));
    assert_eq!(
        store
            .reserve_blob(&bid_q, &b1, 50, 100, &[b2], None)
            .await
            .unwrap(),
        BlobOutcome::QuotaExceeded
    );
    let meta = store.get_blob_meta(&bid).await.unwrap().unwrap();
    assert_eq!(meta.recipients.len(), 2);
    let stranger = KeyHash(Digest32::from_bytes([0x99; 32]));
    assert_eq!(
        store.ack_blob_recipient(&bid, &stranger).await.unwrap(),
        BlobAckOutcome::Forbidden
    );
    assert_eq!(
        store.ack_blob_recipient(&bid, &b2).await.unwrap(),
        BlobAckOutcome::Retained
    );
    assert_eq!(
        store.ack_blob_recipient(&bid, &b3).await.unwrap(),
        BlobAckOutcome::Deleted
    );

    let bid_own = BlobId(Digest32::from_bytes([0x62; 32]));
    assert_eq!(
        store
            .reserve_blob(&bid_own, &b1, 10, 100, &[b2, b3], None)
            .await
            .unwrap(),
        BlobOutcome::Stored
    );
    assert_eq!(
        store.ack_blob_recipient(&bid_own, &b1).await.unwrap(),
        BlobAckOutcome::Deleted
    );
    let bid_del = BlobId(Digest32::from_bytes([0x63; 32]));
    assert!(!store.delete_blob(&bid_del).await.unwrap());
    store
        .reserve_blob(&bid_del, &b1, 10, 100, &[b2], None)
        .await
        .unwrap();
    assert!(store.delete_blob(&bid_del).await.unwrap());

    // 6. Subscriptions: 8-cap, update, list, delete
    for i in 0..MAX_SUBS_PER_BUCKET {
        assert!(
            store
                .put_subscription(NotificationSubscription {
                    subscription_id: format!("s_{i}"),
                    recipient_bucket: b1,
                    channel: NotificationChannel::Webhook,
                    endpoint: format!("https://hooks.example.jp/{i}"),
                    p256dh: None,
                    auth: None,
                    webhook_secret: None,
                    created_at: 10 + i as u64,
                })
                .await
                .unwrap()
        );
    }
    assert!(
        !store
            .put_subscription(NotificationSubscription {
                subscription_id: "s_extra".into(),
                recipient_bucket: b1,
                channel: NotificationChannel::Webhook,
                endpoint: "https://hooks.example.jp/extra".into(),
                p256dh: None,
                auth: None,
                webhook_secret: None,
                created_at: 99,
            })
            .await
            .unwrap()
    );
    assert_eq!(
        store.list_subscriptions(&b1).await.unwrap().len(),
        MAX_SUBS_PER_BUCKET
    );
    assert!(store.delete_subscription(&b1, "s_0").await.unwrap());
    assert!(!store.delete_subscription(&b1, "s_0").await.unwrap());

    // 7. Receipts: upsert, merge, conflict, get
    let r_eid = EnvelopeId(Digest32::from_bytes([0x77; 32]));
    assert!(store.get_receipt(&r_eid).await.unwrap().is_none());
    let mk_vc = |ty: &str| DeliveryReceiptCredential {
        context: vec!["https://www.w3.org/ns/credentials/v2".into()],
        vc_type: vec!["VerifiableCredential".into(), ty.into()],
        issuer: did1.clone(),
        valid_from: "2026-01-01T00:00:00Z".into(),
        credential_subject: serde_json::json!({ "recipient_bucket": b1.0.to_hex() }),
        evidence: None,
        proof: send_types::ReceiptProof {
            proof_type: "DataIntegrityProof".into(),
            verification_method: format!("{}#0", did1),
            created: "2026-01-01T00:00:00Z".into(),
            proof_value: "zTest".into(),
        },
    };
    let s_vc = mk_vc("SubmissionReceiptCredential");
    store
        .upsert_receipt(&r_eid, b1, Some(b2), Some(s_vc.clone()), None, None, 10)
        .await
        .unwrap();
    let merged = store
        .upsert_receipt(
            &r_eid,
            b1,
            None,
            None,
            Some(mk_vc("RelayDeliveryReceiptCredential")),
            Some(mk_vc("RecipientReceiptCredential")),
            20,
        )
        .await
        .unwrap();
    assert!(merged.delivery_receipt.is_some());
    assert!(merged.recipient_receipt.is_some());
    assert!(matches!(
        store
            .upsert_receipt(&r_eid, b1, Some(b2), Some(s_vc), None, None, 30)
            .await,
        Err(StoreError::ReceiptConflict)
    ));
    assert!(
        store
            .upsert_receipt(&r_eid, b2, None, None, None, None, 30)
            .await
            .is_ok()
    );
    assert_eq!(store.list_receipts(&r_eid, None).await.unwrap().len(), 2);
    assert!(store.get_receipt(&r_eid).await.unwrap().is_some());

    // 8. Aliases: bind, conflict, force_bind, get, delete
    let mk_alias = |did: &DidJwk, kh: KeyHash| AliasBindingRecord {
        oidc_subject: None,
        alias_key: "local:sql".into(),
        did: did.clone(),
        key_hash: kh,
        trust_level: TrustLevel::SelfAsserted,
        display_name: "Sql".into(),
        org_domain: None,
        tenant_id: None,
        attestation: AliasAttestation {
            verification_version: None,
            kind: "self".into(),
            provider: None,
            issuer: None,
            subject: None,
            format: None,
            verified_at: 1,
            credential_digest: None,
        },
        updated_at: 1,
    };
    assert!(store.get_alias("local:sql").await.unwrap().is_none());
    assert!(matches!(
        store.bind_alias(mk_alias(&did1, b1)).await.unwrap(),
        AliasBindOutcome::Bound(_)
    ));
    assert!(matches!(
        store.bind_alias(mk_alias(&did2, b2)).await.unwrap(),
        AliasBindOutcome::Conflict { existing_did } if existing_did == did1
    ));
    store.force_bind_alias(mk_alias(&did2, b2)).await.unwrap();
    assert_eq!(
        store.get_alias("local:sql").await.unwrap().unwrap().did,
        did2
    );
    assert!(matches!(
        store.delete_alias("local:sql", &did1).await.unwrap(),
        AliasDeleteOutcome::Forbidden
    ));
    assert!(matches!(
        store.delete_alias("local:none", &did2).await.unwrap(),
        AliasDeleteOutcome::NotFound
    ));
    assert!(matches!(
        store.delete_alias("local:sql", &did2).await.unwrap(),
        AliasDeleteOutcome::Deleted
    ));

    // 9. Accounts & Storage Buckets
    assert!(store.get_account("github:sql").await.unwrap().is_none());
    store
        .bind_account(AccountBindingRecord {
            subject: "github:sql".into(),
            provider: "github".into(),
            host: "github.com".into(),
            username: "sql".into(),
            display_name: "SQL".into(),
            org_domain: None,
            did: did1.clone(),
            key_hash: b1,
            updated_at: 10,
        })
        .await
        .unwrap();
    assert_eq!(
        store
            .get_account("github:sql")
            .await
            .unwrap()
            .unwrap()
            .username,
        "sql"
    );

    let mk_bkt = |owner: KeyHash, sid: &str, def: bool, ts: u64| StorageBucketRecord {
        storage_id: sid.into(),
        owner,
        endpoint: "https://s3.example.jp".into(),
        region: "auto".into(),
        bucket: "b".into(),
        prefix: None,
        path_style: true,
        access_key_id: "ak".into(),
        secret_access_key: "sk".into(),
        credentials: None,
        is_default: def,
        label: None,
        created_at: ts,
        updated_at: ts,
    };
    store
        .put_storage_bucket(mk_bkt(b1, "b1", true, 10))
        .await
        .unwrap();
    store
        .put_storage_bucket(mk_bkt(b1, "b2", true, 20))
        .await
        .unwrap();
    store
        .put_storage_bucket(mk_bkt(b2, "b1", true, 15))
        .await
        .unwrap();
    let list = store.list_storage_buckets(&b1).await.unwrap();
    assert_eq!(list.len(), 2);
    assert!(!list[0].is_default);
    assert!(list[1].is_default);
    assert!(store.get_storage_bucket(&b1, "b2").await.unwrap().is_some());
    assert!(store.get_storage_bucket(&b2, "b2").await.unwrap().is_none());
    assert!(!store.delete_storage_bucket(&b2, "b2").await.unwrap());
    assert!(store.delete_storage_bucket(&b1, "b1").await.unwrap());
    assert!(!store.delete_storage_bucket(&b1, "b1").await.unwrap());

    // 10. OID4VP nonces
    assert!(store.record_oid4vp_nonce("n-plain").await.unwrap());
    assert!(!store.record_oid4vp_nonce("n-plain").await.unwrap());
    assert!(
        store
            .record_oid4vp_nonce_with_ttl("n-ttl", 200, 100)
            .await
            .unwrap()
    );
    assert!(
        !store
            .record_oid4vp_nonce_with_ttl("n-ttl", 200, 150)
            .await
            .unwrap()
    );
    assert!(
        store
            .record_oid4vp_nonce_with_ttl("n-ttl", 500, 250)
            .await
            .unwrap()
    );

    // 11. Threads edge cases (duplicate, full participants, not found, forbidden, duplicate msg, invite, full msgs)
    let over_p: Vec<KeyHash> = (0..=MAX_THREAD_PARTICIPANTS)
        .map(|i| KeyHash(Digest32::from_bytes([i as u8; 32])))
        .collect();
    assert_eq!(
        store
            .create_thread(
                DeliveryThreadRecord {
                    thread_id: "thr_over".into(),
                    procedure: "p".into(),
                    participants: over_p,
                    status: DeliveryThreadStatus::Submitted,
                    created_at: 1,
                    updated_at: 1,
                },
                None
            )
            .await
            .unwrap(),
        ThreadCreateOutcome::Full
    );
    let init_m = DeliveryThreadMessage {
        message_id: "m0".into(),
        thread_id: "thr_edge".into(),
        sender_bucket: b1,
        kind: DeliveryThreadMessageKind::Submission,
        envelope: "sdd1:0".into(),
        created_at: 10,
    };
    let tr = DeliveryThreadRecord {
        thread_id: "thr_edge".into(),
        procedure: "p".into(),
        participants: vec![b1, b1],
        status: DeliveryThreadStatus::Submitted,
        created_at: 10,
        updated_at: 10,
    };
    assert_eq!(
        store
            .create_thread(tr.clone(), Some(init_m.clone()))
            .await
            .unwrap(),
        ThreadCreateOutcome::Created
    );
    assert_eq!(
        store.create_thread(tr, None).await.unwrap(),
        ThreadCreateOutcome::Duplicate
    );
    assert!(store.get_thread("thr_edge").await.unwrap().is_some());
    assert!(store.get_thread("thr_none").await.unwrap().is_none());
    assert!(matches!(
        store
            .append_thread_message(
                DeliveryThreadMessage {
                    message_id: "x".into(),
                    thread_id: "thr_none".into(),
                    sender_bucket: b1,
                    kind: DeliveryThreadMessageKind::Handoff,
                    envelope: "sdd1:x".into(),
                    created_at: 20,
                },
                DeliveryThreadStatus::Escalated,
                None
            )
            .await
            .unwrap(),
        ThreadAppendOutcome::NotFound
    ));
    assert!(matches!(
        store
            .append_thread_message(
                DeliveryThreadMessage {
                    message_id: "x".into(),
                    thread_id: "thr_edge".into(),
                    sender_bucket: b2,
                    kind: DeliveryThreadMessageKind::Handoff,
                    envelope: "sdd1:x".into(),
                    created_at: 20,
                },
                DeliveryThreadStatus::Escalated,
                None
            )
            .await
            .unwrap(),
        ThreadAppendOutcome::Forbidden
    ));
    assert!(matches!(
        store
            .append_thread_message(init_m, DeliveryThreadStatus::Submitted, None)
            .await
            .unwrap(),
        ThreadAppendOutcome::Appended {
            duplicate: true,
            ..
        }
    ));
    assert!(matches!(
        store
            .append_thread_message(
                DeliveryThreadMessage {
                    message_id: "m1".into(),
                    thread_id: "thr_edge".into(),
                    sender_bucket: b1,
                    kind: DeliveryThreadMessageKind::Handoff,
                    envelope: "sdd1:h".into(),
                    created_at: 30,
                },
                DeliveryThreadStatus::Escalated,
                Some(b2),
            )
            .await
            .unwrap(),
        ThreadAppendOutcome::Appended {
            duplicate: false,
            ..
        }
    ));
    assert_eq!(
        store
            .list_threads_for_participant(&b2, None)
            .await
            .unwrap()
            .len(),
        1
    );
    // Fill thread up to MAX_THREAD_MESSAGES (currently 2 messages: m0 and m1)
    for i in 2..MAX_THREAD_MESSAGES {
        assert!(matches!(
            store
                .append_thread_message(
                    DeliveryThreadMessage {
                        message_id: format!("mf_{i:04}"),
                        thread_id: "thr_edge".into(),
                        sender_bucket: b1,
                        kind: DeliveryThreadMessageKind::ValidationReport,
                        envelope: "sdd1:v".into(),
                        created_at: 40 + i as u64,
                    },
                    DeliveryThreadStatus::Escalated,
                    None,
                )
                .await
                .unwrap(),
            ThreadAppendOutcome::Appended {
                duplicate: false,
                ..
            }
        ));
    }
    assert!(matches!(
        store
            .append_thread_message(
                DeliveryThreadMessage {
                    message_id: "mf_overflow".into(),
                    thread_id: "thr_edge".into(),
                    sender_bucket: b1,
                    kind: DeliveryThreadMessageKind::ValidationReport,
                    envelope: "sdd1:v".into(),
                    created_at: 9999,
                },
                DeliveryThreadStatus::Escalated,
                None,
            )
            .await
            .unwrap(),
        ThreadAppendOutcome::Full
    ));

    // 12. Purge expired removes challenges, sessions, envelopes, blobs
    let p_bid = BlobId(Digest32::from_bytes([0x88; 32]));
    store
        .reserve_blob(&p_bid, &b3, 10, 100, &[b1], Some(500))
        .await
        .unwrap();
    store.put_blob_bytes(&p_bid, b"old".to_vec()).await.unwrap();
    store.put_challenge("old_ch", &b3, 500).await.unwrap();
    store.put_session("old_s", &did1, &b3, 500).await.unwrap();
    store
        .put_envelopes(
            &b3,
            vec![(EnvelopeId(Digest32::from_bytes([0x89; 32])), vec![1])],
            100,
        )
        .await
        .unwrap();
    let purged = store
        .purge_expired(100 + DEFAULT_DELIVERY_TTL_MS)
        .await
        .unwrap();
    assert!(purged.challenges >= 1);
    assert!(purged.sessions >= 1);
    assert!(purged.envelopes >= 1);
    assert!(purged.blobs >= 1);
    assert!(store.get_blob_bytes(&p_bid).await.unwrap().is_none());
}

#[test]
fn sqlite_compliance_store_persists_and_enforces_append_only_and_legal_hold() {
    use send_relay_core::compliance::{
        ClientNetworkInfo, open_access_network_info, seal_access_network_info,
        verify_admin_audit_chain,
    };
    let db_path = std::env::temp_dir().join(format!(
        "sorane-compliance-test-{}.sqlite",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);

    {
        let cs = SqliteComplianceStore::open(&db_path).unwrap();
        cs.put_suspension(SuspensionRecord {
            target_kind: ComplianceTargetKind::AliasKey,
            target_id: "web:evil.example".into(),
            reason_code: "impersonation".into(),
            legal_basis: Some("情プラ法第3条".into()),
            case_ref: Some("CASE-100".into()),
            appeal_url: Some("https://send.sorane.dev/android/privacy/".into()),
            takedown: true,
            dispute_hold: false,
            restore_after_ms: None,
            created_at: 1000,
            expires_at: None,
        });
        cs.put_legal_hold(LegalHoldRecord {
            hold_id: "hold-1".into(),
            target_kind: ComplianceTargetKind::EnvelopeId,
            target_id: "env-held".into(),
            case_ref: "COURT-2026-1".into(),
            created_at: 1000,
            expires_at: 10_000,
        });
        let sealed = seal_access_network_info(
            &ClientNetworkInfo {
                ip: "203.0.113.5".into(),
                port: Some(55555),
                user_agent: None,
            },
            Some("k1"),
        )
        .unwrap();
        cs.append_access_audit(AccessAuditRecord {
            event_id: "ev-held".into(),
            event_type: AccessAuditEventType::Submit,
            target_id: "env-held".into(),
            actor_bucket: None,
            occurred_at_ms: 1000,
            sealed_network_info: sealed.clone(),
            expires_at: 2000,
        });
        cs.append_access_audit(AccessAuditRecord {
            event_id: "ev-exp".into(),
            event_type: AccessAuditEventType::Submit,
            target_id: "env-normal".into(),
            actor_bucket: None,
            occurred_at_ms: 1000,
            sealed_network_info: sealed,
            expires_at: 2000,
        });
        cs.append_admin_audit(
            "takedown".into(),
            "legal-1".into(),
            Some(ComplianceTargetKind::AliasKey),
            Some("web:evil.example".into()),
            Some("CASE-100".into()),
            None,
            1000,
        );
        cs.append_admin_audit(
            "legal_hold_create".into(),
            "legal-1".into(),
            Some(ComplianceTargetKind::EnvelopeId),
            Some("env-held".into()),
            Some("COURT-2026-1".into()),
            None,
            1500,
        );

        // Append-only triggers block UPDATE and DELETE on compliance_admin_audit
        let conn = cs.conn.lock().unwrap();
        assert!(
            conn.execute(
                "UPDATE compliance_admin_audit SET case_ref = 'FORGED' WHERE seq = 1",
                []
            )
            .is_err()
        );
        assert!(
            conn.execute("DELETE FROM compliance_admin_audit WHERE seq = 1", [])
                .is_err()
        );
    }

    // Reopen from disk and verify full persistence + Legal Hold purge protection
    let cs2 = SqliteComplianceStore::open(&db_path).unwrap();
    let susp = cs2
        .get_suspension(ComplianceTargetKind::AliasKey, "web:evil.example", 3000)
        .unwrap();
    assert!(susp.takedown);
    assert_eq!(susp.reason_code, "impersonation");

    // At now=5000, ev-exp (expires_at=2000) is purged, but ev-held is protected by hold-1 (expires_at=10000)
    assert_eq!(cs2.purge_expired_access_audit(5000), 1);
    let remaining = cs2.query_access_audit(None, None, None, None, 10);
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].event_id, "ev-held");
    let opened = open_access_network_info(&remaining[0].sealed_network_info, "k1").unwrap();
    assert_eq!(opened.ip, "203.0.113.5");
    assert_eq!(opened.port, Some(55555));

    let entries = cs2.list_admin_audit(10);
    assert_eq!(entries.len(), 2);
    assert!(verify_admin_audit_chain(&entries));
    drop(cs2);
    let _ = std::fs::remove_file(&db_path);
}

#[cfg(test)]
mod crypto_journal_tests {
    use super::*;

    #[test]
    fn bounded_snapshot_excludes_identifiers_and_expires() {
        let db = SqliteAuditJournal::open(":memory:").unwrap();
        let log = send_relay_core::audit::CryptoAuditLog::persistent(db);
        for ts in 1..=2003 {
            log.record(
                CryptoAuditEvent::new(ts, "submit", "allowed", "default")
                    .with_bucket("identifying"),
            );
        }
        let snapshot = log.snapshot(2003).unwrap();
        assert_eq!(snapshot.summarize().total_events, 2000);
        let jsonl = snapshot.to_jsonl();
        assert!(!jsonl.contains("bucket_prefix"));
        let first: CryptoAuditEvent = serde_json::from_str(jsonl.lines().next().unwrap()).unwrap();
        assert_eq!(first.ts, 4);
        assert_eq!(
            log.snapshot(30 * 86_400_000 + 2004)
                .unwrap()
                .summarize()
                .total_events,
            0
        );
    }
}
