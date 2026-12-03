// SPDX-License-Identifier: MIT OR Apache-2.0
//! Portable relay storage traits and in-memory reference implementation.

use async_trait::async_trait;
use send_types::{
    AliasBindingRecord, BlobId, DelegationScope, DeliveryReceiptCredential, DidJwk, Digest32,
    EndpointManifest, EnvelopeId, KeyHash,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use thiserror::Error;

pub const MAX_COSE_BINARY_BYTES: usize = 512 * 1024;
pub const MAX_BLOB_BYTES_PER_KEY: u64 = 200 * 1024 * 1024;
pub const MAX_PRESIGN_BLOB_BYTES: u64 = 5 * 1024 * 1024 * 1024;
pub const CHALLENGE_TTL_MS: u64 = 5 * 60 * 1000;
pub const DEFAULT_DELIVERY_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;
pub const MAX_SUBS_PER_BUCKET: usize = 8;
pub const INBOX_PAGE_SIZE: usize = 8;
pub const MAX_ENVELOPES_PER_BUCKET: usize = 256;
pub const MAX_FALLBACK_BLOB_BYTES: usize = 25 * 1024 * 1024;
pub const MAX_THREAD_PARTICIPANTS: usize = 16;
pub const MAX_THREAD_MESSAGES: usize = 200;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("receipt ownership conflict")]
    ReceiptConflict,
    #[error("inbox quota exceeded")]
    InboxQuotaExceeded,
    #[error("internal storage error: {0}")]
    Internal(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountBindingRecord {
    pub subject: String,
    pub provider: String,
    pub host: String,
    pub username: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_domain: Option<String>,
    pub did: DidJwk,
    pub key_hash: KeyHash,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StorageBucketRecord {
    pub storage_id: String,
    pub owner: KeyHash,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub path_style: bool,
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default)]
    pub is_default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PurgeStats {
    pub challenges: usize,
    pub sessions: usize,
    pub envelopes: usize,
    pub blobs: usize,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum AliasBindOutcome {
    Bound(AliasBindingRecord),
    Conflict { existing_did: DidJwk },
}

#[derive(Clone, Debug)]
pub enum AliasDeleteOutcome {
    Deleted,
    NotFound,
    Forbidden,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredEnvelope {
    pub envelope_id: EnvelopeId,
    pub recipient_bucket: KeyHash,
    pub cose_bytes: Vec<u8>,
    pub received_at: u64,
}

#[derive(Clone, Debug)]
pub struct BlobMeta {
    pub owner: KeyHash,
    pub recipients: Vec<KeyHash>,
    pub size_bytes: u64,
    pub expires_at: Option<u64>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlobOutcome {
    Stored,
    Duplicate,
    Conflict,
    QuotaExceeded,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BlobAckOutcome {
    Deleted,
    Retained,
    Forbidden,
    NotFound,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotificationChannel {
    WebPush,
    Webhook,
    EmailGateway,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NotificationSubscription {
    pub subscription_id: String,
    pub recipient_bucket: KeyHash,
    pub channel: NotificationChannel,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p256dh: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryReceiptRecord {
    pub envelope_id: EnvelopeId,
    pub recipient_bucket: KeyHash,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_bucket: Option<KeyHash>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submission_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery_receipt: Option<DeliveryReceiptCredential>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_receipt: Option<DeliveryReceiptCredential>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DelegatedSessionRecord {
    pub did: DidJwk,
    pub bucket: KeyHash,
    pub actor_did: DidJwk,
    pub actor_bucket: KeyHash,
    pub signing_key_id: String,
    pub delegation_digest: Digest32,
    pub scopes: HashSet<DelegationScope>,
    pub expires_at_ms: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryThreadStatus {
    Submitted,
    NeedsClarification,
    Escalated,
    Resubmitted,
    Accepted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryThreadMessageKind {
    Submission,
    ValidationReport,
    ClarificationRequest,
    Handoff,
    Acceptance,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryThreadRecord {
    pub thread_id: String,
    pub procedure: String,
    pub participants: Vec<KeyHash>,
    pub status: DeliveryThreadStatus,
    pub created_at: u64,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeliveryThreadMessage {
    pub message_id: String,
    pub thread_id: String,
    pub sender_bucket: KeyHash,
    pub kind: DeliveryThreadMessageKind,
    pub envelope: String,
    pub created_at: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadCreateOutcome {
    Created,
    Duplicate,
    Full,
}

#[derive(Clone, Debug)]
pub enum ThreadAppendOutcome {
    Appended {
        thread: DeliveryThreadRecord,
        duplicate: bool,
    },
    NotFound,
    Forbidden,
    Full,
}

#[async_trait]
pub trait RelayStore: Send + Sync {
    async fn put_manifest(
        &self,
        key_hash: &KeyHash,
        manifest: &EndpointManifest,
    ) -> Result<bool, StoreError>;
    async fn get_manifest(
        &self,
        key_hash: &KeyHash,
    ) -> Result<Option<EndpointManifest>, StoreError>;

    async fn put_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError>;
    async fn consume_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        now_ms: u64,
    ) -> Result<bool, StoreError>;

    async fn put_session(
        &self,
        token: &str,
        did: &DidJwk,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError>;
    async fn get_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<(DidJwk, KeyHash)>, StoreError>;

    async fn put_delegated_session(
        &self,
        token: &str,
        record: DelegatedSessionRecord,
    ) -> Result<(), StoreError>;
    async fn get_delegated_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<DelegatedSessionRecord>, StoreError>;
    async fn delete_delegated_session(&self, token: &str) -> Result<(), StoreError>;

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError>;
    async fn list_inbox(
        &self,
        recipient_bucket: &KeyHash,
        since_ms: u64,
        cursor: Option<(u64, EnvelopeId)>,
    ) -> Result<Vec<StoredEnvelope>, StoreError>;
    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError>;
    async fn count_inbox(&self, recipient_bucket: &KeyHash) -> Result<usize, StoreError>;

    async fn reserve_blob(
        &self,
        blob_id: &BlobId,
        owner: &KeyHash,
        size_bytes: u64,
        max_owner_bytes: u64,
        recipients: &[KeyHash],
        expires_at: Option<u64>,
    ) -> Result<BlobOutcome, StoreError>;
    async fn get_blob_meta(&self, blob_id: &BlobId) -> Result<Option<BlobMeta>, StoreError>;
    async fn ack_blob_recipient(
        &self,
        blob_id: &BlobId,
        caller: &KeyHash,
    ) -> Result<BlobAckOutcome, StoreError>;
    async fn delete_blob(&self, blob_id: &BlobId) -> Result<bool, StoreError>;

    async fn put_subscription(&self, sub: NotificationSubscription) -> Result<bool, StoreError>;
    async fn list_subscriptions(
        &self,
        bucket: &KeyHash,
    ) -> Result<Vec<NotificationSubscription>, StoreError>;
    async fn delete_subscription(
        &self,
        bucket: &KeyHash,
        subscription_id: &str,
    ) -> Result<bool, StoreError>;

    #[allow(clippy::too_many_arguments)]
    async fn upsert_receipt(
        &self,
        envelope_id: &EnvelopeId,
        recipient_bucket: KeyHash,
        sender_bucket: Option<KeyHash>,
        submission_receipt: Option<DeliveryReceiptCredential>,
        delivery_receipt: Option<DeliveryReceiptCredential>,
        recipient_receipt: Option<DeliveryReceiptCredential>,
        updated_at: u64,
    ) -> Result<DeliveryReceiptRecord, StoreError>;
    async fn get_receipt(
        &self,
        envelope_id: &EnvelopeId,
    ) -> Result<Option<DeliveryReceiptRecord>, StoreError>;

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError>;
    async fn force_bind_alias(
        &self,
        record: AliasBindingRecord,
    ) -> Result<AliasBindingRecord, StoreError> {
        match self.bind_alias(record).await? {
            AliasBindOutcome::Bound(rec) => Ok(rec),
            AliasBindOutcome::Conflict { .. } => Err(StoreError::Internal(
                "force_bind_alias not implemented".into(),
            )),
        }
    }
    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError>;
    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError>;

    async fn bind_account(&self, _record: AccountBindingRecord) -> Result<(), StoreError> {
        Ok(())
    }
    async fn get_account(
        &self,
        _subject: &str,
    ) -> Result<Option<AccountBindingRecord>, StoreError> {
        Ok(None)
    }

    async fn put_storage_bucket(&self, _record: StorageBucketRecord) -> Result<(), StoreError> {
        Ok(())
    }
    async fn list_storage_buckets(
        &self,
        _owner: &KeyHash,
    ) -> Result<Vec<StorageBucketRecord>, StoreError> {
        Ok(Vec::new())
    }
    async fn get_storage_bucket(
        &self,
        _owner: &KeyHash,
        _storage_id: &str,
    ) -> Result<Option<StorageBucketRecord>, StoreError> {
        Ok(None)
    }
    async fn delete_storage_bucket(
        &self,
        _owner: &KeyHash,
        _storage_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError>;
    async fn record_oid4vp_nonce_with_ttl(
        &self,
        nonce: &str,
        _expires_at_ms: u64,
        _now_ms: u64,
    ) -> Result<bool, StoreError> {
        self.record_oid4vp_nonce(nonce).await
    }

    async fn create_thread(
        &self,
        record: DeliveryThreadRecord,
        initial_message: Option<DeliveryThreadMessage>,
    ) -> Result<ThreadCreateOutcome, StoreError>;
    async fn get_thread(&self, thread_id: &str)
    -> Result<Option<DeliveryThreadRecord>, StoreError>;
    async fn append_thread_message(
        &self,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
        invite_bucket: Option<KeyHash>,
    ) -> Result<ThreadAppendOutcome, StoreError>;
    async fn list_thread_messages(
        &self,
        thread_id: &str,
        since_ms: u64,
    ) -> Result<Vec<DeliveryThreadMessage>, StoreError>;
    async fn list_threads_for_participant(
        &self,
        bucket: &KeyHash,
        status: Option<DeliveryThreadStatus>,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError>;

    async fn admit_rate_limit(
        &self,
        _client_key: &str,
        _limit_per_min: u32,
        _now_ms: u64,
    ) -> Result<bool, StoreError> {
        Ok(true)
    }

    async fn get_or_init_relay_signing_key(
        &self,
        key_json_if_absent: &str,
    ) -> Result<String, StoreError> {
        Ok(key_json_if_absent.to_owned())
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError>;
    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError>;
    async fn purge_expired(&self, now_ms: u64) -> Result<PurgeStats, StoreError>;
}

#[derive(Default)]
struct MemState {
    manifests: HashMap<KeyHash, EndpointManifest>,
    challenges: HashMap<String, (KeyHash, u64)>,
    sessions: HashMap<String, (DidJwk, KeyHash, u64)>,
    delegated_sessions: HashMap<String, DelegatedSessionRecord>,
    envelopes: HashMap<(KeyHash, EnvelopeId), StoredEnvelope>,
    blobs: HashMap<BlobId, (KeyHash, HashSet<KeyHash>, u64, Option<u64>)>,
    blob_data: HashMap<BlobId, Vec<u8>>,
    owner_bytes: HashMap<KeyHash, u64>,
    subs: HashMap<KeyHash, HashMap<String, NotificationSubscription>>,
    receipts: HashMap<EnvelopeId, DeliveryReceiptRecord>,
    aliases: HashMap<String, AliasBindingRecord>,
    accounts: HashMap<String, AccountBindingRecord>,
    storage_buckets: HashMap<(KeyHash, String), StorageBucketRecord>,
    oid4vp_nonces: HashMap<String, u64>,
    threads: HashMap<String, DeliveryThreadRecord>,
    thread_messages: HashMap<String, Vec<DeliveryThreadMessage>>,
    relay_signing_key: Option<String>,
}

#[derive(Default)]
pub struct MemoryRelayStore {
    state: Mutex<MemState>,
}

impl MemoryRelayStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl RelayStore for MemoryRelayStore {
    async fn put_manifest(
        &self,
        key_hash: &KeyHash,
        manifest: &EndpointManifest,
    ) -> Result<bool, StoreError> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = st.manifests.get(key_hash)
            && manifest.seq <= existing.seq
        {
            return Ok(false);
        }
        st.manifests.insert(*key_hash, manifest.clone());
        Ok(true)
    }

    async fn get_manifest(
        &self,
        key_hash: &KeyHash,
    ) -> Result<Option<EndpointManifest>, StoreError> {
        Ok(self.state.lock().unwrap().manifests.get(key_hash).cloned())
    }

    async fn put_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .challenges
            .insert(nonce.to_owned(), (*bucket, expires_at));
        Ok(())
    }

    async fn consume_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some((expected_bucket, exp)) = st.challenges.remove(nonce) else {
            return Ok(false);
        };
        Ok(expected_bucket == *bucket && exp > now_ms)
    }

    async fn put_session(
        &self,
        token: &str,
        did: &DidJwk,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .sessions
            .insert(token.to_owned(), (did.clone(), *bucket, expires_at));
        Ok(())
    }

    async fn get_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<(DidJwk, KeyHash)>, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some((did, bucket, exp)) = st.sessions.get(token).cloned() else {
            return Ok(None);
        };
        if exp <= now_ms {
            st.sessions.remove(token);
            return Ok(None);
        }
        Ok(Some((did, bucket)))
    }

    async fn put_delegated_session(
        &self,
        token: &str,
        record: DelegatedSessionRecord,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .delegated_sessions
            .insert(token.to_owned(), record);
        Ok(())
    }

    async fn get_delegated_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<DelegatedSessionRecord>, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some(rec) = st.delegated_sessions.get(token).cloned() else {
            return Ok(None);
        };
        if rec.expires_at_ms <= now_ms {
            st.delegated_sessions.remove(token);
            return Ok(None);
        }
        Ok(Some(rec))
    }

    async fn delete_delegated_session(&self, token: &str) -> Result<(), StoreError> {
        self.state.lock().unwrap().delegated_sessions.remove(token);
        Ok(())
    }

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let mut st = self.state.lock().unwrap();
        let current_count = st
            .envelopes
            .values()
            .filter(|e| &e.recipient_bucket == recipient_bucket)
            .count();
        let mut pending = Vec::new();
        let mut seen = HashSet::new();
        let mut duplicates = Vec::new();
        for (id, cose_bytes) in items {
            if st.envelopes.contains_key(&(*recipient_bucket, id)) || !seen.insert(id) {
                duplicates.push(id);
            } else {
                pending.push((id, cose_bytes));
            }
        }
        if current_count + pending.len() > MAX_ENVELOPES_PER_BUCKET {
            return Err(StoreError::InboxQuotaExceeded);
        }
        let mut accepted = Vec::with_capacity(pending.len());
        for (id, cose_bytes) in pending {
            st.envelopes.insert(
                (*recipient_bucket, id),
                StoredEnvelope {
                    envelope_id: id,
                    recipient_bucket: *recipient_bucket,
                    cose_bytes,
                    received_at: now_ms,
                },
            );
            accepted.push(id);
        }
        Ok((accepted, duplicates))
    }

    async fn list_inbox(
        &self,
        recipient_bucket: &KeyHash,
        since_ms: u64,
        cursor: Option<(u64, EnvelopeId)>,
    ) -> Result<Vec<StoredEnvelope>, StoreError> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st
            .envelopes
            .values()
            .filter(|e| {
                &e.recipient_bucket == recipient_bucket
                    && e.received_at >= since_ms
                    && cursor.is_none_or(|(time, id)| {
                        (e.received_at, e.envelope_id.0.as_bytes()) > (time, id.0.as_bytes())
                    })
            })
            .cloned()
            .collect();
        out.sort_by_key(|e| (e.received_at, *e.envelope_id.0.as_bytes()));
        out.truncate(INBOX_PAGE_SIZE + 1);
        Ok(out)
    }

    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError> {
        let mut st = self.state.lock().unwrap();
        let mut removed = Vec::new();
        for id in ids {
            if st.envelopes.remove(&(*recipient_bucket, *id)).is_some() {
                removed.push(*id);
            }
        }
        Ok(removed)
    }

    async fn count_inbox(&self, recipient_bucket: &KeyHash) -> Result<usize, StoreError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .envelopes
            .values()
            .filter(|e| &e.recipient_bucket == recipient_bucket)
            .count())
    }

    async fn reserve_blob(
        &self,
        blob_id: &BlobId,
        owner: &KeyHash,
        size_bytes: u64,
        max_owner_bytes: u64,
        recipients: &[KeyHash],
        expires_at: Option<u64>,
    ) -> Result<BlobOutcome, StoreError> {
        let mut st = self.state.lock().unwrap();
        if let Some((existing_owner, rec_set, _, _)) = st.blobs.get_mut(blob_id) {
            if existing_owner != owner {
                return Ok(BlobOutcome::Conflict);
            }
            for r in recipients {
                rec_set.insert(*r);
            }
            return Ok(BlobOutcome::Duplicate);
        }
        let used = st.owner_bytes.get(owner).copied().unwrap_or(0);
        if used.saturating_add(size_bytes) > max_owner_bytes {
            return Ok(BlobOutcome::QuotaExceeded);
        }
        st.owner_bytes.insert(*owner, used + size_bytes);
        st.blobs.insert(
            *blob_id,
            (
                *owner,
                recipients.iter().copied().collect(),
                size_bytes,
                expires_at,
            ),
        );
        Ok(BlobOutcome::Stored)
    }

    async fn get_blob_meta(&self, blob_id: &BlobId) -> Result<Option<BlobMeta>, StoreError> {
        let st = self.state.lock().unwrap();
        Ok(st
            .blobs
            .get(blob_id)
            .map(|(owner, recs, size, exp)| BlobMeta {
                owner: *owner,
                recipients: recs.iter().copied().collect(),
                size_bytes: *size,
                expires_at: *exp,
            }))
    }

    async fn ack_blob_recipient(
        &self,
        blob_id: &BlobId,
        caller: &KeyHash,
    ) -> Result<BlobAckOutcome, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some((owner, recs, size, _)) = st.blobs.get_mut(blob_id) else {
            return Ok(BlobAckOutcome::NotFound);
        };
        let owner_val = *owner;
        let size_val = *size;
        if &owner_val == caller {
            st.blobs.remove(blob_id);
            st.blob_data.remove(blob_id);
            let left = st
                .owner_bytes
                .get(&owner_val)
                .copied()
                .unwrap_or(0)
                .saturating_sub(size_val);
            if left > 0 {
                st.owner_bytes.insert(owner_val, left);
            } else {
                st.owner_bytes.remove(&owner_val);
            }
            return Ok(BlobAckOutcome::Deleted);
        }
        if !recs.remove(caller) {
            return Ok(BlobAckOutcome::Forbidden);
        }
        if recs.is_empty() {
            st.blobs.remove(blob_id);
            st.blob_data.remove(blob_id);
            let left = st
                .owner_bytes
                .get(&owner_val)
                .copied()
                .unwrap_or(0)
                .saturating_sub(size_val);
            if left > 0 {
                st.owner_bytes.insert(owner_val, left);
            } else {
                st.owner_bytes.remove(&owner_val);
            }
            return Ok(BlobAckOutcome::Deleted);
        }
        Ok(BlobAckOutcome::Retained)
    }

    async fn delete_blob(&self, blob_id: &BlobId) -> Result<bool, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some((owner, _, size, _)) = st.blobs.remove(blob_id) else {
            return Ok(false);
        };
        st.blob_data.remove(blob_id);
        let left = st
            .owner_bytes
            .get(&owner)
            .copied()
            .unwrap_or(0)
            .saturating_sub(size);
        if left > 0 {
            st.owner_bytes.insert(owner, left);
        } else {
            st.owner_bytes.remove(&owner);
        }
        Ok(true)
    }

    async fn put_subscription(&self, sub: NotificationSubscription) -> Result<bool, StoreError> {
        let mut st = self.state.lock().unwrap();
        let bucket_map = st.subs.entry(sub.recipient_bucket).or_default();
        if !bucket_map.contains_key(&sub.subscription_id) && bucket_map.len() >= MAX_SUBS_PER_BUCKET
        {
            return Ok(false);
        }
        bucket_map.insert(sub.subscription_id.clone(), sub);
        Ok(true)
    }

    async fn list_subscriptions(
        &self,
        bucket: &KeyHash,
    ) -> Result<Vec<NotificationSubscription>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .subs
            .get(bucket)
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default())
    }

    async fn delete_subscription(
        &self,
        bucket: &KeyHash,
        subscription_id: &str,
    ) -> Result<bool, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some(bucket_map) = st.subs.get_mut(bucket) else {
            return Ok(false);
        };
        Ok(bucket_map.remove(subscription_id).is_some())
    }

    async fn upsert_receipt(
        &self,
        envelope_id: &EnvelopeId,
        recipient_bucket: KeyHash,
        sender_bucket: Option<KeyHash>,
        submission_receipt: Option<DeliveryReceiptCredential>,
        delivery_receipt: Option<DeliveryReceiptCredential>,
        recipient_receipt: Option<DeliveryReceiptCredential>,
        updated_at: u64,
    ) -> Result<DeliveryReceiptRecord, StoreError> {
        let mut st = self.state.lock().unwrap();
        let existing = st.receipts.get(envelope_id).cloned();
        if existing.as_ref().is_some_and(|record| {
            record.recipient_bucket != recipient_bucket
                || (record.submission_receipt.is_some() && submission_receipt.is_some())
                || record.submission_receipt.as_ref().is_some_and(|receipt| {
                    receipt
                        .credential_subject
                        .get("recipient_bucket")
                        .and_then(|value| value.as_str())
                        != Some(recipient_bucket.0.to_hex().as_str())
                })
        }) {
            return Err(StoreError::ReceiptConflict);
        }
        let rec = DeliveryReceiptRecord {
            envelope_id: *envelope_id,
            recipient_bucket,
            sender_bucket: sender_bucket
                .or_else(|| existing.as_ref().and_then(|e| e.sender_bucket)),
            submission_receipt: submission_receipt
                .or_else(|| existing.as_ref().and_then(|e| e.submission_receipt.clone())),
            delivery_receipt: delivery_receipt
                .or_else(|| existing.as_ref().and_then(|e| e.delivery_receipt.clone())),
            recipient_receipt: recipient_receipt
                .or_else(|| existing.as_ref().and_then(|e| e.recipient_receipt.clone())),
            updated_at,
        };
        st.receipts.insert(*envelope_id, rec.clone());
        Ok(rec)
    }

    async fn get_receipt(
        &self,
        envelope_id: &EnvelopeId,
    ) -> Result<Option<DeliveryReceiptRecord>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .receipts
            .get(envelope_id)
            .cloned())
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let mut s = self.state.lock().unwrap();
        if let Some(existing) = s.aliases.get(&record.alias_key)
            && existing.did != record.did
        {
            return Ok(AliasBindOutcome::Conflict {
                existing_did: existing.did.clone(),
            });
        }
        s.aliases.insert(record.alias_key.clone(), record.clone());
        Ok(AliasBindOutcome::Bound(record))
    }

    async fn force_bind_alias(
        &self,
        record: AliasBindingRecord,
    ) -> Result<AliasBindingRecord, StoreError> {
        let mut s = self.state.lock().unwrap();
        s.aliases.insert(record.alias_key.clone(), record.clone());
        Ok(record)
    }

    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError> {
        Ok(self.state.lock().unwrap().aliases.get(alias_key).cloned())
    }

    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(existing) = s.aliases.get(alias_key) else {
            return Ok(AliasDeleteOutcome::NotFound);
        };
        if existing.did != *requester_did {
            return Ok(AliasDeleteOutcome::Forbidden);
        }
        s.aliases.remove(alias_key);
        Ok(AliasDeleteOutcome::Deleted)
    }

    async fn bind_account(&self, record: AccountBindingRecord) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .insert(record.subject.clone(), record);
        Ok(())
    }

    async fn get_account(
        &self,
        subject: &str,
    ) -> Result<Option<AccountBindingRecord>, StoreError> {
        Ok(self.state.lock().unwrap().accounts.get(subject).cloned())
    }

    async fn put_storage_bucket(&self, record: StorageBucketRecord) -> Result<(), StoreError> {
        let mut s = self.state.lock().unwrap();
        if record.is_default {
            for ((owner, _), existing) in s.storage_buckets.iter_mut() {
                if owner == &record.owner {
                    existing.is_default = false;
                }
            }
        }
        s.storage_buckets
            .insert((record.owner, record.storage_id.clone()), record);
        Ok(())
    }

    async fn list_storage_buckets(
        &self,
        owner: &KeyHash,
    ) -> Result<Vec<StorageBucketRecord>, StoreError> {
        let s = self.state.lock().unwrap();
        let mut out: Vec<_> = s
            .storage_buckets
            .iter()
            .filter(|((o, _), _)| o == owner)
            .map(|(_, v)| v.clone())
            .collect();
        out.sort_by_key(|r| r.created_at);
        Ok(out)
    }

    async fn get_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<Option<StorageBucketRecord>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .storage_buckets
            .get(&(*owner, storage_id.to_owned()))
            .cloned())
    }

    async fn delete_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<bool, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap()
            .storage_buckets
            .remove(&(*owner, storage_id.to_owned()))
            .is_some())
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let mut s = self.state.lock().unwrap();
        if s.oid4vp_nonces.contains_key(nonce) {
            return Ok(false);
        }
        s.oid4vp_nonces.insert(nonce.to_string(), u64::MAX);
        Ok(true)
    }

    async fn record_oid4vp_nonce_with_ttl(
        &self,
        nonce: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let mut s = self.state.lock().unwrap();
        if s.oid4vp_nonces.get(nonce).is_some_and(|&exp| exp > now_ms) {
            return Ok(false);
        }
        s.oid4vp_nonces.insert(nonce.to_string(), expires_at_ms);
        Ok(true)
    }

    async fn create_thread(
        &self,
        mut record: DeliveryThreadRecord,
        initial_message: Option<DeliveryThreadMessage>,
    ) -> Result<ThreadCreateOutcome, StoreError> {
        let mut st = self.state.lock().unwrap();
        if st.threads.contains_key(&record.thread_id) {
            return Ok(ThreadCreateOutcome::Duplicate);
        }
        let mut uniq = Vec::new();
        for p in record.participants {
            if !uniq.contains(&p) {
                uniq.push(p);
            }
        }
        if uniq.len() > MAX_THREAD_PARTICIPANTS {
            return Ok(ThreadCreateOutcome::Full);
        }
        record.participants = uniq;
        let tid = record.thread_id.clone();
        st.threads.insert(tid.clone(), record);
        st.thread_messages
            .insert(tid, initial_message.into_iter().collect());
        Ok(ThreadCreateOutcome::Created)
    }

    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<DeliveryThreadRecord>, StoreError> {
        Ok(self.state.lock().unwrap().threads.get(thread_id).cloned())
    }

    async fn append_thread_message(
        &self,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
        invite_bucket: Option<KeyHash>,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let mut st = self.state.lock().unwrap();
        let Some(existing_thread) = st.threads.get(&message.thread_id).cloned() else {
            return Ok(ThreadAppendOutcome::NotFound);
        };
        if !existing_thread
            .participants
            .contains(&message.sender_bucket)
        {
            return Ok(ThreadAppendOutcome::Forbidden);
        }
        let msgs = st
            .thread_messages
            .entry(message.thread_id.clone())
            .or_default();
        if msgs.iter().any(|m| m.message_id == message.message_id) {
            return Ok(ThreadAppendOutcome::Appended {
                thread: existing_thread,
                duplicate: true,
            });
        }
        let adds_participant = invite_bucket
            .as_ref()
            .is_some_and(|b| !existing_thread.participants.contains(b));
        if msgs.len() >= MAX_THREAD_MESSAGES
            || (adds_participant && existing_thread.participants.len() >= MAX_THREAD_PARTICIPANTS)
        {
            return Ok(ThreadAppendOutcome::Full);
        }
        let created_at = message.created_at;
        msgs.push(message);
        let thread = st.threads.get_mut(&existing_thread.thread_id).unwrap();
        if let Some(b) = invite_bucket
            && !thread.participants.contains(&b)
        {
            thread.participants.push(b);
        }
        thread.status = next_status;
        thread.updated_at = created_at;
        Ok(ThreadAppendOutcome::Appended {
            thread: thread.clone(),
            duplicate: false,
        })
    }

    async fn list_thread_messages(
        &self,
        thread_id: &str,
        since_ms: u64,
    ) -> Result<Vec<DeliveryThreadMessage>, StoreError> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st
            .thread_messages
            .get(thread_id)
            .map(|list| {
                list.iter()
                    .filter(|m| m.created_at >= since_ms)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        out.sort_by(|a, b| {
            a.created_at
                .cmp(&b.created_at)
                .then_with(|| a.message_id.cmp(&b.message_id))
        });
        Ok(out)
    }

    async fn list_threads_for_participant(
        &self,
        bucket: &KeyHash,
        status: Option<DeliveryThreadStatus>,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
        let st = self.state.lock().unwrap();
        let mut out: Vec<_> = st
            .threads
            .values()
            .filter(|t| t.participants.contains(bucket) && status.is_none_or(|s| t.status == s))
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(out)
    }

    async fn get_or_init_relay_signing_key(
        &self,
        key_json_if_absent: &str,
    ) -> Result<String, StoreError> {
        let mut st = self.state.lock().unwrap();
        if let Some(existing) = &st.relay_signing_key {
            return Ok(existing.clone());
        }
        st.relay_signing_key = Some(key_json_if_absent.to_owned());
        Ok(key_json_if_absent.to_owned())
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError> {
        self.state.lock().unwrap().blob_data.insert(*blob_id, data);
        Ok(())
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.state.lock().unwrap().blob_data.get(blob_id).cloned())
    }

    async fn purge_expired(&self, now_ms: u64) -> Result<PurgeStats, StoreError> {
        let mut st = self.state.lock().unwrap();
        let mut stats = PurgeStats::default();

        let prev_ch = st.challenges.len();
        st.challenges.retain(|_, (_, exp)| *exp > now_ms);
        stats.challenges = prev_ch - st.challenges.len();

        let prev_sess = st.sessions.len() + st.delegated_sessions.len();
        st.sessions.retain(|_, (_, _, exp)| *exp > now_ms);
        st.delegated_sessions
            .retain(|_, rec| rec.expires_at_ms > now_ms);
        stats.sessions = prev_sess - (st.sessions.len() + st.delegated_sessions.len());

        st.oid4vp_nonces.retain(|_, exp| *exp > now_ms);

        let prev_env = st.envelopes.len();
        st.envelopes
            .retain(|_, env| env.received_at.saturating_add(DEFAULT_DELIVERY_TTL_MS) > now_ms);
        stats.envelopes = prev_env - st.envelopes.len();

        let expired_blobs: Vec<(BlobId, KeyHash, u64)> = st
            .blobs
            .iter()
            .filter_map(|(id, (owner, _, sz, exp))| {
                exp.filter(|&e| e <= now_ms).map(|_| (*id, *owner, *sz))
            })
            .collect();
        for (id, owner, sz) in expired_blobs {
            st.blobs.remove(&id);
            st.blob_data.remove(&id);
            if let Some(used) = st.owner_bytes.get_mut(&owner) {
                *used = used.saturating_sub(sz);
            }
            stats.blobs += 1;
        }
        Ok(stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_types::{AliasAttestation, Digest32, PublicJwk, TrustLevel};

    fn test_did() -> DidJwk {
        DidJwk::from_public_jwk(&PublicJwk::Ec {
            crv: "P-256".into(),
            x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".into(),
            y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
            kid: None,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn memory_relay_store_covers_all_operations() {
        let store = MemoryRelayStore::new();
        let b1 = KeyHash(Digest32::from_bytes([1u8; 32]));
        let b2 = KeyHash(Digest32::from_bytes([2u8; 32]));
        let did = test_did();

        // Manifest seq monotonicity
        let m1 = EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: did.clone(),
            seq: 1,
            updated_at: 100,
            expires_at: 9999,
            encryption_keys: vec![],
            signing_keys: vec![],
            successor: None,
            submission_policy: None,
            relays: vec![],
            proof: None,
        };
        assert!(store.put_manifest(&b1, &m1).await.unwrap());
        assert!(!store.put_manifest(&b1, &m1).await.unwrap());
        assert_eq!(store.get_manifest(&b1).await.unwrap().unwrap().seq, 1);

        // Challenge & session
        store.put_challenge("n1", &b1, 5000).await.unwrap();
        assert!(store.consume_challenge("n1", &b1, 1000).await.unwrap());
        assert!(!store.consume_challenge("n1", &b1, 1000).await.unwrap());
        store.put_session("tok", &did, &b1, 5000).await.unwrap();
        assert!(store.get_session("tok", 1000).await.unwrap().is_some());
        assert!(store.get_session("tok", 6000).await.unwrap().is_none());

        // Envelopes
        let eid = EnvelopeId(Digest32::from_bytes([3u8; 32]));
        let (acc, dup) = store
            .put_envelopes(&b1, vec![(eid, vec![1, 2, 3])], 100)
            .await
            .unwrap();
        assert_eq!(acc, vec![eid]);
        assert!(dup.is_empty());
        let (acc2, dup2) = store
            .put_envelopes(&b1, vec![(eid, vec![1, 2, 3])], 100)
            .await
            .unwrap();
        assert!(acc2.is_empty());
        assert_eq!(dup2, vec![eid]);
        assert_eq!(store.list_inbox(&b1, 0, None).await.unwrap().len(), 1);
        assert_eq!(store.ack_envelopes(&b1, &[eid]).await.unwrap(), vec![eid]);

        // Blobs & fallback bytes
        let bid = BlobId(Digest32::from_bytes([4u8; 32]));
        assert!(matches!(
            store
                .reserve_blob(&bid, &b1, 10, 100, &[b2], None)
                .await
                .unwrap(),
            BlobOutcome::Stored
        ));
        store.put_blob_bytes(&bid, b"hello".to_vec()).await.unwrap();
        assert_eq!(store.get_blob_bytes(&bid).await.unwrap().unwrap(), b"hello");
        assert!(store.get_blob_meta(&bid).await.unwrap().is_some());
        assert!(matches!(
            store.ack_blob_recipient(&bid, &b2).await.unwrap(),
            BlobAckOutcome::Deleted
        ));

        // Subscriptions
        let sub = NotificationSubscription {
            subscription_id: "s1".into(),
            recipient_bucket: b1,
            channel: NotificationChannel::Webhook,
            endpoint: "https://example.jp/hook".into(),
            p256dh: None,
            auth: None,
            webhook_secret: None,
            created_at: 10,
        };
        assert!(store.put_subscription(sub).await.unwrap());
        assert_eq!(store.list_subscriptions(&b1).await.unwrap().len(), 1);
        assert!(store.delete_subscription(&b1, "s1").await.unwrap());

        // Aliases & threads & OID4VP nonces
        let rec = AliasBindingRecord {
            alias_key: "local:test".into(),
            did: did.clone(),
            key_hash: b1,
            trust_level: TrustLevel::SelfAsserted,
            display_name: "Test".into(),
            org_domain: None,
            tenant_id: None,
            attestation: AliasAttestation {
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
        assert!(matches!(
            store.bind_alias(rec).await.unwrap(),
            AliasBindOutcome::Bound(_)
        ));
        assert!(store.get_alias("local:test").await.unwrap().is_some());
        assert!(matches!(
            store.delete_alias("local:test", &did).await.unwrap(),
            AliasDeleteOutcome::Deleted
        ));

        assert!(store.record_oid4vp_nonce("once").await.unwrap());
        assert!(!store.record_oid4vp_nonce("once").await.unwrap());

        // Count inbox & purge expired
        let eid2 = EnvelopeId(Digest32::from_bytes([9u8; 32]));
        store
            .put_envelopes(&b1, vec![(eid2, vec![1])], 100)
            .await
            .unwrap();
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 1);
        store.put_challenge("exp_ch", &b1, 200).await.unwrap();
        store.put_session("exp_sess", &did, &b1, 200).await.unwrap();
        let bid2 = BlobId(Digest32::from_bytes([8u8; 32]));
        store
            .reserve_blob(&bid2, &b1, 50, 100, &[b2], Some(200))
            .await
            .unwrap();

        let stats = store
            .purge_expired(100 + DEFAULT_DELIVERY_TTL_MS)
            .await
            .unwrap();
        assert_eq!(stats.challenges, 1);
        assert_eq!(stats.sessions, 1);
        assert_eq!(stats.envelopes, 1);
        assert_eq!(stats.blobs, 1);
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 0);
    }
}
