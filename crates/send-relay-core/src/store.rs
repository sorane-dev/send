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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub access_key_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials: Option<String>,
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

pub fn can_replace_alias(current: &AliasBindingRecord, next: &AliasBindingRecord) -> bool {
    current.did == next.did
        && (current.trust_level == send_types::TrustLevel::SelfAsserted
            || next.trust_level != send_types::TrustLevel::SelfAsserted)
        && (!next.alias_key.starts_with("person:blind:") || current.tenant_id == next.tenant_id)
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
    async fn account_signal(
        &self,
        _issuer: &str,
        _sub: &str,
    ) -> Result<Option<AccountSignal>, StoreError> {
        Err(StoreError::Internal("account signals unavailable".into()))
    }
    async fn record_signal(
        &self,
        _issuer: &str,
        _sub: &str,
        _next: AccountSignal,
    ) -> Result<(), StoreError> {
        Err(StoreError::Internal("account signals unavailable".into()))
    }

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
    async fn has_envelope(
        &self,
        bucket: &KeyHash,
        envelope: &EnvelopeId,
    ) -> Result<bool, StoreError> {
        Ok(self
            .list_inbox(bucket, 0, None)
            .await?
            .iter()
            .any(|item| item.envelope_id == *envelope))
    }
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

    async fn list_receipts(
        &self,
        envelope_id: &EnvelopeId,
        recipient: Option<KeyHash>,
    ) -> Result<Vec<DeliveryReceiptRecord>, StoreError> {
        Ok(self
            .get_receipt(envelope_id)
            .await?
            .into_iter()
            .filter(|record| recipient.is_none_or(|bucket| record.recipient_bucket == bucket))
            .collect())
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError>;
    async fn replace_alias_if_current(
        &self,
        _previous: &AliasBindingRecord,
        _next: AliasBindingRecord,
    ) -> Result<bool, StoreError> {
        Ok(false)
    }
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
    receipts: HashMap<(EnvelopeId, KeyHash), DeliveryReceiptRecord>,
    signals: HashMap<(String, String), AccountSignal>,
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
    async fn account_signal(
        &self,
        issuer: &str,
        sub: &str,
    ) -> Result<Option<AccountSignal>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .signals
            .get(&(issuer.into(), sub.into()))
            .copied())
    }
    async fn record_signal(
        &self,
        issuer: &str,
        sub: &str,
        next: AccountSignal,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .signals
            .entry((issuer.into(), sub.into()))
            .and_modify(|old| *old = next.max(*old))
            .or_insert(next);
        Ok(())
    }
    async fn put_manifest(
        &self,
        key_hash: &KeyHash,
        manifest: &EndpointManifest,
    ) -> Result<bool, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .manifests
            .get(key_hash)
            .cloned())
    }

    async fn put_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let valid = st
            .challenges
            .get(nonce)
            .is_some_and(|(owner, expiry)| owner == bucket && *expiry > now_ms);
        Ok(valid && st.challenges.remove(nonce).is_some())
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .sessions
            .insert(token.to_owned(), (did.clone(), *bucket, expires_at));
        Ok(())
    }

    async fn get_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<(DidJwk, KeyHash)>, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delegated_sessions
            .insert(token.to_owned(), record);
        Ok(())
    }

    async fn get_delegated_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<DelegatedSessionRecord>, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .delegated_sessions
            .remove(token);
        Ok(())
    }

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

    async fn has_envelope(
        &self,
        bucket: &KeyHash,
        envelope: &EnvelopeId,
    ) -> Result<bool, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .envelopes
            .contains_key(&(*bucket, *envelope)))
    }

    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut removed = Vec::new();
        for id in ids {
            if st.envelopes.remove(&(*recipient_bucket, *id)).is_some() {
                removed.push(*id);
            }
        }
        Ok(removed)
    }

    async fn count_inbox(&self, recipient_bucket: &KeyHash) -> Result<usize, StoreError> {
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let existing = st.receipts.get(&(*envelope_id, recipient_bucket)).cloned();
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
            delivery_receipt: existing
                .as_ref()
                .and_then(|e| e.delivery_receipt.clone())
                .or(delivery_receipt),
            recipient_receipt: recipient_receipt
                .or_else(|| existing.as_ref().and_then(|e| e.recipient_receipt.clone())),
            updated_at,
        };
        st.receipts
            .insert((*envelope_id, recipient_bucket), rec.clone());
        Ok(rec)
    }

    async fn get_receipt(
        &self,
        envelope_id: &EnvelopeId,
    ) -> Result<Option<DeliveryReceiptRecord>, StoreError> {
        Ok(self
            .list_receipts(envelope_id, None)
            .await?
            .into_iter()
            .next())
    }

    async fn list_receipts(
        &self,
        envelope_id: &EnvelopeId,
        recipient: Option<KeyHash>,
    ) -> Result<Vec<DeliveryReceiptRecord>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .receipts
            .values()
            .filter(|record| {
                record.envelope_id == *envelope_id
                    && recipient.is_none_or(|bucket| record.recipient_bucket == bucket)
            })
            .cloned()
            .collect())
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = s.aliases.get(&record.alias_key)
            && !can_replace_alias(existing, &record)
        {
            return Ok(AliasBindOutcome::Conflict {
                existing_did: existing.did.clone(),
            });
        }
        s.aliases.insert(record.alias_key.clone(), record.clone());
        Ok(AliasBindOutcome::Bound(record))
    }

    async fn replace_alias_if_current(
        &self,
        previous: &AliasBindingRecord,
        next: AliasBindingRecord,
    ) -> Result<bool, StoreError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if previous.alias_key != next.alias_key
            || state.aliases.get(&previous.alias_key) != Some(previous)
        {
            return Ok(false);
        }
        state.aliases.insert(next.alias_key.clone(), next);
        Ok(true)
    }

    async fn force_bind_alias(
        &self,
        record: AliasBindingRecord,
    ) -> Result<AliasBindingRecord, StoreError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        s.aliases.insert(record.alias_key.clone(), record.clone());
        Ok(record)
    }

    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .aliases
            .get(alias_key)
            .cloned())
    }

    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accounts
            .insert(record.subject.clone(), record);
        Ok(())
    }

    async fn get_account(&self, subject: &str) -> Result<Option<AccountBindingRecord>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .accounts
            .get(subject)
            .cloned())
    }

    async fn put_storage_bucket(&self, record: StorageBucketRecord) -> Result<(), StoreError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .storage_buckets
            .remove(&(*owner, storage_id.to_owned()))
            .is_some())
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut s = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .threads
            .get(thread_id)
            .cloned())
    }

    async fn append_thread_message(
        &self,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
        invite_bucket: Option<KeyHash>,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = &st.relay_signing_key {
            return Ok(existing.clone());
        }
        st.relay_signing_key = Some(key_json_if_absent.to_owned());
        Ok(key_json_if_absent.to_owned())
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .blob_data
            .insert(*blob_id, data);
        Ok(())
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .blob_data
            .get(blob_id)
            .cloned())
    }

    async fn purge_expired(&self, now_ms: u64) -> Result<PurgeStats, StoreError> {
        let mut st = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

// Compare by issuance second first. At equal times a disable takes precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountSignal {
    pub issued_at: u64,
    pub disabled: bool,
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use send_types::{AliasAttestation, Digest32, PublicJwk, TrustLevel};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(crate) fn test_did_a() -> DidJwk {
        DidJwk::from_public_jwk(&PublicJwk::Ec {
            crv: "P-256".into(),
            x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU".into(),
            y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0".into(),
            kid: None,
        })
        .unwrap()
    }

    pub(crate) fn test_did_b() -> DidJwk {
        DidJwk::from_public_jwk(&PublicJwk::Ec {
            crv: "P-256".into(),
            x: "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4".into(),
            y: "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM".into(),
            kid: None,
        })
        .unwrap()
    }

    fn make_receipt_vc(recipient_bucket: &KeyHash, label: &str) -> DeliveryReceiptCredential {
        let issuer = test_did_a();
        DeliveryReceiptCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".into()],
            vc_type: vec!["VerifiableCredential".into(), label.into()],
            issuer: issuer.clone(),
            valid_from: "2026-01-01T00:00:00Z".into(),
            credential_subject: serde_json::json!({
                "recipient_bucket": recipient_bucket.0.to_hex(),
                "label": label,
            }),
            evidence: None,
            proof: send_types::ReceiptProof {
                proof_type: "DataIntegrityProof".into(),
                verification_method: format!("{issuer}#0"),
                created: "2026-01-01T00:00:00Z".into(),
                proof_value: "zTest".into(),
            },
        }
    }

    fn make_alias(alias_key: &str, did: &DidJwk, key_hash: KeyHash) -> AliasBindingRecord {
        AliasBindingRecord {
            oidc_subject: None,
            alias_key: alias_key.into(),
            did: did.clone(),
            key_hash,
            trust_level: TrustLevel::SelfAsserted,
            display_name: "Test".into(),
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
        }
    }

    fn make_bucket(
        owner: KeyHash,
        storage_id: &str,
        is_default: bool,
        created_at: u64,
    ) -> StorageBucketRecord {
        StorageBucketRecord {
            storage_id: storage_id.into(),
            owner,
            endpoint: "https://s3.example.jp".into(),
            region: "ap-northeast-1".into(),
            bucket: format!("bkt-{storage_id}"),
            prefix: Some("pfx".into()),
            path_style: true,
            access_key_id: "AKIA_TEST".into(),
            secret_access_key: "SECRET_TEST".into(),
            credentials: None,
            is_default,
            label: Some(storage_id.into()),
            created_at,
            updated_at: created_at,
        }
    }

    /// Reusable contract suite verifying every `RelayStore` method & edge case.
    pub(crate) async fn run_relay_store_contract_suite(
        store: &dyn RelayStore,
        expect_purge: bool,
        expect_rate_limit: bool,
    ) {
        for (issued_at, disabled) in [(10, true), (9, false), (10, false), (11, false)] {
            store
                .record_signal(
                    "issuer",
                    "sub",
                    AccountSignal {
                        issued_at,
                        disabled,
                    },
                )
                .await
                .unwrap();
            let saved = store
                .account_signal("issuer", "sub")
                .await
                .unwrap()
                .unwrap();
            assert_eq!(saved.disabled, issued_at != 11);
            assert!(
                store
                    .account_signal("other", "sub")
                    .await
                    .unwrap()
                    .is_none()
            );
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let b1 = KeyHash(Digest32::from_bytes([1u8; 32]));
        let b2 = KeyHash(Digest32::from_bytes([2u8; 32]));
        let b3 = KeyHash(Digest32::from_bytes([3u8; 32]));
        let did1 = test_did_a();
        let did2 = test_did_b();

        // 1. Manifest put/get/seq-rollback
        assert!(store.get_manifest(&b1).await.unwrap().is_none());
        let mut m1 = EndpointManifest {
            schema: "sorane.delivery.manifest.v2".into(),
            subject_did: did1.clone(),
            seq: 1,
            updated_at: 100,
            expires_at: 999_999_999_999,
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

        // 2. Challenges: issue, wrong bucket, valid consume, replay, expiry, missing
        assert!(!store.consume_challenge("missing", &b1, now).await.unwrap());
        store
            .put_challenge("n_wrong", &b1, now + 60_000)
            .await
            .unwrap();
        assert!(!store.consume_challenge("n_wrong", &b2, now).await.unwrap());
        store.put_challenge("n1", &b1, now + 60_000).await.unwrap();
        assert!(store.consume_challenge("n1", &b1, now).await.unwrap());
        assert!(!store.consume_challenge("n1", &b1, now).await.unwrap());
        store
            .put_challenge("n_exp", &b1, now + 5_000)
            .await
            .unwrap();
        assert!(
            !store
                .consume_challenge("n_exp", &b1, now + 5_000)
                .await
                .unwrap()
        );

        // 3. Sessions & delegated sessions
        assert!(store.get_session("missing", now).await.unwrap().is_none());
        store
            .put_session("tok1", &did1, &b1, now + 60_000)
            .await
            .unwrap();
        let (got_did, got_bucket) = store.get_session("tok1", now).await.unwrap().unwrap();
        assert_eq!(got_did, did1);
        assert_eq!(got_bucket, b1);
        assert!(
            store
                .get_session("tok1", now + 120_000)
                .await
                .unwrap()
                .is_none()
        );

        assert!(
            store
                .get_delegated_session("missing_del", now)
                .await
                .unwrap()
                .is_none()
        );
        let drec = DelegatedSessionRecord {
            did: did1.clone(),
            bucket: b1,
            actor_did: did2.clone(),
            actor_bucket: b2,
            signing_key_id: "#agent-1".into(),
            delegation_digest: Digest32::from_bytes([0xAB; 32]),
            scopes: HashSet::from([DelegationScope::InboxRead, DelegationScope::InboxAck]),
            expires_at_ms: now + 60_000,
        };
        store
            .put_delegated_session("dtok1", drec.clone())
            .await
            .unwrap();
        assert!(store.get_session("dtok1", now).await.unwrap().is_none());
        let got_del = store
            .get_delegated_session("dtok1", now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got_del.signing_key_id, "#agent-1");
        assert!(got_del.scopes.contains(&DelegationScope::InboxRead));
        assert!(
            store
                .get_delegated_session("dtok1", now + 120_000)
                .await
                .unwrap()
                .is_none()
        );
        store.put_delegated_session("dtok2", drec).await.unwrap();
        store.delete_delegated_session("dtok2").await.unwrap();
        assert!(
            store
                .get_delegated_session("dtok2", now)
                .await
                .unwrap()
                .is_none()
        );

        // 4. Envelopes, CC isolation, same-timestamp cursor pagination, ack, quota
        let eid = EnvelopeId(Digest32::from_bytes([0x10; 32]));
        let (acc, dup) = store
            .put_envelopes(&b1, vec![(eid, vec![1, 2, 3]), (eid, vec![1, 2, 3])], now)
            .await
            .unwrap();
        assert_eq!(acc, vec![eid]);
        assert_eq!(dup, vec![eid]);
        let (acc2, dup2) = store
            .put_envelopes(&b1, vec![(eid, vec![1, 2, 3])], now)
            .await
            .unwrap();
        assert!(acc2.is_empty());
        assert_eq!(dup2, vec![eid]);
        // Same EnvelopeId in another bucket (CC) must succeed independently
        let (acc_b2, _) = store
            .put_envelopes(&b2, vec![(eid, vec![1, 2, 3])], now)
            .await
            .unwrap();
        assert_eq!(acc_b2, vec![eid]);
        assert_eq!(
            store.ack_envelopes(&b1, &[eid, eid]).await.unwrap(),
            vec![eid]
        );
        assert_eq!(store.ack_envelopes(&b2, &[eid]).await.unwrap(), vec![eid]);
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 0);

        // Same-timestamp pagination across INBOX_PAGE_SIZE + 3 items
        let total_paged = INBOX_PAGE_SIZE + 3;
        let mut paged_items = Vec::new();
        for i in 0..total_paged {
            let mut raw = [0u8; 32];
            raw[0] = (i + 1) as u8;
            paged_items.push((EnvelopeId(Digest32::from_bytes(raw)), vec![i as u8; 8]));
        }
        let (acc_p, dup_p) = store.put_envelopes(&b1, paged_items, now).await.unwrap();
        assert_eq!(acc_p.len(), total_paged);
        assert!(dup_p.is_empty());
        assert_eq!(store.count_inbox(&b1).await.unwrap(), total_paged);

        let page1 = store.list_inbox(&b1, now, None).await.unwrap();
        assert_eq!(page1.len(), INBOX_PAGE_SIZE + 1);
        let cursor_item = &page1[INBOX_PAGE_SIZE - 1];
        let page2 = store
            .list_inbox(
                &b1,
                now,
                Some((cursor_item.received_at, cursor_item.envelope_id)),
            )
            .await
            .unwrap();
        assert_eq!(page2.len(), 3);
        let seen_ids: HashSet<EnvelopeId> = page1[..INBOX_PAGE_SIZE]
            .iter()
            .chain(page2.iter())
            .map(|e| e.envelope_id)
            .collect();
        assert_eq!(seen_ids.len(), total_paged);
        assert!(
            store
                .list_inbox(&b1, now + 10, None)
                .await
                .unwrap()
                .is_empty()
        );
        let acked = store.ack_envelopes(&b1, &acc_p).await.unwrap();
        assert_eq!(acked.len(), total_paged);
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 0);

        // Inbox quota exceeded
        let quota_bucket = KeyHash(Digest32::from_bytes([0xEE; 32]));
        let mut full_batch = Vec::with_capacity(MAX_ENVELOPES_PER_BUCKET);
        for i in 0..MAX_ENVELOPES_PER_BUCKET {
            let mut raw = [0u8; 32];
            raw[0] = (i >> 8) as u8;
            raw[1] = (i & 0xff) as u8;
            raw[31] = 0xAA;
            full_batch.push((EnvelopeId(Digest32::from_bytes(raw)), vec![1]));
        }
        let (acc_full, _) = store
            .put_envelopes(&quota_bucket, full_batch, now)
            .await
            .unwrap();
        assert_eq!(acc_full.len(), MAX_ENVELOPES_PER_BUCKET);
        let overflow_id = EnvelopeId(Digest32::from_bytes([0xFF; 32]));
        assert!(matches!(
            store
                .put_envelopes(&quota_bucket, vec![(overflow_id, vec![1])], now)
                .await,
            Err(StoreError::InboxQuotaExceeded)
        ));

        // 5. Blobs: reserve, duplicate merges recipients, conflict, quota, bytes, CC ack, owner ack, delete
        let bid1 = BlobId(Digest32::from_bytes([0x40; 32]));
        assert!(store.get_blob_meta(&bid1).await.unwrap().is_none());
        assert_eq!(
            store.ack_blob_recipient(&bid1, &b1).await.unwrap(),
            BlobAckOutcome::NotFound
        );
        assert_eq!(
            store
                .reserve_blob(&bid1, &b1, 60, 100, &[b2], Some(now + 60_000))
                .await
                .unwrap(),
            BlobOutcome::Stored
        );
        // Same owner duplicate merges new recipient b3
        assert_eq!(
            store
                .reserve_blob(&bid1, &b1, 60, 100, &[b3], Some(now + 60_000))
                .await
                .unwrap(),
            BlobOutcome::Duplicate
        );
        // Different owner conflict
        assert_eq!(
            store
                .reserve_blob(&bid1, &b2, 60, 100, &[b3], Some(now + 60_000))
                .await
                .unwrap(),
            BlobOutcome::Conflict
        );
        // Quota exceeded for b1 (used 60, adding 50 > 100)
        let bid_over = BlobId(Digest32::from_bytes([0x41; 32]));
        assert_eq!(
            store
                .reserve_blob(&bid_over, &b1, 50, 100, &[b2], None)
                .await
                .unwrap(),
            BlobOutcome::QuotaExceeded
        );
        store
            .put_blob_bytes(&bid1, b"blob-payload".to_vec())
            .await
            .unwrap();
        assert_eq!(
            store.get_blob_bytes(&bid1).await.unwrap().as_deref(),
            Some(b"blob-payload".as_slice())
        );
        let meta = store.get_blob_meta(&bid1).await.unwrap().unwrap();
        assert_eq!(meta.owner, b1);
        assert_eq!(meta.size_bytes, 60);
        assert_eq!(meta.recipients.len(), 2);

        // Stranger forbidden, recipient 1 retains, recipient 2 deletes & frees quota
        let stranger = KeyHash(Digest32::from_bytes([0x99; 32]));
        assert_eq!(
            store.ack_blob_recipient(&bid1, &stranger).await.unwrap(),
            BlobAckOutcome::Forbidden
        );
        assert_eq!(
            store.ack_blob_recipient(&bid1, &b2).await.unwrap(),
            BlobAckOutcome::Retained
        );
        assert!(store.get_blob_meta(&bid1).await.unwrap().is_some());
        assert_eq!(
            store.ack_blob_recipient(&bid1, &b3).await.unwrap(),
            BlobAckOutcome::Deleted
        );
        assert!(store.get_blob_meta(&bid1).await.unwrap().is_none());
        assert!(store.get_blob_bytes(&bid1).await.unwrap().is_none());

        // Owner ack deletes immediately even with active recipients & frees quota
        let bid2 = BlobId(Digest32::from_bytes([0x42; 32]));
        assert_eq!(
            store
                .reserve_blob(&bid2, &b1, 80, 100, &[b2, b3], None)
                .await
                .unwrap(),
            BlobOutcome::Stored
        );
        assert_eq!(
            store.ack_blob_recipient(&bid2, &b1).await.unwrap(),
            BlobAckOutcome::Deleted
        );
        // Direct delete_blob
        let bid3 = BlobId(Digest32::from_bytes([0x43; 32]));
        assert!(!store.delete_blob(&bid3).await.unwrap());
        assert_eq!(
            store
                .reserve_blob(&bid3, &b1, 80, 100, &[b2], None)
                .await
                .unwrap(),
            BlobOutcome::Stored
        );
        assert!(store.delete_blob(&bid3).await.unwrap());
        assert!(!store.delete_blob(&bid3).await.unwrap());

        // 6. Subscriptions: 8-per-bucket cap, update existing, list, delete
        for i in 0..MAX_SUBS_PER_BUCKET {
            let sub = NotificationSubscription {
                subscription_id: format!("sub_{i}"),
                recipient_bucket: b1,
                channel: NotificationChannel::Webhook,
                endpoint: format!("https://hooks.example.jp/{i}"),
                p256dh: None,
                auth: None,
                webhook_secret: Some("sec".into()),
                created_at: 100 + i as u64,
            };
            assert!(store.put_subscription(sub).await.unwrap());
        }
        // Updating an existing subscription id succeeds even at cap
        assert!(
            store
                .put_subscription(NotificationSubscription {
                    subscription_id: "sub_0".into(),
                    recipient_bucket: b1,
                    channel: NotificationChannel::Webhook,
                    endpoint: "https://hooks.example.jp/updated".into(),
                    p256dh: None,
                    auth: None,
                    webhook_secret: None,
                    created_at: 100,
                })
                .await
                .unwrap()
        );
        // 9th distinct subscription rejected
        assert!(
            !store
                .put_subscription(NotificationSubscription {
                    subscription_id: "sub_overflow".into(),
                    recipient_bucket: b1,
                    channel: NotificationChannel::WebPush,
                    endpoint: "https://push.example.jp/9".into(),
                    p256dh: Some("p".into()),
                    auth: Some("a".into()),
                    webhook_secret: None,
                    created_at: 999,
                })
                .await
                .unwrap()
        );
        assert_eq!(
            store.list_subscriptions(&b1).await.unwrap().len(),
            MAX_SUBS_PER_BUCKET
        );
        assert!(!store.delete_subscription(&b2, "sub_0").await.unwrap());
        assert!(store.delete_subscription(&b1, "sub_0").await.unwrap());
        assert!(!store.delete_subscription(&b1, "sub_0").await.unwrap());

        // 7. Receipts: upsert, merge, conflict, get
        let r_eid = EnvelopeId(Digest32::from_bytes([0x55; 32]));
        assert!(store.get_receipt(&r_eid).await.unwrap().is_none());
        let sub_vc = make_receipt_vc(&b1, "SubmissionReceiptCredential");
        let del_vc = make_receipt_vc(&b1, "RelayDeliveryReceiptCredential");
        let rec_vc = make_receipt_vc(&b1, "RecipientReceiptCredential");
        let saved1 = store
            .upsert_receipt(&r_eid, b1, Some(b2), Some(sub_vc.clone()), None, None, 100)
            .await
            .unwrap();
        assert!(saved1.submission_receipt.is_some());
        let saved2 = store
            .upsert_receipt(&r_eid, b1, None, None, Some(del_vc), Some(rec_vc), 200)
            .await
            .unwrap();
        assert_eq!(saved2.sender_bucket, Some(b2));
        assert!(saved2.submission_receipt.is_some());
        assert!(saved2.delivery_receipt.is_some());
        assert!(saved2.recipient_receipt.is_some());
        // Duplicate submission receipt -> ReceiptConflict
        assert!(matches!(
            store
                .upsert_receipt(&r_eid, b1, Some(b2), Some(sub_vc), None, None, 300)
                .await,
            Err(StoreError::ReceiptConflict)
        ));
        // Wrong recipient_bucket -> ReceiptConflict
        assert!(
            store
                .upsert_receipt(&r_eid, b2, None, None, None, None, 300)
                .await
                .is_ok()
        );
        assert_eq!(store.list_receipts(&r_eid, None).await.unwrap().len(), 2);
        assert!(store.get_receipt(&r_eid).await.unwrap().is_some());

        // 8. Aliases: bind, conflict, force_bind (migration), get, delete
        assert!(store.get_alias("local:alice").await.unwrap().is_none());
        assert!(matches!(
            store
                .bind_alias(make_alias("local:alice", &did1, b1))
                .await
                .unwrap(),
            AliasBindOutcome::Bound(_)
        ));
        assert!(matches!(
            store
                .bind_alias(make_alias("local:alice", &did2, b2))
                .await
                .unwrap(),
            AliasBindOutcome::Conflict { existing_did } if existing_did == did1
        ));
        let forced = store
            .force_bind_alias(make_alias("local:alice", &did2, b2))
            .await
            .unwrap();
        assert_eq!(forced.did, did2);
        assert_eq!(
            store.get_alias("local:alice").await.unwrap().unwrap().did,
            did2
        );
        assert!(matches!(
            store.delete_alias("local:alice", &did1).await.unwrap(),
            AliasDeleteOutcome::Forbidden
        ));
        assert!(matches!(
            store.delete_alias("local:missing", &did2).await.unwrap(),
            AliasDeleteOutcome::NotFound
        ));
        assert!(matches!(
            store.delete_alias("local:alice", &did2).await.unwrap(),
            AliasDeleteOutcome::Deleted
        ));

        // 9. Accounts: bind & get
        assert!(store.get_account("github:alice").await.unwrap().is_none());
        let acct = AccountBindingRecord {
            subject: "github:alice".into(),
            provider: "github".into(),
            host: "github.com".into(),
            username: "alice".into(),
            display_name: "Alice".into(),
            org_domain: None,
            did: did1.clone(),
            key_hash: b1,
            updated_at: 100,
        };
        store.bind_account(acct).await.unwrap();
        let got_acct = store.get_account("github:alice").await.unwrap().unwrap();
        assert_eq!(got_acct.username, "alice");
        assert_eq!(got_acct.key_hash, b1);

        // 10. Custom storage buckets: CRUD, default switching, owner isolation
        store
            .put_storage_bucket(make_bucket(b1, "s1", true, 10))
            .await
            .unwrap();
        store
            .put_storage_bucket(make_bucket(b1, "s2", true, 20))
            .await
            .unwrap();
        store
            .put_storage_bucket(make_bucket(b2, "s1", true, 15))
            .await
            .unwrap();
        let b1_list = store.list_storage_buckets(&b1).await.unwrap();
        assert_eq!(b1_list.len(), 2);
        assert_eq!(b1_list[0].storage_id, "s1");
        assert!(!b1_list[0].is_default);
        assert_eq!(b1_list[1].storage_id, "s2");
        assert!(b1_list[1].is_default);
        assert!(
            store
                .get_storage_bucket(&b1, "s2")
                .await
                .unwrap()
                .unwrap()
                .is_default
        );
        assert!(store.get_storage_bucket(&b2, "s2").await.unwrap().is_none());
        assert!(!store.delete_storage_bucket(&b2, "s2").await.unwrap());
        assert!(store.delete_storage_bucket(&b1, "s1").await.unwrap());
        assert!(!store.delete_storage_bucket(&b1, "s1").await.unwrap());

        // 11. OID4VP nonces (basic & TTL)
        assert!(store.record_oid4vp_nonce("nonce-1").await.unwrap());
        assert!(!store.record_oid4vp_nonce("nonce-1").await.unwrap());
        assert!(
            store
                .record_oid4vp_nonce_with_ttl("nonce-ttl", now + 5_000, now)
                .await
                .unwrap()
        );
        assert!(
            !store
                .record_oid4vp_nonce_with_ttl("nonce-ttl", now + 5_000, now + 1_000)
                .await
                .unwrap()
        );
        assert!(
            store
                .record_oid4vp_nonce_with_ttl("nonce-ttl", now + 10_000, now + 6_000)
                .await
                .unwrap()
        );

        // 12. Threads: create, duplicate, participant cap, get, append, invite, limits, list
        assert!(store.get_thread("thr_missing").await.unwrap().is_none());
        let too_many: Vec<KeyHash> = (0..=MAX_THREAD_PARTICIPANTS)
            .map(|i| KeyHash(Digest32::from_bytes([i as u8; 32])))
            .collect();
        assert_eq!(
            store
                .create_thread(
                    DeliveryThreadRecord {
                        thread_id: "thr_over_p".into(),
                        procedure: "proc".into(),
                        participants: too_many,
                        status: DeliveryThreadStatus::Submitted,
                        created_at: 100,
                        updated_at: 100,
                    },
                    None
                )
                .await
                .unwrap(),
            ThreadCreateOutcome::Full
        );
        let init_msg = DeliveryThreadMessage {
            message_id: "m0".into(),
            thread_id: "thr_c1".into(),
            sender_bucket: b1,
            kind: DeliveryThreadMessageKind::Submission,
            envelope: "sdd1:init".into(),
            created_at: 100,
        };
        let trec = DeliveryThreadRecord {
            thread_id: "thr_c1".into(),
            procedure: "tax".into(),
            participants: vec![b1, b1],
            status: DeliveryThreadStatus::Submitted,
            created_at: 100,
            updated_at: 100,
        };
        assert_eq!(
            store
                .create_thread(trec.clone(), Some(init_msg.clone()))
                .await
                .unwrap(),
            ThreadCreateOutcome::Created
        );
        assert_eq!(
            store.create_thread(trec, None).await.unwrap(),
            ThreadCreateOutcome::Duplicate
        );
        let got_thr = store.get_thread("thr_c1").await.unwrap().unwrap();
        assert_eq!(got_thr.participants, vec![b1]);

        // Append NotFound / Forbidden / Duplicate / Invite / Valid
        assert!(matches!(
            store
                .append_thread_message(
                    DeliveryThreadMessage {
                        message_id: "mx".into(),
                        thread_id: "thr_missing".into(),
                        sender_bucket: b1,
                        kind: DeliveryThreadMessageKind::Handoff,
                        envelope: "sdd1:x".into(),
                        created_at: 200,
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
                        message_id: "m_forb".into(),
                        thread_id: "thr_c1".into(),
                        sender_bucket: b2,
                        kind: DeliveryThreadMessageKind::Handoff,
                        envelope: "sdd1:x".into(),
                        created_at: 200,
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
                .append_thread_message(init_msg, DeliveryThreadStatus::Submitted, None)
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
                        thread_id: "thr_c1".into(),
                        sender_bucket: b1,
                        kind: DeliveryThreadMessageKind::Handoff,
                        envelope: "sdd1:handoff".into(),
                        created_at: 200,
                    },
                    DeliveryThreadStatus::Escalated,
                    Some(b2),
                )
                .await
                .unwrap(),
            ThreadAppendOutcome::Appended {
                duplicate: false,
                ref thread,
            } if thread.participants.contains(&b2) && thread.status == DeliveryThreadStatus::Escalated
        ));
        assert_eq!(
            store.list_thread_messages("thr_c1", 0).await.unwrap().len(),
            2
        );
        assert_eq!(
            store
                .list_thread_messages("thr_c1", 200)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_threads_for_participant(&b2, None)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            store
                .list_threads_for_participant(&b2, Some(DeliveryThreadStatus::Escalated))
                .await
                .unwrap()
                .len(),
            1
        );
        assert!(
            store
                .list_threads_for_participant(&b2, Some(DeliveryThreadStatus::Accepted))
                .await
                .unwrap()
                .is_empty()
        );

        // Thread message limit (MAX_THREAD_MESSAGES)
        let full_thr = DeliveryThreadRecord {
            thread_id: "thr_full_msg".into(),
            procedure: "proc".into(),
            participants: vec![b1],
            status: DeliveryThreadStatus::Submitted,
            created_at: 1,
            updated_at: 1,
        };
        assert_eq!(
            store.create_thread(full_thr, None).await.unwrap(),
            ThreadCreateOutcome::Created
        );
        for i in 0..MAX_THREAD_MESSAGES {
            assert!(matches!(
                store
                    .append_thread_message(
                        DeliveryThreadMessage {
                            message_id: format!("msg_{i:04}"),
                            thread_id: "thr_full_msg".into(),
                            sender_bucket: b1,
                            kind: DeliveryThreadMessageKind::ValidationReport,
                            envelope: "sdd1:v".into(),
                            created_at: 10 + i as u64,
                        },
                        DeliveryThreadStatus::Submitted,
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
                        message_id: "msg_overflow".into(),
                        thread_id: "thr_full_msg".into(),
                        sender_bucket: b1,
                        kind: DeliveryThreadMessageKind::ValidationReport,
                        envelope: "sdd1:v".into(),
                        created_at: 1000,
                    },
                    DeliveryThreadStatus::Submitted,
                    None,
                )
                .await
                .unwrap(),
            ThreadAppendOutcome::Full
        ));

        // 13. Relay signing key idempotent init
        let k1 = store
            .get_or_init_relay_signing_key("{\"kty\":\"EC\",\"id\":\"first\"}")
            .await
            .unwrap();
        let k2 = store
            .get_or_init_relay_signing_key("{\"kty\":\"EC\",\"id\":\"second\"}")
            .await
            .unwrap();
        assert_eq!(k1, "{\"kty\":\"EC\",\"id\":\"first\"}");
        assert_eq!(k2, k1);

        // 14. Rate limiting
        if expect_rate_limit {
            let t0 = (now / 60_000) * 60_000 + 1_000;
            assert!(store.admit_rate_limit("ip:1", 0, t0).await.unwrap());
            assert!(store.admit_rate_limit("ip:1", 2, t0).await.unwrap());
            assert!(store.admit_rate_limit("ip:1", 2, t0 + 100).await.unwrap());
            assert!(!store.admit_rate_limit("ip:1", 2, t0 + 200).await.unwrap());
            // Next minute window recovers
            assert!(
                store
                    .admit_rate_limit("ip:1", 2, t0 + 60_000)
                    .await
                    .unwrap()
            );
        } else {
            assert!(store.admit_rate_limit("ip:1", 1, now).await.unwrap());
        }

        // 15. Purge expired
        if expect_purge {
            let p_bucket = KeyHash(Digest32::from_bytes([0xDD; 32]));
            let p_eid = EnvelopeId(Digest32::from_bytes([0xDC; 32]));
            store
                .put_envelopes(&p_bucket, vec![(p_eid, vec![1])], 100)
                .await
                .unwrap();
            store.put_challenge("exp_ch", &p_bucket, 200).await.unwrap();
            store
                .put_session("exp_sess", &did1, &p_bucket, 200)
                .await
                .unwrap();
            store
                .put_delegated_session(
                    "exp_dsess",
                    DelegatedSessionRecord {
                        did: did1.clone(),
                        bucket: p_bucket,
                        actor_did: did2.clone(),
                        actor_bucket: b2,
                        signing_key_id: "#k".into(),
                        delegation_digest: Digest32::from_bytes([1u8; 32]),
                        scopes: HashSet::new(),
                        expires_at_ms: 200,
                    },
                )
                .await
                .unwrap();
            let p_bid = BlobId(Digest32::from_bytes([0xDB; 32]));
            store
                .reserve_blob(&p_bid, &p_bucket, 50, 100, &[b2], Some(200))
                .await
                .unwrap();
            store
                .put_blob_bytes(&p_bid, b"expired".to_vec())
                .await
                .unwrap();

            let stats = store
                .purge_expired(100 + DEFAULT_DELIVERY_TTL_MS)
                .await
                .unwrap();
            assert!(stats.challenges >= 1);
            assert!(stats.sessions >= 2);
            assert!(stats.envelopes >= 1);
            assert!(stats.blobs >= 1);
            assert_eq!(store.count_inbox(&p_bucket).await.unwrap(), 0);
            assert!(store.get_blob_bytes(&p_bid).await.unwrap().is_none());
        } else {
            assert_eq!(
                store.purge_expired(now).await.unwrap(),
                PurgeStats::default()
            );
        }
    }

    #[tokio::test]
    async fn memory_relay_store_passes_full_contract_suite() {
        let store = MemoryRelayStore::new();
        run_relay_store_contract_suite(&store, true, false).await;
    }

    /// Exercises the default trait implementations on `RelayStore`.
    struct MinimalDefaultStore {
        conflict_alias: bool,
    }

    #[async_trait]
    impl RelayStore for MinimalDefaultStore {
        async fn put_manifest(
            &self,
            _: &KeyHash,
            _: &EndpointManifest,
        ) -> Result<bool, StoreError> {
            Ok(true)
        }
        async fn get_manifest(&self, _: &KeyHash) -> Result<Option<EndpointManifest>, StoreError> {
            Ok(None)
        }
        async fn put_challenge(&self, _: &str, _: &KeyHash, _: u64) -> Result<(), StoreError> {
            Ok(())
        }
        async fn consume_challenge(
            &self,
            _: &str,
            _: &KeyHash,
            _: u64,
        ) -> Result<bool, StoreError> {
            Ok(false)
        }
        async fn put_session(
            &self,
            _: &str,
            _: &DidJwk,
            _: &KeyHash,
            _: u64,
        ) -> Result<(), StoreError> {
            Ok(())
        }
        async fn get_session(
            &self,
            _: &str,
            _: u64,
        ) -> Result<Option<(DidJwk, KeyHash)>, StoreError> {
            Ok(None)
        }
        async fn put_delegated_session(
            &self,
            _: &str,
            _: DelegatedSessionRecord,
        ) -> Result<(), StoreError> {
            Ok(())
        }
        async fn get_delegated_session(
            &self,
            _: &str,
            _: u64,
        ) -> Result<Option<DelegatedSessionRecord>, StoreError> {
            Ok(None)
        }
        async fn delete_delegated_session(&self, _: &str) -> Result<(), StoreError> {
            Ok(())
        }
        async fn put_envelopes(
            &self,
            _: &KeyHash,
            _: Vec<(EnvelopeId, Vec<u8>)>,
            _: u64,
        ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
            Ok((vec![], vec![]))
        }
        async fn list_inbox(
            &self,
            _: &KeyHash,
            _: u64,
            _: Option<(u64, EnvelopeId)>,
        ) -> Result<Vec<StoredEnvelope>, StoreError> {
            Ok(vec![])
        }
        async fn ack_envelopes(
            &self,
            _: &KeyHash,
            _: &[EnvelopeId],
        ) -> Result<Vec<EnvelopeId>, StoreError> {
            Ok(vec![])
        }
        async fn count_inbox(&self, _: &KeyHash) -> Result<usize, StoreError> {
            Ok(0)
        }
        async fn reserve_blob(
            &self,
            _: &BlobId,
            _: &KeyHash,
            _: u64,
            _: u64,
            _: &[KeyHash],
            _: Option<u64>,
        ) -> Result<BlobOutcome, StoreError> {
            Ok(BlobOutcome::Stored)
        }
        async fn get_blob_meta(&self, _: &BlobId) -> Result<Option<BlobMeta>, StoreError> {
            Ok(None)
        }
        async fn ack_blob_recipient(
            &self,
            _: &BlobId,
            _: &KeyHash,
        ) -> Result<BlobAckOutcome, StoreError> {
            Ok(BlobAckOutcome::NotFound)
        }
        async fn delete_blob(&self, _: &BlobId) -> Result<bool, StoreError> {
            Ok(false)
        }
        async fn put_subscription(&self, _: NotificationSubscription) -> Result<bool, StoreError> {
            Ok(true)
        }
        async fn list_subscriptions(
            &self,
            _: &KeyHash,
        ) -> Result<Vec<NotificationSubscription>, StoreError> {
            Ok(vec![])
        }
        async fn delete_subscription(&self, _: &KeyHash, _: &str) -> Result<bool, StoreError> {
            Ok(false)
        }
        async fn upsert_receipt(
            &self,
            _: &EnvelopeId,
            _: KeyHash,
            _: Option<KeyHash>,
            _: Option<DeliveryReceiptCredential>,
            _: Option<DeliveryReceiptCredential>,
            _: Option<DeliveryReceiptCredential>,
            _: u64,
        ) -> Result<DeliveryReceiptRecord, StoreError> {
            Err(StoreError::ReceiptConflict)
        }
        async fn get_receipt(
            &self,
            _: &EnvelopeId,
        ) -> Result<Option<DeliveryReceiptRecord>, StoreError> {
            Ok(None)
        }
        async fn bind_alias(
            &self,
            record: AliasBindingRecord,
        ) -> Result<AliasBindOutcome, StoreError> {
            if self.conflict_alias {
                Ok(AliasBindOutcome::Conflict {
                    existing_did: test_did_b(),
                })
            } else {
                Ok(AliasBindOutcome::Bound(record))
            }
        }
        async fn get_alias(&self, _: &str) -> Result<Option<AliasBindingRecord>, StoreError> {
            Ok(None)
        }
        async fn delete_alias(
            &self,
            _: &str,
            _: &DidJwk,
        ) -> Result<AliasDeleteOutcome, StoreError> {
            Ok(AliasDeleteOutcome::NotFound)
        }
        async fn record_oid4vp_nonce(&self, _: &str) -> Result<bool, StoreError> {
            Ok(true)
        }
        async fn create_thread(
            &self,
            _: DeliveryThreadRecord,
            _: Option<DeliveryThreadMessage>,
        ) -> Result<ThreadCreateOutcome, StoreError> {
            Ok(ThreadCreateOutcome::Created)
        }
        async fn get_thread(&self, _: &str) -> Result<Option<DeliveryThreadRecord>, StoreError> {
            Ok(None)
        }
        async fn append_thread_message(
            &self,
            _: DeliveryThreadMessage,
            _: DeliveryThreadStatus,
            _: Option<KeyHash>,
        ) -> Result<ThreadAppendOutcome, StoreError> {
            Ok(ThreadAppendOutcome::NotFound)
        }
        async fn list_thread_messages(
            &self,
            _: &str,
            _: u64,
        ) -> Result<Vec<DeliveryThreadMessage>, StoreError> {
            Ok(vec![])
        }
        async fn list_threads_for_participant(
            &self,
            _: &KeyHash,
            _: Option<DeliveryThreadStatus>,
        ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
            Ok(vec![])
        }
        async fn put_blob_bytes(&self, _: &BlobId, _: Vec<u8>) -> Result<(), StoreError> {
            Ok(())
        }
        async fn get_blob_bytes(&self, _: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }
        async fn purge_expired(&self, _: u64) -> Result<PurgeStats, StoreError> {
            Ok(PurgeStats::default())
        }
    }

    #[tokio::test]
    async fn relay_store_default_trait_methods_work_as_documented() {
        let b1 = KeyHash(Digest32::from_bytes([1u8; 32]));
        let did1 = test_did_a();

        let ok_store = MinimalDefaultStore {
            conflict_alias: false,
        };
        let bound = ok_store
            .force_bind_alias(make_alias("local:x", &did1, b1))
            .await
            .unwrap();
        assert_eq!(bound.alias_key, "local:x");

        let conflict_store = MinimalDefaultStore {
            conflict_alias: true,
        };
        assert!(
            conflict_store
                .force_bind_alias(make_alias("local:x", &did1, b1))
                .await
                .is_err()
        );

        ok_store
            .bind_account(AccountBindingRecord {
                subject: "github:u".into(),
                provider: "github".into(),
                host: "github.com".into(),
                username: "u".into(),
                display_name: "U".into(),
                org_domain: None,
                did: did1,
                key_hash: b1,
                updated_at: 1,
            })
            .await
            .unwrap();
        assert!(ok_store.get_account("github:u").await.unwrap().is_none());
        ok_store
            .put_storage_bucket(make_bucket(b1, "s", false, 1))
            .await
            .unwrap();
        assert!(ok_store.list_storage_buckets(&b1).await.unwrap().is_empty());
        assert!(
            ok_store
                .get_storage_bucket(&b1, "s")
                .await
                .unwrap()
                .is_none()
        );
        assert!(!ok_store.delete_storage_bucket(&b1, "s").await.unwrap());
        assert!(
            ok_store
                .record_oid4vp_nonce_with_ttl("n", 100, 50)
                .await
                .unwrap()
        );
        assert!(ok_store.admit_rate_limit("k", 1, 10).await.unwrap());
        assert_eq!(
            ok_store
                .get_or_init_relay_signing_key("kjson")
                .await
                .unwrap(),
            "kjson"
        );
    }
}
