// SPDX-License-Identifier: MIT OR Apache-2.0
//! Portable relay storage traits and in-memory reference implementation.

use async_trait::async_trait;
use send_types::{
    AliasBindingRecord, BlobId, DeliveryReceiptCredential, DeliveryThreadMessage,
    DeliveryThreadRecord, DeliveryThreadStatus, DidJwk, EndpointManifest, EnvelopeId, KeyHash,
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
pub const MAX_THREAD_PARTICIPANTS: usize = 16;
pub const MAX_FALLBACK_BLOB_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum StoreError {
    #[error("receipt ownership conflict")]
    ReceiptConflict,
    #[error("internal storage error: {0}")]
    Internal(String),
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

#[derive(Clone, Debug)]
pub enum ThreadCreateOutcome {
    Created(DeliveryThreadRecord),
    AlreadyExists,
    TooManyParticipants,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum ThreadAppendOutcome {
    Appended {
        thread: DeliveryThreadRecord,
        message: DeliveryThreadMessage,
    },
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
    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError>;
    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError>;

    async fn create_thread(
        &self,
        thread: DeliveryThreadRecord,
    ) -> Result<ThreadCreateOutcome, StoreError>;
    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<(DeliveryThreadRecord, Vec<DeliveryThreadMessage>)>, StoreError>;
    async fn append_thread_message(
        &self,
        thread_id: &str,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
    ) -> Result<ThreadAppendOutcome, StoreError>;
    async fn list_participant_threads(
        &self,
        participant: &KeyHash,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError>;
    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError>;
    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError>;
    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError>;
}

#[derive(Default)]
struct MemState {
    manifests: HashMap<KeyHash, EndpointManifest>,
    challenges: HashMap<String, (KeyHash, u64)>,
    sessions: HashMap<String, (DidJwk, KeyHash, u64)>,
    envelopes: HashMap<EnvelopeId, StoredEnvelope>,
    blobs: HashMap<BlobId, (KeyHash, HashSet<KeyHash>, u64, Option<u64>)>,
    blob_data: HashMap<BlobId, Vec<u8>>,
    owner_bytes: HashMap<KeyHash, u64>,
    subs: HashMap<KeyHash, HashMap<String, NotificationSubscription>>,
    receipts: HashMap<EnvelopeId, DeliveryReceiptRecord>,
    aliases: HashMap<String, AliasBindingRecord>,
    threads: HashMap<String, DeliveryThreadRecord>,
    thread_messages: HashMap<String, Vec<DeliveryThreadMessage>>,
    thread_index: HashMap<KeyHash, HashSet<String>>,
    oid4vp_nonces: HashSet<String>,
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

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let mut st = self.state.lock().unwrap();
        let mut accepted = Vec::new();
        let mut duplicates = Vec::new();
        for (id, cose_bytes) in items {
            if let std::collections::hash_map::Entry::Vacant(e) = st.envelopes.entry(id) {
                e.insert(StoredEnvelope {
                    envelope_id: id,
                    recipient_bucket: *recipient_bucket,
                    cose_bytes,
                    received_at: now_ms,
                });
                accepted.push(id);
            } else {
                duplicates.push(id);
            }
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
            if st
                .envelopes
                .get(id)
                .is_some_and(|e| &e.recipient_bucket == recipient_bucket)
            {
                st.envelopes.remove(id);
                removed.push(*id);
            }
        }
        Ok(removed)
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

    async fn create_thread(
        &self,
        thread: DeliveryThreadRecord,
    ) -> Result<ThreadCreateOutcome, StoreError> {
        if thread.participants.len() > MAX_THREAD_PARTICIPANTS {
            return Ok(ThreadCreateOutcome::TooManyParticipants);
        }
        let mut s = self.state.lock().unwrap();
        if s.threads.contains_key(&thread.thread_id) {
            return Ok(ThreadCreateOutcome::AlreadyExists);
        }
        for p in &thread.participants {
            s.thread_index
                .entry(*p)
                .or_default()
                .insert(thread.thread_id.clone());
        }
        s.thread_messages
            .insert(thread.thread_id.clone(), Vec::new());
        s.threads.insert(thread.thread_id.clone(), thread.clone());
        Ok(ThreadCreateOutcome::Created(thread))
    }

    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<(DeliveryThreadRecord, Vec<DeliveryThreadMessage>)>, StoreError> {
        let s = self.state.lock().unwrap();
        let Some(thread) = s.threads.get(thread_id).cloned() else {
            return Ok(None);
        };
        let msgs = s
            .thread_messages
            .get(thread_id)
            .cloned()
            .unwrap_or_default();
        Ok(Some((thread, msgs)))
    }

    async fn append_thread_message(
        &self,
        thread_id: &str,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let mut s = self.state.lock().unwrap();
        let Some(thread) = s.threads.get_mut(thread_id) else {
            return Ok(ThreadAppendOutcome::NotFound);
        };
        if !thread.participants.contains(&message.sender_bucket) {
            return Ok(ThreadAppendOutcome::Forbidden);
        }
        thread.status = thread.status.join(next_status);
        thread.updated_at = thread.updated_at.max(message.created_at);
        let updated = thread.clone();
        s.thread_messages
            .entry(thread_id.to_string())
            .or_default()
            .push(message.clone());
        Ok(ThreadAppendOutcome::Appended {
            thread: updated,
            message,
        })
    }

    async fn list_participant_threads(
        &self,
        participant: &KeyHash,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
        let s = self.state.lock().unwrap();
        let Some(ids) = s.thread_index.get(participant) else {
            return Ok(Vec::new());
        };
        let mut out: Vec<DeliveryThreadRecord> = ids
            .iter()
            .filter_map(|id| s.threads.get(id).cloned())
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(out)
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let mut s = self.state.lock().unwrap();
        Ok(s.oid4vp_nonces.insert(nonce.to_string()))
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError> {
        self.state.lock().unwrap().blob_data.insert(*blob_id, data);
        Ok(())
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.state.lock().unwrap().blob_data.get(blob_id).cloned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_types::{AliasAttestation, DeliveryThreadStatus, Digest32, PublicJwk, TrustLevel};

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
            relays: vec![],
            submission_policy: None,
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
                verified_at: 1,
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

        let thr = DeliveryThreadRecord {
            thread_id: "t1".into(),
            procedure: "proc".into(),
            participants: vec![b1, b2],
            status: DeliveryThreadStatus::Submitted,
            created_at: 10,
            updated_at: 10,
        };
        assert!(matches!(
            store.create_thread(thr).await.unwrap(),
            ThreadCreateOutcome::Created(_)
        ));
        assert!(store.get_thread("t1").await.unwrap().is_some());
        assert_eq!(store.list_participant_threads(&b1).await.unwrap().len(), 1);
        assert!(store.record_oid4vp_nonce("once").await.unwrap());
        assert!(!store.record_oid4vp_nonce("once").await.unwrap());
    }
}
