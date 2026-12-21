// SPDX-License-Identifier: MIT OR Apache-2.0
//! Portable Single-Table Ordered Conditional KVS abstraction and `KvRelayStore`.
//! Uses the exact same PK/SK/JSON/Claim-Check schema as `worker/kvs-store.ts` so Node and
//! Rust containers can interoperate over the same KVS backend.

use crate::store::{
    AccountBindingRecord, AccountSignal, AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome,
    BlobMeta, BlobOutcome, DEFAULT_DELIVERY_TTL_MS, DelegatedSessionRecord, DeliveryReceiptRecord,
    DeliveryThreadMessage, DeliveryThreadRecord, DeliveryThreadStatus, INBOX_PAGE_SIZE,
    MAX_ENVELOPES_PER_BUCKET, MAX_SUBS_PER_BUCKET, MAX_THREAD_MESSAGES, MAX_THREAD_PARTICIPANTS,
    NotificationSubscription, PurgeStats, RelayStore, StorageBucketRecord, StoreError,
    StoredEnvelope, ThreadAppendOutcome, ThreadCreateOutcome,
};
use async_trait::async_trait;
use base64ct::{Base64UrlUnpadded, Encoding};
use send_types::{
    AliasBindingRecord, BlobId, DelegationScope, DeliveryReceiptCredential, DidJwk, Digest32,
    EndpointManifest, EnvelopeId, KeyHash,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

pub const KVS_DEFAULT_INLINE_ENVELOPE_MAX_BYTES: usize = 200 * 1024;
const MAX_DOC_PART_CHARS: usize = 250;
const CAS_MAX_ATTEMPTS: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvItem {
    pub pk: String,
    pub sk: String,
    pub rev: u64,
    pub value: String,
    pub expires_at_ms: Option<u64>,
}

#[derive(Clone, Debug)]
pub struct KvRangeOptions {
    pub gte_sk: Option<String>,
    pub gt_sk: Option<String>,
    pub lte_sk: Option<String>,
    pub ascending: bool,
    pub limit: usize,
}

impl KvRangeOptions {
    pub fn ascending(limit: usize) -> Self {
        Self {
            gte_sk: None,
            gt_sk: None,
            lte_sk: None,
            ascending: true,
            limit,
        }
    }
}

/// Lowest-common-denominator Ordered Conditional KVS trait shared across all cloud drivers.
/// Implementations MUST enforce read-time TTL filtering (`expires_at_ms <= now_ms` => absent).
#[async_trait]
pub trait KvBackend: Send + Sync {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError>;
    async fn put_if_absent(
        &self,
        pk: &str,
        sk: &str,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError>;
    async fn compare_and_swap(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError>;
    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError>;
    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError>;
    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError>;
    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError>;
    #[allow(clippy::too_many_arguments)]
    async fn atomic_add_bounded(
        &self,
        pk: &str,
        sk: &str,
        delta: i64,
        min: i64,
        max: i64,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<Option<i64>, StoreError>;
}

/// Object storage data-plane trait for fallback blobs and Claim Check offloaded envelopes.
#[async_trait]
pub trait ObjectStore: Send + Sync {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError>;
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError>;
    async fn delete(&self, key: &str) -> Result<bool, StoreError>;
}

pub fn pad_timestamp_hex(ms: u64) -> String {
    format!("{ms:016x}")
}

pub fn encode_key_segment(raw: &str) -> String {
    Base64UrlUnpadded::encode_string(raw.as_bytes())
}

fn encode_doc_part(raw: &str) -> String {
    let b64 = Base64UrlUnpadded::encode_string(raw.as_bytes());
    if b64.len() <= MAX_DOC_PART_CHARS {
        b64
    } else {
        let digest = Sha256::digest(raw.as_bytes());
        format!("h_{}", hex::encode(digest))
    }
}

/// Deterministic Firestore document ID byte-identical to `encodeFirestoreDocId` in `worker/firestore-kv.ts`.
pub fn encode_firestore_doc_id(pk: &str, sk: &str) -> String {
    format!("{}.{}", encode_doc_part(pk), encode_doc_part(sk))
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn is_expired(item: &KvItem, now_ms: u64) -> bool {
    item.expires_at_ms.is_some_and(|exp| exp <= now_ms)
}

#[derive(Default)]
pub struct MemoryKvBackend {
    partitions: Mutex<HashMap<String, HashMap<String, KvItem>>>,
}

impl MemoryKvBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl KvBackend for MemoryKvBackend {
    async fn get(&self, pk: &str, sk: &str, now_ms: u64) -> Result<Option<KvItem>, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let Some(part) = guard.get_mut(pk) else {
            return Ok(None);
        };
        let Some(item) = part.get(sk).cloned() else {
            return Ok(None);
        };
        if is_expired(&item, now_ms) {
            part.remove(sk);
            if part.is_empty() {
                guard.remove(pk);
            }
            return Ok(None);
        }
        Ok(Some(item))
    }

    async fn put_if_absent(
        &self,
        pk: &str,
        sk: &str,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(pk.to_owned()).or_default();
        if let Some(existing) = part.get(sk)
            && !is_expired(existing, now_ms)
        {
            return Ok(false);
        }
        part.insert(
            sk.to_owned(),
            KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: 1,
                value: value.to_owned(),
                expires_at_ms,
            },
        );
        Ok(true)
    }

    async fn compare_and_swap(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
        value: &str,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<bool, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(pk.to_owned()).or_default();
        let live = part.get(sk).filter(|item| !is_expired(item, now_ms));
        if expected_rev == 0 {
            if live.is_some() {
                return Ok(false);
            }
            part.insert(
                sk.to_owned(),
                KvItem {
                    pk: pk.to_owned(),
                    sk: sk.to_owned(),
                    rev: 1,
                    value: value.to_owned(),
                    expires_at_ms,
                },
            );
            return Ok(true);
        }
        let Some(existing) = live else {
            return Ok(false);
        };
        if existing.rev != expected_rev {
            return Ok(false);
        }
        part.insert(
            sk.to_owned(),
            KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: expected_rev + 1,
                value: value.to_owned(),
                expires_at_ms,
            },
        );
        Ok(true)
    }

    async fn get_and_delete(
        &self,
        pk: &str,
        sk: &str,
        now_ms: u64,
    ) -> Result<Option<KvItem>, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let Some(part) = guard.get_mut(pk) else {
            return Ok(None);
        };
        let removed = part.remove(sk);
        if part.is_empty() {
            guard.remove(pk);
        }
        Ok(removed.filter(|item| !is_expired(item, now_ms)))
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<bool, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let Some(part) = guard.get_mut(pk) else {
            return Ok(false);
        };
        let existed = part.remove(sk).is_some();
        if part.is_empty() {
            guard.remove(pk);
        }
        Ok(existed)
    }

    async fn delete_if_rev(
        &self,
        pk: &str,
        sk: &str,
        expected_rev: u64,
    ) -> Result<bool, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let Some(part) = guard.get_mut(pk) else {
            return Ok(false);
        };
        if part.get(sk).is_none_or(|i| i.rev != expected_rev) {
            return Ok(false);
        }
        part.remove(sk);
        if part.is_empty() {
            guard.remove(pk);
        }
        Ok(true)
    }

    async fn query_range(
        &self,
        pk: &str,
        opts: &KvRangeOptions,
        now_ms: u64,
    ) -> Result<Vec<KvItem>, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let Some(part) = guard.get_mut(pk) else {
            return Ok(Vec::new());
        };
        part.retain(|_, item| !is_expired(item, now_ms));
        let mut out: Vec<KvItem> = part
            .values()
            .filter(|item| {
                opts.gte_sk.as_ref().is_none_or(|g| item.sk >= *g)
                    && opts.gt_sk.as_ref().is_none_or(|g| item.sk > *g)
                    && opts.lte_sk.as_ref().is_none_or(|l| item.sk <= *l)
            })
            .cloned()
            .collect();
        if part.is_empty() {
            guard.remove(pk);
        }
        if opts.ascending {
            out.sort_by(|a, b| a.sk.cmp(&b.sk));
        } else {
            out.sort_by(|a, b| b.sk.cmp(&a.sk));
        }
        out.truncate(opts.limit);
        Ok(out)
    }

    async fn atomic_add_bounded(
        &self,
        pk: &str,
        sk: &str,
        delta: i64,
        min: i64,
        max: i64,
        now_ms: u64,
        expires_at_ms: Option<u64>,
    ) -> Result<Option<i64>, StoreError> {
        let mut guard = self.partitions.lock().unwrap();
        let part = guard.entry(pk.to_owned()).or_default();
        let live = part.get(sk).filter(|item| !is_expired(item, now_ms));
        let (cur_rev, current) = match live {
            Some(item) => {
                let v: serde_json::Value = serde_json::from_str(&item.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                (
                    item.rev,
                    v.get("value").and_then(|n| n.as_i64()).unwrap_or(0),
                )
            }
            None => (0, 0),
        };
        let Some(next) = current.checked_add(delta) else {
            return Ok(None);
        };
        if next < min || next > max {
            return Ok(None);
        }
        part.insert(
            sk.to_owned(),
            KvItem {
                pk: pk.to_owned(),
                sk: sk.to_owned(),
                rev: cur_rev + 1,
                value: serde_json::json!({ "value": next }).to_string(),
                expires_at_ms,
            },
        );
        Ok(Some(next))
    }
}

#[derive(Default)]
pub struct MemoryObjectStore {
    objects: Mutex<HashMap<String, Vec<u8>>>,
}

impl MemoryObjectStore {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl ObjectStore for MemoryObjectStore {
    async fn put(&self, key: &str, bytes: Vec<u8>) -> Result<(), StoreError> {
        self.objects.lock().unwrap().insert(key.to_owned(), bytes);
        Ok(())
    }

    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, StoreError> {
        Ok(self.objects.lock().unwrap().get(key).cloned())
    }

    async fn delete(&self, key: &str) -> Result<bool, StoreError> {
        Ok(self.objects.lock().unwrap().remove(key).is_some())
    }
}

#[derive(Serialize, Deserialize)]
struct StoredManifestWrap {
    seq: u64,
    manifest: EndpointManifest,
}

#[derive(Serialize, Deserialize)]
struct StoredChallenge {
    bucket: String,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredSession {
    did: String,
    bucket: String,
    expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_did: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    actor_bucket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delegation_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    scopes: Option<Vec<DelegationScope>>,
}

#[derive(Serialize, Deserialize)]
struct StoredEnvId {
    received_at: u64,
    sk: String,
}

#[derive(Serialize, Deserialize)]
struct StoredInboxItem {
    envelope_id: String,
    recipient_bucket: String,
    received_at: u64,
    format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inline: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    storage_key: Option<String>,
    byte_length: usize,
}

#[derive(Serialize, Deserialize)]
struct StoredBlobMeta {
    owner: String,
    recipients: Vec<String>,
    size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_at: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object_key: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct StoredThread {
    thread_id: String,
    procedure: String,
    participants: Vec<KeyHash>,
    status: DeliveryThreadStatus,
    created_at: u64,
    updated_at: u64,
    message_count: usize,
}

pub struct KvRelayStore<K: KvBackend, O: ObjectStore> {
    kv: Arc<K>,
    objects: Option<Arc<O>>,
    inline_envelope_max_bytes: usize,
    max_inbox_envelopes: usize,
}

impl<K: KvBackend, O: ObjectStore> KvRelayStore<K, O> {
    pub fn new(kv: Arc<K>, objects: Option<Arc<O>>) -> Self {
        Self {
            kv,
            objects,
            inline_envelope_max_bytes: KVS_DEFAULT_INLINE_ENVELOPE_MAX_BYTES,
            max_inbox_envelopes: MAX_ENVELOPES_PER_BUCKET,
        }
    }

    pub fn with_inline_envelope_max_bytes(mut self, max_bytes: usize) -> Self {
        self.inline_envelope_max_bytes = max_bytes;
        self
    }

    pub fn with_max_inbox_envelopes(mut self, max_envelopes: usize) -> Self {
        self.max_inbox_envelopes = max_envelopes;
        self
    }

    async fn release_owner_quota(
        &self,
        owner_hex: &str,
        size_bytes: u64,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        if size_bytes == 0 {
            return Ok(());
        }
        let delta = -(size_bytes.min(i64::MAX as u64) as i64);
        let _ = self
            .kv
            .atomic_add_bounded(
                &format!("quota#{owner_hex}"),
                "_",
                delta,
                0,
                i64::MAX,
                now_ms,
                None,
            )
            .await?;
        Ok(())
    }

    async fn reconcile_inbox_count(
        &self,
        bucket_hex: &str,
        now_ms: u64,
        ttl_at: u64,
    ) -> Result<(), StoreError> {
        let live_rows = self
            .kv
            .query_range(
                &format!("inbox#{bucket_hex}"),
                &KvRangeOptions::ascending(self.max_inbox_envelopes + 1),
                now_ms,
            )
            .await?;
        let live_count = live_rows.len() as i64;
        let cnt_pk = format!("inbox_cnt#{bucket_hex}");
        let val = serde_json::json!({ "value": live_count }).to_string();
        for _ in 0..CAS_MAX_ATTEMPTS {
            let cur = self.kv.get(&cnt_pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &cnt_pk,
                    "_",
                    cur.map_or(0, |i| i.rev),
                    &val,
                    now_ms,
                    Some(ttl_at),
                )
                .await?
            {
                return Ok(());
            }
        }
        Ok(())
    }

    async fn reconcile_owner_quota(&self, owner_hex: &str, now_ms: u64) -> Result<(), StoreError> {
        let pk = format!("owner_blob#{owner_hex}");
        let mut live_bytes: i64 = 0;
        let mut last_sk: Option<String> = None;
        for _ in 0..32 {
            let opts = KvRangeOptions {
                gte_sk: None,
                gt_sk: last_sk.clone(),
                lte_sk: None,
                ascending: true,
                limit: 256,
            };
            let rows = self.kv.query_range(&pk, &opts, now_ms).await?;
            if rows.is_empty() {
                break;
            }
            for row in &rows {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&row.value)
                    && let Some(sz) = v.get("size_bytes").and_then(|n| n.as_u64())
                {
                    live_bytes = live_bytes.saturating_add(sz.min(i64::MAX as u64) as i64);
                }
            }
            let count = rows.len();
            last_sk = rows.last().map(|r| r.sk.clone());
            if count < 256 {
                break;
            }
        }
        let quota_pk = format!("quota#{owner_hex}");
        let val = serde_json::json!({ "value": live_bytes }).to_string();
        for _ in 0..CAS_MAX_ATTEMPTS {
            let cur = self.kv.get(&quota_pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(&quota_pk, "_", cur.map_or(0, |i| i.rev), &val, now_ms, None)
                .await?
            {
                return Ok(());
            }
        }
        Ok(())
    }

    async fn upsert_participant_index(
        &self,
        record: &DeliveryThreadRecord,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        let json =
            serde_json::to_string(record).map_err(|e| StoreError::Internal(e.to_string()))?;
        for bucket in &record.participants {
            let pk = format!("pthr#{}", bucket.0.to_hex());
            for _ in 0..CAS_MAX_ATTEMPTS {
                let existing = self.kv.get(&pk, &record.thread_id, now_ms).await?;
                if let Some(ref item) = existing {
                    let cur: DeliveryThreadRecord = serde_json::from_str(&item.value)
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    if cur.updated_at > record.updated_at {
                        break;
                    }
                }
                if self
                    .kv
                    .compare_and_swap(
                        &pk,
                        &record.thread_id,
                        existing.map_or(0, |i| i.rev),
                        &json,
                        now_ms,
                        None,
                    )
                    .await?
                {
                    break;
                }
            }
        }
        Ok(())
    }
}

fn encode_sdd1(cose_bytes: &[u8]) -> String {
    format!("sdd1:{}", Base64UrlUnpadded::encode_string(cose_bytes))
}

fn decode_sdd1(text: &str) -> Result<Vec<u8>, StoreError> {
    let b64 = text.strip_prefix("sdd1:").unwrap_or(text);
    Base64UrlUnpadded::decode_vec(b64).map_err(|e| StoreError::Internal(e.to_string()))
}

#[async_trait]
impl<K: KvBackend + 'static, O: ObjectStore + 'static> RelayStore for KvRelayStore<K, O> {
    async fn put_manifest(
        &self,
        key_hash: &KeyHash,
        manifest: &EndpointManifest,
    ) -> Result<bool, StoreError> {
        let pk = format!("manifest#{}", key_hash.0.to_hex());
        let now_ms = current_time_ms();
        let payload = serde_json::to_string(&StoredManifestWrap {
            seq: manifest.seq,
            manifest: manifest.clone(),
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let existing = self.kv.get(&pk, "_", now_ms).await?;
            if let Some(ref item) = existing {
                let cur: StoredManifestWrap = serde_json::from_str(&item.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                if manifest.seq <= cur.seq {
                    return Ok(false);
                }
            }
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    "_",
                    existing.map_or(0, |i| i.rev),
                    &payload,
                    now_ms,
                    None,
                )
                .await?
            {
                return Ok(true);
            }
        }
        Err(StoreError::Internal(
            "concurrent manifest update exceeded retries".into(),
        ))
    }

    async fn get_manifest(
        &self,
        key_hash: &KeyHash,
    ) -> Result<Option<EndpointManifest>, StoreError> {
        let Some(item) = self
            .kv
            .get(
                &format!("manifest#{}", key_hash.0.to_hex()),
                "_",
                current_time_ms(),
            )
            .await?
        else {
            return Ok(None);
        };
        let wrap: StoredManifestWrap =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Some(wrap.manifest))
    }

    async fn put_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        let pk = format!("chal#{nonce}");
        let now_ms = current_time_ms();
        let payload = serde_json::to_string(&StoredChallenge {
            bucket: bucket.0.to_hex(),
            expires_at,
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let existing = self.kv.get(&pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    "_",
                    existing.map_or(0, |i| i.rev),
                    &payload,
                    now_ms,
                    Some(expires_at),
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal(
            "concurrent challenge write exceeded retries".into(),
        ))
    }

    async fn consume_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let pk = format!("chal#{nonce}");
        let Some(item) = self.kv.get(&pk, "_", now_ms).await? else {
            return Ok(false);
        };
        let ch: StoredChallenge =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        if ch.bucket != bucket.0.to_hex() || ch.expires_at <= now_ms {
            return Ok(false);
        }
        self.kv.delete_if_rev(&pk, "_", item.rev).await
    }

    async fn put_session(
        &self,
        token: &str,
        did: &DidJwk,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        let pk = format!("sess#{token}");
        let now_ms = current_time_ms();
        let payload = serde_json::to_string(&StoredSession {
            did: did.as_str().to_owned(),
            bucket: bucket.0.to_hex(),
            expires_at,
            delegated: None,
            actor_did: None,
            actor_bucket: None,
            signing_key_id: None,
            delegation_digest: None,
            scopes: None,
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let existing = self.kv.get(&pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    "_",
                    existing.map_or(0, |i| i.rev),
                    &payload,
                    now_ms,
                    Some(expires_at),
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal(
            "concurrent session write exceeded retries".into(),
        ))
    }

    async fn get_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<(DidJwk, KeyHash)>, StoreError> {
        let Some(item) = self.kv.get(&format!("sess#{token}"), "_", now_ms).await? else {
            return Ok(None);
        };
        let sess: StoredSession =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        if sess.delegated.unwrap_or(false) || sess.expires_at <= now_ms {
            return Ok(None);
        }
        let did: DidJwk = sess
            .did
            .parse()
            .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?;
        let bucket = KeyHash(
            sess.bucket
                .parse()
                .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
        );
        Ok(Some((did, bucket)))
    }

    async fn put_delegated_session(
        &self,
        token: &str,
        record: DelegatedSessionRecord,
    ) -> Result<(), StoreError> {
        let pk = format!("sess#{token}");
        let now_ms = current_time_ms();
        let payload = serde_json::to_string(&StoredSession {
            did: record.did.as_str().to_owned(),
            bucket: record.bucket.0.to_hex(),
            expires_at: record.expires_at_ms,
            delegated: Some(true),
            actor_did: Some(record.actor_did.as_str().to_owned()),
            actor_bucket: Some(record.actor_bucket.0.to_hex()),
            signing_key_id: Some(record.signing_key_id),
            delegation_digest: Some(record.delegation_digest.to_hex()),
            scopes: Some(record.scopes.into_iter().collect()),
        })
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let existing = self.kv.get(&pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    "_",
                    existing.map_or(0, |i| i.rev),
                    &payload,
                    now_ms,
                    Some(record.expires_at_ms),
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal(
            "concurrent delegated session write exceeded retries".into(),
        ))
    }

    async fn get_delegated_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<DelegatedSessionRecord>, StoreError> {
        let Some(item) = self.kv.get(&format!("sess#{token}"), "_", now_ms).await? else {
            return Ok(None);
        };
        let sess: StoredSession =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        if !sess.delegated.unwrap_or(false) || sess.expires_at <= now_ms {
            return Ok(None);
        }
        let did: DidJwk = sess
            .did
            .parse()
            .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?;
        let bucket = KeyHash(
            sess.bucket
                .parse()
                .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
        );
        let actor_did: DidJwk = sess
            .actor_did
            .ok_or_else(|| StoreError::Internal("missing actor_did".into()))?
            .parse()
            .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?;
        let actor_bucket = KeyHash(
            sess.actor_bucket
                .ok_or_else(|| StoreError::Internal("missing actor_bucket".into()))?
                .parse()
                .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
        );
        let signing_key_id = sess
            .signing_key_id
            .ok_or_else(|| StoreError::Internal("missing signing_key_id".into()))?;
        let delegation_digest: Digest32 = sess
            .delegation_digest
            .ok_or_else(|| StoreError::Internal("missing delegation_digest".into()))?
            .parse()
            .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?;
        let scopes: HashSet<DelegationScope> =
            sess.scopes.unwrap_or_default().into_iter().collect();
        Ok(Some(DelegatedSessionRecord {
            did,
            bucket,
            actor_did,
            actor_bucket,
            signing_key_id,
            delegation_digest,
            scopes,
            expires_at_ms: sess.expires_at,
        }))
    }

    async fn delete_delegated_session(&self, token: &str) -> Result<(), StoreError> {
        let _ = self.kv.delete(&format!("sess#{token}"), "_").await?;
        Ok(())
    }

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let bucket_hex = recipient_bucket.0.to_hex();
        let ttl_at = now_ms.saturating_add(DEFAULT_DELIVERY_TTL_MS);
        let cnt_pk = format!("inbox_cnt#{bucket_hex}");
        let mut accepted = Vec::new();
        let mut duplicates = Vec::new();
        let mut seen_batch = HashSet::new();

        for (id, cose_bytes) in items {
            if !seen_batch.insert(id) {
                duplicates.push(id);
                continue;
            }
            let id_hex = id.0.to_hex();
            let dedup_pk = format!("envid#{bucket_hex}#{id_hex}");
            if self.kv.get(&dedup_pk, "_", now_ms).await?.is_some() {
                duplicates.push(id);
                continue;
            }
            let mut count_ok = self
                .kv
                .atomic_add_bounded(
                    &cnt_pk,
                    "_",
                    1,
                    0,
                    self.max_inbox_envelopes as i64,
                    now_ms,
                    Some(ttl_at),
                )
                .await?;
            if count_ok.is_none() {
                self.reconcile_inbox_count(&bucket_hex, now_ms, ttl_at)
                    .await?;
                count_ok = self
                    .kv
                    .atomic_add_bounded(
                        &cnt_pk,
                        "_",
                        1,
                        0,
                        self.max_inbox_envelopes as i64,
                        now_ms,
                        Some(ttl_at),
                    )
                    .await?;
            }
            if count_ok.is_none() {
                return Err(StoreError::InboxQuotaExceeded);
            }
            let sk = format!("{}#{id_hex}", pad_timestamp_hex(now_ms));
            let dedup_val = serde_json::to_string(&StoredEnvId {
                received_at: now_ms,
                sk: sk.clone(),
            })
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !self
                .kv
                .put_if_absent(&dedup_pk, "_", &dedup_val, now_ms, Some(ttl_at))
                .await?
            {
                let _ = self
                    .kv
                    .atomic_add_bounded(
                        &cnt_pk,
                        "_",
                        -1,
                        0,
                        self.max_inbox_envelopes as i64,
                        now_ms,
                        Some(ttl_at),
                    )
                    .await;
                duplicates.push(id);
                continue;
            }

            let sdd1 = encode_sdd1(&cose_bytes);
            let encoded_len = sdd1.len();
            let stored = if encoded_len > self.inline_envelope_max_bytes
                && let Some(ref obj) = self.objects
            {
                let storage_key = format!("envelopes/{bucket_hex}/{id_hex}");
                if let Err(err) = obj.put(&storage_key, sdd1.into_bytes()).await {
                    let _ = self.kv.delete(&dedup_pk, "_").await;
                    let _ = self
                        .kv
                        .atomic_add_bounded(
                            &cnt_pk,
                            "_",
                            -1,
                            0,
                            self.max_inbox_envelopes as i64,
                            now_ms,
                            Some(ttl_at),
                        )
                        .await;
                    return Err(err);
                }
                StoredInboxItem {
                    envelope_id: id_hex,
                    recipient_bucket: bucket_hex.clone(),
                    received_at: now_ms,
                    format: "sdd1".into(),
                    inline: None,
                    storage_key: Some(storage_key),
                    byte_length: encoded_len,
                }
            } else {
                StoredInboxItem {
                    envelope_id: id_hex,
                    recipient_bucket: bucket_hex.clone(),
                    received_at: now_ms,
                    format: "sdd1".into(),
                    inline: Some(sdd1),
                    storage_key: None,
                    byte_length: encoded_len,
                }
            };
            let inbox_val =
                serde_json::to_string(&stored).map_err(|e| StoreError::Internal(e.to_string()))?;
            if !self
                .kv
                .put_if_absent(
                    &format!("inbox#{bucket_hex}"),
                    &sk,
                    &inbox_val,
                    now_ms,
                    Some(ttl_at),
                )
                .await?
            {
                let _ = self
                    .kv
                    .atomic_add_bounded(
                        &cnt_pk,
                        "_",
                        -1,
                        0,
                        self.max_inbox_envelopes as i64,
                        now_ms,
                        Some(ttl_at),
                    )
                    .await;
                duplicates.push(id);
                continue;
            }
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
        let now_ms = current_time_ms();
        let bucket_hex = recipient_bucket.0.to_hex();
        let opts = KvRangeOptions {
            gte_sk: Some(format!("{}#", pad_timestamp_hex(since_ms))),
            gt_sk: cursor.map(|(ts, id)| format!("{}#{}", pad_timestamp_hex(ts), id.0.to_hex())),
            lte_sk: None,
            ascending: true,
            limit: INBOX_PAGE_SIZE + 1,
        };
        let rows = self
            .kv
            .query_range(&format!("inbox#{bucket_hex}"), &opts, now_ms)
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let rec: StoredInboxItem = serde_json::from_str(&row.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let text = match (rec.inline, rec.storage_key) {
                (Some(inline), _) => inline,
                (None, Some(key)) => {
                    let Some(ref obj) = self.objects else {
                        continue;
                    };
                    let Some(bytes) = obj.get(&key).await? else {
                        continue;
                    };
                    String::from_utf8(bytes).map_err(|e| StoreError::Internal(e.to_string()))?
                }
                (None, None) => continue,
            };
            let cose_bytes = decode_sdd1(&text)?;
            let id = EnvelopeId(
                rec.envelope_id
                    .parse()
                    .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
            );
            out.push(StoredEnvelope {
                envelope_id: id,
                recipient_bucket: *recipient_bucket,
                cose_bytes,
                received_at: rec.received_at,
            });
        }
        Ok(out)
    }

    async fn has_envelope(
        &self,
        bucket: &KeyHash,
        envelope: &EnvelopeId,
    ) -> Result<bool, StoreError> {
        let now = current_time_ms();
        let bucket_hex = bucket.0.to_hex();
        let Some(index) = self
            .kv
            .get(
                &format!("envid#{bucket_hex}#{}", envelope.0.to_hex()),
                "_",
                now,
            )
            .await?
        else {
            return Ok(false);
        };
        let index: StoredEnvId =
            serde_json::from_str(&index.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(self
            .kv
            .get(&format!("inbox#{bucket_hex}"), &index.sk, now)
            .await?
            .is_some())
    }

    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError> {
        let now_ms = current_time_ms();
        let bucket_hex = recipient_bucket.0.to_hex();
        let ttl_at = now_ms.saturating_add(DEFAULT_DELIVERY_TTL_MS);
        let mut removed = Vec::new();
        let mut seen = HashSet::new();
        for id in ids {
            if !seen.insert(*id) {
                continue;
            }
            let dedup_pk = format!("envid#{bucket_hex}#{}", id.0.to_hex());
            let Some(dedup_item) = self.kv.get_and_delete(&dedup_pk, "_", now_ms).await? else {
                continue;
            };
            let meta: StoredEnvId = serde_json::from_str(&dedup_item.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if let Some(inbox_item) = self
                .kv
                .get_and_delete(&format!("inbox#{bucket_hex}"), &meta.sk, now_ms)
                .await?
            {
                let rec: StoredInboxItem = serde_json::from_str(&inbox_item.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                if let (Some(key), Some(obj)) = (rec.storage_key, &self.objects) {
                    let _ = obj.delete(&key).await;
                }
            }
            let _ = self
                .kv
                .atomic_add_bounded(
                    &format!("inbox_cnt#{bucket_hex}"),
                    "_",
                    -1,
                    0,
                    self.max_inbox_envelopes as i64,
                    now_ms,
                    Some(ttl_at),
                )
                .await;
            removed.push(*id);
        }
        Ok(removed)
    }

    async fn count_inbox(&self, recipient_bucket: &KeyHash) -> Result<usize, StoreError> {
        let now_ms = current_time_ms();
        let Some(item) = self
            .kv
            .get(
                &format!("inbox_cnt#{}", recipient_bucket.0.to_hex()),
                "_",
                now_ms,
            )
            .await?
        else {
            return Ok(0);
        };
        let v: serde_json::Value =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(v.get("value").and_then(|n| n.as_i64()).unwrap_or(0).max(0) as usize)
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
        let now_ms = current_time_ms();
        let blob_hex = blob_id.0.to_hex();
        let owner_hex = owner.0.to_hex();
        let pk = format!("blob#{blob_hex}");

        if let Some(existing_item) = self.kv.get(&pk, "_", now_ms).await? {
            let mut rec: StoredBlobMeta = serde_json::from_str(&existing_item.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if rec.owner != owner_hex {
                return Ok(BlobOutcome::Conflict);
            }
            let mut changed = false;
            for r in recipients {
                let rh = r.0.to_hex();
                if !rec.recipients.contains(&rh) {
                    rec.recipients.push(rh);
                    changed = true;
                }
            }
            if changed {
                let updated =
                    serde_json::to_string(&rec).map_err(|e| StoreError::Internal(e.to_string()))?;
                let _ = self
                    .kv
                    .compare_and_swap(
                        &pk,
                        "_",
                        existing_item.rev,
                        &updated,
                        now_ms,
                        rec.expires_at,
                    )
                    .await?;
            }
            return Ok(BlobOutcome::Duplicate);
        }

        let delta = size_bytes.min(i64::MAX as u64) as i64;
        let max_i64 = max_owner_bytes.min(i64::MAX as u64) as i64;
        let mut quota_ok = self
            .kv
            .atomic_add_bounded(
                &format!("quota#{owner_hex}"),
                "_",
                delta,
                0,
                max_i64,
                now_ms,
                None,
            )
            .await?;
        if quota_ok.is_none() {
            self.reconcile_owner_quota(&owner_hex, now_ms).await?;
            quota_ok = self
                .kv
                .atomic_add_bounded(
                    &format!("quota#{owner_hex}"),
                    "_",
                    delta,
                    0,
                    max_i64,
                    now_ms,
                    None,
                )
                .await?;
        }
        if quota_ok.is_none() {
            return Ok(BlobOutcome::QuotaExceeded);
        }

        let mut uniq_recipients = Vec::new();
        for r in recipients {
            let rh = r.0.to_hex();
            if !uniq_recipients.contains(&rh) {
                uniq_recipients.push(rh);
            }
        }
        let rec = StoredBlobMeta {
            owner: owner_hex.clone(),
            recipients: uniq_recipients,
            size_bytes,
            expires_at,
            object_key: Some(format!("blobs/{blob_hex}")),
        };
        let json = serde_json::to_string(&rec).map_err(|e| StoreError::Internal(e.to_string()))?;
        if !self
            .kv
            .put_if_absent(&pk, "_", &json, now_ms, expires_at)
            .await?
        {
            self.release_owner_quota(&owner_hex, size_bytes, now_ms)
                .await?;
            if let Some(winner_item) = self.kv.get(&pk, "_", now_ms).await? {
                let winner: StoredBlobMeta = serde_json::from_str(&winner_item.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                return Ok(if winner.owner == owner_hex {
                    BlobOutcome::Duplicate
                } else {
                    BlobOutcome::Conflict
                });
            }
            return Ok(BlobOutcome::Conflict);
        }
        let _ = self
            .kv
            .put_if_absent(
                &format!("owner_blob#{owner_hex}"),
                &blob_hex,
                &serde_json::json!({ "size_bytes": size_bytes }).to_string(),
                now_ms,
                expires_at,
            )
            .await;
        Ok(BlobOutcome::Stored)
    }

    async fn get_blob_meta(&self, blob_id: &BlobId) -> Result<Option<BlobMeta>, StoreError> {
        let Some(item) = self
            .kv
            .get(
                &format!("blob#{}", blob_id.0.to_hex()),
                "_",
                current_time_ms(),
            )
            .await?
        else {
            return Ok(None);
        };
        let rec: StoredBlobMeta =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        let owner = KeyHash(
            rec.owner
                .parse()
                .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
        );
        let mut recipients = Vec::with_capacity(rec.recipients.len());
        for r in rec.recipients {
            recipients.push(KeyHash(r.parse().map_err(|e: send_types::TypeError| {
                StoreError::Internal(e.to_string())
            })?));
        }
        Ok(Some(BlobMeta {
            owner,
            recipients,
            size_bytes: rec.size_bytes,
            expires_at: rec.expires_at,
        }))
    }

    async fn ack_blob_recipient(
        &self,
        blob_id: &BlobId,
        caller: &KeyHash,
    ) -> Result<BlobAckOutcome, StoreError> {
        let now_ms = current_time_ms();
        let blob_hex = blob_id.0.to_hex();
        let caller_hex = caller.0.to_hex();
        let pk = format!("blob#{blob_hex}");

        for _ in 0..CAS_MAX_ATTEMPTS {
            let Some(item) = self.kv.get(&pk, "_", now_ms).await? else {
                return Ok(BlobAckOutcome::NotFound);
            };
            let mut rec: StoredBlobMeta = serde_json::from_str(&item.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if rec.owner == caller_hex {
                if self.kv.delete_if_rev(&pk, "_", item.rev).await? {
                    let _ = self
                        .kv
                        .delete(&format!("owner_blob#{}", rec.owner), &blob_hex)
                        .await;
                    self.release_owner_quota(&rec.owner, rec.size_bytes, now_ms)
                        .await?;
                    if let Some(ref obj) = self.objects {
                        let _ = obj
                            .delete(
                                rec.object_key
                                    .as_deref()
                                    .unwrap_or(&format!("blobs/{blob_hex}")),
                            )
                            .await;
                    }
                    return Ok(BlobAckOutcome::Deleted);
                }
                continue;
            }
            let before = rec.recipients.len();
            rec.recipients.retain(|r| r != &caller_hex);
            if rec.recipients.len() == before {
                return Ok(BlobAckOutcome::Forbidden);
            }
            if rec.recipients.is_empty() {
                if self.kv.delete_if_rev(&pk, "_", item.rev).await? {
                    let _ = self
                        .kv
                        .delete(&format!("owner_blob#{}", rec.owner), &blob_hex)
                        .await;
                    self.release_owner_quota(&rec.owner, rec.size_bytes, now_ms)
                        .await?;
                    if let Some(ref obj) = self.objects {
                        let _ = obj
                            .delete(
                                rec.object_key
                                    .as_deref()
                                    .unwrap_or(&format!("blobs/{blob_hex}")),
                            )
                            .await;
                    }
                    return Ok(BlobAckOutcome::Deleted);
                }
                continue;
            }
            let updated =
                serde_json::to_string(&rec).map_err(|e| StoreError::Internal(e.to_string()))?;
            if self
                .kv
                .compare_and_swap(&pk, "_", item.rev, &updated, now_ms, rec.expires_at)
                .await?
            {
                return Ok(BlobAckOutcome::Retained);
            }
        }
        Err(StoreError::Internal(
            "concurrent blob ack exceeded retries".into(),
        ))
    }

    async fn delete_blob(&self, blob_id: &BlobId) -> Result<bool, StoreError> {
        let now_ms = current_time_ms();
        let blob_hex = blob_id.0.to_hex();
        let Some(deleted) = self
            .kv
            .get_and_delete(&format!("blob#{blob_hex}"), "_", now_ms)
            .await?
        else {
            return Ok(false);
        };
        let rec: StoredBlobMeta = serde_json::from_str(&deleted.value)
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let _ = self
            .kv
            .delete(&format!("owner_blob#{}", rec.owner), &blob_hex)
            .await;
        self.release_owner_quota(&rec.owner, rec.size_bytes, now_ms)
            .await?;
        if let Some(ref obj) = self.objects {
            let _ = obj
                .delete(
                    rec.object_key
                        .as_deref()
                        .unwrap_or(&format!("blobs/{blob_hex}")),
                )
                .await;
        }
        Ok(true)
    }

    async fn put_subscription(&self, sub: NotificationSubscription) -> Result<bool, StoreError> {
        let now_ms = current_time_ms();
        let pk = format!("notif#{}", sub.recipient_bucket.0.to_hex());
        let existing = self.kv.get(&pk, &sub.subscription_id, now_ms).await?;
        if existing.is_none() {
            let current = self
                .kv
                .query_range(
                    &pk,
                    &KvRangeOptions::ascending(MAX_SUBS_PER_BUCKET + 1),
                    now_ms,
                )
                .await?;
            if current.len() >= MAX_SUBS_PER_BUCKET {
                return Ok(false);
            }
        }
        let json = serde_json::to_string(&sub).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let cur = self.kv.get(&pk, &sub.subscription_id, now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    &sub.subscription_id,
                    cur.map_or(0, |i| i.rev),
                    &json,
                    now_ms,
                    None,
                )
                .await?
            {
                return Ok(true);
            }
        }
        Err(StoreError::Internal(
            "concurrent notification subscription write exceeded retries".into(),
        ))
    }

    async fn list_subscriptions(
        &self,
        bucket: &KeyHash,
    ) -> Result<Vec<NotificationSubscription>, StoreError> {
        let rows = self
            .kv
            .query_range(
                &format!("notif#{}", bucket.0.to_hex()),
                &KvRangeOptions::ascending(32),
                current_time_ms(),
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(
                serde_json::from_str(&row.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?,
            );
        }
        out.sort_by_key(|s: &NotificationSubscription| s.created_at);
        Ok(out)
    }

    async fn delete_subscription(
        &self,
        bucket: &KeyHash,
        subscription_id: &str,
    ) -> Result<bool, StoreError> {
        self.kv
            .delete(&format!("notif#{}", bucket.0.to_hex()), subscription_id)
            .await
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
        let pk = format!("rcpt#{}", envelope_id.0.to_hex());
        let now_ms = current_time_ms();
        let sk = recipient_bucket.0.to_hex();
        for _ in 0..CAS_MAX_ATTEMPTS {
            let item = self.kv.get(&pk, &sk, now_ms).await?;
            let legacy = if item.is_none() {
                self.kv.get(&pk, "_", now_ms).await?
            } else {
                None
            };
            let existing: Option<DeliveryReceiptRecord> = item
                .as_ref()
                .or(legacy.as_ref())
                .map(|i| serde_json::from_str(&i.value))
                .transpose()
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let existing = existing.filter(|record| record.recipient_bucket == recipient_bucket);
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
            let merged = DeliveryReceiptRecord {
                envelope_id: *envelope_id,
                recipient_bucket,
                sender_bucket: sender_bucket
                    .or_else(|| existing.as_ref().and_then(|e| e.sender_bucket)),
                submission_receipt: submission_receipt
                    .clone()
                    .or_else(|| existing.as_ref().and_then(|e| e.submission_receipt.clone())),
                delivery_receipt: existing
                    .as_ref()
                    .and_then(|e| e.delivery_receipt.clone())
                    .or_else(|| delivery_receipt.clone()),
                recipient_receipt: recipient_receipt
                    .clone()
                    .or_else(|| existing.as_ref().and_then(|e| e.recipient_receipt.clone())),
                updated_at,
            };
            let json =
                serde_json::to_string(&merged).map_err(|e| StoreError::Internal(e.to_string()))?;
            if self
                .kv
                .compare_and_swap(&pk, &sk, item.map_or(0, |i| i.rev), &json, now_ms, None)
                .await?
            {
                return Ok(merged);
            }
        }
        Err(StoreError::Internal(
            "concurrent receipt upsert exceeded retries".into(),
        ))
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
        let pk = format!("rcpt#{}", envelope_id.0.to_hex());
        let now = current_time_ms();
        let rows = if let Some(bucket) = recipient {
            [
                self.kv.get(&pk, "_", now).await?,
                self.kv.get(&pk, &bucket.0.to_hex(), now).await?,
            ]
            .into_iter()
            .flatten()
            .collect()
        } else {
            self.kv
                .query_range(&pk, &KvRangeOptions::ascending(256), now)
                .await?
        };
        let mut records = HashMap::new();
        for row in rows {
            let record: DeliveryReceiptRecord = serde_json::from_str(&row.value)
                .map_err(|error| StoreError::Internal(error.to_string()))?;
            if recipient.is_none_or(|bucket| record.recipient_bucket == bucket)
                && (row.sk != "_" || !records.contains_key(&record.recipient_bucket))
            {
                records.insert(record.recipient_bucket, record);
            }
        }
        Ok(records.into_values().collect())
    }

    async fn account_signal(
        &self,
        issuer: &str,
        sub: &str,
    ) -> Result<Option<AccountSignal>, StoreError> {
        let pk = format!(
            "ssf#{}#{}",
            encode_key_segment(issuer),
            encode_key_segment(sub)
        );
        self.kv
            .get(&pk, "_", current_time_ms())
            .await?
            .map(|item| {
                serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))
            })
            .transpose()
    }
    async fn record_signal(
        &self,
        issuer: &str,
        sub: &str,
        next: AccountSignal,
    ) -> Result<(), StoreError> {
        let pk = format!(
            "ssf#{}#{}",
            encode_key_segment(issuer),
            encode_key_segment(sub)
        );
        let json = serde_json::to_string(&next).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let now = current_time_ms();
            let item = self.kv.get(&pk, "_", now).await?;
            if let Some(ref old) = item
                && serde_json::from_str::<AccountSignal>(&old.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?
                    >= next
            {
                return Ok(());
            }
            if self
                .kv
                .compare_and_swap(&pk, "_", item.map_or(0, |i| i.rev), &json, now, None)
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal("signal update contention".into()))
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let pk = format!("alias#{}", encode_key_segment(&record.alias_key));
        let now_ms = current_time_ms();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let item = self.kv.get(&pk, "_", now_ms).await?;
            if let Some(ref existing_item) = item {
                let existing: AliasBindingRecord = serde_json::from_str(&existing_item.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?;
                if !crate::store::can_replace_alias(&existing, &record) {
                    return Ok(AliasBindOutcome::Conflict {
                        existing_did: existing.did,
                    });
                }
            }
            if self
                .kv
                .compare_and_swap(&pk, "_", item.map_or(0, |i| i.rev), &json, now_ms, None)
                .await?
            {
                return Ok(AliasBindOutcome::Bound(record));
            }
        }
        Err(StoreError::Internal(
            "concurrent alias bind exceeded retries".into(),
        ))
    }

    async fn replace_alias_if_current(
        &self,
        previous: &AliasBindingRecord,
        next: AliasBindingRecord,
    ) -> Result<bool, StoreError> {
        if previous.alias_key != next.alias_key {
            return Ok(false);
        }
        let pk = format!("alias#{}", encode_key_segment(&previous.alias_key));
        let now = current_time_ms();
        let Some(item) = self.kv.get(&pk, "_", now).await? else {
            return Ok(false);
        };
        let current: AliasBindingRecord = serde_json::from_str(&item.value)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if &current != previous {
            return Ok(false);
        }
        let json = serde_json::to_string(&next)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        self.kv
            .compare_and_swap(&pk, "_", item.rev, &json, now, None)
            .await
    }

    async fn force_bind_alias(
        &self,
        record: AliasBindingRecord,
    ) -> Result<AliasBindingRecord, StoreError> {
        let pk = format!("alias#{}", encode_key_segment(&record.alias_key));
        let now_ms = current_time_ms();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let item = self.kv.get(&pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(&pk, "_", item.map_or(0, |i| i.rev), &json, now_ms, None)
                .await?
            {
                return Ok(record);
            }
        }
        Err(StoreError::Internal(
            "concurrent force alias bind exceeded retries".into(),
        ))
    }

    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError> {
        let Some(item) = self
            .kv
            .get(
                &format!("alias#{}", encode_key_segment(alias_key)),
                "_",
                current_time_ms(),
            )
            .await?
        else {
            return Ok(None);
        };
        serde_json::from_str(&item.value)
            .map(Some)
            .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError> {
        let pk = format!("alias#{}", encode_key_segment(alias_key));
        let now_ms = current_time_ms();
        for _ in 0..CAS_MAX_ATTEMPTS {
            let Some(item) = self.kv.get(&pk, "_", now_ms).await? else {
                return Ok(AliasDeleteOutcome::NotFound);
            };
            let existing: AliasBindingRecord = serde_json::from_str(&item.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if existing.did != *requester_did {
                return Ok(AliasDeleteOutcome::Forbidden);
            }
            if self.kv.delete_if_rev(&pk, "_", item.rev).await? {
                return Ok(AliasDeleteOutcome::Deleted);
            }
        }
        Err(StoreError::Internal(
            "concurrent alias delete exceeded retries".into(),
        ))
    }

    async fn bind_account(&self, record: AccountBindingRecord) -> Result<(), StoreError> {
        let pk = format!("acct#{}", encode_key_segment(&record.subject));
        let now_ms = current_time_ms();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let cur = self.kv.get(&pk, "_", now_ms).await?;
            if self
                .kv
                .compare_and_swap(&pk, "_", cur.map_or(0, |i| i.rev), &json, now_ms, None)
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal(
            "concurrent account bind exceeded retries".into(),
        ))
    }

    async fn get_account(&self, subject: &str) -> Result<Option<AccountBindingRecord>, StoreError> {
        let Some(item) = self
            .kv
            .get(
                &format!("acct#{}", encode_key_segment(subject)),
                "_",
                current_time_ms(),
            )
            .await?
        else {
            return Ok(None);
        };
        serde_json::from_str(&item.value)
            .map(Some)
            .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn put_storage_bucket(&self, record: StorageBucketRecord) -> Result<(), StoreError> {
        let pk = format!("sbucket#{}", record.owner.0.to_hex());
        let now_ms = current_time_ms();
        if record.is_default {
            let existing = self
                .kv
                .query_range(&pk, &KvRangeOptions::ascending(64), now_ms)
                .await?;
            for row in existing {
                if row.sk == record.storage_id {
                    continue;
                }
                if let Ok(mut rec) = serde_json::from_str::<StorageBucketRecord>(&row.value)
                    && rec.is_default
                {
                    rec.is_default = false;
                    if let Ok(updated) = serde_json::to_string(&rec) {
                        let _ = self
                            .kv
                            .compare_and_swap(&pk, &row.sk, row.rev, &updated, now_ms, None)
                            .await;
                    }
                }
            }
        }
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        for _ in 0..CAS_MAX_ATTEMPTS {
            let cur = self.kv.get(&pk, &record.storage_id, now_ms).await?;
            if self
                .kv
                .compare_and_swap(
                    &pk,
                    &record.storage_id,
                    cur.map_or(0, |i| i.rev),
                    &json,
                    now_ms,
                    None,
                )
                .await?
            {
                return Ok(());
            }
        }
        Err(StoreError::Internal(
            "concurrent storage bucket write exceeded retries".into(),
        ))
    }

    async fn list_storage_buckets(
        &self,
        owner: &KeyHash,
    ) -> Result<Vec<StorageBucketRecord>, StoreError> {
        let rows = self
            .kv
            .query_range(
                &format!("sbucket#{}", owner.0.to_hex()),
                &KvRangeOptions::ascending(64),
                current_time_ms(),
            )
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(
                serde_json::from_str(&row.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?,
            );
        }
        out.sort_by_key(|r: &StorageBucketRecord| r.created_at);
        Ok(out)
    }

    async fn get_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<Option<StorageBucketRecord>, StoreError> {
        let Some(item) = self
            .kv
            .get(
                &format!("sbucket#{}", owner.0.to_hex()),
                storage_id,
                current_time_ms(),
            )
            .await?
        else {
            return Ok(None);
        };
        serde_json::from_str(&item.value)
            .map(Some)
            .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn delete_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<bool, StoreError> {
        self.kv
            .delete(&format!("sbucket#{}", owner.0.to_hex()), storage_id)
            .await
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let now_ms = current_time_ms();
        self.record_oid4vp_nonce_with_ttl(nonce, now_ms.saturating_add(5 * 60 * 1000), now_ms)
            .await
    }

    async fn record_oid4vp_nonce_with_ttl(
        &self,
        nonce: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let hash = hex::encode(Sha256::digest(nonce.as_bytes()));
        self.kv
            .put_if_absent(
                &format!("nonce#oid4vp#{hash}"),
                "_",
                "{\"used\":true}",
                now_ms,
                Some(expires_at_ms),
            )
            .await
    }

    async fn create_thread(
        &self,
        record: DeliveryThreadRecord,
        initial_message: Option<DeliveryThreadMessage>,
    ) -> Result<ThreadCreateOutcome, StoreError> {
        let now_ms = current_time_ms();
        let mut participants = Vec::new();
        for p in record.participants {
            if !participants.contains(&p) {
                participants.push(p);
            }
        }
        if participants.len() > MAX_THREAD_PARTICIPANTS {
            return Ok(ThreadCreateOutcome::Full);
        }
        let stored = StoredThread {
            thread_id: record.thread_id.clone(),
            procedure: record.procedure.clone(),
            participants: participants.clone(),
            status: record.status,
            created_at: record.created_at,
            updated_at: record.updated_at,
            message_count: usize::from(initial_message.is_some()),
        };
        let json =
            serde_json::to_string(&stored).map_err(|e| StoreError::Internal(e.to_string()))?;
        if !self
            .kv
            .put_if_absent(
                &format!("thr#{}", record.thread_id),
                "_",
                &json,
                now_ms,
                None,
            )
            .await?
        {
            return Ok(ThreadCreateOutcome::Duplicate);
        }
        if let Some(msg) = initial_message {
            let _ = self
                .kv
                .put_if_absent(
                    &format!("tmsgid#{}#{}", record.thread_id, msg.message_id),
                    "_",
                    &serde_json::json!({ "created_at": msg.created_at }).to_string(),
                    now_ms,
                    None,
                )
                .await?;
            let msg_json =
                serde_json::to_string(&msg).map_err(|e| StoreError::Internal(e.to_string()))?;
            let _ = self
                .kv
                .put_if_absent(
                    &format!("tmsg#{}", record.thread_id),
                    &format!("{}#{}", pad_timestamp_hex(msg.created_at), msg.message_id),
                    &msg_json,
                    now_ms,
                    None,
                )
                .await?;
        }
        let clean = DeliveryThreadRecord {
            thread_id: record.thread_id,
            procedure: record.procedure,
            participants,
            status: record.status,
            created_at: record.created_at,
            updated_at: record.updated_at,
        };
        self.upsert_participant_index(&clean, now_ms).await?;
        Ok(ThreadCreateOutcome::Created)
    }

    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<DeliveryThreadRecord>, StoreError> {
        let Some(item) = self
            .kv
            .get(&format!("thr#{thread_id}"), "_", current_time_ms())
            .await?
        else {
            return Ok(None);
        };
        let parsed: StoredThread =
            serde_json::from_str(&item.value).map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Some(DeliveryThreadRecord {
            thread_id: parsed.thread_id,
            procedure: parsed.procedure,
            participants: parsed.participants,
            status: parsed.status,
            created_at: parsed.created_at,
            updated_at: parsed.updated_at,
        }))
    }

    async fn append_thread_message(
        &self,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
        invite_bucket: Option<KeyHash>,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let now_ms = current_time_ms();
        let thr_pk = format!("thr#{}", message.thread_id);
        let msg_id_pk = format!("tmsgid#{}#{}", message.thread_id, message.message_id);

        for _ in 0..CAS_MAX_ATTEMPTS {
            let Some(item) = self.kv.get(&thr_pk, "_", now_ms).await? else {
                return Ok(ThreadAppendOutcome::NotFound);
            };
            let parsed: StoredThread = serde_json::from_str(&item.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !parsed.participants.contains(&message.sender_bucket) {
                return Ok(ThreadAppendOutcome::Forbidden);
            }
            if self.kv.get(&msg_id_pk, "_", now_ms).await?.is_some() {
                return Ok(ThreadAppendOutcome::Appended {
                    thread: DeliveryThreadRecord {
                        thread_id: parsed.thread_id,
                        procedure: parsed.procedure,
                        participants: parsed.participants,
                        status: parsed.status,
                        created_at: parsed.created_at,
                        updated_at: parsed.updated_at,
                    },
                    duplicate: true,
                });
            }
            let adds_participant = invite_bucket
                .as_ref()
                .is_some_and(|b| !parsed.participants.contains(b));
            if parsed.message_count >= MAX_THREAD_MESSAGES
                || (adds_participant && parsed.participants.len() >= MAX_THREAD_PARTICIPANTS)
            {
                return Ok(ThreadAppendOutcome::Full);
            }

            let mut next_participants = parsed.participants.clone();
            if let Some(b) = invite_bucket
                && adds_participant
            {
                next_participants.push(b);
            }
            let next_stored = StoredThread {
                thread_id: parsed.thread_id.clone(),
                procedure: parsed.procedure.clone(),
                participants: next_participants.clone(),
                status: next_status,
                created_at: parsed.created_at,
                updated_at: message.created_at,
                message_count: parsed.message_count + 1,
            };

            if !self
                .kv
                .put_if_absent(
                    &msg_id_pk,
                    "_",
                    &serde_json::json!({ "created_at": message.created_at }).to_string(),
                    now_ms,
                    None,
                )
                .await?
            {
                return Ok(ThreadAppendOutcome::Appended {
                    thread: DeliveryThreadRecord {
                        thread_id: parsed.thread_id,
                        procedure: parsed.procedure,
                        participants: parsed.participants,
                        status: parsed.status,
                        created_at: parsed.created_at,
                        updated_at: parsed.updated_at,
                    },
                    duplicate: true,
                });
            }

            let next_json = serde_json::to_string(&next_stored)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if !self
                .kv
                .compare_and_swap(&thr_pk, "_", item.rev, &next_json, now_ms, None)
                .await?
            {
                let _ = self.kv.delete(&msg_id_pk, "_").await;
                continue;
            }

            let msg_json =
                serde_json::to_string(&message).map_err(|e| StoreError::Internal(e.to_string()))?;
            let _ = self
                .kv
                .put_if_absent(
                    &format!("tmsg#{}", message.thread_id),
                    &format!(
                        "{}#{}",
                        pad_timestamp_hex(message.created_at),
                        message.message_id
                    ),
                    &msg_json,
                    now_ms,
                    None,
                )
                .await?;
            let clean = DeliveryThreadRecord {
                thread_id: next_stored.thread_id,
                procedure: next_stored.procedure,
                participants: next_participants,
                status: next_stored.status,
                created_at: next_stored.created_at,
                updated_at: next_stored.updated_at,
            };
            self.upsert_participant_index(&clean, now_ms).await?;
            return Ok(ThreadAppendOutcome::Appended {
                thread: clean,
                duplicate: false,
            });
        }
        Err(StoreError::Internal(
            "concurrent thread append exceeded retries".into(),
        ))
    }

    async fn list_thread_messages(
        &self,
        thread_id: &str,
        since_ms: u64,
    ) -> Result<Vec<DeliveryThreadMessage>, StoreError> {
        let opts = KvRangeOptions {
            gte_sk: Some(format!("{}#", pad_timestamp_hex(since_ms))),
            gt_sk: None,
            lte_sk: None,
            ascending: true,
            limit: MAX_THREAD_MESSAGES + 1,
        };
        let rows = self
            .kv
            .query_range(&format!("tmsg#{thread_id}"), &opts, current_time_ms())
            .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            out.push(
                serde_json::from_str(&row.value)
                    .map_err(|e| StoreError::Internal(e.to_string()))?,
            );
        }
        Ok(out)
    }

    async fn list_threads_for_participant(
        &self,
        bucket: &KeyHash,
        status: Option<DeliveryThreadStatus>,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
        let rows = self
            .kv
            .query_range(
                &format!("pthr#{}", bucket.0.to_hex()),
                &KvRangeOptions::ascending(256),
                current_time_ms(),
            )
            .await?;
        let mut out = Vec::new();
        for row in rows {
            let rec: DeliveryThreadRecord = serde_json::from_str(&row.value)
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if status.is_none_or(|s| rec.status == s) {
                out.push(rec);
            }
        }
        out.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        Ok(out)
    }

    async fn admit_rate_limit(
        &self,
        client_key: &str,
        limit_per_min: u32,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        if limit_per_min == 0 {
            return Ok(true);
        }
        let window_min = now_ms / 60_000;
        let expires_at = (window_min + 2).saturating_mul(60_000);
        let client_hash = hex::encode(Sha256::digest(client_key.as_bytes()));
        let res = self
            .kv
            .atomic_add_bounded(
                &format!("rl#{client_hash}#{window_min}"),
                "_",
                1,
                0,
                limit_per_min as i64,
                now_ms,
                Some(expires_at),
            )
            .await?;
        Ok(res.is_some())
    }

    async fn get_or_init_relay_signing_key(
        &self,
        key_json_if_absent: &str,
    ) -> Result<String, StoreError> {
        let now_ms = current_time_ms();
        if let Some(existing) = self.kv.get("sys#receipt_signing_key", "_", now_ms).await? {
            return Ok(existing.value);
        }
        if self
            .kv
            .put_if_absent(
                "sys#receipt_signing_key",
                "_",
                key_json_if_absent,
                now_ms,
                None,
            )
            .await?
        {
            return Ok(key_json_if_absent.to_owned());
        }
        if let Some(winner) = self.kv.get("sys#receipt_signing_key", "_", now_ms).await? {
            return Ok(winner.value);
        }
        Ok(key_json_if_absent.to_owned())
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError> {
        let Some(ref obj) = self.objects else {
            return Err(StoreError::Internal(
                "ObjectStore is required for direct blob bytes in KVS mode".into(),
            ));
        };
        obj.put(&format!("blobs/{}", blob_id.0.to_hex()), data)
            .await
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(ref obj) = self.objects else {
            return Ok(None);
        };
        obj.get(&format!("blobs/{}", blob_id.0.to_hex())).await
    }

    async fn purge_expired(&self, _now_ms: u64) -> Result<PurgeStats, StoreError> {
        // Native KVS TTL + read-time TTL filtering handles expiration without full scans.
        Ok(PurgeStats::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::DeliveryThreadMessageKind;
    use send_types::PublicJwk;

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
    async fn kv_relay_store_covers_claim_check_ttl_threads_and_sessions() {
        let kv = Arc::new(MemoryKvBackend::new());
        let objects = Arc::new(MemoryObjectStore::new());
        let store =
            KvRelayStore::new(kv.clone(), Some(objects.clone())).with_inline_envelope_max_bytes(64);

        let b1 = KeyHash(Digest32::from_bytes([1u8; 32]));
        let b2 = KeyHash(Digest32::from_bytes([2u8; 32]));
        let did = test_did();
        let now = current_time_ms();

        // Challenge single-use & TTL
        store.put_challenge("n1", &b1, now + 5_000).await.unwrap();
        assert!(store.consume_challenge("n1", &b1, now).await.unwrap());
        assert!(!store.consume_challenge("n1", &b1, now).await.unwrap());
        store
            .put_challenge("n_exp", &b1, now + 2_000)
            .await
            .unwrap();
        assert!(
            !store
                .consume_challenge("n_exp", &b1, now + 2_000)
                .await
                .unwrap()
        );

        // Claim Check offload (> 64 bytes) & per-bucket CC dedup
        let eid = EnvelopeId(Digest32::from_bytes([7u8; 32]));
        let large_cose = vec![0xAB; 128];
        let (acc1, dup1) = store
            .put_envelopes(&b1, vec![(eid, large_cose.clone())], now)
            .await
            .unwrap();
        assert_eq!(acc1, vec![eid]);
        assert!(dup1.is_empty());
        // Same envelope_id in another bucket (CC) must not collide
        let (acc2, _) = store
            .put_envelopes(&b2, vec![(eid, large_cose.clone())], now)
            .await
            .unwrap();
        assert_eq!(acc2, vec![eid]);
        let obj_key = format!("envelopes/{}/{}", b1.0.to_hex(), eid.0.to_hex());
        assert!(objects.get(&obj_key).await.unwrap().is_some());

        let inbox = store.list_inbox(&b1, 0, None).await.unwrap();
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].cose_bytes, large_cose);
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 1);

        assert_eq!(store.ack_envelopes(&b1, &[eid]).await.unwrap(), vec![eid]);
        assert!(objects.get(&obj_key).await.unwrap().is_none());
        assert_eq!(store.count_inbox(&b1).await.unwrap(), 0);

        // Delegated session roundtrip
        let drec = DelegatedSessionRecord {
            did: did.clone(),
            bucket: b1,
            actor_did: did.clone(),
            actor_bucket: b2,
            signing_key_id: "#agent-1".into(),
            delegation_digest: Digest32::from_bytes([9u8; 32]),
            scopes: HashSet::from([DelegationScope::InboxRead]),
            expires_at_ms: 999_999_999_999_999,
        };
        store
            .put_delegated_session("sdd_sess_del", drec)
            .await
            .unwrap();
        assert!(
            store
                .get_delegated_session("sdd_sess_del", 1000)
                .await
                .unwrap()
                .is_some()
        );
        store
            .delete_delegated_session("sdd_sess_del")
            .await
            .unwrap();
        assert!(
            store
                .get_delegated_session("sdd_sess_del", 1000)
                .await
                .unwrap()
                .is_none()
        );

        // Threads & participant reverse index
        let trec = DeliveryThreadRecord {
            thread_id: "thr-1".into(),
            procedure: "tax-filing".into(),
            participants: vec![b1],
            status: DeliveryThreadStatus::Submitted,
            created_at: 100,
            updated_at: 100,
        };
        assert_eq!(
            store.create_thread(trec, None).await.unwrap(),
            ThreadCreateOutcome::Created
        );
        let msg = DeliveryThreadMessage {
            message_id: "m1".into(),
            thread_id: "thr-1".into(),
            sender_bucket: b1,
            kind: DeliveryThreadMessageKind::Handoff,
            envelope: "sdd1:abc".into(),
            created_at: 200,
        };
        assert!(matches!(
            store
                .append_thread_message(msg, DeliveryThreadStatus::Escalated, Some(b2))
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
        assert_eq!(
            store.list_thread_messages("thr-1", 0).await.unwrap().len(),
            1
        );

        // Rate limit
        assert!(store.admit_rate_limit("1.2.3.4", 2, 120_000).await.unwrap());
        assert!(store.admit_rate_limit("1.2.3.4", 2, 120_001).await.unwrap());
        assert!(!store.admit_rate_limit("1.2.3.4", 2, 120_002).await.unwrap());

        // Signing key persistence
        assert_eq!(
            store.get_or_init_relay_signing_key("key-1").await.unwrap(),
            "key-1"
        );
        assert_eq!(
            store.get_or_init_relay_signing_key("key-2").await.unwrap(),
            "key-1"
        );
    }

    #[tokio::test]
    async fn kv_relay_store_passes_full_contract_suite() {
        let kv = Arc::new(MemoryKvBackend::new());
        let objects = Arc::new(MemoryObjectStore::new());
        let store = KvRelayStore::new(kv, Some(objects));
        crate::store::tests::run_relay_store_contract_suite(&store, false, true).await;
    }

    struct FailingObjectStore;

    #[async_trait]
    impl ObjectStore for FailingObjectStore {
        async fn put(&self, _key: &str, _bytes: Vec<u8>) -> Result<(), StoreError> {
            Err(StoreError::Internal(
                "simulated object store failure".into(),
            ))
        }
        async fn get(&self, _key: &str) -> Result<Option<Vec<u8>>, StoreError> {
            Ok(None)
        }
        async fn delete(&self, _key: &str) -> Result<bool, StoreError> {
            Ok(false)
        }
    }

    #[tokio::test]
    async fn memory_kv_backend_and_doc_id_encoding_edge_cases() {
        // Short & >250-char Firestore doc ID encoding
        let short_id = encode_firestore_doc_id("pk", "sk");
        assert!(short_id.contains('.'));
        assert!(!short_id.contains("h_"));
        let long_pk = "x".repeat(300);
        let long_id = encode_firestore_doc_id(&long_pk, "sk");
        assert!(long_id.starts_with("h_"));
        assert!(long_id.len() < 80);

        let kv = MemoryKvBackend::new();
        // Missing gets / deletes
        assert!(kv.get("missing", "_", 100).await.unwrap().is_none());
        assert!(
            kv.get_and_delete("missing", "_", 100)
                .await
                .unwrap()
                .is_none()
        );
        assert!(!kv.delete("missing", "_").await.unwrap());
        assert!(!kv.delete_if_rev("missing", "_", 1).await.unwrap());
        assert!(
            kv.query_range("missing", &KvRangeOptions::ascending(10), 100)
                .await
                .unwrap()
                .is_empty()
        );

        // put_if_absent, expiry cleanup on get, overwrite after expiry
        assert!(
            kv.put_if_absent("p", "a", "v1", 100, Some(200))
                .await
                .unwrap()
        );
        assert!(
            !kv.put_if_absent("p", "a", "v2", 150, Some(300))
                .await
                .unwrap()
        );
        assert!(kv.get("p", "missing", 150).await.unwrap().is_none());
        assert!(kv.get("p", "a", 200).await.unwrap().is_none());
        assert!(
            kv.put_if_absent("p", "a", "v2", 200, Some(500))
                .await
                .unwrap()
        );

        // compare_and_swap rev=0 live vs absent, rev mismatch, rev match
        assert!(
            !kv.compare_and_swap("p", "a", 0, "nope", 250, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("p", "b", 0, "vb", 250, None)
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("p", "missing", 1, "nope", 250, None)
                .await
                .unwrap()
        );
        assert!(
            !kv.compare_and_swap("p", "b", 99, "nope", 250, None)
                .await
                .unwrap()
        );
        assert!(
            kv.compare_and_swap("p", "b", 1, "vb2", 250, None)
                .await
                .unwrap()
        );
        assert_eq!(kv.get("p", "b", 250).await.unwrap().unwrap().rev, 2);

        // delete_if_rev mismatch vs match
        assert!(!kv.delete_if_rev("p", "b", 1).await.unwrap());
        assert!(kv.delete_if_rev("p", "b", 2).await.unwrap());

        // get_and_delete expired vs live
        assert!(
            kv.put_if_absent("exp", "1", "v", 100, Some(150))
                .await
                .unwrap()
        );
        assert!(kv.get_and_delete("exp", "1", 200).await.unwrap().is_none());

        // query_range ascending & descending & bounds & expiry pruning
        assert!(kv.put_if_absent("rng", "01", "a", 100, None).await.unwrap());
        assert!(
            kv.put_if_absent("rng", "02", "b", 100, Some(150))
                .await
                .unwrap()
        );
        assert!(kv.put_if_absent("rng", "03", "c", 100, None).await.unwrap());
        assert!(kv.put_if_absent("rng", "04", "d", 100, None).await.unwrap());
        let desc = kv
            .query_range(
                "rng",
                &KvRangeOptions {
                    gte_sk: Some("01".into()),
                    gt_sk: Some("01".into()),
                    lte_sk: Some("04".into()),
                    ascending: false,
                    limit: 2,
                },
                200,
            )
            .await
            .unwrap();
        assert_eq!(desc.len(), 2);
        assert_eq!(desc[0].sk, "04");
        assert_eq!(desc[1].sk, "03");

        // All-expired partition pruned on query_range
        assert!(
            kv.put_if_absent("allexp", "1", "x", 100, Some(150))
                .await
                .unwrap()
        );
        assert!(
            kv.query_range("allexp", &KvRangeOptions::ascending(10), 200)
                .await
                .unwrap()
                .is_empty()
        );

        // atomic_add_bounded: bounds, underflow, overflow
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", 5, 0, 10, 100, None)
                .await
                .unwrap(),
            Some(5)
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", -6, 0, 10, 100, None)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            kv.atomic_add_bounded("cnt", "_", i64::MAX, 0, i64::MAX, 100, None)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn kv_relay_store_reconciliation_no_object_store_and_rollback() {
        let now = current_time_ms();
        let b1 = KeyHash(Digest32::from_bytes([0xA1; 32]));
        let b2 = KeyHash(Digest32::from_bytes([0xA2; 32]));

        // 1. Without ObjectStore: put_blob_bytes errors, get_blob_bytes returns None, large envelope stays inline
        let kv_no_obj = Arc::new(MemoryKvBackend::new());
        let store_no_obj: KvRelayStore<MemoryKvBackend, MemoryObjectStore> =
            KvRelayStore::new(kv_no_obj, None).with_inline_envelope_max_bytes(16);
        let bid = BlobId(Digest32::from_bytes([0xB1; 32]));
        assert!(
            store_no_obj
                .put_blob_bytes(&bid, b"abc".to_vec())
                .await
                .is_err()
        );
        assert!(store_no_obj.get_blob_bytes(&bid).await.unwrap().is_none());
        let eid = EnvelopeId(Digest32::from_bytes([0xC1; 32]));
        let big = vec![0x55; 64];
        let (acc, _) = store_no_obj
            .put_envelopes(&b1, vec![(eid, big.clone())], now)
            .await
            .unwrap();
        assert_eq!(acc, vec![eid]);
        let listed = store_no_obj.list_inbox(&b1, 0, None).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].cose_bytes, big);

        // 2. Claim-check object put failure rolls back dedup key & inbox count
        let kv_fail = Arc::new(MemoryKvBackend::new());
        let store_fail = KvRelayStore::new(kv_fail, Some(Arc::new(FailingObjectStore)))
            .with_inline_envelope_max_bytes(8);
        assert!(
            store_fail
                .put_envelopes(&b1, vec![(eid, vec![1; 32])], now)
                .await
                .is_err()
        );
        assert_eq!(store_fail.count_inbox(&b1).await.unwrap(), 0);

        // 3. Reconcile inbox count after counter drift (stale counter >= max_inbox_envelopes)
        let kv_rec = Arc::new(MemoryKvBackend::new());
        let obj_rec = Arc::new(MemoryObjectStore::new());
        let store_rec = KvRelayStore::new(kv_rec.clone(), Some(obj_rec.clone()))
            .with_max_inbox_envelopes(2)
            .with_inline_envelope_max_bytes(16);
        // Artificially inflate inbox_cnt# to 2 while inbox is actually empty
        kv_rec
            .put_if_absent(
                &format!("inbox_cnt#{}", b1.0.to_hex()),
                "_",
                "{\"value\":2}",
                now,
                None,
            )
            .await
            .unwrap();
        let eid1 = EnvelopeId(Digest32::from_bytes([0xD1; 32]));
        let (acc_rec, _) = store_rec
            .put_envelopes(&b1, vec![(eid1, vec![0x77; 48])], now)
            .await
            .unwrap();
        assert_eq!(acc_rec, vec![eid1]);
        assert_eq!(store_rec.count_inbox(&b1).await.unwrap(), 1);

        // Missing object in ObjectStore is skipped gracefully during list_inbox
        let obj_key = format!("envelopes/{}/{}", b1.0.to_hex(), eid1.0.to_hex());
        assert!(obj_rec.delete(&obj_key).await.unwrap());
        assert!(store_rec.list_inbox(&b1, 0, None).await.unwrap().is_empty());

        // 4. Reconcile owner quota after stale quota# exceeds max_owner_bytes
        kv_rec
            .put_if_absent(
                &format!("quota#{}", b2.0.to_hex()),
                "_",
                "{\"value\":500}",
                now,
                None,
            )
            .await
            .unwrap();
        // Live owner_blob only has 30 bytes
        let bid_live = BlobId(Digest32::from_bytes([0xE1; 32]));
        kv_rec
            .put_if_absent(
                &format!("owner_blob#{}", b2.0.to_hex()),
                &bid_live.0.to_hex(),
                "{\"size_bytes\":30}",
                now,
                None,
            )
            .await
            .unwrap();
        let bid_new = BlobId(Digest32::from_bytes([0xE2; 32]));
        assert_eq!(
            store_rec
                .reserve_blob(&bid_new, &b2, 50, 100, &[b1], None)
                .await
                .unwrap(),
            BlobOutcome::Stored
        );
    }
}
