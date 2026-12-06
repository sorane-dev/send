// SPDX-License-Identifier: MIT OR Apache-2.0
//! SQLite-backed RelayStore implementation using bundled rusqlite.

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use send_relay_core::store::{
    AccountBindingRecord, AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome, BlobMeta,
    BlobOutcome, DEFAULT_DELIVERY_TTL_MS, DelegatedSessionRecord, DeliveryReceiptRecord,
    DeliveryThreadMessage, DeliveryThreadRecord, DeliveryThreadStatus, MAX_ENVELOPES_PER_BUCKET,
    MAX_SUBS_PER_BUCKET, MAX_THREAD_MESSAGES, MAX_THREAD_PARTICIPANTS, NotificationSubscription,
    PurgeStats, RelayStore, StorageBucketRecord, StoreError, StoredEnvelope, ThreadAppendOutcome,
    ThreadCreateOutcome,
};
use send_types::{
    AliasBindingRecord, BlobId, DeliveryReceiptCredential, DidJwk, EndpointManifest, EnvelopeId,
    KeyHash,
};
use std::path::Path;
use std::sync::Mutex;

pub struct SqliteRelayStore {
    conn: Mutex<Connection>,
}

impl SqliteRelayStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS manifests (
                key_hash TEXT PRIMARY KEY,
                seq INTEGER NOT NULL,
                json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS challenges (
                nonce TEXT PRIMARY KEY,
                bucket TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY,
                did TEXT NOT NULL,
                bucket TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delegated_sessions (
                token TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                expires_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS envelopes (
                envelope_id TEXT NOT NULL,
                recipient_bucket TEXT NOT NULL,
                cose_bytes BLOB NOT NULL,
                received_at INTEGER NOT NULL,
                PRIMARY KEY (recipient_bucket, envelope_id)
            );
            CREATE INDEX IF NOT EXISTS idx_envelopes_bucket_cursor ON envelopes(recipient_bucket, received_at, envelope_id);
            CREATE TABLE IF NOT EXISTS blob_meta (
                blob_id TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                recipients_json TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                expires_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_blob_meta_owner ON blob_meta(owner);
            CREATE TABLE IF NOT EXISTS notifications (
                subscription_id TEXT NOT NULL,
                recipient_bucket TEXT NOT NULL,
                record_json TEXT NOT NULL,
                PRIMARY KEY (recipient_bucket, subscription_id)
            );
            CREATE INDEX IF NOT EXISTS idx_notifications_bucket ON notifications(recipient_bucket);
            CREATE TABLE IF NOT EXISTS receipts (
                envelope_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS aliases (
                alias_key TEXT PRIMARY KEY,
                did TEXT NOT NULL,
                record_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS accounts (
                subject TEXT PRIMARY KEY,
                record_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS storage_buckets (
                owner TEXT NOT NULL,
                storage_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                PRIMARY KEY (owner, storage_id)
            );
            CREATE TABLE IF NOT EXISTS oid4vp_nonces (
                nonce TEXT PRIMARY KEY,
                expires_at INTEGER NOT NULL DEFAULT 9223372036854775807
            );
            CREATE TABLE IF NOT EXISTS blob_data (
                blob_id TEXT PRIMARY KEY,
                data BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delivery_threads (
                thread_id TEXT PRIMARY KEY,
                record_json TEXT NOT NULL,
                status TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS delivery_thread_messages (
                message_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                record_json TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                PRIMARY KEY (thread_id, message_id)
            );
            CREATE INDEX IF NOT EXISTS idx_delivery_thread_messages_time
                ON delivery_thread_messages(thread_id, created_at);
            CREATE TABLE IF NOT EXISTS sys_keys (
                name TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            ",
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

fn read_receipts(
    conn: &rusqlite::Connection,
    envelope_id: &str,
    recipient: Option<KeyHash>,
) -> Result<Vec<DeliveryReceiptRecord>, StoreError> {
    let selector = recipient.map_or_else(
        || format!("{envelope_id}:*"),
        |bucket| format!("{envelope_id}:{}", bucket.0.to_hex()),
    );
    let mut stmt = conn.prepare("SELECT record_json FROM receipts WHERE envelope_id = ?1 OR envelope_id GLOB ?2 ORDER BY envelope_id DESC")
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    let rows = stmt
        .query_map(params![envelope_id, selector], |row| {
            row.get::<_, String>(0)
        })
        .map_err(|error| StoreError::Internal(error.to_string()))?;
    let mut records = std::collections::HashMap::new();
    for row in rows {
        let json = row.map_err(|error| StoreError::Internal(error.to_string()))?;
        let record: DeliveryReceiptRecord =
            serde_json::from_str(&json).map_err(|error| StoreError::Internal(error.to_string()))?;
        if recipient.is_none_or(|bucket| record.recipient_bucket == bucket) {
            records.entry(record.recipient_bucket).or_insert(record);
        }
    }
    Ok(records.into_values().collect())
}

#[async_trait]
impl RelayStore for SqliteRelayStore {
    async fn put_manifest(
        &self,
        key_hash: &KeyHash,
        manifest: &EndpointManifest,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let existing_seq: Option<u64> = conn
            .query_row(
                "SELECT seq FROM manifests WHERE key_hash = ?1",
                params![key_hash.0.to_hex()],
                |r| r.get::<_, i64>(0).map(|v| v as u64),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if existing_seq.is_some_and(|s| manifest.seq <= s) {
            return Ok(false);
        }
        let json =
            serde_json::to_string(manifest).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO manifests (key_hash, seq, json) VALUES (?1, ?2, ?3)
             ON CONFLICT(key_hash) DO UPDATE SET seq = excluded.seq, json = excluded.json",
            params![key_hash.0.to_hex(), manifest.seq as i64, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(true)
    }

    async fn get_manifest(
        &self,
        key_hash: &KeyHash,
    ) -> Result<Option<EndpointManifest>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT json FROM manifests WHERE key_hash = ?1",
                params![key_hash.0.to_hex()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn put_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO challenges (nonce, bucket, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(nonce) DO UPDATE SET bucket = excluded.bucket, expires_at = excluded.expires_at",
            params![nonce, bucket.0.to_hex(), expires_at as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn consume_challenge(
        &self,
        nonce: &str,
        bucket: &KeyHash,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        self.conn
            .lock()
            .unwrap()
            .execute(
                "DELETE FROM challenges WHERE nonce = ?1 AND bucket = ?2 AND expires_at > ?3",
                params![nonce, bucket.0.to_hex(), now_ms as i64],
            )
            .map(|changed| changed == 1)
            .map_err(|error| StoreError::Internal(error.to_string()))
    }

    async fn put_session(
        &self,
        token: &str,
        did: &DidJwk,
        bucket: &KeyHash,
        expires_at: u64,
    ) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sessions (token, did, bucket, expires_at) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(token) DO UPDATE SET did = excluded.did, bucket = excluded.bucket, expires_at = excluded.expires_at",
            params![token, did.as_str(), bucket.0.to_hex(), expires_at as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn get_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<(DidJwk, KeyHash)>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i64)> = conn
            .query_row(
                "SELECT did, bucket, expires_at FROM sessions WHERE token = ?1",
                params![token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((did_str, bucket_str, exp)) = row else {
            return Ok(None);
        };
        if (exp as u64) <= now_ms {
            conn.execute("DELETE FROM sessions WHERE token = ?1", params![token])
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(None);
        }
        let did: DidJwk = did_str
            .parse()
            .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?;
        let bucket = KeyHash(
            bucket_str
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
        let conn = self.conn.lock().unwrap();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO delegated_sessions (token, record_json, expires_at) VALUES (?1, ?2, ?3)
             ON CONFLICT(token) DO UPDATE SET record_json = excluded.record_json, expires_at = excluded.expires_at",
            params![token, json, record.expires_at_ms as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn get_delegated_session(
        &self,
        token: &str,
        now_ms: u64,
    ) -> Result<Option<DelegatedSessionRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT record_json, expires_at FROM delegated_sessions WHERE token = ?1",
                params![token],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((json, exp)) = row else {
            return Ok(None);
        };
        if (exp as u64) <= now_ms {
            conn.execute(
                "DELETE FROM delegated_sessions WHERE token = ?1",
                params![token],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(None);
        }
        serde_json::from_str(&json)
            .map(Some)
            .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn delete_delegated_session(&self, token: &str) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM delegated_sessions WHERE token = ?1",
            params![token],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let bucket_hex = recipient_bucket.0.to_hex();
        let cutoff = now_ms.saturating_sub(DEFAULT_DELIVERY_TTL_MS) as i64;
        tx.execute(
            "DELETE FROM envelopes WHERE recipient_bucket = ?1 AND received_at <= ?2",
            params![bucket_hex, cutoff],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let current_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM envelopes WHERE recipient_bucket = ?1",
                params![bucket_hex],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut pending = Vec::new();
        let mut seen = std::collections::HashSet::new();
        let mut duplicates = Vec::new();
        for (id, cose_bytes) in items {
            let id_hex = id.0.to_hex();
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT 1 FROM envelopes WHERE recipient_bucket = ?1 AND envelope_id = ?2",
                    params![bucket_hex, id_hex],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if exists.is_some() || !seen.insert(id) {
                duplicates.push(id);
            } else {
                pending.push((id, id_hex, cose_bytes));
            }
        }
        if (current_count as usize) + pending.len() > MAX_ENVELOPES_PER_BUCKET {
            return Err(StoreError::InboxQuotaExceeded);
        }
        let mut accepted = Vec::with_capacity(pending.len());
        for (id, id_hex, cose_bytes) in pending {
            tx.execute(
                "INSERT INTO envelopes (envelope_id, recipient_bucket, cose_bytes, received_at) VALUES (?1, ?2, ?3, ?4)",
                params![id_hex, bucket_hex, cose_bytes, now_ms as i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            accepted.push(id);
        }
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok((accepted, duplicates))
    }

    async fn list_inbox(
        &self,
        recipient_bucket: &KeyHash,
        since_ms: u64,
        cursor: Option<(u64, EnvelopeId)>,
    ) -> Result<Vec<StoredEnvelope>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT envelope_id, cose_bytes, received_at FROM envelopes
                 WHERE recipient_bucket = ?1 AND received_at >= ?2 AND (received_at, envelope_id) > (?3, ?4)
                 ORDER BY received_at ASC, envelope_id ASC LIMIT ?5",
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let (after_time, after_id) = cursor.map_or((-1, String::new()), |(time, id)| {
            (time as i64, id.0.to_hex())
        });
        let rows = stmt
            .query_map(
                params![
                    recipient_bucket.0.to_hex(),
                    since_ms as i64,
                    after_time,
                    after_id,
                    (send_relay_core::store::INBOX_PAGE_SIZE + 1) as i64
                ],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let (id_hex, cose_bytes, received_at) =
                row.map_err(|e| StoreError::Internal(e.to_string()))?;
            let id = EnvelopeId(
                id_hex
                    .parse()
                    .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
            );
            out.push(StoredEnvelope {
                envelope_id: id,
                recipient_bucket: *recipient_bucket,
                cose_bytes,
                received_at: received_at as u64,
            });
        }
        Ok(out)
    }

    async fn has_envelope(
        &self,
        bucket: &KeyHash,
        envelope: &EnvelopeId,
    ) -> Result<bool, StoreError> {
        self.conn.lock().unwrap().query_row(
            "SELECT EXISTS(SELECT 1 FROM envelopes WHERE recipient_bucket = ?1 AND envelope_id = ?2)",
            params![bucket.0.to_hex(), envelope.0.to_hex()], |row| row.get(0),
        ).map_err(|error| StoreError::Internal(error.to_string()))
    }

    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let bucket_hex = recipient_bucket.0.to_hex();
        let mut removed = Vec::new();
        for id in ids {
            let changed = conn
                .execute(
                    "DELETE FROM envelopes WHERE envelope_id = ?1 AND recipient_bucket = ?2",
                    params![id.0.to_hex(), bucket_hex],
                )
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if changed > 0 {
                removed.push(*id);
            }
        }
        Ok(removed)
    }

    async fn count_inbox(&self, recipient_bucket: &KeyHash) -> Result<usize, StoreError> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM envelopes WHERE recipient_bucket = ?1",
                params![recipient_bucket.0.to_hex()],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(count.max(0) as usize)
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
        let conn = self.conn.lock().unwrap();
        let blob_hex = blob_id.0.to_hex();
        let owner_hex = owner.0.to_hex();
        let existing: Option<(String, String)> = conn
            .query_row(
                "SELECT owner, recipients_json FROM blob_meta WHERE blob_id = ?1",
                params![blob_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if let Some((existing_owner, rec_json)) = existing {
            if existing_owner != owner_hex {
                return Ok(BlobOutcome::Conflict);
            }
            let mut rec_list: Vec<KeyHash> = serde_json::from_str(&rec_json).unwrap_or_default();
            for r in recipients {
                if !rec_list.contains(r) {
                    rec_list.push(*r);
                }
            }
            conn.execute(
                "UPDATE blob_meta SET recipients_json = ?2 WHERE blob_id = ?1",
                params![blob_hex, serde_json::to_string(&rec_list).unwrap()],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(BlobOutcome::Duplicate);
        }

        let used: i64 = conn
            .query_row(
                "SELECT COALESCE(SUM(size_bytes), 0) FROM blob_meta WHERE owner = ?1",
                params![owner_hex],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if (used as u64).saturating_add(size_bytes) > max_owner_bytes {
            return Ok(BlobOutcome::QuotaExceeded);
        }
        let rec_json =
            serde_json::to_string(recipients).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO blob_meta (blob_id, owner, recipients_json, size_bytes, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![blob_hex, owner_hex, rec_json, size_bytes as i64, expires_at.map(|v| v as i64)],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(BlobOutcome::Stored)
    }

    async fn get_blob_meta(&self, blob_id: &BlobId) -> Result<Option<BlobMeta>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, String, i64, Option<i64>)> = conn
            .query_row(
                "SELECT owner, recipients_json, size_bytes, expires_at FROM blob_meta WHERE blob_id = ?1",
                params![blob_id.0.to_hex()],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((owner_hex, rec_json, size_bytes, expires_at)) = row else {
            return Ok(None);
        };
        let owner = KeyHash(
            owner_hex
                .parse()
                .map_err(|e: send_types::TypeError| StoreError::Internal(e.to_string()))?,
        );
        let recipients: Vec<KeyHash> = serde_json::from_str(&rec_json).unwrap_or_default();
        Ok(Some(BlobMeta {
            owner,
            recipients,
            size_bytes: size_bytes as u64,
            expires_at: expires_at.map(|v| v as u64),
        }))
    }

    async fn ack_blob_recipient(
        &self,
        blob_id: &BlobId,
        caller: &KeyHash,
    ) -> Result<BlobAckOutcome, StoreError> {
        let conn = self.conn.lock().unwrap();
        let blob_hex = blob_id.0.to_hex();
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT owner, recipients_json FROM blob_meta WHERE blob_id = ?1",
                params![blob_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((owner_hex, rec_json)) = row else {
            return Ok(BlobAckOutcome::NotFound);
        };
        if owner_hex == caller.0.to_hex() {
            conn.execute(
                "DELETE FROM blob_meta WHERE blob_id = ?1",
                params![blob_hex],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            conn.execute(
                "DELETE FROM blob_data WHERE blob_id = ?1",
                params![blob_hex],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(BlobAckOutcome::Deleted);
        }
        let mut recs: Vec<KeyHash> = serde_json::from_str(&rec_json).unwrap_or_default();
        let before = recs.len();
        recs.retain(|r| r != caller);
        if recs.len() == before {
            return Ok(BlobAckOutcome::Forbidden);
        }
        if recs.is_empty() {
            conn.execute(
                "DELETE FROM blob_meta WHERE blob_id = ?1",
                params![blob_hex],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            conn.execute(
                "DELETE FROM blob_data WHERE blob_id = ?1",
                params![blob_hex],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
            return Ok(BlobAckOutcome::Deleted);
        }
        conn.execute(
            "UPDATE blob_meta SET recipients_json = ?2 WHERE blob_id = ?1",
            params![blob_hex, serde_json::to_string(&recs).unwrap()],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(BlobAckOutcome::Retained)
    }

    async fn delete_blob(&self, blob_id: &BlobId) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let blob_hex = blob_id.0.to_hex();
        let changed = conn
            .execute(
                "DELETE FROM blob_meta WHERE blob_id = ?1",
                params![blob_hex],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "DELETE FROM blob_data WHERE blob_id = ?1",
            params![blob_hex],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
    }

    async fn put_subscription(&self, sub: NotificationSubscription) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let bucket_hex = sub.recipient_bucket.0.to_hex();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM notifications WHERE recipient_bucket = ?1 AND subscription_id = ?2",
                params![bucket_hex, sub.subscription_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if exists.is_none() {
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM notifications WHERE recipient_bucket = ?1",
                    params![bucket_hex],
                    |r| r.get(0),
                )
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if (count as usize) >= MAX_SUBS_PER_BUCKET {
                return Ok(false);
            }
        }
        let json = serde_json::to_string(&sub).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO notifications (subscription_id, recipient_bucket, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(recipient_bucket, subscription_id) DO UPDATE SET record_json = excluded.record_json",
            params![sub.subscription_id, bucket_hex, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(true)
    }

    async fn list_subscriptions(
        &self,
        bucket: &KeyHash,
    ) -> Result<Vec<NotificationSubscription>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT record_json FROM notifications WHERE recipient_bucket = ?1")
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![bucket.0.to_hex()], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| StoreError::Internal(e.to_string()))?;
            out.push(serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string()))?);
        }
        Ok(out)
    }

    async fn delete_subscription(
        &self,
        bucket: &KeyHash,
        subscription_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "DELETE FROM notifications WHERE subscription_id = ?1 AND recipient_bucket = ?2",
                params![subscription_id, bucket.0.to_hex()],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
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
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let env_hex = envelope_id.0.to_hex();
        let key = format!("{env_hex}:{}", recipient_bucket.0.to_hex());
        let existing = read_receipts(&tx, &env_hex, Some(recipient_bucket))?
            .into_iter()
            .next();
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
        let json = serde_json::to_string(&rec).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO receipts (envelope_id, record_json) VALUES (?1, ?2)
             ON CONFLICT(envelope_id) DO UPDATE SET record_json = excluded.record_json",
            params![key, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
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
        read_receipts(
            &self.conn.lock().unwrap(),
            &envelope_id.0.to_hex(),
            recipient,
        )
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let existing: Option<String> = tx
            .query_row(
                "SELECT record_json FROM aliases WHERE alias_key = ?1",
                params![record.alias_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        if let Some(existing) = existing {
            let current: AliasBindingRecord = serde_json::from_str(&existing)
                .map_err(|error| StoreError::Internal(error.to_string()))?;
            if !send_relay_core::store::can_replace_alias(&current, &record) {
                return Ok(AliasBindOutcome::Conflict {
                    existing_did: current.did,
                });
            }
        }
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO aliases (alias_key, did, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(alias_key) DO UPDATE SET did = excluded.did, record_json = excluded.record_json",
            params![record.alias_key, record.did.as_str(), json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        Ok(AliasBindOutcome::Bound(record))
    }

    async fn replace_alias_if_current(
        &self,
        previous: &AliasBindingRecord,
        next: AliasBindingRecord,
    ) -> Result<bool, StoreError> {
        if previous.alias_key != next.alias_key {
            return Ok(false);
        }
        let conn = self.conn.lock().unwrap();
        let existing: Option<String> = conn
            .query_row(
                "SELECT record_json FROM aliases WHERE alias_key = ?1",
                params![previous.alias_key],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        let Some(json) = existing else {
            return Ok(false);
        };
        let current: AliasBindingRecord =
            serde_json::from_str(&json).map_err(|error| StoreError::Internal(error.to_string()))?;
        if &current != previous {
            return Ok(false);
        }
        let replacement = serde_json::to_string(&next)
            .map_err(|error| StoreError::Internal(error.to_string()))?;
        conn.execute("UPDATE aliases SET did = ?2, record_json = ?3 WHERE alias_key = ?1 AND record_json = ?4",
            params![next.alias_key, next.did.as_str(), replacement, json],
        ).map(|changed| changed == 1).map_err(|error| StoreError::Internal(error.to_string()))
    }

    async fn force_bind_alias(
        &self,
        record: AliasBindingRecord,
    ) -> Result<AliasBindingRecord, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO aliases (alias_key, did, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(alias_key) DO UPDATE SET did = excluded.did, record_json = excluded.record_json",
            params![record.alias_key, record.did.as_str(), json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(record)
    }

    async fn get_alias(&self, alias_key: &str) -> Result<Option<AliasBindingRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM aliases WHERE alias_key = ?1",
                params![alias_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn bind_account(&self, record: AccountBindingRecord) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO accounts (subject, record_json) VALUES (?1, ?2)
             ON CONFLICT(subject) DO UPDATE SET record_json = excluded.record_json",
            params![record.subject, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn get_account(&self, subject: &str) -> Result<Option<AccountBindingRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM accounts WHERE subject = ?1",
                params![subject],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn put_storage_bucket(&self, record: StorageBucketRecord) -> Result<(), StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let owner_hex = record.owner.0.to_hex();
        if record.is_default {
            let mut stmt = tx
                .prepare("SELECT storage_id, record_json FROM storage_buckets WHERE owner = ?1")
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let existing: Vec<(String, String)> = stmt
                .query_map(params![owner_hex], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| StoreError::Internal(e.to_string()))?
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            drop(stmt);
            for (sid, raw_json) in existing {
                if sid == record.storage_id {
                    continue;
                }
                if let Ok(mut rec) = serde_json::from_str::<StorageBucketRecord>(&raw_json)
                    && rec.is_default
                {
                    rec.is_default = false;
                    if let Ok(updated) = serde_json::to_string(&rec) {
                        tx.execute(
                            "UPDATE storage_buckets SET record_json = ?3 WHERE owner = ?1 AND storage_id = ?2",
                            params![owner_hex, sid, updated],
                        )
                        .map_err(|e| StoreError::Internal(e.to_string()))?;
                    }
                }
            }
        }
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO storage_buckets (owner, storage_id, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(owner, storage_id) DO UPDATE SET record_json = excluded.record_json",
            params![owner_hex, record.storage_id, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn list_storage_buckets(
        &self,
        owner: &KeyHash,
    ) -> Result<Vec<StorageBucketRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT record_json FROM storage_buckets WHERE owner = ?1")
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![owner.0.to_hex()], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            let s = r.map_err(|e| StoreError::Internal(e.to_string()))?;
            out.push(serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string()))?);
        }
        out.sort_by_key(|r: &StorageBucketRecord| r.created_at);
        Ok(out)
    }

    async fn get_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<Option<StorageBucketRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM storage_buckets WHERE owner = ?1 AND storage_id = ?2",
                params![owner.0.to_hex(), storage_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn delete_storage_bucket(
        &self,
        owner: &KeyHash,
        storage_id: &str,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "DELETE FROM storage_buckets WHERE owner = ?1 AND storage_id = ?2",
                params![owner.0.to_hex(), storage_id],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
    }

    async fn delete_alias(
        &self,
        alias_key: &str,
        requester_did: &DidJwk,
    ) -> Result<AliasDeleteOutcome, StoreError> {
        let conn = self.conn.lock().unwrap();
        let existing_did: Option<String> = conn
            .query_row(
                "SELECT did FROM aliases WHERE alias_key = ?1",
                params![alias_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some(did_str) = existing_did else {
            return Ok(AliasDeleteOutcome::NotFound);
        };
        if did_str != requester_did.as_str() {
            return Ok(AliasDeleteOutcome::Forbidden);
        }
        conn.execute(
            "DELETE FROM aliases WHERE alias_key = ?1",
            params![alias_key],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(AliasDeleteOutcome::Deleted)
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO oid4vp_nonces (nonce, expires_at) VALUES (?1, ?2)",
                params![nonce, i64::MAX],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
    }

    async fn record_oid4vp_nonce_with_ttl(
        &self,
        nonce: &str,
        expires_at_ms: u64,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "DELETE FROM oid4vp_nonces WHERE nonce = ?1 AND expires_at <= ?2",
            params![nonce, now_ms as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO oid4vp_nonces (nonce, expires_at) VALUES (?1, ?2)",
                params![nonce, expires_at_ms.min(i64::MAX as u64) as i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
    }

    async fn create_thread(
        &self,
        mut record: DeliveryThreadRecord,
        initial_message: Option<DeliveryThreadMessage>,
    ) -> Result<ThreadCreateOutcome, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM delivery_threads WHERE thread_id = ?1",
                params![record.thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if exists.is_some() {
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
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        let status_str = serde_json::to_string(&record.status)
            .map_err(|e| StoreError::Internal(e.to_string()))?
            .trim_matches('"')
            .to_owned();
        tx.execute(
            "INSERT INTO delivery_threads (thread_id, record_json, status, updated_at) VALUES (?1, ?2, ?3, ?4)",
            params![record.thread_id, json, status_str, record.updated_at as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        if let Some(msg) = initial_message {
            let msg_json =
                serde_json::to_string(&msg).map_err(|e| StoreError::Internal(e.to_string()))?;
            tx.execute(
                "INSERT INTO delivery_thread_messages (message_id, thread_id, record_json, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![msg.message_id, msg.thread_id, msg_json, msg.created_at as i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(ThreadCreateOutcome::Created)
    }

    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<DeliveryThreadRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM delivery_threads WHERE thread_id = ?1",
                params![thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn append_thread_message(
        &self,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
        invite_bucket: Option<KeyHash>,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let row: Option<String> = tx
            .query_row(
                "SELECT record_json FROM delivery_threads WHERE thread_id = ?1",
                params![message.thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some(thread_json) = row else {
            return Ok(ThreadAppendOutcome::NotFound);
        };
        let mut thread: DeliveryThreadRecord =
            serde_json::from_str(&thread_json).map_err(|e| StoreError::Internal(e.to_string()))?;
        if !thread.participants.contains(&message.sender_bucket) {
            return Ok(ThreadAppendOutcome::Forbidden);
        }
        let has_msg: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM delivery_thread_messages WHERE thread_id = ?1 AND message_id = ?2",
                params![message.thread_id, message.message_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if has_msg.is_some() {
            return Ok(ThreadAppendOutcome::Appended {
                thread,
                duplicate: true,
            });
        }
        let msg_count: i64 = tx
            .query_row(
                "SELECT COUNT(*) FROM delivery_thread_messages WHERE thread_id = ?1",
                params![message.thread_id],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let adds_participant = invite_bucket
            .as_ref()
            .is_some_and(|b| !thread.participants.contains(b));
        if (msg_count as usize) >= MAX_THREAD_MESSAGES
            || (adds_participant && thread.participants.len() >= MAX_THREAD_PARTICIPANTS)
        {
            return Ok(ThreadAppendOutcome::Full);
        }
        if let Some(b) = invite_bucket
            && adds_participant
        {
            thread.participants.push(b);
        }
        thread.status = next_status;
        thread.updated_at = message.created_at;
        let msg_json =
            serde_json::to_string(&message).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO delivery_thread_messages (message_id, thread_id, record_json, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![message.message_id, message.thread_id, msg_json, message.created_at as i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let updated_json =
            serde_json::to_string(&thread).map_err(|e| StoreError::Internal(e.to_string()))?;
        let status_str = serde_json::to_string(&thread.status)
            .map_err(|e| StoreError::Internal(e.to_string()))?
            .trim_matches('"')
            .to_owned();
        tx.execute(
            "UPDATE delivery_threads SET record_json = ?1, status = ?2, updated_at = ?3 WHERE thread_id = ?4",
            params![updated_json, status_str, thread.updated_at as i64, thread.thread_id],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(ThreadAppendOutcome::Appended {
            thread,
            duplicate: false,
        })
    }

    async fn list_thread_messages(
        &self,
        thread_id: &str,
        since_ms: u64,
    ) -> Result<Vec<DeliveryThreadMessage>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT record_json FROM delivery_thread_messages
                 WHERE thread_id = ?1 AND created_at >= ?2 ORDER BY created_at ASC, message_id ASC",
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![thread_id, since_ms as i64], |r| {
                r.get::<_, String>(0)
            })
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let s = row.map_err(|e| StoreError::Internal(e.to_string()))?;
            out.push(serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string()))?);
        }
        Ok(out)
    }

    async fn list_threads_for_participant(
        &self,
        bucket: &KeyHash,
        status: Option<DeliveryThreadStatus>,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let jsons: Vec<String> = if let Some(st) = status {
            let status_str = serde_json::to_string(&st)
                .map_err(|e| StoreError::Internal(e.to_string()))?
                .trim_matches('"')
                .to_owned();
            let mut stmt = conn
                .prepare("SELECT record_json FROM delivery_threads WHERE status = ?1 ORDER BY updated_at DESC")
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map(params![status_str], |r| r.get::<_, String>(0))
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| StoreError::Internal(e.to_string()))?
        } else {
            let mut stmt = conn
                .prepare("SELECT record_json FROM delivery_threads ORDER BY updated_at DESC")
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| StoreError::Internal(e.to_string()))?
        };
        let mut out = Vec::new();
        for s in jsons {
            let rec: DeliveryThreadRecord =
                serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string()))?;
            if rec.participants.contains(bucket) {
                out.push(rec);
            }
        }
        Ok(out)
    }

    async fn get_or_init_relay_signing_key(
        &self,
        key_json_if_absent: &str,
    ) -> Result<String, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO sys_keys (name, value_json) VALUES ('receipt-signing-key', ?1)",
            params![key_json_if_absent],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let val: String = conn
            .query_row(
                "SELECT value_json FROM sys_keys WHERE name = 'receipt-signing-key'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(val)
    }

    async fn put_blob_bytes(&self, blob_id: &BlobId, data: Vec<u8>) -> Result<(), StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO blob_data (blob_id, data) VALUES (?1, ?2)
             ON CONFLICT(blob_id) DO UPDATE SET data = excluded.data",
            params![blob_id.0.to_hex(), data],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self.conn.lock().unwrap();
        conn.query_row(
            "SELECT data FROM blob_data WHERE blob_id = ?1",
            params![blob_id.0.to_hex()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn purge_expired(&self, now_ms: u64) -> Result<PurgeStats, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let now_i64 = now_ms as i64;
        let challenges = tx
            .execute(
                "DELETE FROM challenges WHERE expires_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let sessions = tx
            .execute(
                "DELETE FROM sessions WHERE expires_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?
            + tx.execute(
                "DELETE FROM delegated_sessions WHERE expires_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "DELETE FROM oid4vp_nonces WHERE expires_at <= ?1",
            params![now_i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let env_cutoff = now_ms.saturating_sub(DEFAULT_DELIVERY_TTL_MS) as i64;
        let envelopes = tx
            .execute(
                "DELETE FROM envelopes WHERE received_at <= ?1",
                params![env_cutoff],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "DELETE FROM blob_data WHERE blob_id IN (SELECT blob_id FROM blob_meta WHERE expires_at IS NOT NULL AND expires_at <= ?1)",
            params![now_i64],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let blobs = tx
            .execute(
                "DELETE FROM blob_meta WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                params![now_i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(PurgeStats {
            challenges,
            sessions,
            envelopes,
            blobs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use send_crypto::cose::Es256SigningKeyPair;
    use send_relay_core::store::{
        DelegatedSessionRecord, DeliveryThreadMessage, DeliveryThreadMessageKind,
        DeliveryThreadRecord, DeliveryThreadStatus, ThreadAppendOutcome, ThreadCreateOutcome,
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
}
