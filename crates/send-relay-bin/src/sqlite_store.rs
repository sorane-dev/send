// SPDX-License-Identifier: MIT OR Apache-2.0
//! SQLite-backed RelayStore implementation using bundled rusqlite.

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use send_relay_core::store::{
    AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome, BlobMeta, BlobOutcome,
    DeliveryReceiptRecord, MAX_SUBS_PER_BUCKET, MAX_THREAD_PARTICIPANTS, NotificationSubscription,
    RelayStore, StoreError, StoredEnvelope, ThreadAppendOutcome, ThreadCreateOutcome,
};
use send_types::{
    AliasBindingRecord, BlobId, DeliveryReceiptCredential, DeliveryThreadMessage,
    DeliveryThreadRecord, DeliveryThreadStatus, DidJwk, EndpointManifest, EnvelopeId, KeyHash,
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
            CREATE TABLE IF NOT EXISTS envelopes (
                envelope_id TEXT PRIMARY KEY,
                recipient_bucket TEXT NOT NULL,
                cose_bytes BLOB NOT NULL,
                received_at INTEGER NOT NULL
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
                subscription_id TEXT PRIMARY KEY,
                recipient_bucket TEXT NOT NULL,
                record_json TEXT NOT NULL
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
            CREATE TABLE IF NOT EXISTS threads (
                thread_id TEXT PRIMARY KEY,
                updated_at INTEGER NOT NULL,
                record_json TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS thread_messages (
                message_id TEXT PRIMARY KEY,
                thread_id TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                message_json TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_thread_messages_thread_created
                ON thread_messages (thread_id, created_at);
            CREATE TABLE IF NOT EXISTS thread_index (
                participant TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                PRIMARY KEY (participant, thread_id)
            );
            CREATE TABLE IF NOT EXISTS oid4vp_nonces (
                nonce TEXT PRIMARY KEY
            );
            CREATE TABLE IF NOT EXISTS blob_data (
                blob_id TEXT PRIMARY KEY,
                data BLOB NOT NULL
            );
            ",
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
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
        let conn = self.conn.lock().unwrap();
        let row: Option<(String, i64)> = conn
            .query_row(
                "SELECT bucket, expires_at FROM challenges WHERE nonce = ?1",
                params![nonce],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some((b, exp)) = row else {
            return Ok(false);
        };
        conn.execute("DELETE FROM challenges WHERE nonce = ?1", params![nonce])
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(b == bucket.0.to_hex() && (exp as u64) > now_ms)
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

    async fn put_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        items: Vec<(EnvelopeId, Vec<u8>)>,
        now_ms: u64,
    ) -> Result<(Vec<EnvelopeId>, Vec<EnvelopeId>), StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut accepted = Vec::new();
        let mut duplicates = Vec::new();
        let bucket_hex = recipient_bucket.0.to_hex();
        for (id, cose_bytes) in items {
            let id_hex = id.0.to_hex();
            let exists: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM envelopes WHERE envelope_id = ?1",
                    params![id_hex],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| StoreError::Internal(e.to_string()))?;
            if exists.is_some() {
                duplicates.push(id);
                continue;
            }
            conn.execute(
                "INSERT INTO envelopes (envelope_id, recipient_bucket, cose_bytes, received_at) VALUES (?1, ?2, ?3, ?4)",
                params![id_hex, bucket_hex, cose_bytes, now_ms as i64],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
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
        let changed = conn
            .execute(
                "DELETE FROM blob_meta WHERE blob_id = ?1",
                params![blob_id.0.to_hex()],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
    }

    async fn put_subscription(&self, sub: NotificationSubscription) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let bucket_hex = sub.recipient_bucket.0.to_hex();
        let exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM notifications WHERE subscription_id = ?1",
                params![sub.subscription_id],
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
             ON CONFLICT(subscription_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json",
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
        let conn = self.conn.lock().unwrap();
        let env_hex = envelope_id.0.to_hex();
        let existing_json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM receipts WHERE envelope_id = ?1",
                params![env_hex],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let existing: Option<DeliveryReceiptRecord> = existing_json
            .map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()?;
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
        let json = serde_json::to_string(&rec).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO receipts (envelope_id, record_json) VALUES (?1, ?2)
             ON CONFLICT(envelope_id) DO UPDATE SET record_json = excluded.record_json",
            params![env_hex, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(rec)
    }

    async fn get_receipt(
        &self,
        envelope_id: &EnvelopeId,
    ) -> Result<Option<DeliveryReceiptRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM receipts WHERE envelope_id = ?1",
                params![envelope_id.0.to_hex()],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        json.map(|s| serde_json::from_str(&s).map_err(|e| StoreError::Internal(e.to_string())))
            .transpose()
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let conn = self.conn.lock().unwrap();
        let existing_did: Option<String> = conn
            .query_row(
                "SELECT did FROM aliases WHERE alias_key = ?1",
                params![record.alias_key],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if let Some(did_str) = existing_did
            && did_str != record.did.as_str()
        {
            let parsed: DidJwk = did_str
                .parse()
                .map_err(|e| StoreError::Internal(format!("invalid stored did: {e}")))?;
            return Ok(AliasBindOutcome::Conflict {
                existing_did: parsed,
            });
        }
        let json =
            serde_json::to_string(&record).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute(
            "INSERT INTO aliases (alias_key, did, record_json) VALUES (?1, ?2, ?3)
             ON CONFLICT(alias_key) DO UPDATE SET did = excluded.did, record_json = excluded.record_json",
            params![record.alias_key, record.did.as_str(), json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(AliasBindOutcome::Bound(record))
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

    async fn create_thread(
        &self,
        thread: DeliveryThreadRecord,
    ) -> Result<ThreadCreateOutcome, StoreError> {
        if thread.participants.len() > MAX_THREAD_PARTICIPANTS {
            return Ok(ThreadCreateOutcome::TooManyParticipants);
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM threads WHERE thread_id = ?1",
                params![thread.thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        if exists.is_some() {
            return Ok(ThreadCreateOutcome::AlreadyExists);
        }
        let json =
            serde_json::to_string(&thread).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO threads (thread_id, updated_at, record_json) VALUES (?1, ?2, ?3)",
            params![thread.thread_id, thread.updated_at as i64, json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        for p in &thread.participants {
            tx.execute(
                "INSERT OR IGNORE INTO thread_index (participant, thread_id) VALUES (?1, ?2)",
                params![p.0.to_hex(), thread.thread_id],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        }
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(ThreadCreateOutcome::Created(thread))
    }

    async fn get_thread(
        &self,
        thread_id: &str,
    ) -> Result<Option<(DeliveryThreadRecord, Vec<DeliveryThreadMessage>)>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT record_json FROM threads WHERE thread_id = ?1",
                params![thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some(thread_json) = json else {
            return Ok(None);
        };
        let thread: DeliveryThreadRecord =
            serde_json::from_str(&thread_json).map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                "SELECT message_json FROM thread_messages WHERE thread_id = ?1 ORDER BY created_at ASC",
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![thread_id], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut messages = Vec::new();
        for row in rows {
            let msg_json = row.map_err(|e| StoreError::Internal(e.to_string()))?;
            let msg: DeliveryThreadMessage =
                serde_json::from_str(&msg_json).map_err(|e| StoreError::Internal(e.to_string()))?;
            messages.push(msg);
        }
        Ok(Some((thread, messages)))
    }

    async fn append_thread_message(
        &self,
        thread_id: &str,
        message: DeliveryThreadMessage,
        next_status: DeliveryThreadStatus,
    ) -> Result<ThreadAppendOutcome, StoreError> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn
            .transaction()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let json: Option<String> = tx
            .query_row(
                "SELECT record_json FROM threads WHERE thread_id = ?1",
                params![thread_id],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let Some(thread_json) = json else {
            return Ok(ThreadAppendOutcome::NotFound);
        };
        let mut thread: DeliveryThreadRecord =
            serde_json::from_str(&thread_json).map_err(|e| StoreError::Internal(e.to_string()))?;
        if !thread.participants.contains(&message.sender_bucket) {
            return Ok(ThreadAppendOutcome::Forbidden);
        }
        thread.status = thread.status.join(next_status);
        thread.updated_at = thread.updated_at.max(message.created_at);
        let updated_json =
            serde_json::to_string(&thread).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "UPDATE threads SET updated_at = ?1, record_json = ?2 WHERE thread_id = ?3",
            params![thread.updated_at as i64, updated_json, thread_id],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        let msg_json =
            serde_json::to_string(&message).map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.execute(
            "INSERT INTO thread_messages (message_id, thread_id, created_at, message_json) VALUES (?1, ?2, ?3, ?4)",
            params![message.message_id, thread_id, message.created_at as i64, msg_json],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        tx.commit()
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(ThreadAppendOutcome::Appended { thread, message })
    }

    async fn list_participant_threads(
        &self,
        participant: &KeyHash,
    ) -> Result<Vec<DeliveryThreadRecord>, StoreError> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT t.record_json FROM threads t
                 INNER JOIN thread_index i ON t.thread_id = i.thread_id
                 WHERE i.participant = ?1
                 ORDER BY t.updated_at DESC",
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let rows = stmt
            .query_map(params![participant.0.to_hex()], |r| r.get::<_, String>(0))
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        let mut out = Vec::new();
        for row in rows {
            let json = row.map_err(|e| StoreError::Internal(e.to_string()))?;
            let rec: DeliveryThreadRecord =
                serde_json::from_str(&json).map_err(|e| StoreError::Internal(e.to_string()))?;
            out.push(rec);
        }
        Ok(out)
    }

    async fn record_oid4vp_nonce(&self, nonce: &str) -> Result<bool, StoreError> {
        let conn = self.conn.lock().unwrap();
        let changed = conn
            .execute(
                "INSERT OR IGNORE INTO oid4vp_nonces (nonce) VALUES (?1)",
                params![nonce],
            )
            .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(changed > 0)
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
}
