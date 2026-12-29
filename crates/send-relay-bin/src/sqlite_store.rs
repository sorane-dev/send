// SPDX-License-Identifier: MIT OR Apache-2.0
//! SQLite-backed RelayStore implementation using bundled rusqlite.

use async_trait::async_trait;
use rusqlite::{Connection, OptionalExtension, params};
use send_relay_core::compliance::{
    AccessAuditEventType, AccessAuditRecord, AdminAuditEntry, ComplianceStore,
    ComplianceTargetKind, GENESIS_ADMIN_AUDIT_HASH, LegalHoldRecord, PreservedEvidenceRecord,
    SuspensionRecord, compute_admin_audit_hash,
};
use send_relay_core::store::{
    AccountBindingRecord, AccountSignal, AliasBindOutcome, AliasDeleteOutcome, BlobAckOutcome,
    BlobMeta, BlobOutcome, DEFAULT_DELIVERY_TTL_MS, DelegatedSessionRecord, DeliveryReceiptRecord,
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
            CREATE TABLE IF NOT EXISTS oidc_signals (issuer TEXT, sub TEXT, issued_at INTEGER NOT NULL, disabled INTEGER NOT NULL, PRIMARY KEY(issuer, sub));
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            .unwrap_or_else(|poisoned| poisoned.into_inner())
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).query_row(
            "SELECT EXISTS(SELECT 1 FROM envelopes WHERE recipient_bucket = ?1 AND envelope_id = ?2)",
            params![bucket.0.to_hex(), envelope.0.to_hex()], |row| row.get(0),
        ).map_err(|error| StoreError::Internal(error.to_string()))
    }

    async fn ack_envelopes(
        &self,
        recipient_bucket: &KeyHash,
        ids: &[EnvelopeId],
    ) -> Result<Vec<EnvelopeId>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
            &self
                .conn
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
            &envelope_id.0.to_hex(),
            recipient,
        )
    }

    async fn account_signal(
        &self,
        issuer: &str,
        sub: &str,
    ) -> Result<Option<AccountSignal>, StoreError> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .query_row(
                "SELECT issued_at,disabled FROM oidc_signals WHERE issuer=?1 AND sub=?2",
                params![issuer, sub],
                |r| {
                    Ok(AccountSignal {
                        issued_at: r.get::<_, i64>(0)? as u64,
                        disabled: r.get(1)?,
                    })
                },
            )
            .optional()
            .map_err(|e| StoreError::Internal(e.to_string()))
    }
    async fn record_signal(
        &self,
        issuer: &str,
        sub: &str,
        next: AccountSignal,
    ) -> Result<(), StoreError> {
        self.conn.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).execute("INSERT INTO oidc_signals VALUES (?1,?2,?3,?4)
          ON CONFLICT(issuer,sub) DO UPDATE SET issued_at=excluded.issued_at, disabled=excluded.disabled
          WHERE (excluded.issued_at,excluded.disabled) > (issued_at,disabled)",params![issuer,sub,next.issued_at as i64,next.disabled]).map_err(|e|StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn bind_alias(&self, record: AliasBindingRecord) -> Result<AliasBindOutcome, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        conn.execute(
            "INSERT INTO blob_data (blob_id, data) VALUES (?1, ?2)
             ON CONFLICT(blob_id) DO UPDATE SET data = excluded.data",
            params![blob_id.0.to_hex(), data],
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(())
    }

    async fn get_blob_bytes(&self, blob_id: &BlobId) -> Result<Option<Vec<u8>>, StoreError> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        conn.query_row(
            "SELECT data FROM blob_data WHERE blob_id = ?1",
            params![blob_id.0.to_hex()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| StoreError::Internal(e.to_string()))
    }

    async fn purge_expired(&self, now_ms: u64) -> Result<PurgeStats, StoreError> {
        let mut conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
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

/// SQLite-backed persistent compliance store with 6 tables and append-only triggers
/// on `compliance_admin_audit`.
pub struct SqliteComplianceStore {
    conn: Mutex<Connection>,
}

fn kind_to_str(k: ComplianceTargetKind) -> &'static str {
    match k {
        ComplianceTargetKind::KeyHash => "key_hash",
        ComplianceTargetKind::AliasKey => "alias_key",
        ComplianceTargetKind::EnvelopeId => "envelope_id",
        ComplianceTargetKind::BlobId => "blob_id",
        ComplianceTargetKind::AccountSubject => "account_subject",
    }
}

fn str_to_kind(s: &str) -> Option<ComplianceTargetKind> {
    match s {
        "key_hash" => Some(ComplianceTargetKind::KeyHash),
        "alias_key" => Some(ComplianceTargetKind::AliasKey),
        "envelope_id" => Some(ComplianceTargetKind::EnvelopeId),
        "blob_id" => Some(ComplianceTargetKind::BlobId),
        "account_subject" => Some(ComplianceTargetKind::AccountSubject),
        _ => None,
    }
}

fn event_to_str(e: AccessAuditEventType) -> &'static str {
    match e {
        AccessAuditEventType::ManifestPut => "manifest_put",
        AccessAuditEventType::AliasBind => "alias_bind",
        AccessAuditEventType::AccountBind => "account_bind",
        AccessAuditEventType::AuthSession => "auth_session",
        AccessAuditEventType::Submit => "submit",
        AccessAuditEventType::BlobUpload => "blob_upload",
        AccessAuditEventType::AbuseReport => "abuse_report",
    }
}

fn str_to_event(s: &str) -> AccessAuditEventType {
    match s {
        "manifest_put" => AccessAuditEventType::ManifestPut,
        "alias_bind" => AccessAuditEventType::AliasBind,
        "account_bind" => AccessAuditEventType::AccountBind,
        "auth_session" => AccessAuditEventType::AuthSession,
        "submit" => AccessAuditEventType::Submit,
        "blob_upload" => AccessAuditEventType::BlobUpload,
        _ => AccessAuditEventType::AbuseReport,
    }
}

impl SqliteComplianceStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StoreError> {
        let conn = Connection::open(path).map_err(|e| StoreError::Internal(e.to_string()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS compliance_suspensions (
                target_kind TEXT NOT NULL,
                target_id   TEXT NOT NULL,
                reason_code TEXT NOT NULL,
                legal_basis TEXT,
                case_ref    TEXT,
                appeal_url  TEXT,
                takedown    INTEGER NOT NULL,
                dispute_hold INTEGER NOT NULL DEFAULT 0,
                restore_after_ms INTEGER,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER,
                PRIMARY KEY (target_kind, target_id)
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_suspensions_expires
                ON compliance_suspensions(expires_at) WHERE expires_at IS NOT NULL;
            CREATE TABLE IF NOT EXISTS compliance_legal_holds (
                hold_id     TEXT PRIMARY KEY,
                target_kind TEXT NOT NULL,
                target_id   TEXT NOT NULL,
                case_ref    TEXT NOT NULL,
                created_at  INTEGER NOT NULL,
                expires_at  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_holds_target
                ON compliance_legal_holds(target_kind, target_id, expires_at);
            CREATE TABLE IF NOT EXISTS compliance_preserved_evidence (
                preserve_id      TEXT PRIMARY KEY,
                target_kind      TEXT NOT NULL,
                target_id        TEXT NOT NULL,
                recipient_bucket TEXT,
                payload_json     TEXT NOT NULL,
                preserved_at     INTEGER NOT NULL,
                expires_at       INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_preserved_target
                ON compliance_preserved_evidence(target_kind, target_id);
            CREATE TABLE IF NOT EXISTS compliance_access_audit (
                event_id            TEXT PRIMARY KEY,
                event_type          TEXT NOT NULL,
                target_id           TEXT NOT NULL,
                actor_bucket        TEXT,
                occurred_at_ms      INTEGER NOT NULL,
                sealed_network_info TEXT NOT NULL,
                expires_at          INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_access_target
                ON compliance_access_audit(target_id, occurred_at_ms);
            CREATE INDEX IF NOT EXISTS idx_compliance_access_actor
                ON compliance_access_audit(actor_bucket, occurred_at_ms);
            CREATE INDEX IF NOT EXISTS idx_compliance_access_expires
                ON compliance_access_audit(expires_at);
            CREATE TABLE IF NOT EXISTS compliance_admin_audit (
                seq            INTEGER PRIMARY KEY,
                action         TEXT NOT NULL,
                actor          TEXT NOT NULL,
                target_kind    TEXT,
                target_id      TEXT,
                case_ref       TEXT,
                detail_json    TEXT,
                occurred_at_ms INTEGER NOT NULL,
                prev_hash      TEXT NOT NULL,
                entry_hash     TEXT NOT NULL
            );
            CREATE TRIGGER IF NOT EXISTS trg_compliance_admin_audit_no_update
            BEFORE UPDATE ON compliance_admin_audit BEGIN
                SELECT RAISE(ABORT, 'compliance_admin_audit is append-only');
            END;
            CREATE TRIGGER IF NOT EXISTS trg_compliance_admin_audit_no_delete
            BEFORE DELETE ON compliance_admin_audit BEGIN
                SELECT RAISE(ABORT, 'compliance_admin_audit is append-only');
            END;
            CREATE TABLE IF NOT EXISTS compliance_abuse_reports (
                report_id       TEXT PRIMARY KEY,
                envelope_id     TEXT NOT NULL,
                reporter_bucket TEXT NOT NULL,
                sender_did      TEXT,
                reason_code     TEXT NOT NULL,
                verified        INTEGER NOT NULL,
                report_json     TEXT NOT NULL,
                submitted_at    INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_compliance_abuse_submitted
                ON compliance_abuse_reports(submitted_at DESC);
            ",
        )
        .map_err(|e| StoreError::Internal(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }
}

impl ComplianceStore for SqliteComplianceStore {
    fn put_suspension(&self, rec: SuspensionRecord) {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = conn.execute(
            "INSERT INTO compliance_suspensions
                (target_kind, target_id, reason_code, legal_basis, case_ref, appeal_url, takedown, dispute_hold, restore_after_ms, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(target_kind, target_id) DO UPDATE SET
                reason_code = excluded.reason_code,
                legal_basis = excluded.legal_basis,
                case_ref = excluded.case_ref,
                appeal_url = excluded.appeal_url,
                takedown = excluded.takedown,
                dispute_hold = excluded.dispute_hold,
                restore_after_ms = excluded.restore_after_ms,
                created_at = excluded.created_at,
                expires_at = excluded.expires_at",
            params![
                kind_to_str(rec.target_kind),
                rec.target_id,
                rec.reason_code,
                rec.legal_basis,
                rec.case_ref,
                rec.appeal_url,
                if rec.takedown { 1i64 } else { 0i64 },
                if rec.dispute_hold { 1i64 } else { 0i64 },
                rec.restore_after_ms.map(|v| v as i64),
                rec.created_at as i64,
                rec.expires_at.map(|v| v as i64),
            ],
        );
    }

    fn get_suspension(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Option<SuspensionRecord> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let rec: Option<SuspensionRecord> = conn
            .query_row(
                "SELECT reason_code, legal_basis, case_ref, appeal_url, takedown, dispute_hold, restore_after_ms, created_at, expires_at
                 FROM compliance_suspensions
                 WHERE target_kind = ?1 AND target_id = ?2",
                params![kind_to_str(kind), id],
                |row| {
                    Ok(SuspensionRecord {
                        target_kind: kind,
                        target_id: id.to_owned(),
                        reason_code: row.get(0)?,
                        legal_basis: row.get(1)?,
                        case_ref: row.get(2)?,
                        appeal_url: row.get(3)?,
                        takedown: row.get::<_, i64>(4)? != 0,
                        dispute_hold: row.get::<_, i64>(5)? != 0,
                        restore_after_ms: row.get::<_, Option<i64>>(6)?.map(|v| v as u64),
                        created_at: row.get::<_, i64>(7)? as u64,
                        expires_at: row.get::<_, Option<i64>>(8)?.map(|v| v as u64),
                    })
                },
            )
            .optional()
            .ok()
            .flatten();
        if let Some(r) = rec {
            if r.expires_at.is_some_and(|exp| exp <= now_ms) {
                let _ = conn.execute(
                    "DELETE FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2",
                    params![kind_to_str(kind), id],
                );
                return None;
            }
            return Some(r);
        }
        None
    }

    fn delete_suspension(&self, kind: ComplianceTargetKind, id: &str) -> bool {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        conn.execute(
            "DELETE FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2",
            params![kind_to_str(kind), id],
        )
        .unwrap_or(0)
            > 0
    }

    fn put_legal_hold(&self, rec: LegalHoldRecord) {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = conn.execute(
            "INSERT INTO compliance_legal_holds
                (hold_id, target_kind, target_id, case_ref, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(hold_id) DO UPDATE SET
                expires_at = excluded.expires_at,
                case_ref = excluded.case_ref",
            params![
                rec.hold_id,
                kind_to_str(rec.target_kind),
                rec.target_id,
                rec.case_ref,
                rec.created_at as i64,
                rec.expires_at as i64,
            ],
        );
    }

    fn get_active_legal_holds(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
        now_ms: u64,
    ) -> Vec<LegalHoldRecord> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT hold_id, case_ref, created_at, expires_at
             FROM compliance_legal_holds
             WHERE target_kind = ?1 AND target_id = ?2 AND expires_at > ?3",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![kind_to_str(kind), id, now_ms as i64], |row| {
            Ok(LegalHoldRecord {
                hold_id: row.get(0)?,
                target_kind: kind,
                target_id: id.to_owned(),
                case_ref: row.get(1)?,
                created_at: row.get::<_, i64>(2)? as u64,
                expires_at: row.get::<_, i64>(3)? as u64,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    fn delete_legal_hold(&self, hold_id: &str) -> bool {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        conn.execute(
            "DELETE FROM compliance_legal_holds WHERE hold_id = ?1",
            params![hold_id],
        )
        .unwrap_or(0)
            > 0
    }

    fn preserve_evidence(&self, rec: PreservedEvidenceRecord) {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = conn.execute(
            "INSERT INTO compliance_preserved_evidence
                (preserve_id, target_kind, target_id, recipient_bucket, payload_json, preserved_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.preserve_id,
                kind_to_str(rec.target_kind),
                rec.target_id,
                rec.recipient_bucket,
                rec.payload_json,
                rec.preserved_at as i64,
                rec.expires_at as i64,
            ],
        );
    }

    fn list_preserved_evidence(
        &self,
        kind: ComplianceTargetKind,
        id: &str,
    ) -> Vec<PreservedEvidenceRecord> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Ok(mut stmt) = conn.prepare(
            "SELECT preserve_id, recipient_bucket, payload_json, preserved_at, expires_at
             FROM compliance_preserved_evidence
             WHERE target_kind = ?1 AND target_id = ?2
             ORDER BY preserved_at ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![kind_to_str(kind), id], |row| {
            Ok(PreservedEvidenceRecord {
                preserve_id: row.get(0)?,
                target_kind: kind,
                target_id: id.to_owned(),
                recipient_bucket: row.get(1)?,
                payload_json: row.get(2)?,
                preserved_at: row.get::<_, i64>(3)? as u64,
                expires_at: row.get::<_, i64>(4)? as u64,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    fn append_access_audit(&self, rec: AccessAuditRecord) {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let _ = conn.execute(
            "INSERT INTO compliance_access_audit
                (event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rec.event_id,
                event_to_str(rec.event_type),
                rec.target_id,
                rec.actor_bucket,
                rec.occurred_at_ms as i64,
                rec.sealed_network_info,
                rec.expires_at as i64,
            ],
        );
    }

    fn query_access_audit(
        &self,
        target_id: Option<&str>,
        actor_bucket: Option<&str>,
        from_ms: Option<u64>,
        to_ms: Option<u64>,
        limit: usize,
    ) -> Vec<AccessAuditRecord> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cap = limit.clamp(1, 1000) as i64;
        let Ok(mut stmt) = conn.prepare(
            "SELECT event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at
             FROM compliance_access_audit
             WHERE (?1 IS NULL OR target_id = ?1)
               AND (?2 IS NULL OR actor_bucket = ?2)
               AND (?3 IS NULL OR occurred_at_ms >= ?3)
               AND (?4 IS NULL OR occurred_at_ms <= ?4)
             ORDER BY occurred_at_ms ASC
             LIMIT ?5",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(
            params![
                target_id,
                actor_bucket,
                from_ms.map(|v| v as i64),
                to_ms.map(|v| v as i64),
                cap,
            ],
            |row| {
                let et: String = row.get(1)?;
                Ok(AccessAuditRecord {
                    event_id: row.get(0)?,
                    event_type: str_to_event(&et),
                    target_id: row.get(2)?,
                    actor_bucket: row.get(3)?,
                    occurred_at_ms: row.get::<_, i64>(4)? as u64,
                    sealed_network_info: row.get(5)?,
                    expires_at: row.get::<_, i64>(6)? as u64,
                })
            },
        ) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }

    fn purge_expired_access_audit(&self, now_ms: u64) -> usize {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        conn.execute(
            "DELETE FROM compliance_access_audit
             WHERE expires_at <= ?1
               AND NOT EXISTS (
                 SELECT 1 FROM compliance_legal_holds h
                 WHERE h.expires_at > ?1
                   AND (h.target_id = compliance_access_audit.target_id
                        OR h.target_id = compliance_access_audit.actor_bucket)
               )",
            params![now_ms as i64],
        )
        .unwrap_or(0)
    }

    fn append_admin_audit(
        &self,
        action: String,
        actor: String,
        target_kind: Option<ComplianceTargetKind>,
        target_id: Option<String>,
        case_ref: Option<String>,
        detail: Option<serde_json::Value>,
        occurred_at_ms: u64,
    ) -> AdminAuditEntry {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let (seq, prev_hash): (u64, String) = conn
            .query_row(
                "SELECT seq, entry_hash FROM compliance_admin_audit ORDER BY seq DESC LIMIT 1",
                [],
                |row| Ok((row.get::<_, i64>(0)? as u64 + 1, row.get::<_, String>(1)?)),
            )
            .optional()
            .ok()
            .flatten()
            .unwrap_or_else(|| (1, GENESIS_ADMIN_AUDIT_HASH.to_owned()));
        let mut entry = AdminAuditEntry {
            seq,
            action,
            actor,
            target_kind,
            target_id,
            case_ref,
            detail,
            occurred_at_ms,
            prev_hash,
            entry_hash: String::new(),
        };
        entry.entry_hash = compute_admin_audit_hash(&entry);
        let detail_json = entry.detail.as_ref().map(|v| v.to_string());
        let _ = conn.execute(
            "INSERT INTO compliance_admin_audit
                (seq, action, actor, target_kind, target_id, case_ref, detail_json, occurred_at_ms, prev_hash, entry_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                entry.seq as i64,
                entry.action,
                entry.actor,
                entry.target_kind.map(kind_to_str),
                entry.target_id,
                entry.case_ref,
                detail_json,
                entry.occurred_at_ms as i64,
                entry.prev_hash,
                entry.entry_hash,
            ],
        );
        entry
    }

    fn list_admin_audit(&self, limit: usize) -> Vec<AdminAuditEntry> {
        let conn = self
            .conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let cap = limit.clamp(1, 1000) as i64;
        let Ok(mut stmt) = conn.prepare(
            "SELECT seq, action, actor, target_kind, target_id, case_ref, detail_json, occurred_at_ms, prev_hash, entry_hash
             FROM (
               SELECT seq, action, actor, target_kind, target_id, case_ref, detail_json, occurred_at_ms, prev_hash, entry_hash
               FROM compliance_admin_audit
               ORDER BY seq DESC
               LIMIT ?1
             )
             ORDER BY seq ASC",
        ) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params![cap], |row| {
            let tk: Option<String> = row.get(3)?;
            let dj: Option<String> = row.get(6)?;
            Ok(AdminAuditEntry {
                seq: row.get::<_, i64>(0)? as u64,
                action: row.get(1)?,
                actor: row.get(2)?,
                target_kind: tk.as_deref().and_then(str_to_kind),
                target_id: row.get(4)?,
                case_ref: row.get(5)?,
                detail: dj.and_then(|s| serde_json::from_str(&s).ok()),
                occurred_at_ms: row.get::<_, i64>(7)? as u64,
                prev_hash: row.get(8)?,
                entry_hash: row.get(9)?,
            })
        }) else {
            return Vec::new();
        };
        rows.filter_map(Result::ok).collect()
    }
}

use send_relay_core::audit::{AuditJournal, CryptoAuditEvent};

pub struct SqliteAuditJournal(Mutex<Connection>);

impl SqliteAuditJournal {
    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let db = Connection::open(path)?;
        db.busy_timeout(std::time::Duration::from_millis(100))?;
        db.execute_batch(
            "CREATE TABLE IF NOT EXISTS crypto_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS crypto_audit_ts ON crypto_audit(ts);",
        )?;
        Ok(Self(Mutex::new(db)))
    }

    fn save(&self, ts: i64, payload: String) -> rusqlite::Result<()> {
        let mut conn = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO crypto_audit(ts,payload) VALUES(?,?)",
            params![ts, payload],
        )?;
        tx.execute(
            "DELETE FROM crypto_audit WHERE ts < ?",
            [ts.saturating_sub(30 * 86_400_000)],
        )?;
        tx.execute(
            "DELETE FROM crypto_audit WHERE id <= (SELECT MAX(id) FROM crypto_audit) - 2000",
            [],
        )?;
        tx.commit()
    }
}

impl AuditJournal for SqliteAuditJournal {
    fn append(&self, event: &CryptoAuditEvent) -> Result<(), String> {
        let payload = serde_json::to_string(event).map_err(|e| e.to_string())?;
        self.save(i64::try_from(event.ts).map_err(|e| e.to_string())?, payload)
            .map_err(|e| e.to_string())
    }

    fn read(&self, cutoff: u64) -> Result<Vec<CryptoAuditEvent>, String> {
        let db = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut stmt = db
            .prepare("SELECT payload FROM crypto_audit WHERE ts >= ? ORDER BY id")
            .map_err(|e| e.to_string())?;
        stmt.query_map([i64::try_from(cutoff).map_err(|e| e.to_string())?], |r| {
            r.get::<_, String>(0)
        })
        .map_err(|e| e.to_string())?
        .map(|row| {
            serde_json::from_str(&row.map_err(|e| e.to_string())?).map_err(|e| e.to_string())
        })
        .collect()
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
