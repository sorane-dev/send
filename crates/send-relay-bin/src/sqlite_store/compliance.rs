// SPDX-License-Identifier: MIT OR Apache-2.0
//! SQLite-backed ComplianceStore and AuditJournal implementations.

use rusqlite::{Connection, OptionalExtension, params};
use send_relay_core::compliance::{
    AccessAuditEventType, AccessAuditRecord, AdminAuditEntry, ComplianceStore,
    ComplianceTargetKind, GENESIS_ADMIN_AUDIT_HASH, LegalHoldRecord, PreservedEvidenceRecord,
    SuspensionRecord, compute_admin_audit_hash,
};
use send_relay_core::store::StoreError;
use std::path::Path;
use std::sync::Mutex;

/// SQLite-backed persistent compliance store with 6 tables and append-only triggers
/// on `compliance_admin_audit`.
pub struct SqliteComplianceStore {
    pub(super) conn: Mutex<Connection>,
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
