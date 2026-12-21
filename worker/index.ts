// SPDX-License-Identifier: MIT OR Apache-2.0
import { createAuditJournal, type CryptoAuditEvent } from './crypto-audit';
import { DurableObject } from 'cloudflare:workers';
import { ONLINE_FORMS_PER_PUBLISHER, type OnlineFormStore, type PublishedOnlineForm } from './online-forms';
import { deliveryApiRateLimitScope } from './api-rate-limit';
import { accountSignalTakesPrecedence, type OidcAccountSignal } from './shared-signals';
import { configureCustomStorage, maintainCustomUpload, storageMaintenanceAt, type StorageRecordStore } from './custom-storage';
import {
  MAX_COSE_BINARY_BYTES,
  DEFAULT_DELIVERY_TTL_MS,
  DELIVERY_INBOX_PAGE_SIZE,
  type DeliveryInboxCursor,
  dispatchDeliveryRelay,
  isRestrictedIntake,
  verifyKeyChallenge,
  STREAM_AUTH_TTL_MS,
  generateRelaySigningKey,
  type RelaySigningAlg,
  type RelaySigningKeyPair,
  deliveryRelayOptionsFromEnv,
  verifyChallengeCredentials,
  type AccountBindingRecord,
  type AliasBindingRecord,
  type AuthSessionRecord,
  canReplaceAlias,
  selectReceipt,
  type AuthSessionStore,
  type DeliveryBlobStore,
  type DeliveryEnvelopeInput,
  type DeliveryNotificationStore,
  type DeliveryReceiptRecord,
  type DeliveryReceiptStore,
  type DeliveryRelayStore,
  type DeliveryStoredEnvelope,
  type NotificationSubscriptionRecord,
  type TenantJwtReplayCache,
} from './delivery-relay';
import type {
  DeliveryThreadMessage,
  DeliveryThreadRecord,
  DeliveryThreadStatus,
  DeliveryThreadStore,
} from './delivery-threads';
import { isDelegationScope } from '../protocol/agent-delegation.js';
import type { EndpointManifest } from '../protocol/delivery-verify';
import {
  computeAdminAuditHash,
  GENESIS_ADMIN_AUDIT_HASH,
  type AccessAuditRecord,
  type AdminAuditEntry,
  type ComplianceTargetKind,
  type DeliveryComplianceStore,
  type LegalHoldRecord,
  type PreservedEvidenceRecord,
  type StoredAbuseReport,
  type SuspensionRecord,
} from './compliance';

interface WebSocketAuthorization {
  authenticated: true;
  bucket: string;
  expiresAt: number;
  bearer?: string;
}

// Recheck already-expired records after an early release or a hold extension.
const HELD_RETENTION_RECHECK_MS = 15 * 60 * 1000;

export class DeliveryRelay extends DurableObject<CloudflareEnv> {
  private initialized = false;
  private journal?: ReturnType<typeof createAuditJournal>;

  private auditJournal() {
    const sql = this.ctx.storage.sql;
    return this.journal ??= createAuditJournal(
      (query, ...args) => { sql.exec(query, ...args); },
      (query, cutoff) => sql.exec<{ payload: string }>(query, cutoff).toArray(),
    );
  }

  appendCryptoAudit(events: CryptoAuditEvent[]) {
    const journal = this.auditJournal();
    this.ctx.storage.transactionSync(() => journal.append(events));
  }

  readCryptoAudit() {
    return this.auditJournal().read();
  }

  private signingKey?: Promise<RelaySigningKeyPair>;

  getReceiptSigningKey(alg?: RelaySigningAlg): Promise<RelaySigningKeyPair> {
    return this.signingKey ??= this.loadReceiptSigningKey(alg).catch((error) => {
      this.signingKey = undefined;
      throw error;
    });
  }

  getOidcAccountSignal(): OidcAccountSignal | undefined {
    return this.ctx.storage.kv.get<OidcAccountSignal>('oidcAccountSignal');
  }

  recordOidcAccountSignal(signal: OidcAccountSignal): void {
    if (accountSignalTakesPrecedence(signal, this.getOidcAccountSignal())) {
      this.ctx.storage.kv.put('oidcAccountSignal', signal);
    }
  }

  private async loadReceiptSigningKey(alg?: RelaySigningAlg): Promise<RelaySigningKeyPair> {
    const existing = await this.ctx.storage.get<RelaySigningKeyPair>('receipt-signing-key');
    if (existing) return existing;
    const generated = await generateRelaySigningKey(alg);
    await this.ctx.storage.put('receipt-signing-key', generated);
    return generated;
  }


  private ensureSchema(): void {
    if (this.initialized) return;
    this.ctx.storage.sql.exec(`
      CREATE TABLE IF NOT EXISTS delivery_manifests (
        key_hash TEXT PRIMARY KEY,
        seq INTEGER NOT NULL,
        manifest_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delivery_accounts (
        subject TEXT PRIMARY KEY,
        record_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delivery_aliases (
        alias_key TEXT PRIMARY KEY,
        record_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delivery_challenges (
        nonce TEXT PRIMARY KEY,
        recipient_bucket TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_challenges_expires ON delivery_challenges(expires_at);
      CREATE TABLE IF NOT EXISTS delivery_sessions (
        token TEXT PRIMARY KEY,
        record_json TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_sessions_expires ON delivery_sessions(expires_at);
      CREATE TABLE IF NOT EXISTS delivery_jwt_replay (
        replay_key TEXT PRIMARY KEY,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_jwt_replay_expires ON delivery_jwt_replay(expires_at);
      CREATE TABLE IF NOT EXISTS delivery_envelopes (
        envelope_id TEXT PRIMARY KEY,
        recipient_bucket TEXT NOT NULL,
        envelope TEXT NOT NULL,
        received_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_inbox_cursor
        ON delivery_envelopes(recipient_bucket, received_at, envelope_id);
      CREATE INDEX IF NOT EXISTS idx_delivery_envelopes_received_at ON delivery_envelopes(received_at);
      CREATE TABLE IF NOT EXISTS delivery_rate_limits (
        client TEXT PRIMARY KEY,
        window INTEGER NOT NULL,
        requests INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delivery_threads (
        thread_id TEXT PRIMARY KEY,
        procedure TEXT NOT NULL,
        participants_json TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS delivery_thread_messages (
        message_id TEXT PRIMARY KEY,
        thread_id TEXT NOT NULL,
        sender_bucket TEXT NOT NULL,
        kind TEXT NOT NULL,
        envelope TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_thread_messages_thread_time
        ON delivery_thread_messages(thread_id, created_at);
      CREATE TABLE IF NOT EXISTS delivery_thread_index (
        thread_id TEXT PRIMARY KEY,
        procedure TEXT NOT NULL,
        participants_json TEXT NOT NULL,
        status TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_thread_index_updated_at
        ON delivery_thread_index(updated_at DESC);
      CREATE TABLE IF NOT EXISTS delivery_notifications (
        subscription_id TEXT PRIMARY KEY,
        recipient_bucket TEXT NOT NULL,
        record_json TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_delivery_notifications_bucket
        ON delivery_notifications(recipient_bucket);
      CREATE TABLE IF NOT EXISTS delivery_receipts (
        envelope_id TEXT PRIMARY KEY,
        recipient_bucket TEXT NOT NULL,
        record_json TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS compliance_suspensions (
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        record_json TEXT NOT NULL,
        expires_at INTEGER,
        PRIMARY KEY (target_kind, target_id)
      );
      CREATE TABLE IF NOT EXISTS compliance_legal_holds (
        hold_id TEXT PRIMARY KEY,
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        case_ref TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_holds_target
        ON compliance_legal_holds(target_kind, target_id, expires_at);
      CREATE TABLE IF NOT EXISTS compliance_preserved_evidence (
        preserve_id TEXT PRIMARY KEY,
        target_kind TEXT NOT NULL,
        target_id TEXT NOT NULL,
        recipient_bucket TEXT,
        payload_json TEXT NOT NULL,
        preserved_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_preserved_target
        ON compliance_preserved_evidence(target_kind, target_id);
      CREATE TABLE IF NOT EXISTS compliance_access_audit (
        event_id TEXT PRIMARY KEY,
        event_type TEXT NOT NULL,
        target_id TEXT NOT NULL,
        actor_bucket TEXT,
        occurred_at_ms INTEGER NOT NULL,
        sealed_network_info TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_access_target
        ON compliance_access_audit(target_id, occurred_at_ms);
      CREATE INDEX IF NOT EXISTS idx_compliance_access_actor
        ON compliance_access_audit(actor_bucket, occurred_at_ms);
      CREATE INDEX IF NOT EXISTS idx_compliance_access_expires
        ON compliance_access_audit(expires_at);
      CREATE TABLE IF NOT EXISTS compliance_admin_audit (
        seq INTEGER PRIMARY KEY,
        entry_json TEXT NOT NULL,
        entry_hash TEXT NOT NULL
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
        report_id TEXT PRIMARY KEY,
        envelope_id TEXT NOT NULL,
        reporter_bucket TEXT NOT NULL,
        sender_did TEXT,
        reason_code TEXT NOT NULL,
        verified INTEGER NOT NULL,
        report_json TEXT NOT NULL,
        submitted_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_compliance_abuse_submitted
        ON compliance_abuse_reports(submitted_at DESC);
    `);
    const envelopeColumns = this.ctx.storage.sql.exec('PRAGMA table_info(delivery_envelopes)').toArray();
    if (!envelopeColumns.some((column) => column.name === 'verified_sender')) {
      this.ctx.storage.sql.exec('ALTER TABLE delivery_envelopes ADD COLUMN verified_sender INTEGER NOT NULL DEFAULT 0');
    }
    this.initialized = true;
  }

  async putDeliveryManifest(keyHash: string, manifest: EndpointManifest): Promise<'stored' | 'stale_seq'> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT seq FROM delivery_manifests WHERE key_hash = ?1 LIMIT 1', keyHash)
      .toArray();
    if (rows.length > 0 && manifest.seq <= Number(rows[0].seq)) {
      return 'stale_seq';
    }
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_manifests (key_hash, seq, manifest_json) VALUES (?1, ?2, ?3)
       ON CONFLICT(key_hash) DO UPDATE SET seq = excluded.seq, manifest_json = excluded.manifest_json`,
      keyHash,
      manifest.seq,
      JSON.stringify(manifest),
    );
    return 'stored';
  }

  async getDeliveryManifest(keyHash: string): Promise<EndpointManifest | null> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT manifest_json FROM delivery_manifests WHERE key_hash = ?1 LIMIT 1', keyHash)
      .toArray();
    if (rows.length === 0) return null;
    return JSON.parse(String(rows[0].manifest_json)) as EndpointManifest;
  }

  async bindDeliveryAccount(record: AccountBindingRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_accounts (subject, record_json) VALUES (?1, ?2)
       ON CONFLICT(subject) DO UPDATE SET record_json = excluded.record_json`,
      record.subject,
      JSON.stringify(record),
    );
  }

  async getDeliveryAccountBinding(subject: string): Promise<AccountBindingRecord | null> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT record_json FROM delivery_accounts WHERE subject = ?1 LIMIT 1', subject)
      .toArray();
    if (rows.length === 0) return null;
    return JSON.parse(String(rows[0].record_json)) as AccountBindingRecord;
  }

  bindDeliveryAlias(record: AliasBindingRecord, previous?: AliasBindingRecord): boolean {
    this.ensureSchema();
    if (!canReplaceAlias(this.getDeliveryAliasBinding(record.alias_key), record, previous)) return false;
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_aliases (alias_key, record_json) VALUES (?1, ?2)
       ON CONFLICT(alias_key) DO UPDATE SET record_json = excluded.record_json`,
      record.alias_key,
      JSON.stringify(record),
    );
    return true;
  }

  getDeliveryAliasBinding(aliasKey: string): AliasBindingRecord | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT record_json FROM delivery_aliases WHERE alias_key = ?1 LIMIT 1', aliasKey)
      .toArray();
    if (rows.length === 0) return null;
    return JSON.parse(String(rows[0].record_json)) as AliasBindingRecord;
  }

  deleteDeliveryAliasBinding(aliasKey: string, ownerDid: string): boolean {
    if (this.getDeliveryAliasBinding(aliasKey)?.did !== ownerDid) return false;
    this.ctx.storage.sql.exec('DELETE FROM delivery_aliases WHERE alias_key = ?1', aliasKey);
    return true;
  }

  readStorageRecord(): { revision: number; json: string } | null {
    this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS delivery_storage_record (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, json TEXT NOT NULL)');
    return this.ctx.storage.sql.exec<{ revision: number; json: string }>(
      'SELECT revision, json FROM delivery_storage_record WHERE id = 1',
    ).toArray()[0] ?? null;
  }

  async writeStorageRecord(scope: string, expectedRevision: number, json: string): Promise<boolean> {
    const due = storageMaintenanceAt(scope, json);
    if (due !== null) {
      this.ctx.storage.kv.put('storageRecordScope', scope);
      await this.scheduleExpiry(due);
    }
    this.ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS delivery_storage_record (id INTEGER PRIMARY KEY, revision INTEGER NOT NULL, json TEXT NOT NULL)');
    if (expectedRevision === 0) {
      return this.ctx.storage.sql.exec(
        'INSERT OR IGNORE INTO delivery_storage_record VALUES (1, 1, ?1) RETURNING revision', json,
      ).toArray().length === 1;
    }
    return this.ctx.storage.sql.exec(
      'UPDATE delivery_storage_record SET revision = revision + 1, json = ?1 WHERE id = 1 AND revision = ?2 RETURNING revision',
      json, expectedRevision,
    ).toArray().length === 1;
  }

  private async scheduleExpiry(at: number): Promise<void> {
    const current = await this.ctx.storage.getAlarm();
    if (current === null || at < current) {
      await this.ctx.storage.setAlarm(Math.max(at, Date.now() + 1_000));
    }
  }

  async publishOnlineForm(digest: string, form: PublishedOnlineForm, now: number): Promise<boolean> {
    const sql = this.ctx.storage.sql;
    if (!this.ctx.storage.kv.get<boolean>('onlineFormPublisher')) {
      sql.exec('CREATE TABLE IF NOT EXISTS online_forms (digest TEXT PRIMARY KEY, did TEXT NOT NULL, token TEXT NOT NULL, expires_at INTEGER NOT NULL)');
      this.ctx.storage.kv.put('onlineFormPublisher', true);
    }
    sql.exec('DELETE FROM online_forms WHERE expires_at <= ?1', now);
    const saved = this.getOnlineForm(digest, now);
    if (saved) {
      await this.scheduleExpiry(saved.expiresAt);
      return true;
    }
    if (sql.exec<{ count: number }>('SELECT count(*) AS count FROM online_forms').one().count >= ONLINE_FORMS_PER_PUBLISHER) return false;
    sql.exec('INSERT INTO online_forms (digest, did, token, expires_at) VALUES (?1, ?2, ?3, ?4)',
      digest, form.did, form.token, form.expiresAt);
    await this.scheduleExpiry(form.expiresAt);
    return true;
  }

  getOnlineForm(digest: string, now: number): PublishedOnlineForm | null {
    if (!this.ctx.storage.kv.get<boolean>('onlineFormPublisher')) return null;
    return this.ctx.storage.sql.exec<{ did: string; token: string; expiresAt: number }>(
      'SELECT did, token, expires_at AS expiresAt FROM online_forms WHERE digest = ?1 AND expires_at > ?2',
      digest, now,
    ).toArray()[0] ?? null;
  }

  override async alarm(): Promise<void> {
    if (this.ctx.storage.kv.get<boolean>('onlineFormPublisher')) {
      const sql = this.ctx.storage.sql;
      sql.exec('DELETE FROM online_forms WHERE expires_at <= ?1', Date.now());
      const next = sql.exec<{ expiresAt: number | null }>('SELECT min(expires_at) AS expiresAt FROM online_forms').one().expiresAt;
      if (next !== null) await this.scheduleExpiry(next);
      return;
    }

    const scope = this.ctx.storage.kv.get<string>('storageRecordScope');
    if (scope) {
      const remote = createDurableStorageRecords(this.env.DELIVERY_RELAY);
      const storage = configureCustomStorage({ ...this.env }, {
        read: async (key) => key === scope ? this.readStorageRecord() : remote.read(key),
        write: (key, revision, json) => key === scope
          ? this.writeStorageRecord(key, revision, json) : remote.write(key, revision, json),
      });
      if (!storage) return;
      const blobId = scope.slice('blob:'.length);
      const nowMs = Date.now();
      const namespace = this.env.DELIVERY_RELAY;
      const admin = namespace.get(namespace.idFromName('compliance:admin'));
      const holds = await admin.getActiveComplianceLegalHolds('blob_id', blobId, nowMs);
      if (holds.length > 0) {
        await this.scheduleExpiry(Math.min(nowMs + HELD_RETENTION_RECHECK_MS, ...holds.map((hold) => hold.expires_at)));
        return;
      }
      const next = await maintainCustomUpload(storage, blobId,
        (id) => createR2BlobStore(this.env.DELIVERY_BLOBS).delete(id));
      if (next !== null) await this.scheduleExpiry(next);
      return;
    }
    if (this.ctx.storage.kv.get<boolean>('webSocketHub')) {
      let next = Infinity;
      for (const ws of this.ctx.getWebSockets()) {
        const auth = ws.deserializeAttachment() as WebSocketAuthorization | null;
        if (auth?.authenticated && await this.webSocketAuthorized(ws, auth)) {
          next = Math.min(next, auth.expiresAt);
        }
      }
      if (Number.isFinite(next)) await this.scheduleExpiry(next);
      return;
    }
    this.ensureSchema();
    const now = Date.now();
    const sql = this.ctx.storage.sql;
    sql.exec('DELETE FROM delivery_challenges WHERE expires_at <= ?1', now);
    await this.pruneDeliveryEnvelopes(now);
    this.purgeReleasedPreservedEvidence(now);
    const expiredAuditCount = sql.exec<{ c: number }>(
      'SELECT COUNT(*) AS c FROM compliance_access_audit WHERE expires_at <= ?1',
      now,
    ).one().c;
    if (expiredAuditCount > 0) {
      const heldIds = await this.env.DELIVERY_RELAY
        .get(this.env.DELIVERY_RELAY.idFromName('compliance:admin'))
        .listAllActiveLegalHoldTargetIds(now);
      await this.purgeExpiredComplianceAccessAudit(now, heldIds);
    }
    const next = sql.exec<{ at: number | null }>(`
      SELECT MIN(at) AS at FROM (
        SELECT MIN(expires_at) AS at FROM delivery_challenges
        UNION ALL
        SELECT MIN(CASE WHEN received_at + ?1 > ?2 THEN received_at + ?1 ELSE ?3 END) AS at
          FROM delivery_envelopes
        UNION ALL
        SELECT MIN(CASE WHEN expires_at > ?2 THEN expires_at ELSE ?3 END) AS at
          FROM compliance_access_audit
        UNION ALL
        SELECT MIN(CASE WHEN expires_at > ?2 THEN expires_at ELSE ?3 END) AS at
          FROM compliance_preserved_evidence
      )`, DEFAULT_DELIVERY_TTL_MS, now, now + HELD_RETENTION_RECHECK_MS).one().at;
    if (next !== null) await this.scheduleExpiry(next);
  }

  admitDeliveryWrite(client: string, window: number): boolean {
    this.ensureSchema();
    const sql = this.ctx.storage.sql;
    const take = (key: string, limit: number) => sql.exec(`
      INSERT INTO delivery_rate_limits (client, window, requests) VALUES (?1, ?2, 1)
      ON CONFLICT(client) DO UPDATE SET window = excluded.window,
        requests = CASE WHEN window < excluded.window THEN 1 ELSE requests + 1 END
      WHERE window < excluded.window OR (window = excluded.window AND requests < ?3)
      RETURNING requests`, key, window, limit).toArray().length > 0;
    return this.ctx.storage.transactionSync(() => {
      const shard = sql.exec<{ window: number; requests: number }>(
        "SELECT window, requests FROM delivery_rate_limits WHERE client = '*'",
      ).toArray()[0];
      if (shard && (shard.window > window || (shard.window === window && shard.requests >= 300))) return false;
      if (shard?.window !== window) {
        sql.exec("DELETE FROM delivery_rate_limits WHERE client <> '*' AND window < ?1", window);
      }
      return take(client, 60) && take('*', 300);
    });
  }

  async putDeliveryChallenge(nonce: string, recipientBucket: string, expiresAt: number): Promise<void> {
    this.ensureSchema();
    await this.scheduleExpiry(expiresAt);
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_challenges (nonce, recipient_bucket, expires_at) VALUES (?1, ?2, ?3)
       ON CONFLICT(nonce) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, expires_at = excluded.expires_at`,
      nonce,
      recipientBucket,
      expiresAt,
    );
  }

  async consumeDeliveryChallenge(nonce: string, recipientBucket: string, now: number): Promise<boolean> {
    this.ensureSchema();
    return this.ctx.storage.sql.exec(
      'DELETE FROM delivery_challenges WHERE nonce = ?1 AND recipient_bucket = ?2 AND expires_at > ?3 RETURNING nonce',
      nonce, recipientBucket, now,
    ).toArray().length > 0;
  }

  async putDeliveryEnvelopes(
    recipientBucket: string,
    items: DeliveryEnvelopeInput[],
    now: number,
    verifiedSender: boolean,
  ): Promise<{ accepted: string[]; duplicates: string[]; quotaExceeded?: boolean }> {
    this.ensureSchema();
    await this.pruneDeliveryEnvelopes(now);
    await this.scheduleExpiry(now + DEFAULT_DELIVERY_TTL_MS);
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      const count = sql.exec<{ count: number }>(
        'SELECT COUNT(*) AS count FROM (SELECT 1 FROM delivery_envelopes WHERE recipient_bucket = ?1 LIMIT 256)',
        recipientBucket,
      ).one().count;
      const pending = new Map<string, DeliveryEnvelopeInput>();
      const duplicates: string[] = [];
      for (const item of items) {
        const stored = sql.exec('SELECT 1 FROM delivery_envelopes WHERE envelope_id = ?1', item.envelope_id)
          .toArray().length > 0;
        if (stored || pending.has(item.envelope_id)) duplicates.push(item.envelope_id);
        else pending.set(item.envelope_id, item);
      }
      if (count + pending.size > 256) return { accepted: [], duplicates, quotaExceeded: true };
      if (!verifiedSender && pending.size > 0) {
        const unverifiedCount = sql.exec<{ count: number }>(
          'SELECT COUNT(*) AS count FROM delivery_envelopes WHERE recipient_bucket = ?1 AND verified_sender = 0',
          recipientBucket,
        ).one().count;
        if (unverifiedCount + pending.size > 64) return { accepted: [], duplicates, quotaExceeded: true };
      }
      for (const item of pending.values()) {
        sql.exec(
          'INSERT INTO delivery_envelopes (envelope_id, recipient_bucket, envelope, received_at, verified_sender) VALUES (?1, ?2, ?3, ?4, ?5)',
          item.envelope_id, recipientBucket, item.envelope, now, verifiedSender ? 1 : 0,
        );
      }
      return { accepted: Array.from(pending.keys()), duplicates };
    });
  }

  async listDeliveryInbox(recipientBucket: string, since: number, cursor?: DeliveryInboxCursor): Promise<DeliveryStoredEnvelope[]> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT envelope_id, recipient_bucket, envelope, received_at FROM delivery_envelopes
         WHERE recipient_bucket = ?1 AND received_at >= ?2 AND (received_at, envelope_id) > (?3, ?4)
         ORDER BY received_at ASC, envelope_id ASC LIMIT ?5`,
        recipientBucket, since, cursor?.receivedAt ?? -1, cursor?.envelopeId ?? '', DELIVERY_INBOX_PAGE_SIZE + 1,
      )
      .toArray();
    return rows.map((row) => ({
      envelope_id: String(row.envelope_id),
      recipient_bucket: String(row.recipient_bucket),
      envelope: String(row.envelope),
      received_at: Number(row.received_at),
    }));
  }

  hasDeliveryEnvelope(recipientBucket: string, envelopeId: string): boolean {
    this.ensureSchema();
    return this.ctx.storage.sql.exec(
      'SELECT 1 FROM delivery_envelopes WHERE recipient_bucket = ?1 AND envelope_id = ?2',
      recipientBucket, envelopeId,
    ).toArray().length > 0;
  }

  async ackDeliveryEnvelopes(recipientBucket: string, envelopeIds: string[]): Promise<string[]> {
    this.ensureSchema();
    const removed: string[] = [];
    for (const id of envelopeIds) {
      const existing = this.ctx.storage.sql
        .exec(
          'SELECT 1 FROM delivery_envelopes WHERE envelope_id = ?1 AND recipient_bucket = ?2 LIMIT 1',
          id,
          recipientBucket,
        )
        .toArray();
      if (existing.length > 0) {
        this.ctx.storage.sql.exec(
          'DELETE FROM delivery_envelopes WHERE envelope_id = ?1 AND recipient_bucket = ?2',
          id,
          recipientBucket,
        );
        removed.push(id);
      }
    }
    return removed;
  }

  private async pruneDeliveryEnvelopes(nowMs: number): Promise<number> {
    const cutoff = nowMs - DEFAULT_DELIVERY_TTL_MS;
    const sql = this.ctx.storage.sql;
    const due = sql.exec<{ envelope_id: string; recipient_bucket: string; received_at: number }>(
      'SELECT envelope_id, recipient_bucket, received_at FROM delivery_envelopes WHERE received_at <= ?1',
      cutoff,
    ).toArray();
    if (due.length === 0) return 0;

    const namespace = this.env.DELIVERY_RELAY;
    const admin = namespace.get(namespace.idFromName('compliance:admin'));
    const heldTargets = await admin.findHeldDeliveryTargets(
      due.map((row) => row.envelope_id),
      [...new Set(due.map((row) => row.recipient_bucket))],
      nowMs,
    );
    const heldEnvelopes = new Set(heldTargets.envelopes);
    const heldBuckets = new Set(heldTargets.buckets);
    let removed = 0;
    for (const row of due) {
      if (heldEnvelopes.has(row.envelope_id) || heldBuckets.has(row.recipient_bucket)) continue;
      // The RPC can yield. Match the version selected for expiry, never a replacement.
      removed += sql.exec(
        'DELETE FROM delivery_envelopes WHERE envelope_id = ?1 AND recipient_bucket = ?2 AND received_at = ?3 RETURNING envelope_id',
        row.envelope_id, row.recipient_bucket, row.received_at,
      ).toArray().length;
    }
    return removed;
  }

  async pruneExpiredDeliveryEnvelopes(cutoffMs: number): Promise<number> {
    this.ensureSchema();
    return this.pruneDeliveryEnvelopes(cutoffMs + DEFAULT_DELIVERY_TTL_MS);
  }

  // --- Distributed Document Delivery v2 Thread DO SQLite methods ---

  async createDeliveryThread(
    record: DeliveryThreadRecord,
    initialMessage?: DeliveryThreadMessage,
  ): Promise<{ outcome: 'created' | 'duplicate' | 'full'; participants: string[] }> {
    this.ensureSchema();
    const existing = this.ctx.storage.sql
      .exec('SELECT 1 FROM delivery_threads WHERE thread_id = ?1 LIMIT 1', record.thread_id)
      .toArray();
    if (existing.length > 0) {
      return { outcome: 'duplicate', participants: [] };
    }
    const participants = [...new Set(record.participants)];
    if (participants.length > 16) {
      return { outcome: 'full', participants: [] };
    }
    this.ctx.storage.sql.exec(
      'INSERT INTO delivery_threads (thread_id, procedure, participants_json, status, created_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)',
      record.thread_id,
      record.procedure,
      JSON.stringify(participants),
      record.status,
      record.created_at,
      record.updated_at,
    );
    if (initialMessage) {
      this.ctx.storage.sql.exec(
        'INSERT INTO delivery_thread_messages (message_id, thread_id, sender_bucket, kind, envelope, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)',
        initialMessage.message_id,
        initialMessage.thread_id,
        initialMessage.sender_bucket,
        initialMessage.kind,
        initialMessage.envelope,
        initialMessage.created_at,
      );
    }
    return { outcome: 'created', participants };
  }

  async getDeliveryThread(threadId: string): Promise<DeliveryThreadRecord | null> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_threads WHERE thread_id = ?1 LIMIT 1',
        threadId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const row = rows[0];
    return {
      thread_id: String(row.thread_id),
      procedure: String(row.procedure),
      participants: JSON.parse(String(row.participants_json)) as string[],
      status: String(row.status) as DeliveryThreadStatus,
      created_at: Number(row.created_at),
      updated_at: Number(row.updated_at),
    };
  }

  async appendDeliveryThreadMessage(input: {
    message: DeliveryThreadMessage;
    nextStatus: DeliveryThreadStatus;
    inviteBucket?: string;
  }): Promise<
    | { ok: true; thread: DeliveryThreadRecord; duplicate: boolean }
    | { ok: false; reason: 'not_found' | 'forbidden' | 'full' }
  > {
    this.ensureSchema();
    const thread = await this.getDeliveryThread(input.message.thread_id);
    if (!thread) {
      return { ok: false, reason: 'not_found' };
    }
    if (!thread.participants.includes(input.message.sender_bucket)) {
      return { ok: false, reason: 'forbidden' };
    }
    const existingMsg = this.ctx.storage.sql
      .exec(
        'SELECT 1 FROM delivery_thread_messages WHERE message_id = ?1 AND thread_id = ?2 LIMIT 1',
        input.message.message_id,
        input.message.thread_id,
      )
      .toArray();
    if (existingMsg.length > 0) {
      return { ok: true, thread, duplicate: true };
    }
    const countRows = this.ctx.storage.sql
      .exec('SELECT COUNT(*) AS cnt FROM delivery_thread_messages WHERE thread_id = ?1', input.message.thread_id)
      .toArray();
    const msgCount = Number(countRows[0]?.cnt ?? 0);
    const addsParticipant = Boolean(input.inviteBucket && !thread.participants.includes(input.inviteBucket));
    if (msgCount >= 200 || (addsParticipant && thread.participants.length >= 16)) {
      return { ok: false, reason: 'full' };
    }
    this.ctx.storage.sql.exec(
      'INSERT INTO delivery_thread_messages (message_id, thread_id, sender_bucket, kind, envelope, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)',
      input.message.message_id,
      input.message.thread_id,
      input.message.sender_bucket,
      input.message.kind,
      input.message.envelope,
      input.message.created_at,
    );
    const participants = [...thread.participants];
    if (input.inviteBucket && addsParticipant) {
      participants.push(input.inviteBucket);
    }
    const updated: DeliveryThreadRecord = {
      ...thread,
      participants,
      status: input.nextStatus,
      updated_at: input.message.created_at,
    };
    this.ctx.storage.sql.exec(
      'UPDATE delivery_threads SET participants_json = ?1, status = ?2, updated_at = ?3 WHERE thread_id = ?4',
      JSON.stringify(updated.participants),
      updated.status,
      updated.updated_at,
      updated.thread_id,
    );
    return { ok: true, thread: updated, duplicate: false };
  }

  async listDeliveryThreadMessages(threadId: string, since: number): Promise<DeliveryThreadMessage[]> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT message_id, thread_id, sender_bucket, kind, envelope, created_at FROM delivery_thread_messages WHERE thread_id = ?1 AND created_at >= ?2 ORDER BY created_at ASC',
        threadId,
        since,
      )
      .toArray();
    return rows.map((row) => ({
      message_id: String(row.message_id),
      thread_id: String(row.thread_id),
      sender_bucket: String(row.sender_bucket),
      kind: String(row.kind) as DeliveryThreadMessage['kind'],
      envelope: String(row.envelope),
      created_at: Number(row.created_at),
    }));
  }

  async upsertParticipantThreadIndex(record: DeliveryThreadRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_thread_index (thread_id, procedure, participants_json, status, created_at, updated_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)
       ON CONFLICT(thread_id) DO UPDATE SET
         procedure = excluded.procedure,
         participants_json = excluded.participants_json,
         status = excluded.status,
         updated_at = excluded.updated_at`,
      record.thread_id,
      record.procedure,
      JSON.stringify(record.participants),
      record.status,
      record.created_at,
      record.updated_at,
    );
  }

  async listParticipantThreads(status?: DeliveryThreadStatus): Promise<DeliveryThreadRecord[]> {
    this.ensureSchema();
    const rows = status
      ? this.ctx.storage.sql
          .exec(
            'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_thread_index WHERE status = ?1 ORDER BY updated_at DESC',
            status,
          )
          .toArray()
      : this.ctx.storage.sql
          .exec(
            'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_thread_index ORDER BY updated_at DESC',
          )
          .toArray();
    return rows.map((row) => ({
      thread_id: String(row.thread_id),
      procedure: String(row.procedure),
      participants: JSON.parse(String(row.participants_json)) as string[],
      status: String(row.status) as DeliveryThreadStatus,
      created_at: Number(row.created_at),
      updated_at: Number(row.updated_at),
    }));
  }

  async putNotificationSubscription(record: NotificationSubscriptionRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_notifications (subscription_id, recipient_bucket, record_json) VALUES (?1, ?2, ?3)
       ON CONFLICT(subscription_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json`,
      record.subscription_id,
      record.recipient_bucket,
      JSON.stringify(record),
    );
  }

  async listNotificationSubscriptions(recipientBucket: string): Promise<NotificationSubscriptionRecord[]> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT record_json FROM delivery_notifications WHERE recipient_bucket = ?1', recipientBucket)
      .toArray();
    return rows.map((row) => JSON.parse(String(row.record_json)) as NotificationSubscriptionRecord);
  }

  async deleteNotificationSubscription(recipientBucket: string, subscriptionId: string): Promise<boolean> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT 1 FROM delivery_notifications WHERE subscription_id = ?1 AND recipient_bucket = ?2 LIMIT 1',
        subscriptionId,
        recipientBucket,
      )
      .toArray();
    if (rows.length === 0) return false;
    this.ctx.storage.sql.exec(
      'DELETE FROM delivery_notifications WHERE subscription_id = ?1 AND recipient_bucket = ?2',
      subscriptionId,
      recipientBucket,
    );
    return true;
  }

  async upsertDeliveryReceipt(
    envelopeId: string,
    patch: Partial<Omit<DeliveryReceiptRecord, 'envelope_id'>> & { recipient_bucket: string; updated_at: number },
  ): Promise<DeliveryReceiptRecord> {
    this.ensureSchema();
    const existing = this.getDeliveryReceipt(envelopeId, patch.recipient_bucket);
    if (existing && (existing.recipient_bucket !== patch.recipient_bucket
      || (patch.submission_receipt && existing.submission_receipt)
      || (patch.delivery_receipt && existing.delivery_receipt))) return existing;
    const merged: DeliveryReceiptRecord = {
      envelope_id: envelopeId,
      recipient_bucket: patch.recipient_bucket,
      sender_bucket: patch.sender_bucket ?? existing?.sender_bucket,
      submission_receipt: patch.submission_receipt ?? existing?.submission_receipt,
      delivery_receipt: patch.delivery_receipt ?? existing?.delivery_receipt,
      recipient_receipt: patch.recipient_receipt ?? existing?.recipient_receipt,
      updated_at: patch.updated_at,
    };
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_receipts (envelope_id, recipient_bucket, record_json) VALUES (?1, ?2, ?3)
       ON CONFLICT(envelope_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json`,
      `${envelopeId}:${merged.recipient_bucket}`,
      merged.recipient_bucket,
      JSON.stringify(merged),
    );
    return merged;
  }

  getDeliveryReceipt(envelopeId: string, recipientBucket?: string, callerBucket?: string): DeliveryReceiptRecord | null {
    this.ensureSchema();
    const sql = this.ctx.storage.sql;
    const records = recipientBucket
      ? sql.exec('SELECT record_json FROM delivery_receipts WHERE envelope_id IN (?1, ?2) ORDER BY envelope_id DESC',
        envelopeId, `${envelopeId}:${recipientBucket}`).toArray()
      : sql.exec('SELECT record_json FROM delivery_receipts WHERE envelope_id = ?1 OR envelope_id GLOB ?2 ORDER BY envelope_id DESC',
        envelopeId, `${envelopeId}:*`).toArray();
    const byRecipient = new Map<string, DeliveryReceiptRecord>();
    for (const row of records) {
      const record = JSON.parse(String(row.record_json)) as DeliveryReceiptRecord;
      if (!byRecipient.has(record.recipient_bucket)) byRecipient.set(record.recipient_bucket, record);
    }
    return selectReceipt(Array.from(byRecipient.values()), recipientBucket, callerBucket);
  }

  putDeliverySession(token: string, record: AuthSessionRecord, nowMs: number): void {
    this.ensureSchema();
    this.ctx.storage.sql.exec('DELETE FROM delivery_sessions WHERE expires_at <= ?1', nowMs);
    this.ctx.storage.sql.exec(
      `INSERT INTO delivery_sessions (token, record_json, expires_at) VALUES (?1, ?2, ?3)
       ON CONFLICT(token) DO UPDATE SET record_json = excluded.record_json, expires_at = excluded.expires_at`,
      token,
      JSON.stringify({ ...record, scopes: record.scopes && Array.from(record.scopes) }),
      record.expiresAt,
    );
  }

  getDeliverySession(token: string, nowMs: number): AuthSessionRecord | null {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT record_json, expires_at FROM delivery_sessions WHERE token = ?1 LIMIT 1', token)
      .toArray();
    if (rows.length === 0) return null;
    const expiresAt = Number(rows[0].expires_at);
    if (expiresAt <= nowMs) {
      this.ctx.storage.sql.exec('DELETE FROM delivery_sessions WHERE token = ?1', token);
      return null;
    }
    const { scopes, ...record } = JSON.parse(String(rows[0].record_json)) as Omit<AuthSessionRecord, 'scopes'> & {
      scopes?: unknown;
    };
    if (record.delegated && (!Array.isArray(scopes) || !scopes.length || !scopes.every(isDelegationScope))) {
      this.deleteDeliverySession(token);
      return null;
    }
    return { ...record, ...(Array.isArray(scopes) ? { scopes: new Set(scopes) } : {}) };
  }

  deleteDeliverySession(token: string): void {
    this.ensureSchema();
    this.ctx.storage.sql.exec('DELETE FROM delivery_sessions WHERE token = ?1', token);
  }

  claimDeliveryTenantJwtJti(replayKey: string, expiresAtMs: number, nowMs: number): boolean {
    this.ensureSchema();
    this.ctx.storage.sql.exec('DELETE FROM delivery_jwt_replay WHERE expires_at <= ?1', nowMs);
    const existing = this.ctx.storage.sql
      .exec('SELECT 1 FROM delivery_jwt_replay WHERE replay_key = ?1 LIMIT 1', replayKey)
      .toArray();
    if (existing.length > 0) return false;
    this.ctx.storage.sql.exec(
      'INSERT INTO delivery_jwt_replay (replay_key, expires_at) VALUES (?1, ?2)',
      replayKey,
      expiresAtMs,
    );
    return true;
  }

  override async fetch(request: Request): Promise<Response> {
    if ((request.headers.get('upgrade') ?? '').toLowerCase() !== 'websocket') {
      return new Response('Expected WebSocket', { status: 426 });
    }
    const rawAuth = request.headers.get('x-ws-auth');
    const auth = rawAuth
      ? (JSON.parse(rawAuth) as { bucket: string; expiresAt: number })
      : null;
    const authorization = request.headers.get('authorization');
    const bearer = authorization?.startsWith('Bearer sdd_sess_') ? authorization : undefined;
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    this.ctx.acceptWebSocket(server);
    this.ctx.storage.kv.put('webSocketHub', true);
    if (auth) {
      const expiresAt = auth.expiresAt;
      server.serializeAttachment({
        authenticated: true, bucket: auth.bucket, expiresAt, bearer,
      } satisfies WebSocketAuthorization);
      await this.scheduleExpiry(expiresAt);
    }
    return new Response(null, { status: 101, webSocket: client });
  }

  private async webSocketAuthorized(ws: WebSocket, authorization: WebSocketAuthorization, send = false): Promise<boolean> {
    if (Number.isFinite(authorization.expiresAt) && Date.now() < authorization.expiresAt) {
      if (!authorization.bearer) return true;
      const request = new Request('https://relay.invalid/api/delivery/v1/inbox/stream', {
        headers: { authorization: authorization.bearer },
      });
      const fresh = await verifyKeyChallenge(request, createDurableDeliveryStore(this.env.DELIVERY_RELAY),
        Date.now(), createDurableSessionStore(this.env.DELIVERY_RELAY));
      if (fresh.ok && fresh.bucket === authorization.bucket
        && (!fresh.delegated || (fresh.scopes.has('inbox:read') && (!send || fresh.scopes.has('envelope:send'))))) {
        return true;
      }
    }
    ws.close(4003, 'stream_authorization_expired');
    return false;
  }

  override async webSocketMessage(ws: WebSocket, message: string | ArrayBuffer): Promise<void> {
    const att = ws.deserializeAttachment() as WebSocketAuthorization | null;
    if (!att?.authenticated) {
      if (typeof message !== 'string') {
        ws.close(4001, 'expected_auth_frame');
        return;
      }
      try {
        const parsed = JSON.parse(message) as { type?: string; did?: string; nonce?: string; sig?: string };
        if (parsed.type !== 'auth' || !parsed.did || !parsed.nonce || !parsed.sig) {
          ws.close(4001, 'invalid_auth_frame');
          return;
        }
        const check = await verifyChallengeCredentials(
          parsed.did,
          parsed.nonce,
          parsed.sig,
          createDurableDeliveryStore(this.env.DELIVERY_RELAY),
          Date.now(),
        );
        if (!check.ok) {
          ws.close(4001, 'unauthorized');
          return;
        }
        const expiresAt = Date.now() + STREAM_AUTH_TTL_MS;
        ws.serializeAttachment({
          authenticated: true, bucket: check.bucket, expiresAt,
        } satisfies WebSocketAuthorization);
        await this.scheduleExpiry(expiresAt);
        ws.send(JSON.stringify({ type: 'auth_ok', bucket: check.bucket }));
      } catch {
        ws.close(4001, 'unauthorized');
      }
      return;
    }

    if (!await this.webSocketAuthorized(ws, att, message instanceof ArrayBuffer)) return;
    if (!(message instanceof ArrayBuffer)) return;
    if (message.byteLength <= 32 || message.byteLength > 32 + MAX_COSE_BINARY_BYTES) {
      return;
    }
    const view = new Uint8Array(message);
    const recipientBucket = Array.from(view.subarray(0, 32), (b) => b.toString(16).padStart(2, '0')).join('');
    const manifest = await createDurableDeliveryStore(this.env.DELIVERY_RELAY).getManifest(recipientBucket);
    if (isRestrictedIntake(manifest)) return;
    const coseBuf = message.slice(32);
    await this.forwardEphemeralCose(recipientBucket, coseBuf);
  }

  override async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    ws.close(code, reason);
  }

  async forwardEphemeralCose(recipientBucket: string, coseBytes: ArrayBuffer): Promise<number> {
    let sent = 0;
    for (const ws of this.ctx.getWebSockets()) {
      const att = ws.deserializeAttachment() as WebSocketAuthorization | null;
      if (att?.authenticated && att.bucket === recipientBucket && await this.webSocketAuthorized(ws, att)) {
        try {
          ws.send(coseBytes);
          sent++;
        } catch {
          // Socket closed
        }
      }
    }
    return sent;
  }

  async deleteDeliveryManifest(keyHash: string): Promise<boolean> {
    this.ensureSchema();
    const before = this.ctx.storage.sql
      .exec('SELECT 1 FROM delivery_manifests WHERE key_hash = ?1 LIMIT 1', keyHash)
      .toArray().length;
    if (!before) return false;
    this.ctx.storage.sql.exec('DELETE FROM delivery_manifests WHERE key_hash = ?1', keyHash);
    return true;
  }

  async forceDeleteDeliveryAlias(aliasKey: string): Promise<boolean> {
    this.ensureSchema();
    const before = this.ctx.storage.sql
      .exec('SELECT 1 FROM delivery_aliases WHERE alias_key = ?1 LIMIT 1', aliasKey)
      .toArray().length;
    if (!before) return false;
    this.ctx.storage.sql.exec('DELETE FROM delivery_aliases WHERE alias_key = ?1', aliasKey);
    return true;
  }

  async getDeliveryEnvelope(recipientBucket: string, envelopeId: string): Promise<DeliveryStoredEnvelope | null> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT envelope_id, recipient_bucket, envelope, received_at FROM delivery_envelopes WHERE recipient_bucket = ?1 AND envelope_id = ?2 LIMIT 1',
        recipientBucket,
        envelopeId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const row = rows[0];
    return {
      envelope_id: String(row.envelope_id),
      recipient_bucket: String(row.recipient_bucket),
      envelope: String(row.envelope),
      received_at: Number(row.received_at),
    };
  }

  async putComplianceSuspension(record: SuspensionRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO compliance_suspensions (target_kind, target_id, record_json, expires_at)
       VALUES (?1, ?2, ?3, ?4)
       ON CONFLICT(target_kind, target_id) DO UPDATE SET
         record_json = excluded.record_json,
         expires_at = excluded.expires_at`,
      record.target_kind,
      record.target_id,
      JSON.stringify(record),
      record.expires_at ?? null,
    );
  }

  async getComplianceSuspension(
    targetKind: ComplianceTargetKind,
    targetId: string,
    nowMs: number,
  ): Promise<SuspensionRecord | null> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT record_json, expires_at FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2 LIMIT 1',
        targetKind,
        targetId,
      )
      .toArray();
    if (rows.length === 0) return null;
    const exp = rows[0].expires_at !== null ? Number(rows[0].expires_at) : undefined;
    if (exp !== undefined && exp <= nowMs) {
      this.ctx.storage.sql.exec(
        'DELETE FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2',
        targetKind,
        targetId,
      );
      return null;
    }
    return JSON.parse(String(rows[0].record_json)) as SuspensionRecord;
  }

  async deleteComplianceSuspension(targetKind: ComplianceTargetKind, targetId: string): Promise<boolean> {
    this.ensureSchema();
    const exists = this.ctx.storage.sql
      .exec('SELECT 1 FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2 LIMIT 1', targetKind, targetId)
      .toArray().length > 0;
    if (!exists) return false;
    this.ctx.storage.sql.exec(
      'DELETE FROM compliance_suspensions WHERE target_kind = ?1 AND target_id = ?2',
      targetKind,
      targetId,
    );
    return true;
  }

  async putComplianceLegalHold(record: LegalHoldRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO compliance_legal_holds (hold_id, target_kind, target_id, case_ref, created_at, expires_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6)
       ON CONFLICT(hold_id) DO UPDATE SET case_ref = excluded.case_ref, expires_at = excluded.expires_at`,
      record.hold_id,
      record.target_kind,
      record.target_id,
      record.case_ref,
      record.created_at,
      record.expires_at,
    );
  }

  async getActiveComplianceLegalHolds(
    targetKind: ComplianceTargetKind,
    targetId: string,
    nowMs: number,
  ): Promise<LegalHoldRecord[]> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT hold_id, target_kind, target_id, case_ref, created_at, expires_at FROM compliance_legal_holds WHERE target_kind = ?1 AND target_id = ?2 AND expires_at > ?3',
        targetKind,
        targetId,
        nowMs,
      )
      .toArray();
    return rows.map((r) => ({
      hold_id: String(r.hold_id),
      target_kind: String(r.target_kind) as ComplianceTargetKind,
      target_id: String(r.target_id),
      case_ref: String(r.case_ref),
      created_at: Number(r.created_at),
      expires_at: Number(r.expires_at),
    }));
  }

  findHeldDeliveryTargets(envelopeIds: string[], buckets: string[], nowMs: number): {
    envelopes: string[]; buckets: string[];
  } {
    this.ensureSchema();
    const rows = this.ctx.storage.sql.exec<{ target_kind: string; target_id: string }>(
      `SELECT DISTINCT target_kind, target_id
       FROM compliance_legal_holds
       WHERE expires_at > ?1 AND (
         (target_kind = 'envelope_id' AND target_id IN (SELECT value FROM json_each(?2)))
         OR (target_kind = 'key_hash' AND target_id IN (SELECT value FROM json_each(?3)))
       )`,
      nowMs, JSON.stringify(envelopeIds), JSON.stringify(buckets),
    ).toArray();
    return {
      envelopes: rows.filter((row) => row.target_kind === 'envelope_id').map((row) => row.target_id),
      buckets: rows.filter((row) => row.target_kind === 'key_hash').map((row) => row.target_id),
    };
  }

  private purgeReleasedPreservedEvidence(nowMs: number, released?: { target_kind: string; target_id: string }): void {
    this.ctx.storage.sql.exec(
      `DELETE FROM compliance_preserved_evidence AS evidence
       WHERE (expires_at <= ?1 OR (?2 = target_kind AND ?3 = target_id) OR
         (?2 = 'key_hash' AND ?3 = recipient_bucket AND target_kind = 'envelope_id'))
       AND NOT EXISTS (
         SELECT 1 FROM compliance_legal_holds AS hold WHERE hold.expires_at > ?1 AND (
           (hold.target_kind = evidence.target_kind AND hold.target_id = evidence.target_id)
           OR (evidence.target_kind = 'envelope_id' AND hold.target_kind = 'key_hash'
               AND hold.target_id = evidence.recipient_bucket)
         )
       )`,
      nowMs, released?.target_kind ?? null, released?.target_id ?? null,
    );
  }

  async deleteComplianceLegalHold(holdId: string): Promise<boolean> {
    this.ensureSchema();
    return this.ctx.storage.transactionSync(() => {
      const [released] = this.ctx.storage.sql.exec<{ target_kind: string; target_id: string }>(
        'DELETE FROM compliance_legal_holds WHERE hold_id = ?1 RETURNING target_kind, target_id',
        holdId,
      ).toArray();
      if (released) this.purgeReleasedPreservedEvidence(Date.now(), released);
      return Boolean(released);
    });
  }

  async preserveComplianceEvidence(record: PreservedEvidenceRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO compliance_preserved_evidence
         (preserve_id, target_kind, target_id, recipient_bucket, payload_json, preserved_at, expires_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      record.preserve_id,
      record.target_kind,
      record.target_id,
      record.recipient_bucket ?? null,
      record.payload_json,
      record.preserved_at,
      record.expires_at,
    );
    await this.scheduleExpiry(record.expires_at);
  }

  async listPreservedComplianceEvidence(
    targetKind: 'envelope_id' | 'blob_id',
    targetId: string,
  ): Promise<PreservedEvidenceRecord[]> {
    this.ensureSchema();
    this.purgeReleasedPreservedEvidence(Date.now());
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT preserve_id, target_kind, target_id, recipient_bucket, payload_json, preserved_at, expires_at FROM compliance_preserved_evidence WHERE target_kind = ?1 AND target_id = ?2 ORDER BY preserved_at ASC',
        targetKind,
        targetId,
      )
      .toArray();
    return rows.map((r) => ({
      preserve_id: String(r.preserve_id),
      target_kind: String(r.target_kind) as 'envelope_id' | 'blob_id',
      target_id: String(r.target_id),
      ...(r.recipient_bucket !== null ? { recipient_bucket: String(r.recipient_bucket) } : {}),
      payload_json: String(r.payload_json),
      preserved_at: Number(r.preserved_at),
      expires_at: Number(r.expires_at),
    }));
  }

  async appendComplianceAccessAudit(record: AccessAuditRecord): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO compliance_access_audit
         (event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)`,
      record.event_id,
      record.event_type,
      record.target_id,
      record.actor_bucket ?? null,
      record.occurred_at_ms,
      record.sealed_network_info,
      record.expires_at,
    );
    await this.scheduleExpiry(record.expires_at);
  }

  async queryComplianceAccessAudit(filter: {
    target_id?: string;
    actor_bucket?: string;
    from_ms?: number;
    to_ms?: number;
    limit?: number;
  }): Promise<AccessAuditRecord[]> {
    this.ensureSchema();
    const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
    const rows = this.ctx.storage.sql
      .exec(
        `SELECT event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at
         FROM compliance_access_audit
         WHERE (?1 IS NULL OR target_id = ?1)
           AND (?2 IS NULL OR actor_bucket = ?2)
           AND (?3 IS NULL OR occurred_at_ms >= ?3)
           AND (?4 IS NULL OR occurred_at_ms <= ?4)
         ORDER BY occurred_at_ms ASC
         LIMIT ?5`,
        filter.target_id ?? null,
        filter.actor_bucket ?? null,
        filter.from_ms ?? null,
        filter.to_ms ?? null,
        limit,
      )
      .toArray();
    return rows.map((r) => ({
      event_id: String(r.event_id),
      event_type: String(r.event_type) as AccessAuditRecord['event_type'],
      target_id: String(r.target_id),
      ...(r.actor_bucket !== null ? { actor_bucket: String(r.actor_bucket) } : {}),
      occurred_at_ms: Number(r.occurred_at_ms),
      sealed_network_info: String(r.sealed_network_info),
      expires_at: Number(r.expires_at),
    }));
  }

  async purgeExpiredComplianceAccessAudit(nowMs: number, heldTargetIds: string[]): Promise<number> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT event_id, target_id, actor_bucket FROM compliance_access_audit WHERE expires_at <= ?1', nowMs)
      .toArray();
    const held = new Set(heldTargetIds);
    let removed = 0;
    for (const r of rows) {
      const tid = String(r.target_id);
      const actor = r.actor_bucket !== null ? String(r.actor_bucket) : '';
      if (held.has(tid) || (actor && held.has(actor))) continue;
      this.ctx.storage.sql.exec('DELETE FROM compliance_access_audit WHERE event_id = ?1', String(r.event_id));
      removed += 1;
    }
    return removed;
  }

  async listAllActiveLegalHoldTargetIds(nowMs: number): Promise<string[]> {
    this.ensureSchema();
    const rows = this.ctx.storage.sql
      .exec('SELECT DISTINCT target_id FROM compliance_legal_holds WHERE expires_at > ?1', nowMs)
      .toArray();
    return rows.map((r) => String(r.target_id));
  }

  async appendComplianceAdminAudit(
    input: Omit<AdminAuditEntry, 'seq' | 'prev_hash' | 'entry_hash'>,
  ): Promise<AdminAuditEntry> {
    this.ensureSchema();
    const sql = this.ctx.storage.sql;
    for (;;) {
      const [last] = sql.exec<{ seq: number; entry_hash: string }>(
        'SELECT seq, entry_hash FROM compliance_admin_audit ORDER BY seq DESC LIMIT 1',
      ).toArray();
      const seq = (last?.seq ?? 0) + 1;
      const base = { ...input, seq, prev_hash: last?.entry_hash ?? GENESIS_ADMIN_AUDIT_HASH };
      const entry: AdminAuditEntry = { ...base, entry_hash: await computeAdminAuditHash(base) };
      const inserted = sql.exec(
        `INSERT INTO compliance_admin_audit (seq, entry_json, entry_hash) VALUES (?1, ?2, ?3)
         ON CONFLICT(seq) DO NOTHING RETURNING seq`,
        seq, JSON.stringify(entry), entry.entry_hash,
      ).toArray();
      if (inserted.length > 0) return entry;
      // Hashing yields. Retry against the new chain head if another request appended first.
    }
  }

  async listComplianceAdminAudit(limit = 200): Promise<AdminAuditEntry[]> {
    this.ensureSchema();
    const cap = Math.min(Math.max(limit, 1), 1000);
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT entry_json FROM (SELECT seq, entry_json FROM compliance_admin_audit ORDER BY seq DESC LIMIT ?1) ORDER BY seq ASC',
        cap,
      )
      .toArray();
    return rows.map((r) => JSON.parse(String(r.entry_json)) as AdminAuditEntry);
  }

  async putComplianceAbuseReport(record: StoredAbuseReport): Promise<void> {
    this.ensureSchema();
    this.ctx.storage.sql.exec(
      `INSERT INTO compliance_abuse_reports
         (report_id, envelope_id, reporter_bucket, sender_did, reason_code, verified, report_json, submitted_at)
       VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)`,
      record.report_id,
      record.envelope_id,
      record.reporter_bucket,
      record.sender_did ?? null,
      record.reason_code,
      record.verified ? 1 : 0,
      record.report_json,
      record.submitted_at,
    );
  }

  async listComplianceAbuseReports(limit = 200): Promise<StoredAbuseReport[]> {
    this.ensureSchema();
    const cap = Math.min(Math.max(limit, 1), 1000);
    const rows = this.ctx.storage.sql
      .exec(
        'SELECT report_id, envelope_id, reporter_bucket, sender_did, reason_code, verified, report_json, submitted_at FROM compliance_abuse_reports ORDER BY submitted_at DESC LIMIT ?1',
        cap,
      )
      .toArray();
    return rows.map((r) => ({
      report_id: String(r.report_id),
      envelope_id: String(r.envelope_id),
      reporter_bucket: String(r.reporter_bucket),
      ...(r.sender_did !== null ? { sender_did: String(r.sender_did) } : {}),
      reason_code: String(r.reason_code),
      verified: Number(r.verified) !== 0,
      report_json: String(r.report_json),
      submitted_at: Number(r.submitted_at),
    }));
  }
}

export function createDurableComplianceStore(
  namespace: DurableObjectNamespace<DeliveryRelay>,
): DeliveryComplianceStore {
  const adminStub = () => namespace.get(namespace.idFromName('compliance:admin'));
  const suspStub = (kind: ComplianceTargetKind, id: string) =>
    namespace.get(namespace.idFromName(`compliance:susp:${kind}:${id}`));
  const auditShardIndex = (key: string): number => {
    let h = 0;
    for (let i = 0; i < key.length; i++) h = ((h * 31) + key.charCodeAt(i)) & 0xff;
    return h % 16;
  };
  const auditStub = (shard: number) => namespace.get(namespace.idFromName(`compliance:audit:${shard}`));

  return {
    putSuspension(record) {
      return suspStub(record.target_kind, record.target_id).putComplianceSuspension(record);
    },
    getSuspension(targetKind, targetId, nowMs) {
      return suspStub(targetKind, targetId).getComplianceSuspension(targetKind, targetId, nowMs);
    },
    deleteSuspension(targetKind, targetId) {
      return suspStub(targetKind, targetId).deleteComplianceSuspension(targetKind, targetId);
    },

    putLegalHold(record) {
      return adminStub().putComplianceLegalHold(record);
    },
    getActiveLegalHolds(targetKind, targetId, nowMs) {
      return adminStub().getActiveComplianceLegalHolds(targetKind, targetId, nowMs);
    },
    deleteLegalHold(holdId) {
      return adminStub().deleteComplianceLegalHold(holdId);
    },
    preserveEvidence(record) {
      return adminStub().preserveComplianceEvidence(record);
    },
    listPreservedEvidence(targetKind, targetId) {
      return adminStub().listPreservedComplianceEvidence(targetKind, targetId);
    },

    appendAccessAudit(record) {
      return auditStub(auditShardIndex(record.target_id)).appendComplianceAccessAudit(record);
    },
    async queryAccessAudit(filter) {
      const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
      if (filter.target_id) {
        return auditStub(auditShardIndex(filter.target_id)).queryComplianceAccessAudit(filter);
      }
      const chunks = await Promise.all(
        Array.from({ length: 16 }, (_, i) => auditStub(i).queryComplianceAccessAudit(filter)),
      );
      return chunks
        .flat()
        .sort((a, b) => a.occurred_at_ms - b.occurred_at_ms)
        .slice(0, limit);
    },
    async purgeExpiredAccessAudit(nowMs) {
      const heldIds = await adminStub().listAllActiveLegalHoldTargetIds(nowMs);
      const counts = await Promise.all(
        Array.from({ length: 16 }, (_, i) => auditStub(i).purgeExpiredComplianceAccessAudit(nowMs, heldIds)),
      );
      return counts.reduce((sum, n) => sum + n, 0);
    },

    appendAdminAudit(input) {
      return adminStub().appendComplianceAdminAudit(input);
    },
    listAdminAudit(limit) {
      return adminStub().listComplianceAdminAudit(limit);
    },

    putAbuseReport(record) {
      return adminStub().putComplianceAbuseReport(record);
    },
    listAbuseReports(limit) {
      return adminStub().listComplianceAbuseReports(limit);
    },
  };
}

function createDurableSessionStore(namespace: DurableObjectNamespace<DeliveryRelay>): AuthSessionStore {
  const sessionStub = (token: string) => namespace.get(namespace.idFromName(`session:${token}`));
  return {
    put(token, record, nowMs) {
      return sessionStub(token).putDeliverySession(token, record, nowMs);
    },
    get(token, nowMs) {
      return sessionStub(token).getDeliverySession(token, nowMs);
    },
    delete(token) {
      return sessionStub(token).deleteDeliverySession(token);
    },
  };
}

function createDurableTenantJwtReplayCache(namespace: DurableObjectNamespace<DeliveryRelay>): TenantJwtReplayCache {
  const replayStub = (key: string) => namespace.get(namespace.idFromName(`jwt-replay:${key}`));
  return {
    claim(replayKey, expiresAtMs, nowMs) {
      return replayStub(replayKey).claimDeliveryTenantJwtJti(replayKey, expiresAtMs, nowMs);
    },
  };
}

function createDurableStorageRecords(namespace: DurableObjectNamespace<DeliveryRelay>): StorageRecordStore {
  const stub = (key: string) => namespace.get(namespace.idFromName(`storage:${key}`));
  return {
    read: (scope) => stub(scope).readStorageRecord(),
    write: (scope, revision, json) => stub(scope).writeStorageRecord(scope, revision, json),
  };
}

function createDurableOnlineFormStore(namespace: DurableObjectNamespace<DeliveryRelay>): OnlineFormStore {
  const publisher = (owner: string) => namespace.getByName(`online-forms:${owner}`);
  return {
    put: (owner, digest, form, now) => publisher(owner).publishOnlineForm(digest, form, now),
    get: (owner, digest, now) => publisher(owner).getOnlineForm(digest, now),
  };
}

export function createDurableDeliveryStore(namespace: DurableObjectNamespace<DeliveryRelay>): DeliveryRelayStore {
  const bucketStub = (keyHash: string) => namespace.get(namespace.idFromName(`delivery:${keyHash}`));
  const accountStub = (subject: string) => namespace.get(namespace.idFromName(`account:${subject}`));
  const aliasStub = (aliasKey: string) => namespace.get(namespace.idFromName(`alias:${aliasKey}`));
  const oidcAccountStub = (issuer: string, subject: string) => namespace.getByName(`oidc-account:${JSON.stringify([issuer, subject])}`);
  return {
    oidcAccountSignals: {
      getOidcAccountSignal: (issuer, subject) => oidcAccountStub(issuer, subject).getOidcAccountSignal(),
      recordOidcAccountSignal: (issuer, subject, signal) => oidcAccountStub(issuer, subject).recordOidcAccountSignal(signal),
    },
    putManifest(keyHash, manifest) {
      return bucketStub(keyHash).putDeliveryManifest(keyHash, manifest);
    },
    getManifest(keyHash) {
      return bucketStub(keyHash).getDeliveryManifest(keyHash);
    },
    bindAccount(record) {
      return accountStub(record.subject).bindDeliveryAccount(record);
    },
    getAccountBinding(subject) {
      return accountStub(subject).getDeliveryAccountBinding(subject);
    },
    bindAlias(record, previous) {
      return aliasStub(record.alias_key).bindDeliveryAlias(record, previous);
    },
    getAliasBinding(aliasKey) {
      return aliasStub(aliasKey).getDeliveryAliasBinding(aliasKey);
    },
    deleteAliasBinding(aliasKey, ownerDid) {
      return aliasStub(aliasKey).deleteDeliveryAliasBinding(aliasKey, ownerDid);
    },
    putChallenge(nonce, recipientBucket, expiresAt) {
      return bucketStub(recipientBucket).putDeliveryChallenge(nonce, recipientBucket, expiresAt);
    },
    consumeChallenge(nonce, recipientBucket, now) {
      return bucketStub(recipientBucket).consumeDeliveryChallenge(nonce, recipientBucket, now);
    },
    putEnvelopes(recipientBucket, items, now, verifiedSender = false) {
      return bucketStub(recipientBucket).putDeliveryEnvelopes(recipientBucket, items, now, verifiedSender);
    },
    listInbox(recipientBucket, since, cursor) {
      return bucketStub(recipientBucket).listDeliveryInbox(recipientBucket, since, cursor);
    },
    hasEnvelope(recipientBucket, envelopeId) {
      return bucketStub(recipientBucket).hasDeliveryEnvelope(recipientBucket, envelopeId);
    },
    getEnvelope(recipientBucket, envelopeId) {
      return bucketStub(recipientBucket).getDeliveryEnvelope(recipientBucket, envelopeId);
    },
    ackEnvelopes(recipientBucket, envelopeIds) {
      return bucketStub(recipientBucket).ackDeliveryEnvelopes(recipientBucket, envelopeIds);
    },
    pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      return bucketStub(recipientBucket).pruneExpiredDeliveryEnvelopes(cutoffMs);
    },
    deleteManifest(keyHash) {
      return bucketStub(keyHash).deleteDeliveryManifest(keyHash);
    },
    forceDeleteAlias(aliasKey) {
      return aliasStub(aliasKey).forceDeleteDeliveryAlias(aliasKey);
    },
  };
}

// A blob is stored under its id with its owner in customMetadata, plus an empty `owners/<bucket>/<id>` marker holding
// its size, so one owner's usage is a prefix listing (R2 listing is strongly consistent).
// Upload order: reserve the marker, count usage with it included (refuse and drop it if over), then create the blob with
// `If-None-Match: *` so only one uploader can ever create it. Concurrent uploads by one key may both be refused near the
// cap, never both accepted past it. There is no bucket-wide byte cap here: summing it would list every marker on each
// upload, and R2 has no cheap counter; bound total storage with R2 bucket lifecycle rules / billing alerts instead.
export function createR2BlobStore(bucket: R2Bucket): DeliveryBlobStore {
  const marker = (owner: string, blobId: string) => `owners/${owner}/${blobId}`;
  const reservationKey = (blobId: string) => `reservations/${blobId}`;
  const s3BlobKey = (blobId: string) => `blobs/${blobId}`;
  const usage = async (owner: string) => {
    let sum = 0;
    let cursor: string | undefined;
    do {
      const page = await bucket.list({ prefix: `owners/${owner}/`, cursor, include: ['customMetadata'] });
      for (const obj of page.objects) sum += Number(obj.customMetadata?.size ?? 0) || 0;
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor);
    return sum;
  };
  const headMeta = async (blobId: string) => {
    const direct = await bucket.head(blobId);
    if (direct) return { head: direct, isReservation: false };
    const reserved = await bucket.head(reservationKey(blobId));
    if (reserved) return { head: reserved, isReservation: true };
    return null;
  };
  const ownerOf = async (blobId: string) => (await headMeta(blobId))?.head.customMetadata?.owner ?? null;
  const listAckKeys = async (blobId: string) => {
    const ackPrefix = `acks/${blobId}/`;
    const ackKeys: string[] = [];
    let cursor: string | undefined;
    do {
      const page = await bucket.list({ prefix: ackPrefix, cursor });
      for (const obj of page.objects) ackKeys.push(obj.key);
      cursor = page.truncated ? page.cursor : undefined;
    } while (cursor);
    return ackKeys;
  };
  return {
    async put(blobId, bytes, owner, limits) {
      const current = await ownerOf(blobId);
      if (current !== null) return current === owner ? 'duplicate' : 'conflict';
      await bucket.put(marker(owner, blobId), new Uint8Array(0), { customMetadata: { size: String(bytes.byteLength) } });
      if (await usage(owner) > limits.maxOwnerBytes) {
        await bucket.delete(marker(owner, blobId));
        return 'quota';
      }
      const recipientsCsv = (limits.recipients ?? []).join(',');
      const created = await bucket.put(blobId, bytes, {
        customMetadata: {
          owner,
          size: String(bytes.byteLength),
          ...(recipientsCsv ? { recipients: recipientsCsv } : {}),
        },
        onlyIf: new Headers({ 'If-None-Match': '*' }),
      });
      if (created) return 'stored';
      // Someone created it between our check and our put.
      const existing = await headMeta(blobId);
      const existingSize = Number(existing?.head.customMetadata?.size ?? existing?.head.size ?? 0) || 0;
      if (existing?.head.customMetadata?.owner === owner && existingSize === bytes.byteLength) {
        return 'duplicate';
      }
      await bucket.delete(marker(owner, blobId));
      return 'conflict';
    },
    async reserveBlob(blobId, owner, sizeBytes, limits) {
      const existing = await headMeta(blobId);
      if (existing?.head.customMetadata?.owner) {
        const existingSize = Number(existing.head.customMetadata.size ?? existing.head.size ?? 0) || 0;
        return existing.head.customMetadata.owner === owner && existingSize === sizeBytes
          ? 'duplicate'
          : 'conflict';
      }
      await bucket.put(marker(owner, blobId), new Uint8Array(0), { customMetadata: { size: String(sizeBytes) } });
      if (await usage(owner) > limits.maxOwnerBytes) {
        await bucket.delete(marker(owner, blobId));
        return 'quota';
      }
      const recipientsCsv = (limits.recipients ?? []).join(',');
      const created = await bucket.put(reservationKey(blobId), new Uint8Array(0), {
        customMetadata: {
          owner,
          size: String(sizeBytes),
          ...(recipientsCsv ? { recipients: recipientsCsv } : {}),
          ...(limits.storageId ? { storageId: limits.storageId } : {}),
          ...(limits.multipartPartBytes ? { partBytes: String(limits.multipartPartBytes) } : {}),
          ...(typeof limits.expiresAt === 'number' ? { expiresAt: String(limits.expiresAt) } : {}),
        },
        onlyIf: new Headers({ 'If-None-Match': '*' }),
      });
      if (created) return 'stored';
      const winner = await headMeta(blobId);
      const winnerSize = Number(winner?.head.customMetadata?.size ?? winner?.head.size ?? 0) || 0;
      if (winner?.head.customMetadata?.owner === owner && winnerSize === sizeBytes) {
        return 'duplicate';
      }
      await bucket.delete(marker(owner, blobId));
      return 'conflict';
    },
    async getBlobMeta(blobId) {
      const found = await headMeta(blobId);
      const meta = found?.head.customMetadata;
      if (!meta?.owner) return null;
      const recipients = (meta.recipients ?? '').split(',').filter(Boolean);
      const sizeBytes = Number(meta.size ?? found?.head.size ?? 0) || 0;
      const expiresAt = meta.expiresAt ? Number(meta.expiresAt) : undefined;
      return {
        owner: meta.owner,
        recipients,
        sizeBytes,
        ...(meta.storageId ? { storageId: meta.storageId } : {}),
        ...(meta.partBytes ? { multipartPartBytes: Number(meta.partBytes) } : {}),
        ...(typeof expiresAt === 'number' && Number.isFinite(expiresAt) ? { expiresAt } : {}),
      };
    },
    async get(blobId) {
      const obj = (await bucket.get(blobId)) ?? (await bucket.get(s3BlobKey(blobId)));
      if (!obj) return null;
      return new Uint8Array(await obj.arrayBuffer());
    },
    async open(blobId) {
      const obj = (await bucket.get(blobId)) ?? (await bucket.get(s3BlobKey(blobId)));
      return obj?.body ?? null;
    },
    ownerOf,
    async canDelete(blobId, callerBucket) {
      const found = await headMeta(blobId);
      if (!found) return false;
      if (found.head.customMetadata?.owner === callerBucket) return true;
      const recipients = (found.head.customMetadata?.recipients ?? '').split(',').filter(Boolean);
      return recipients.includes(callerBucket);
    },
    async ackRecipient(blobId, callerBucket) {
      const found = await headMeta(blobId);
      if (!found) return 'not_found';
      const { head } = found;
      const owner = head.customMetadata?.owner;
      const ackPrefix = `acks/${blobId}/`;
      const deleteWithMarkers = async () => {
        const ackKeys = await listAckKeys(blobId);
        const keys = [blobId, reservationKey(blobId), s3BlobKey(blobId), ...(owner ? [marker(owner, blobId)] : []), ...ackKeys];
        await bucket.delete(keys);
      };
      if (owner === callerBucket) {
        await deleteWithMarkers();
        return 'deleted';
      }
      const recipients = (head.customMetadata?.recipients ?? '').split(',').filter(Boolean);
      if (!recipients.includes(callerBucket)) {
        return 'forbidden';
      }
      await bucket.put(`${ackPrefix}${callerBucket}`, new Uint8Array(0));
      const acked = new Set<string>();
      for (const k of await listAckKeys(blobId)) {
        acked.add(k.slice(ackPrefix.length));
      }
      if (recipients.every((r) => acked.has(r))) {
        await deleteWithMarkers();
        return 'deleted';
      }
      return 'retained';
    },
    async delete(blobId) {
      const found = await headMeta(blobId);
      const owner = found?.head.customMetadata?.owner;
      const ackKeys = await listAckKeys(blobId);
      const keys = [blobId, reservationKey(blobId), s3BlobKey(blobId), ...(owner ? [marker(owner, blobId)] : []), ...ackKeys];
      await bucket.delete(keys);
      return Boolean(found);
    },
  };
}


export function createDurableDeliveryThreadStore(
  namespace: DurableObjectNamespace<DeliveryRelay>,
): DeliveryThreadStore {
  const threadStub = (threadId: string) => namespace.get(namespace.idFromName(`thread:${threadId}`));
  const bucketStub = (bucket: string) => namespace.get(namespace.idFromName(`delivery:${bucket}`));
  return {
    async createThread(record, initialMessage) {
      const res = await threadStub(record.thread_id).createDeliveryThread(record, initialMessage);
      if (res.outcome === 'created') {
        const indexedRecord: DeliveryThreadRecord = { ...record, participants: res.participants };
        await Promise.all(res.participants.map((b) => bucketStub(b).upsertParticipantThreadIndex(indexedRecord)));
      }
      return res.outcome;
    },
    getThread(threadId) {
      return threadStub(threadId).getDeliveryThread(threadId);
    },
    async appendMessage(input) {
      const res = await threadStub(input.message.thread_id).appendDeliveryThreadMessage(input);
      if (res.ok && !res.duplicate) {
        await Promise.all(res.thread.participants.map((b) => bucketStub(b).upsertParticipantThreadIndex(res.thread)));
      }
      return res;
    },
    listMessages(threadId, since) {
      return threadStub(threadId).listDeliveryThreadMessages(threadId, since);
    },
    listThreadsForParticipant(bucket, status) {
      return bucketStub(bucket).listParticipantThreads(status);
    },
  };
}

export function createDurableNotificationStore(
  namespace: DurableObjectNamespace<DeliveryRelay>,
): DeliveryNotificationStore {
  const bucketStub = (bucket: string) => namespace.get(namespace.idFromName(`delivery:${bucket}`));
  return {
    putSubscription(record) {
      return bucketStub(record.recipient_bucket).putNotificationSubscription(record);
    },
    listSubscriptions(recipientBucket) {
      return bucketStub(recipientBucket).listNotificationSubscriptions(recipientBucket);
    },
    deleteSubscription(recipientBucket, subscriptionId) {
      return bucketStub(recipientBucket).deleteNotificationSubscription(recipientBucket, subscriptionId);
    },
  };
}

export function createDurableReceiptStore(
  namespace: DurableObjectNamespace<DeliveryRelay>,
): DeliveryReceiptStore {
  const receiptStub = (envelopeId: string) => namespace.get(namespace.idFromName(`receipt:${envelopeId}`));
  return {
    upsertReceipt(envelopeId, patch) {
      return receiptStub(envelopeId).upsertDeliveryReceipt(envelopeId, patch);
    },
    getReceipts(envelopeId, recipientBucket, callerBucket) {
      return receiptStub(envelopeId).getDeliveryReceipt(envelopeId, recipientBucket, callerBucket);
    },
  };
}

export default {
  async fetch(request: Request, env: CloudflareEnv, ctx: ExecutionContext): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === '/healthz' && (request.method === 'GET' || request.method === 'HEAD')) {
      const headers = { 'cache-control': 'no-store', 'content-type': 'application/json' };
      return new Response(request.method === 'HEAD' ? null : JSON.stringify({ status: 'ok' }), { headers });
    }

    if (env.DELIVERY_RELAY_ENABLED !== 'true') {
      return Response.json({ error: 'not_found' }, { status: 404, headers: { 'cache-control': 'no-store' } });
    }

    const rateLimitScope = deliveryApiRateLimitScope(request.method, pathname);
    if (rateLimitScope) {
      const ip = request.headers.get('CF-Connecting-IP') ?? 'unknown';
      const digest = await crypto.subtle.digest(
        'SHA-256',
        new TextEncoder().encode(`${rateLimitScope}:${ip}`),
      );
      const bytes = new Uint8Array(digest);
      const client = Array.from(bytes, (value) => value.toString(16).padStart(2, '0')).join('');
      const limiter = env.DELIVERY_RELAY.get(env.DELIVERY_RELAY.idFromName(`write-limit:${bytes[0] % 16}`));
      if (!await limiter.admitDeliveryWrite(client, Math.floor(Date.now() / 60_000))) {
        return Response.json({ error: 'rate_limit_exceeded' }, {
          status: 429,
          headers: { 'retry-after': '60', 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
        });
      }
    }

    const wsHubStub = env.DELIVERY_RELAY.get(env.DELIVERY_RELAY.idFromName('ws-hub'));
    const options = deliveryRelayOptionsFromEnv({ ...env }, {
      blobStore: createR2BlobStore(env.DELIVERY_BLOBS),
      onlineForms: createDurableOnlineFormStore(env.DELIVERY_RELAY),
      storageRecords: createDurableStorageRecords(env.DELIVERY_RELAY),
      threadStore: createDurableDeliveryThreadStore(env.DELIVERY_RELAY),
      notificationStore: createDurableNotificationStore(env.DELIVERY_RELAY),
      receiptStore: createDurableReceiptStore(env.DELIVERY_RELAY),
      sessionStore: createDurableSessionStore(env.DELIVERY_RELAY),
      tenantJwtReplayCache: createDurableTenantJwtReplayCache(env.DELIVERY_RELAY),
      complianceStore: createDurableComplianceStore(env.DELIVERY_RELAY),
      getRelaySigningKey: (alg) => env.DELIVERY_RELAY
        .get(env.DELIVERY_RELAY.idFromName('receipt-signer'))
        .getReceiptSigningKey(alg),
      onWebSocketUpgrade: (req, auth) => {
        const headers = new Headers(req.headers);
        headers.delete('x-ws-auth');
        if (auth) headers.set('x-ws-auth', JSON.stringify(auth));
        return wsHubStub.fetch(new Request(req.url, { headers }));
      },
      onEphemeralCose: (recipientBucket, coseBytes) => {
        const buf = new ArrayBuffer(coseBytes.byteLength);
        new Uint8Array(buf).set(coseBytes);
        return wsHubStub.forwardEphemeralCose(recipientBucket, buf);
      },
    });
    const audit = env.DELIVERY_RELAY.get(env.DELIVERY_RELAY.idFromName('crypto-audit-v1'));
    const events: CryptoAuditEvent[] = [];
    options.onAuditEvent = event => events.push(event);
    options.readCryptoAudit = () => audit.readCryptoAudit();
    // Only attest to connection details supplied by the Cloudflare edge.
    options.trustProxy = false;
    if (options.accessLogPublicJwk || options.accessLogEncKey) {
      options.peerIp = request.headers.get('CF-Connecting-IP') ?? undefined;
    }
    try {
      const response = await dispatchDeliveryRelay(request, createDurableDeliveryStore(env.DELIVERY_RELAY), options);
      return response ?? Response.json({ error: 'not_found' }, { status: 404 });
    } finally {
      if (events.length) ctx.waitUntil(audit.appendCryptoAudit(events).catch(() => {
        console.error('crypto_audit_write_failed');
      }));
    }
  },
} satisfies ExportedHandler<CloudflareEnv>;
