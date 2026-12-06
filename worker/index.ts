// SPDX-License-Identifier: MIT OR Apache-2.0
import { DurableObject } from 'cloudflare:workers';
import { deliveryApiRateLimitScope } from './api-rate-limit';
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

interface WebSocketAuthorization {
  authenticated: true;
  bucket: string;
  expiresAt: number;
  bearer?: string;
}

export class DeliveryRelay extends DurableObject<CloudflareEnv> {
  private initialized = false;
  private signingKey?: Promise<RelaySigningKeyPair>;

  getReceiptSigningKey(): Promise<RelaySigningKeyPair> {
    return this.signingKey ??= this.loadReceiptSigningKey().catch((error) => {
      this.signingKey = undefined;
      throw error;
    });
  }

  private async loadReceiptSigningKey(): Promise<RelaySigningKeyPair> {
    const existing = await this.ctx.storage.get<RelaySigningKeyPair>('receipt-signing-key');
    if (existing) return existing;
    const generated = await generateRelaySigningKey();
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

  override async alarm(): Promise<void> {
    const scope = this.ctx.storage.kv.get<string>('storageRecordScope');
    if (scope) {
      const remote = createDurableStorageRecords(this.env.DELIVERY_RELAY);
      const storage = configureCustomStorage({ ...this.env }, {
        read: async (key) => key === scope ? this.readStorageRecord() : remote.read(key),
        write: (key, revision, json) => key === scope
          ? this.writeStorageRecord(key, revision, json) : remote.write(key, revision, json),
      });
      if (!storage) return;
      const next = await maintainCustomUpload(storage, scope.slice('blob:'.length),
        (blobId) => createR2BlobStore(this.env.DELIVERY_BLOBS).delete(blobId));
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
    sql.exec('DELETE FROM delivery_envelopes WHERE received_at <= ?1', now - DEFAULT_DELIVERY_TTL_MS);
    const next = sql.exec<{ at: number | null }>(`
      SELECT MIN(at) AS at FROM (
        SELECT MIN(expires_at) AS at FROM delivery_challenges
        UNION ALL
        SELECT MIN(received_at) + ?1 AS at FROM delivery_envelopes
      )`, DEFAULT_DELIVERY_TTL_MS).one().at;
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
    await this.scheduleExpiry(now + DEFAULT_DELIVERY_TTL_MS);
    const sql = this.ctx.storage.sql;
    return this.ctx.storage.transactionSync(() => {
      sql.exec('DELETE FROM delivery_envelopes WHERE received_at <= ?1', now - DEFAULT_DELIVERY_TTL_MS);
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

  async pruneExpiredDeliveryEnvelopes(recipientBucket: string, cutoffMs: number): Promise<number> {
    this.ensureSchema();
    const countRows = this.ctx.storage.sql
      .exec(
        'SELECT COUNT(*) AS cnt FROM delivery_envelopes WHERE recipient_bucket = ?1 AND received_at <= ?2',
        recipientBucket,
        cutoffMs,
      )
      .toArray();
    const count = Number(countRows[0]?.cnt ?? 0);
    if (count > 0) {
      this.ctx.storage.sql.exec(
        'DELETE FROM delivery_envelopes WHERE recipient_bucket = ?1 AND received_at <= ?2',
        recipientBucket,
        cutoffMs,
      );
    }
    return count;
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

export function createDurableDeliveryStore(namespace: DurableObjectNamespace<DeliveryRelay>): DeliveryRelayStore {
  const bucketStub = (keyHash: string) => namespace.get(namespace.idFromName(`delivery:${keyHash}`));
  const accountStub = (subject: string) => namespace.get(namespace.idFromName(`account:${subject}`));
  const aliasStub = (aliasKey: string) => namespace.get(namespace.idFromName(`alias:${aliasKey}`));
  return {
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
    ackEnvelopes(recipientBucket, envelopeIds) {
      return bucketStub(recipientBucket).ackDeliveryEnvelopes(recipientBucket, envelopeIds);
    },
    pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      return bucketStub(recipientBucket).pruneExpiredDeliveryEnvelopes(recipientBucket, cutoffMs);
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
  async fetch(request: Request, env: CloudflareEnv): Promise<Response> {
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
    const response = await dispatchDeliveryRelay(
      request,
      createDurableDeliveryStore(env.DELIVERY_RELAY),
      deliveryRelayOptionsFromEnv({ ...env }, {
        blobStore: createR2BlobStore(env.DELIVERY_BLOBS),
        storageRecords: createDurableStorageRecords(env.DELIVERY_RELAY),
        threadStore: createDurableDeliveryThreadStore(env.DELIVERY_RELAY),
        notificationStore: createDurableNotificationStore(env.DELIVERY_RELAY),
        receiptStore: createDurableReceiptStore(env.DELIVERY_RELAY),
        sessionStore: createDurableSessionStore(env.DELIVERY_RELAY),
        tenantJwtReplayCache: createDurableTenantJwtReplayCache(env.DELIVERY_RELAY),
        getRelaySigningKey: () => env.DELIVERY_RELAY
          .get(env.DELIVERY_RELAY.idFromName('receipt-signer'))
          .getReceiptSigningKey(),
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
      }),
    );
    return response ?? Response.json({ error: 'not_found' }, { status: 404 });
  },
} satisfies ExportedHandler<CloudflareEnv>;
