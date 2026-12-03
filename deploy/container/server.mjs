// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Node.js 22 container server for Distributed Document Delivery v2
// (Government Cloud: AWS ECS/Fargate, Google Cloud Run, Azure Container Apps, or on-prem Docker).
// Uses built-in node:sqlite (DatabaseSync) for metadata/inbox persistence and filesystem for blobs.

import { createServer } from 'node:http';
import { mkdirSync } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { mkdir, open, readdir, readFile, unlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { maintainCustomUpload, storageMaintenanceAt } from '../../worker/custom-storage.js';
import { DELIVERY_INBOX_PAGE_SIZE, deliveryRelayOptionsFromEnv, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';

function toByteStream(readable) {
  return Readable.toWeb(readable, { strategy: { size: (chunk) => chunk.byteLength } });
}

/**
 * @param {string} dbPath
 * @returns {import('../../worker/delivery-relay.js').DeliveryRelayStore & { close(): void }}
 */
export function createSqliteDeliveryRelayStore(dbPath) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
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
    CREATE TABLE IF NOT EXISTS delivery_envelopes (
      envelope_id TEXT PRIMARY KEY,
      recipient_bucket TEXT NOT NULL,
      envelope TEXT NOT NULL,
      received_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_delivery_envelopes_bucket_time
      ON delivery_envelopes(recipient_bucket, received_at);
  `);

  const stmtGetManifest = db.prepare('SELECT seq, manifest_json FROM delivery_manifests WHERE key_hash = ? LIMIT 1');
  const stmtUpsertManifest = db.prepare(`
    INSERT INTO delivery_manifests (key_hash, seq, manifest_json) VALUES (?, ?, ?)
    ON CONFLICT(key_hash) DO UPDATE SET seq = excluded.seq, manifest_json = excluded.manifest_json
  `);
  const stmtUpsertAccount = db.prepare(`
    INSERT INTO delivery_accounts (subject, record_json) VALUES (?, ?)
    ON CONFLICT(subject) DO UPDATE SET record_json = excluded.record_json
  `);
  const stmtGetAccount = db.prepare('SELECT record_json FROM delivery_accounts WHERE subject = ? LIMIT 1');
  const stmtUpsertAlias = db.prepare(`
    INSERT INTO delivery_aliases (alias_key, record_json) VALUES (?, ?)
    ON CONFLICT(alias_key) DO UPDATE SET record_json = excluded.record_json
  `);
  const stmtGetAlias = db.prepare('SELECT record_json FROM delivery_aliases WHERE alias_key = ? LIMIT 1');
  const stmtDeleteAlias = db.prepare('DELETE FROM delivery_aliases WHERE alias_key = ?');
  const stmtUpsertChallenge = db.prepare(`
    INSERT INTO delivery_challenges (nonce, recipient_bucket, expires_at) VALUES (?, ?, ?)
    ON CONFLICT(nonce) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, expires_at = excluded.expires_at
  `);
  const stmtGetChallenge = db.prepare('SELECT recipient_bucket, expires_at FROM delivery_challenges WHERE nonce = ? LIMIT 1');
  const stmtDeleteChallenge = db.prepare('DELETE FROM delivery_challenges WHERE nonce = ?');
  const stmtHasEnvelope = db.prepare('SELECT 1 FROM delivery_envelopes WHERE envelope_id = ? LIMIT 1');
  const stmtInsertEnvelope = db.prepare(
    'INSERT INTO delivery_envelopes (envelope_id, recipient_bucket, envelope, received_at) VALUES (?, ?, ?, ?)',
  );
  const stmtListInbox = db.prepare(
    `SELECT envelope_id, recipient_bucket, envelope, received_at FROM delivery_envelopes
     WHERE recipient_bucket = ? AND received_at >= ? AND (received_at, envelope_id) > (?, ?)
     ORDER BY received_at ASC, envelope_id ASC LIMIT ?`,
  );
  const stmtAckEnvelope = db.prepare(
    'DELETE FROM delivery_envelopes WHERE envelope_id = ? AND recipient_bucket = ?',
  );
  const stmtPruneExpiredEnvelopes = db.prepare(
    'DELETE FROM delivery_envelopes WHERE recipient_bucket = ? AND received_at <= ?',
  );

  return {
    async putManifest(keyHash, manifest) {
      const row = stmtGetManifest.get(keyHash);
      if (row && manifest.seq <= Number(row.seq)) {
        return 'stale_seq';
      }
      stmtUpsertManifest.run(keyHash, manifest.seq, JSON.stringify(manifest));
      return 'stored';
    },
    async getManifest(keyHash) {
      const row = stmtGetManifest.get(keyHash);
      return row ? JSON.parse(String(row.manifest_json)) : null;
    },
    async bindAccount(record) {
      stmtUpsertAccount.run(record.subject, JSON.stringify(record));
    },
    async getAccountBinding(subject) {
      const row = stmtGetAccount.get(subject);
      return row ? JSON.parse(String(row.record_json)) : null;
    },
    async bindAlias(record) {
      stmtUpsertAlias.run(record.alias_key, JSON.stringify(record));
    },
    async getAliasBinding(aliasKey) {
      const row = stmtGetAlias.get(aliasKey);
      return row ? JSON.parse(String(row.record_json)) : null;
    },
    async deleteAliasBinding(aliasKey) {
      const res = stmtDeleteAlias.run(aliasKey);
      return Number(res.changes ?? 0) > 0;
    },
    async putChallenge(nonce, recipientBucket, expiresAt) {
      stmtUpsertChallenge.run(nonce, recipientBucket, expiresAt);
    },
    async consumeChallenge(nonce, recipientBucket, now) {
      const row = stmtGetChallenge.get(nonce);
      if (!row) return false;
      stmtDeleteChallenge.run(nonce);
      return String(row.recipient_bucket) === recipientBucket && Number(row.expires_at) > now;
    },
    async putEnvelopes(recipientBucket, items, now) {
      const accepted = [];
      const duplicates = [];
      for (const item of items) {
        const existing = stmtHasEnvelope.get(item.envelope_id);
        if (existing) {
          duplicates.push(item.envelope_id);
          continue;
        }
        stmtInsertEnvelope.run(item.envelope_id, recipientBucket, item.envelope, now);
        accepted.push(item.envelope_id);
      }
      return { accepted, duplicates };
    },
    async listInbox(recipientBucket, since, cursor) {
      return stmtListInbox.all(recipientBucket, since, cursor?.receivedAt ?? -1, cursor?.envelopeId ?? '', DELIVERY_INBOX_PAGE_SIZE + 1).map((row) => ({
        envelope_id: String(row.envelope_id),
        recipient_bucket: String(row.recipient_bucket),
        envelope: String(row.envelope),
        received_at: Number(row.received_at),
      }));
    },
    async ackEnvelopes(recipientBucket, envelopeIds) {
      const removed = [];
      for (const id of envelopeIds) {
        const res = stmtAckEnvelope.run(id, recipientBucket);
        if (res.changes) removed.push(id);
      }
      return removed;
    },
    async pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      const res = stmtPruneExpiredEnvelopes.run(recipientBucket, cutoffMs);
      return Number(res.changes ?? 0);
    },
    close() {
      db.close();
    },
  };
}

/**
 * @param {string} dbPath
 * @returns {import('../../worker/delivery-threads.js').DeliveryThreadStore & { close(): void }}
 */
export function createSqliteDeliveryThreadStore(dbPath) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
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
  `);

  const stmtGetThread = db.prepare(
    'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_threads WHERE thread_id = ? LIMIT 1',
  );
  const stmtInsertThread = db.prepare(
    'INSERT INTO delivery_threads (thread_id, procedure, participants_json, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)',
  );
  const stmtUpdateThread = db.prepare(
    'UPDATE delivery_threads SET participants_json = ?, status = ?, updated_at = ? WHERE thread_id = ?',
  );
  const stmtHasMessage = db.prepare(
    'SELECT 1 FROM delivery_thread_messages WHERE message_id = ? AND thread_id = ? LIMIT 1',
  );
  const stmtInsertMessage = db.prepare(
    'INSERT INTO delivery_thread_messages (message_id, thread_id, sender_bucket, kind, envelope, created_at) VALUES (?, ?, ?, ?, ?, ?)',
  );
  const stmtListMessages = db.prepare(
    'SELECT message_id, thread_id, sender_bucket, kind, envelope, created_at FROM delivery_thread_messages WHERE thread_id = ? AND created_at >= ? ORDER BY created_at ASC',
  );
  const stmtListThreadsAll = db.prepare(
    'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_threads ORDER BY updated_at DESC',
  );
  const stmtListThreadsByStatus = db.prepare(
    'SELECT thread_id, procedure, participants_json, status, created_at, updated_at FROM delivery_threads WHERE status = ? ORDER BY updated_at DESC',
  );

  const rowToThread = (row) => ({
    thread_id: String(row.thread_id),
    procedure: String(row.procedure),
    participants: JSON.parse(String(row.participants_json)),
    status: String(row.status),
    created_at: Number(row.created_at),
    updated_at: Number(row.updated_at),
  });

  return {
    async createThread(record, initialMessage) {
      if (stmtGetThread.get(record.thread_id)) {
        return 'duplicate';
      }
      const participants = [...new Set(record.participants)];
      stmtInsertThread.run(
        record.thread_id,
        record.procedure,
        JSON.stringify(participants),
        record.status,
        record.created_at,
        record.updated_at,
      );
      if (initialMessage) {
        stmtInsertMessage.run(
          initialMessage.message_id,
          initialMessage.thread_id,
          initialMessage.sender_bucket,
          initialMessage.kind,
          initialMessage.envelope,
          initialMessage.created_at,
        );
      }
      return 'created';
    },

    async getThread(threadId) {
      const row = stmtGetThread.get(threadId);
      return row ? rowToThread(row) : null;
    },

    async appendMessage({ message, nextStatus, inviteBucket }) {
      const row = stmtGetThread.get(message.thread_id);
      if (!row) {
        return { ok: false, reason: 'not_found' };
      }
      const thread = rowToThread(row);
      if (!thread.participants.includes(message.sender_bucket)) {
        return { ok: false, reason: 'forbidden' };
      }
      if (stmtHasMessage.get(message.message_id, message.thread_id)) {
        return { ok: true, thread, duplicate: true };
      }
      const addsParticipant = Boolean(inviteBucket && !thread.participants.includes(inviteBucket));
      if (addsParticipant && thread.participants.length >= 16) {
        return { ok: false, reason: 'full' };
      }
      if (addsParticipant && inviteBucket) {
        thread.participants.push(inviteBucket);
      }
      stmtInsertMessage.run(
        message.message_id,
        message.thread_id,
        message.sender_bucket,
        message.kind,
        message.envelope,
        message.created_at,
      );
      stmtUpdateThread.run(
        JSON.stringify(thread.participants),
        nextStatus,
        message.created_at,
        message.thread_id,
      );
      thread.status = nextStatus;
      thread.updated_at = message.created_at;
      return { ok: true, thread, duplicate: false };
    },

    async listMessages(threadId, since) {
      const rows = stmtListMessages.all(threadId, since);
      return rows.map((row) => ({
        message_id: String(row.message_id),
        thread_id: String(row.thread_id),
        sender_bucket: String(row.sender_bucket),
        kind: String(row.kind),
        envelope: String(row.envelope),
        created_at: Number(row.created_at),
      }));
    },

    async listThreadsForParticipant(bucket, status) {
      const rows = status ? stmtListThreadsByStatus.all(status) : stmtListThreadsAll.all();
      const out = [];
      for (const row of rows) {
        const thread = rowToThread(row);
        if (thread.participants.includes(bucket)) {
          out.push(thread);
        }
      }
      return out;
    },

    close() {
      db.close();
    },
  };
}

/**
 * @param {string} rootDir
 * @param {number} [maxTotalBytes] ceiling for all blobs on this disk (default 10 GiB, `BLOB_MAX_TOTAL_BYTES`)
 * @returns {import('../../worker/delivery-relay.js').DeliveryBlobStore}
 */
export function createFileBlobStore(rootDir, maxTotalBytes = Number(process.env.BLOB_MAX_TOTAL_BYTES) || 10 * 1024 * 1024 * 1024) {
  const safePath = (blobId) => {
    if (!/^[a-f0-9]{64}$/.test(blobId)) {
      throw new Error(`Invalid blobId: ${blobId}`);
    }
    return join(rootDir, blobId);
  };

  // `<id>.owner` beside each blob records who uploaded it and its size. It is created exclusively (`wx`) before the blob,
  // so it is the claim: only one uploader can own an id, and quota is counted with the claim already in place, so
  // concurrent uploads cannot together pass the per-owner or total cap (they may both be refused instead).
  const ownerPath = (blobId) => `${safePath(blobId)}.owner`;
  const readOwner = async (blobId) => {
    try {
      return JSON.parse(await readFile(ownerPath(blobId), 'utf8'));
    } catch {
      return null;
    }
  };
  const sums = async (owner) => {
    let names = [];
    try {
      names = await readdir(rootDir);
    } catch {
      return { mine: 0, total: 0 };
    }
    let mine = 0;
    let total = 0;
    for (const name of names) {
      if (!name.endsWith('.owner')) continue;
      const meta = await readOwner(name.slice(0, -'.owner'.length));
      const size = Number(meta?.size) || 0;
      total += size;
      if (meta?.owner === owner) mine += size;
    }
    return { mine, total };
  };

  return {
    async put(blobId, bytes, owner, limits) {
      await mkdir(rootDir, { recursive: true });
      const metaPayload = {
        owner,
        size: bytes.byteLength,
        ...(Array.isArray(limits.recipients) && limits.recipients.length > 0 ? { recipients: limits.recipients } : {}),
        ...(typeof limits.expiresAt === 'number' ? { expiresAt: limits.expiresAt } : {}),
      };
      try {
        await writeFile(ownerPath(blobId), JSON.stringify(metaPayload), { flag: 'wx' });
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        const meta = await readOwner(blobId);
        if (meta?.owner !== owner) return 'conflict';
        // Our own claim without its blob (an earlier upload stopped midway): finish it.
        const present = await readFile(safePath(blobId)).then(() => true, () => false);
        if (present) return 'duplicate';
        await writeFile(safePath(blobId), bytes);
        return 'stored';
      }
      const { mine, total } = await sums(owner);
      const over = mine > limits.maxOwnerBytes ? 'quota' : total > maxTotalBytes ? 'full' : null;
      if (over) {
        await unlink(ownerPath(blobId)).catch(() => {});
        return over;
      }
      await writeFile(safePath(blobId), bytes);
      return 'stored';
    },
    async reserveBlob(blobId, owner, sizeBytes, limits) {
      await mkdir(rootDir, { recursive: true });
      const metaPayload = {
        owner,
        size: sizeBytes,
        ...(limits.storageId ? { storageId: limits.storageId } : {}),
        ...(limits.multipartPartBytes ? { multipartPartBytes: limits.multipartPartBytes } : {}),
        ...(Array.isArray(limits.recipients) && limits.recipients.length > 0 ? { recipients: limits.recipients } : {}),
        ...(typeof limits.expiresAt === 'number' ? { expiresAt: limits.expiresAt } : {}),
      };
      try {
        await writeFile(ownerPath(blobId), JSON.stringify(metaPayload), { flag: 'wx' });
      } catch (error) {
        if (error?.code !== 'EEXIST') throw error;
        const meta = await readOwner(blobId);
        if (meta?.owner !== owner) return 'conflict';
        return 'duplicate';
      }
      const { mine, total } = await sums(owner);
      const over = mine > limits.maxOwnerBytes ? 'quota' : total > maxTotalBytes ? 'full' : null;
      if (over) {
        await unlink(ownerPath(blobId)).catch(() => {});
        return over;
      }
      return 'stored';
    },
    async getBlobMeta(blobId) {
      const meta = await readOwner(blobId);
      if (!meta || typeof meta.owner !== 'string') return null;
      return {
        owner: meta.owner,
        recipients: Array.isArray(meta.recipients) ? meta.recipients : [],
        sizeBytes: Number(meta.size) || 0,
        ...(meta.storageId ? { storageId: meta.storageId } : {}),
        ...(meta.multipartPartBytes ? { multipartPartBytes: meta.multipartPartBytes } : {}),
        ...(typeof meta.expiresAt === 'number' ? { expiresAt: meta.expiresAt } : {}),
      };
    },
    async get(blobId) {
      try {
        const buf = await readFile(safePath(blobId));
        return new Uint8Array(buf);
      } catch {
        return null;
      }
    },
    async open(blobId) {
      try {
        const file = await open(safePath(blobId), 'r');
        return toByteStream(file.createReadStream());
      } catch (error) {
        if (error?.code === 'ENOENT') return null;
        throw error;
      }
    },
    async ownerOf(blobId) {
      const meta = await readOwner(blobId);
      return typeof meta?.owner === 'string' ? meta.owner : null;
    },
    async canDelete(blobId, callerBucket) {
      const meta = await readOwner(blobId);
      if (!meta) return false;
      if (meta.owner === callerBucket) return true;
      return Array.isArray(meta.recipients) && meta.recipients.includes(callerBucket);
    },
    async ackRecipient(blobId, callerBucket) {
      const meta = await readOwner(blobId);
      if (!meta) return 'not_found';
      if (meta.owner === callerBucket) {
        await unlink(safePath(blobId)).catch(() => {});
        await unlink(ownerPath(blobId)).catch(() => {});
        return 'deleted';
      }
      if (!Array.isArray(meta.recipients) || !meta.recipients.includes(callerBucket)) {
        return 'forbidden';
      }
      const remaining = meta.recipients.filter((r) => r !== callerBucket);
      if (remaining.length === 0) {
        await unlink(safePath(blobId)).catch(() => {});
        await unlink(ownerPath(blobId)).catch(() => {});
        return 'deleted';
      }
      await writeFile(ownerPath(blobId), JSON.stringify({ ...meta, recipients: remaining }));
      return 'retained';
    },
    async delete(blobId) {
      const hadMeta = await readOwner(blobId) !== null;
      let hadFile = false;
      try {
        await unlink(safePath(blobId));
        hadFile = true;
      } catch {
        // Blob bytes may live in external S3 when reserved via presign
      }
      await unlink(ownerPath(blobId)).catch(() => {});
      return hadFile || hadMeta;
    },
    async pruneExpired(nowMs) {
      let names = [];
      try {
        names = await readdir(rootDir);
      } catch {
        return 0;
      }
      let removed = 0;
      for (const name of names) {
        if (!name.endsWith('.owner')) continue;
        const blobId = name.slice(0, -'.owner'.length);
        const meta = await readOwner(blobId);
        if (typeof meta?.expiresAt === 'number' && meta.expiresAt <= nowMs) {
          await unlink(safePath(blobId)).catch(() => {});
          await unlink(ownerPath(blobId)).catch(() => {});
          removed++;
        }
      }
      return removed;
    },
  };
}

export function createSqliteNotificationStore(dbPath) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_notifications (
      subscription_id TEXT PRIMARY KEY,
      recipient_bucket TEXT NOT NULL,
      record_json TEXT NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_delivery_notifications_bucket
      ON delivery_notifications(recipient_bucket);
  `);
  const stmtUpsert = db.prepare(`
    INSERT INTO delivery_notifications (subscription_id, recipient_bucket, record_json) VALUES (?, ?, ?)
    ON CONFLICT(subscription_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json
  `);
  const stmtList = db.prepare('SELECT record_json FROM delivery_notifications WHERE recipient_bucket = ?');
  const stmtDelete = db.prepare('DELETE FROM delivery_notifications WHERE subscription_id = ? AND recipient_bucket = ?');
  return {
    async putSubscription(record) {
      stmtUpsert.run(record.subscription_id, record.recipient_bucket, JSON.stringify(record));
    },
    async listSubscriptions(recipientBucket) {
      return stmtList.all(recipientBucket).map((row) => JSON.parse(String(row.record_json)));
    },
    async deleteSubscription(recipientBucket, subscriptionId) {
      const res = stmtDelete.run(subscriptionId, recipientBucket);
      return Number(res.changes ?? 0) > 0;
    },
    close() {
      db.close();
    },
  };
}

export function createSqliteReceiptStore(dbPath) {
  if (dbPath !== ':memory:') {
    mkdirSync(dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_receipts (
      envelope_id TEXT PRIMARY KEY,
      recipient_bucket TEXT NOT NULL,
      record_json TEXT NOT NULL
    );
  `);
  const stmtGet = db.prepare('SELECT record_json FROM delivery_receipts WHERE envelope_id = ? LIMIT 1');
  const stmtUpsert = db.prepare(`
    INSERT INTO delivery_receipts (envelope_id, recipient_bucket, record_json) VALUES (?, ?, ?)
    ON CONFLICT(envelope_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json
  `);
  return {
    async upsertReceipt(envelopeId, patch) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = stmtGet.get(envelopeId);
        const existing = row ? JSON.parse(String(row.record_json)) : null;
        if (existing && (existing.recipient_bucket !== patch.recipient_bucket
          || (patch.submission_receipt && existing.submission_receipt))) {
          db.exec('COMMIT');
          return existing;
        }
        const merged = {
          envelope_id: envelopeId,
          recipient_bucket: patch.recipient_bucket,
          sender_bucket: patch.sender_bucket ?? existing?.sender_bucket,
          submission_receipt: patch.submission_receipt ?? existing?.submission_receipt,
          delivery_receipt: patch.delivery_receipt ?? existing?.delivery_receipt,
          recipient_receipt: patch.recipient_receipt ?? existing?.recipient_receipt,
          updated_at: patch.updated_at,
        };
        stmtUpsert.run(envelopeId, merged.recipient_bucket, JSON.stringify(merged));
        db.exec('COMMIT');
        return merged;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    async getReceipts(envelopeId) {
      const row = stmtGet.get(envelopeId);
      return row ? JSON.parse(String(row.record_json)) : null;
    },
    close() {
      db.close();
    },
  };
}

export function startContainerServer(options = {}) {
  const port = options.port ?? Number(process.env.PORT ?? 8080);
  const blobDir = options.blobDir ?? process.env.BLOB_DIR ?? '/tmp/sorane-delivery-blobs';
  const dbPath = options.dbPath ?? process.env.DB_PATH ?? '/tmp/sorane-delivery.sqlite';
  const store = createSqliteDeliveryRelayStore(dbPath);
  const threadStore = createSqliteDeliveryThreadStore(dbPath);
  const notificationStore = createSqliteNotificationStore(dbPath);
  const receiptStore = createSqliteReceiptStore(dbPath);
  const blobStore = createFileBlobStore(blobDir);
  const storageDb = new DatabaseSync(dbPath);
  storageDb.exec(`
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_storage_records (
      scope TEXT PRIMARY KEY, revision INTEGER NOT NULL, json TEXT NOT NULL, maintenance_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS delivery_storage_due ON delivery_storage_records(maintenance_at, scope);
  `);
  const readStorage = storageDb.prepare('SELECT revision, json FROM delivery_storage_records WHERE scope = ?');
  const createStorage = storageDb.prepare('INSERT OR IGNORE INTO delivery_storage_records VALUES (?, 1, ?, ?)');
  const updateStorage = storageDb.prepare(
    'UPDATE delivery_storage_records SET revision = revision + 1, json = ?, maintenance_at = ? WHERE scope = ? AND revision = ?',
  );
  const relayOptions = {
    ...deliveryRelayOptionsFromEnv(process.env, {
      storageRecords: {
        async read(scope) { return readStorage.get(scope) ?? null; },
        async write(scope, revision, json) {
          const due = storageMaintenanceAt(scope, json);
          const result = revision === 0 ? createStorage.run(scope, json, due) : updateStorage.run(json, due, scope, revision);
          return result.changes === 1;
        },
      },
      blobStore,
      notificationStore,
      receiptStore,
      trustedIssuerJwks: options.trustedIssuerJwks,
      tenantAuthTokens: options.tenantAuthTokens,
      blindAliasReadToken: options.blindAliasReadToken,
    }),
    threadStore,
  };

  const dueStorage = storageDb.prepare(`
    SELECT scope, revision FROM delivery_storage_records
    WHERE maintenance_at <= ? ORDER BY maintenance_at, scope LIMIT 64
  `);
  const rescheduleStorage = storageDb.prepare(
    'UPDATE delivery_storage_records SET maintenance_at = ? WHERE scope = ? AND revision = ?',
  );
  let runningMaintenance;
  const timer = relayOptions.customStorage && setInterval(() => {
    if (runningMaintenance) return;
    runningMaintenance = (async () => {
      for (const item of dueStorage.all(Date.now())) {
        let next = Date.now() + 60_000;
        try {
          next = await maintainCustomUpload(relayOptions.customStorage, item.scope.slice('blob:'.length),
            (blobId) => blobStore.delete(blobId));
        } finally {
          rescheduleStorage.run(next, item.scope, item.revision);
        }
      }
    })().catch((error) => {
      console.error('Storage maintenance failed:', error instanceof Error ? error.name : 'unknown error');
    }).finally(() => { runningMaintenance = undefined; });
  }, 30_000);
  timer?.unref?.();

  const server = createServer(async (req, res) => {
    const host = req.headers.host ?? `127.0.0.1:${port}`;
    const url = `http://${host}${req.url ?? '/'}`;

    if (req.url === '/healthz' && req.method === 'GET') {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, service: 'sorane-delivery-relay', storage: 'sqlite' }));
      return;
    }

    try {
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === 'string') headers.set(k, v);
        else if (Array.isArray(v)) headers.set(k, v.join(', '));
      }
      const hasBody = req.method !== 'GET' && req.method !== 'HEAD';
      // Cancelling a bounded request body must leave the socket open for the HTTP error response.
      const input = hasBody ? Readable.from(req.iterator({ destroyOnReturn: false }), { objectMode: false }) : null;
      const webReq = new Request(url, {
        method: req.method ?? 'GET',
        headers,
        ...(input ? { body: toByteStream(input), duplex: 'half' } : {}),
      });
      const webRes = await dispatchDeliveryRelay(webReq, store, relayOptions);
      if (!webRes) {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
      }

      const outHeaders = {};
      webRes.headers.forEach((value, key) => {
        outHeaders[key] = value;
      });
      res.writeHead(webRes.status, outHeaders);
      if (webRes.body) {
        if ((webRes.headers.get('content-type') ?? '').includes('text/event-stream')) res.flushHeaders();
        await pipeline(Readable.fromWeb(webRes.body), res);
      } else {
        res.end();
      }
    } catch (err) {
      if (res.headersSent || res.destroyed) {
        res.destroy();
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'internal_error', detail: err instanceof Error ? err.message : String(err) }));
    }
  });

  server.on('close', () => {
    if (timer) clearInterval(timer);
    if (runningMaintenance) void runningMaintenance.finally(() => storageDb.close());
    else storageDb.close();
    receiptStore.close();
    notificationStore.close();
    threadStore.close();
    store.close();
  });

  server.listen(port);
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 8080);
  startContainerServer({ port });
  console.log(`sorane-delivery-relay listening on :${port}`);
}
