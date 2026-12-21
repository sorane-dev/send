// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Node.js 26 container server for Distributed Document Delivery v2
// (Cloud Run, AWS ECS/Fargate, Azure Container Apps, OCI, Sakura, or on-prem Docker).
// Supports immutable stateless KVS mode (Firestore + S3/GCS ObjectStore) and local node:sqlite dev mode.

import { timingSafeEqual } from 'node:crypto';
import { createServer } from 'node:http';
import { isIP } from 'node:net';
import { mkdirSync } from 'node:fs';
import { Readable } from 'node:stream';
import { pipeline } from 'node:stream/promises';
import { mkdir, open, readdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { createMemoryCryptoAuditCollector, createAuditJournal } from '../../worker/crypto-audit.js';
import { deliveryApiRateLimitScope } from '../../worker/api-rate-limit.js';
import { maintainCustomUpload, storageMaintenanceAt } from '../../worker/custom-storage.js';
import {
  DEFAULT_DELIVERY_TTL_MS,
  DELIVERY_INBOX_PAGE_SIZE,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
  canReplaceAlias,
  selectReceipt,
  generateRelaySigningKey,
  s3PresignConfigFromEnv,
} from '../../worker/delivery-relay.js';
import {
  computeAdminAuditHash,
  GENESIS_ADMIN_AUDIT_HASH,
} from '../../worker/compliance.js';
import { azureBlobOptionsFromEnv, createAzureBlobObjectStore } from '../../worker/azure-blob-store.js';
import { cosmosOptionsFromEnv, createCosmosKvBackend } from '../../worker/cosmos-kv.js';
import { createDynamoDbKvBackend, dynamoDbOptionsFromEnv } from '../../worker/dynamodb-kv.js';
import { createFirestoreRestKvBackend, firestoreOptionsFromEnv } from '../../worker/firestore-kv.js';
import { createOciNoSqlKvBackend, ociNoSqlOptionsFromEnv } from '../../worker/oci-nosql-kv.js';
import { createValkeyKvBackend, valkeyOptionsFromEnv } from '../../worker/valkey-kv.js';
import {
  createKvRelayBundle,
  createMemoryKvBackend,
  createMemoryObjectStore,
  createS3ObjectStore,
  KVS_DEFAULT_MAX_INBOX_ENVELOPES,
  KVS_MAX_THREAD_MESSAGES,
} from '../../worker/kvs-store.js';

function toByteStream(readable) {
  return Readable.toWeb(readable, { strategy: { size: (chunk) => chunk.byteLength } });
}

function timingSafeEqualStr(a, b) {
  const bufA = Buffer.from(String(a), 'utf8');
  const bufB = Buffer.from(String(b), 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

/**
 * @param {string | DatabaseSync} dbPathOrConn
 * @returns {import('../../worker/delivery-relay.js').DeliveryRelayStore & { close(): void; pruneExpiredChallenges(nowMs: number): number; pruneAllExpiredEnvelopes(cutoffMs: number): number }}
 */
export function createSqliteDeliveryRelayStore(dbPathOrConn) {
  const ownsDb = typeof dbPathOrConn === 'string';
  if (ownsDb && dbPathOrConn !== ':memory:') {
    mkdirSync(dirname(dbPathOrConn), { recursive: true });
  }
  const db = ownsDb ? new DatabaseSync(dbPathOrConn) : dbPathOrConn;
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_manifests (
      key_hash TEXT PRIMARY KEY,
      seq INTEGER NOT NULL,
      manifest_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS delivery_accounts (
      subject TEXT PRIMARY KEY,
      record_json TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oidc_signals (issuer TEXT, sub TEXT, issued_at INTEGER NOT NULL, disabled INTEGER NOT NULL, PRIMARY KEY(issuer, sub));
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
      envelope_id TEXT NOT NULL,
      recipient_bucket TEXT NOT NULL,
      envelope TEXT NOT NULL,
      received_at INTEGER NOT NULL,
      verified_sender INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY (recipient_bucket, envelope_id)
    );
    CREATE INDEX IF NOT EXISTS idx_delivery_envelopes_bucket_time
      ON delivery_envelopes(recipient_bucket, received_at);
  `);
  try {
    db.exec('ALTER TABLE delivery_envelopes ADD COLUMN verified_sender INTEGER NOT NULL DEFAULT 0');
  } catch {
    // Column already exists on fresh or migrated databases.
  }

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
  const stmtDeleteAlias = db.prepare("DELETE FROM delivery_aliases WHERE alias_key = ? AND json_extract(record_json, '$.did') = ?");
  const stmtUpsertChallenge = db.prepare(`
    INSERT INTO delivery_challenges (nonce, recipient_bucket, expires_at) VALUES (?, ?, ?)
    ON CONFLICT(nonce) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, expires_at = excluded.expires_at
  `);
  const stmtDeleteChallenge = db.prepare(
    'DELETE FROM delivery_challenges WHERE nonce = ? AND recipient_bucket = ? AND expires_at > ?',
  );
  const stmtHasEnvelope = db.prepare(
    'SELECT 1 FROM delivery_envelopes WHERE recipient_bucket = ? AND envelope_id = ? LIMIT 1',
  );
  const stmtCountInbox = db.prepare(
    'SELECT COUNT(*) AS cnt FROM delivery_envelopes WHERE recipient_bucket = ?',
  );
  const stmtCountUnverifiedInbox = db.prepare(
    'SELECT COUNT(*) AS cnt FROM delivery_envelopes WHERE recipient_bucket = ? AND verified_sender = 0',
  );
  const stmtInsertEnvelope = db.prepare(
    'INSERT INTO delivery_envelopes (envelope_id, recipient_bucket, envelope, received_at, verified_sender) VALUES (?, ?, ?, ?, ?)',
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
  const stmtPruneAllExpiredEnvelopes = db.prepare(
    'DELETE FROM delivery_envelopes WHERE received_at <= ?',
  );
  const stmtPruneExpiredChallenges = db.prepare(
    'DELETE FROM delivery_challenges WHERE expires_at <= ?',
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
    oidcAccountSignals: {
      async getOidcAccountSignal(issuer, sub) {
        const row = db.prepare('SELECT issued_at, disabled FROM oidc_signals WHERE issuer=? AND sub=?').get(issuer, sub);
        return row && { issuedAt: row.issued_at, disabled: Boolean(row.disabled) };
      },
      async recordOidcAccountSignal(issuer, sub, next) {
        db.prepare(`INSERT INTO oidc_signals VALUES (?, ?, ?, ?)
          ON CONFLICT(issuer, sub) DO UPDATE SET issued_at=excluded.issued_at, disabled=excluded.disabled
          WHERE (excluded.issued_at,excluded.disabled) > (issued_at,disabled)`).run(issuer, sub, next.issuedAt, Number(next.disabled));
      },
    },
    async bindAlias(record, previous) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const row = stmtGetAlias.get(record.alias_key);
        const allowed = canReplaceAlias(row ? JSON.parse(String(row.record_json)) : null, record, previous);
        if (allowed) stmtUpsertAlias.run(record.alias_key, JSON.stringify(record));
        db.exec('COMMIT');
        return allowed;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    async getAliasBinding(aliasKey) {
      const row = stmtGetAlias.get(aliasKey);
      return row ? JSON.parse(String(row.record_json)) : null;
    },
    async deleteAliasBinding(aliasKey, ownerDid) {
      const res = stmtDeleteAlias.run(aliasKey, ownerDid);
      return Number(res.changes ?? 0) > 0;
    },
    async putChallenge(nonce, recipientBucket, expiresAt) {
      stmtUpsertChallenge.run(nonce, recipientBucket, expiresAt);
    },
    async consumeChallenge(nonce, recipientBucket, now) {
      return Number(stmtDeleteChallenge.run(nonce, recipientBucket, now).changes ?? 0) > 0;
    },
    async putEnvelopes(recipientBucket, items, now, verifiedSender = false) {
      stmtPruneExpiredEnvelopes.run(recipientBucket, now - DEFAULT_DELIVERY_TTL_MS);
      const countRow = stmtCountInbox.get(recipientBucket);
      const currentCount = Number(countRow?.cnt ?? 0);
      const pending = new Map();
      const duplicates = [];
      for (const item of items) {
        const existing = stmtHasEnvelope.get(recipientBucket, item.envelope_id);
        if (existing || pending.has(item.envelope_id)) {
          duplicates.push(item.envelope_id);
          continue;
        }
        pending.set(item.envelope_id, item);
      }
      if (currentCount + pending.size > KVS_DEFAULT_MAX_INBOX_ENVELOPES) {
        return { accepted: [], duplicates, quotaExceeded: true };
      }
      if (!verifiedSender && pending.size > 0) {
        const unverifiedRow = stmtCountUnverifiedInbox.get(recipientBucket);
        const unverifiedCount = Number(unverifiedRow?.cnt ?? 0);
        if (unverifiedCount + pending.size > 64) {
          return { accepted: [], duplicates, quotaExceeded: true };
        }
      }
      const accepted = [];
      for (const item of pending.values()) {
        stmtInsertEnvelope.run(item.envelope_id, recipientBucket, item.envelope, now, verifiedSender ? 1 : 0);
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
    async hasEnvelope(recipientBucket, envelopeId) {
      return Boolean(stmtHasEnvelope.get(recipientBucket, envelopeId));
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
    pruneExpiredChallenges(nowMs) {
      const res = stmtPruneExpiredChallenges.run(nowMs);
      return Number(res.changes ?? 0);
    },
    pruneAllExpiredEnvelopes(cutoffMs) {
      const res = stmtPruneAllExpiredEnvelopes.run(cutoffMs);
      return Number(res.changes ?? 0);
    },
    close() {
      if (ownsDb) db.close();
    },
  };
}

/**
 * @param {string | DatabaseSync} dbPathOrConn
 * @returns {import('../../worker/delivery-threads.js').DeliveryThreadStore & { close(): void }}
 */
export function createSqliteDeliveryThreadStore(dbPathOrConn) {
  const ownsDb = typeof dbPathOrConn === 'string';
  if (ownsDb && dbPathOrConn !== ':memory:') {
    mkdirSync(dirname(dbPathOrConn), { recursive: true });
  }
  const db = ownsDb ? new DatabaseSync(dbPathOrConn) : dbPathOrConn;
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
  const stmtCountMessages = db.prepare(
    'SELECT COUNT(*) AS cnt FROM delivery_thread_messages WHERE thread_id = ?',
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
      const msgCount = Number(stmtCountMessages.get(message.thread_id)?.cnt ?? 0);
      const addsParticipant = Boolean(inviteBucket && !thread.participants.includes(inviteBucket));
      if (msgCount >= KVS_MAX_THREAD_MESSAGES || (addsParticipant && thread.participants.length >= 16)) {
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
      if (ownsDb) db.close();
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
        if (meta?.owner !== owner || meta?.size !== bytes.byteLength) return 'conflict';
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
        if (meta?.owner !== owner || meta?.size !== sizeBytes) return 'conflict';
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
      const tmpPath = `${ownerPath(blobId)}.tmp.${process.pid}.${Date.now()}`;
      await writeFile(tmpPath, JSON.stringify({ ...meta, recipients: remaining }));
      await rename(tmpPath, ownerPath(blobId));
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

export function createSqliteNotificationStore(dbPathOrConn) {
  const ownsDb = typeof dbPathOrConn === 'string';
  if (ownsDb && dbPathOrConn !== ':memory:') {
    mkdirSync(dirname(dbPathOrConn), { recursive: true });
  }
  const db = ownsDb ? new DatabaseSync(dbPathOrConn) : dbPathOrConn;
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_notifications (
      subscription_id TEXT NOT NULL,
      recipient_bucket TEXT NOT NULL,
      record_json TEXT NOT NULL,
      PRIMARY KEY (recipient_bucket, subscription_id)
    );
    CREATE INDEX IF NOT EXISTS idx_delivery_notifications_bucket
      ON delivery_notifications(recipient_bucket);
  `);
  const stmtUpsert = db.prepare(`
    INSERT INTO delivery_notifications (subscription_id, recipient_bucket, record_json) VALUES (?, ?, ?)
    ON CONFLICT(recipient_bucket, subscription_id) DO UPDATE SET record_json = excluded.record_json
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
      if (ownsDb) db.close();
    },
  };
}

export function createSqliteReceiptStore(dbPathOrConn) {
  const ownsDb = typeof dbPathOrConn === 'string';
  if (ownsDb && dbPathOrConn !== ':memory:') {
    mkdirSync(dirname(dbPathOrConn), { recursive: true });
  }
  const db = ownsDb ? new DatabaseSync(dbPathOrConn) : dbPathOrConn;
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS delivery_receipts (
      envelope_id TEXT PRIMARY KEY,
      recipient_bucket TEXT NOT NULL,
      record_json TEXT NOT NULL
    );
  `);
  const stmtGet = db.prepare('SELECT record_json FROM delivery_receipts WHERE envelope_id IN (?, ?) ORDER BY envelope_id DESC');
  const stmtList = db.prepare('SELECT record_json FROM delivery_receipts WHERE envelope_id = ? OR envelope_id GLOB ? ORDER BY envelope_id DESC');
  const read = (envelopeId, recipient, caller) => {
    const rows = recipient
      ? stmtGet.all(envelopeId, `${envelopeId}:${recipient}`)
      : stmtList.all(envelopeId, `${envelopeId}:*`);
    const records = new Map();
    for (const row of rows) {
      const receipt = JSON.parse(String(row.record_json));
      if (!records.has(receipt.recipient_bucket)) records.set(receipt.recipient_bucket, receipt);
    }
    return selectReceipt(Array.from(records.values()), recipient, caller);
  };
  const stmtUpsert = db.prepare(`
    INSERT INTO delivery_receipts (envelope_id, recipient_bucket, record_json) VALUES (?, ?, ?)
    ON CONFLICT(envelope_id) DO UPDATE SET recipient_bucket = excluded.recipient_bucket, record_json = excluded.record_json
  `);
  return {
    async upsertReceipt(envelopeId, patch) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const existing = read(envelopeId, patch.recipient_bucket);
        if (existing && (existing.recipient_bucket !== patch.recipient_bucket
          || (patch.submission_receipt && existing.submission_receipt)
          || (patch.delivery_receipt && existing.delivery_receipt))) {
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
        stmtUpsert.run(`${envelopeId}:${merged.recipient_bucket}`, merged.recipient_bucket, JSON.stringify(merged));
        db.exec('COMMIT');
        return merged;
      } catch (error) {
        db.exec('ROLLBACK');
        throw error;
      }
    },
    async getReceipts(envelopeId, recipientBucket, callerBucket) {
      return read(envelopeId, recipientBucket, callerBucket);
    },
    close() {
      if (ownsDb) db.close();
    },
  };
}

function resolveConfiguredRelayOrigin(env, options) {
  const configuredPublic = options.relayPublicUrl ?? env.RELAY_PUBLIC_URL;
  if (typeof configuredPublic !== 'string' || !configuredPublic.trim()) {
    return undefined;
  }
  let parsed;
  try {
    parsed = new URL(configuredPublic.trim());
  } catch {
    throw new Error('RELAY_PUBLIC_URL must be an absolute URL');
  }
  const localHttp = parsed.protocol === 'http:'
    && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]');
  if ((parsed.protocol !== 'https:' && !localHttp)
    || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error('RELAY_PUBLIC_URL must be HTTPS (or loopback HTTP) without credentials, query, or fragment');
  }
  return parsed.origin;
}

function resolveClientKey(req, trustProxy) {
  if (trustProxy && typeof req.headers['x-forwarded-for'] === 'string') {
    const parts = req.headers['x-forwarded-for']
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const rightmost = parts[parts.length - 1];
    if (rightmost && isIP(rightmost) !== 0) return rightmost;
  }
  return req.socket?.remoteAddress ?? 'unknown';
}

export function createSqliteComplianceStore(dbPathOrConn) {
  const ownsDb = typeof dbPathOrConn === 'string';
  const db = ownsDb ? new DatabaseSync(dbPathOrConn) : dbPathOrConn;
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    CREATE TABLE IF NOT EXISTS compliance_suspensions (
      target_kind TEXT NOT NULL,
      target_id   TEXT NOT NULL,
      record_json TEXT NOT NULL,
      expires_at  INTEGER,
      PRIMARY KEY (target_kind, target_id)
    );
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
      seq        INTEGER PRIMARY KEY,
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
  `);

  const stmtPutSusp = db.prepare(`
    INSERT INTO compliance_suspensions (target_kind, target_id, record_json, expires_at)
    VALUES (?, ?, ?, ?)
    ON CONFLICT(target_kind, target_id) DO UPDATE SET
      record_json = excluded.record_json,
      expires_at = excluded.expires_at
  `);
  const stmtGetSusp = db.prepare(
    'SELECT record_json, expires_at FROM compliance_suspensions WHERE target_kind = ? AND target_id = ?',
  );
  const stmtDelSusp = db.prepare(
    'DELETE FROM compliance_suspensions WHERE target_kind = ? AND target_id = ?',
  );
  const stmtPutHold = db.prepare(`
    INSERT INTO compliance_legal_holds (hold_id, target_kind, target_id, case_ref, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(hold_id) DO UPDATE SET case_ref = excluded.case_ref, expires_at = excluded.expires_at
  `);
  const stmtGetHolds = db.prepare(
    'SELECT hold_id, target_kind, target_id, case_ref, created_at, expires_at FROM compliance_legal_holds WHERE target_kind = ? AND target_id = ? AND expires_at > ?',
  );
  const stmtDelHold = db.prepare('DELETE FROM compliance_legal_holds WHERE hold_id = ?');
  const stmtPutPreserved = db.prepare(`
    INSERT INTO compliance_preserved_evidence
      (preserve_id, target_kind, target_id, recipient_bucket, payload_json, preserved_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtListPreserved = db.prepare(
    'SELECT preserve_id, target_kind, target_id, recipient_bucket, payload_json, preserved_at, expires_at FROM compliance_preserved_evidence WHERE target_kind = ? AND target_id = ? ORDER BY preserved_at ASC',
  );
  const stmtPutAccess = db.prepare(`
    INSERT INTO compliance_access_audit
      (event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtQueryAccess = db.prepare(`
    SELECT event_id, event_type, target_id, actor_bucket, occurred_at_ms, sealed_network_info, expires_at
    FROM compliance_access_audit
    WHERE (? IS NULL OR target_id = ?)
      AND (? IS NULL OR actor_bucket = ?)
      AND (? IS NULL OR occurred_at_ms >= ?)
      AND (? IS NULL OR occurred_at_ms <= ?)
    ORDER BY occurred_at_ms ASC
    LIMIT ?
  `);
  const stmtPurgeAccess = db.prepare(`
    DELETE FROM compliance_access_audit
    WHERE expires_at <= ?
      AND NOT EXISTS (
        SELECT 1 FROM compliance_legal_holds h
        WHERE h.expires_at > ?
          AND (h.target_id = compliance_access_audit.target_id
               OR h.target_id = compliance_access_audit.actor_bucket)
      )
  `);
  const stmtLastAdmin = db.prepare('SELECT seq, entry_hash FROM compliance_admin_audit ORDER BY seq DESC LIMIT 1');
  const stmtPutAdmin = db.prepare(
    'INSERT INTO compliance_admin_audit (seq, entry_json, entry_hash) VALUES (?, ?, ?)',
  );
  const stmtListAdmin = db.prepare(
    'SELECT entry_json FROM (SELECT seq, entry_json FROM compliance_admin_audit ORDER BY seq DESC LIMIT ?) ORDER BY seq ASC',
  );
  const stmtPutAbuse = db.prepare(`
    INSERT INTO compliance_abuse_reports
      (report_id, envelope_id, reporter_bucket, sender_did, reason_code, verified, report_json, submitted_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const stmtListAbuse = db.prepare(
    'SELECT report_id, envelope_id, reporter_bucket, sender_did, reason_code, verified, report_json, submitted_at FROM compliance_abuse_reports ORDER BY submitted_at DESC LIMIT ?',
  );

  return {
    async putSuspension(record) {
      stmtPutSusp.run(record.target_kind, record.target_id, JSON.stringify(record), record.expires_at ?? null);
    },
    async getSuspension(targetKind, targetId, nowMs) {
      const row = stmtGetSusp.get(targetKind, targetId);
      if (!row) return null;
      if (row.expires_at !== null && Number(row.expires_at) <= nowMs) {
        stmtDelSusp.run(targetKind, targetId);
        return null;
      }
      return JSON.parse(String(row.record_json));
    },
    async deleteSuspension(targetKind, targetId) {
      return Number(stmtDelSusp.run(targetKind, targetId).changes) > 0;
    },
    async putLegalHold(record) {
      stmtPutHold.run(record.hold_id, record.target_kind, record.target_id, record.case_ref, record.created_at, record.expires_at);
    },
    async getActiveLegalHolds(targetKind, targetId, nowMs) {
      return stmtGetHolds.all(targetKind, targetId, nowMs).map((r) => ({
        hold_id: String(r.hold_id),
        target_kind: String(r.target_kind),
        target_id: String(r.target_id),
        case_ref: String(r.case_ref),
        created_at: Number(r.created_at),
        expires_at: Number(r.expires_at),
      }));
    },
    async deleteLegalHold(holdId) {
      return Number(stmtDelHold.run(holdId).changes) > 0;
    },
    async preserveEvidence(record) {
      stmtPutPreserved.run(
        record.preserve_id,
        record.target_kind,
        record.target_id,
        record.recipient_bucket ?? null,
        record.payload_json,
        record.preserved_at,
        record.expires_at,
      );
    },
    async listPreservedEvidence(targetKind, targetId) {
      return stmtListPreserved.all(targetKind, targetId).map((r) => ({
        preserve_id: String(r.preserve_id),
        target_kind: String(r.target_kind),
        target_id: String(r.target_id),
        ...(r.recipient_bucket !== null ? { recipient_bucket: String(r.recipient_bucket) } : {}),
        payload_json: String(r.payload_json),
        preserved_at: Number(r.preserved_at),
        expires_at: Number(r.expires_at),
      }));
    },
    async appendAccessAudit(record) {
      stmtPutAccess.run(
        record.event_id,
        record.event_type,
        record.target_id,
        record.actor_bucket ?? null,
        record.occurred_at_ms,
        record.sealed_network_info,
        record.expires_at,
      );
    },
    async queryAccessAudit(filter) {
      const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
      const t = filter.target_id ?? null;
      const a = filter.actor_bucket ?? null;
      const f = filter.from_ms ?? null;
      const to = filter.to_ms ?? null;
      return stmtQueryAccess.all(t, t, a, a, f, f, to, to, limit).map((r) => ({
        event_id: String(r.event_id),
        event_type: String(r.event_type),
        target_id: String(r.target_id),
        ...(r.actor_bucket !== null ? { actor_bucket: String(r.actor_bucket) } : {}),
        occurred_at_ms: Number(r.occurred_at_ms),
        sealed_network_info: String(r.sealed_network_info),
        expires_at: Number(r.expires_at),
      }));
    },
    async purgeExpiredAccessAudit(nowMs) {
      return Number(stmtPurgeAccess.run(nowMs, nowMs).changes);
    },
    async appendAdminAudit(input) {
      const last = stmtLastAdmin.get();
      const seq = last ? Number(last.seq) + 1 : 1;
      const prev_hash = last ? String(last.entry_hash) : GENESIS_ADMIN_AUDIT_HASH;
      const base = { ...input, seq, prev_hash };
      const entry_hash = await computeAdminAuditHash(base);
      const entry = { ...base, entry_hash };
      stmtPutAdmin.run(seq, JSON.stringify(entry), entry_hash);
      return entry;
    },
    async listAdminAudit(limit = 200) {
      const cap = Math.min(Math.max(limit, 1), 1000);
      return stmtListAdmin.all(cap).map((r) => JSON.parse(String(r.entry_json)));
    },
    async putAbuseReport(record) {
      stmtPutAbuse.run(
        record.report_id,
        record.envelope_id,
        record.reporter_bucket,
        record.sender_did ?? null,
        record.reason_code,
        record.verified ? 1 : 0,
        record.report_json,
        record.submitted_at,
      );
    },
    async listAbuseReports(limit = 200) {
      const cap = Math.min(Math.max(limit, 1), 1000);
      return stmtListAbuse.all(cap).map((r) => ({
        report_id: String(r.report_id),
        envelope_id: String(r.envelope_id),
        reporter_bucket: String(r.reporter_bucket),
        ...(r.sender_did !== null ? { sender_did: String(r.sender_did) } : {}),
        reason_code: String(r.reason_code),
        verified: Number(r.verified) !== 0,
        report_json: String(r.report_json),
        submitted_at: Number(r.submitted_at),
      }));
    },
    close() {
      if (ownsDb) db.close();
    },
  };
}

export function startContainerServer(options = {}) {
  const env = options.env ?? process.env;
  const port = options.port ?? Number(env.PORT ?? 8080);
  const trustProxy = options.trustProxy ?? (String(env.TRUST_PROXY ?? '').toLowerCase() === 'true');
  const maintenanceAuthToken = options.maintenanceAuthToken ?? (typeof env.MAINTENANCE_AUTH_TOKEN === 'string' && env.MAINTENANCE_AUTH_TOKEN.trim() ? env.MAINTENANCE_AUTH_TOKEN.trim() : undefined);
  const rateLimitPerMin = options.rateLimitPerMin ?? (Number(env.RATE_LIMIT_PER_MIN ?? 0) || 0);
  const configuredRelayOrigin = resolveConfiguredRelayOrigin(env, options);

  const explicitBackend = String(options.storageBackend ?? env.STORAGE_BACKEND ?? '').trim().toLowerCase();
  const autoDetect = !options.dbPath && (!explicitBackend || explicitBackend === 'kvs');
  const fsOptions = options.firestoreOptions ?? (
    explicitBackend === 'firestore' || autoDetect ? firestoreOptionsFromEnv(env, options.fetchImpl) : null
  );
  const ddbOptions = options.dynamoDbOptions ?? (
    explicitBackend === 'dynamodb' || autoDetect ? dynamoDbOptionsFromEnv(env, options.fetchImpl) : null
  );
  const valkeyOptions = options.valkeyOptions ?? (
    explicitBackend === 'valkey' || explicitBackend === 'redis' || autoDetect ? valkeyOptionsFromEnv(env) : null
  );
  const ociOptions = options.ociNoSqlOptions ?? (
    explicitBackend === 'oci' || explicitBackend === 'oci-nosql' || autoDetect ? ociNoSqlOptionsFromEnv(env, options.fetchImpl) : null
  );
  const cosmosOptions = options.cosmosOptions ?? (
    explicitBackend === 'cosmos' || explicitBackend === 'cosmosdb' || autoDetect ? cosmosOptionsFromEnv(env, options.fetchImpl) : null
  );
  const useKvs = Boolean(options.kvBackend)
    || explicitBackend === 'kvs'
    || explicitBackend === 'firestore'
    || explicitBackend === 'dynamodb'
    || explicitBackend === 'valkey'
    || explicitBackend === 'redis'
    || explicitBackend === 'oci'
    || explicitBackend === 'oci-nosql'
    || explicitBackend === 'cosmos'
    || explicitBackend === 'cosmosdb'
    || explicitBackend === 'memory'
    || Boolean(fsOptions)
    || Boolean(ddbOptions)
    || Boolean(valkeyOptions)
    || Boolean(ociOptions)
    || Boolean(cosmosOptions);

  let auditOptions = { auditCollector: createMemoryCryptoAuditCollector() };
  let storageKind = 'sqlite';
  let immutable = false;
  let store;
  let threadStore;
  let notificationStore;
  let receiptStore;
  let complianceStore;
  let blobStore;
  let storageRecords;
  let sessionStore;
  let tenantJwtReplayCache;
  let rateLimiter;
  let getRelaySigningKey;
  let runStorageMaintenance;
  let cleanupResources = () => {};
  let backgroundTimers = [];
  let runningMaintenance;

  if (useKvs) {
    immutable = true;
    let kv = options.kvBackend;
    if (kv) {
      storageKind = options.storageKind ?? 'kvs';
    } else if (explicitBackend === 'memory') {
      kv = createMemoryKvBackend();
      storageKind = 'memory';
    } else if (explicitBackend === 'firestore' || (autoDetect && Boolean(fsOptions))) {
      const resolvedFs = fsOptions ?? firestoreOptionsFromEnv(env, options.fetchImpl);
      if (!resolvedFs) {
        throw new Error('FIRESTORE_PROJECT_ID (or GOOGLE_CLOUD_PROJECT) is required when STORAGE_BACKEND=firestore');
      }
      kv = createFirestoreRestKvBackend(resolvedFs);
      storageKind = 'firestore';
    } else if (explicitBackend === 'dynamodb' || (autoDetect && Boolean(ddbOptions))) {
      const resolvedDdb = ddbOptions ?? dynamoDbOptionsFromEnv(env, options.fetchImpl);
      if (!resolvedDdb) {
        throw new Error('DYNAMODB_TABLE or DYNAMODB_ENDPOINT is required when STORAGE_BACKEND=dynamodb');
      }
      kv = createDynamoDbKvBackend(resolvedDdb);
      storageKind = 'dynamodb';
    } else if (explicitBackend === 'valkey' || explicitBackend === 'redis' || (autoDetect && Boolean(valkeyOptions))) {
      const resolvedValkey = valkeyOptions ?? valkeyOptionsFromEnv(env);
      if (!resolvedValkey) {
        throw new Error('VALKEY_URL (or REDIS_URL) is required when STORAGE_BACKEND=valkey');
      }
      const valkeyKv = createValkeyKvBackend(resolvedValkey);
      kv = valkeyKv;
      cleanupResources = () => valkeyKv.close();
      storageKind = 'valkey';
    } else if (explicitBackend === 'oci' || explicitBackend === 'oci-nosql' || (autoDetect && Boolean(ociOptions))) {
      const resolvedOci = ociOptions ?? ociNoSqlOptionsFromEnv(env, options.fetchImpl);
      if (!resolvedOci) {
        throw new Error('OCI_COMPARTMENT_ID and OCI_NOSQL_ENDPOINT/OCI_REGION are required when STORAGE_BACKEND=oci');
      }
      kv = createOciNoSqlKvBackend(resolvedOci);
      storageKind = 'oci';
    } else if (explicitBackend === 'cosmos' || explicitBackend === 'cosmosdb' || (autoDetect && Boolean(cosmosOptions))) {
      const resolvedCosmos = cosmosOptions ?? cosmosOptionsFromEnv(env, options.fetchImpl);
      if (!resolvedCosmos) {
        throw new Error('COSMOS_ENDPOINT is required when STORAGE_BACKEND=cosmos');
      }
      kv = createCosmosKvBackend(resolvedCosmos);
      storageKind = 'cosmos';
    } else {
      throw new Error('No KVS backend configured for STORAGE_BACKEND=kvs');
    }

    const s3Cfg = options.s3Presign ?? s3PresignConfigFromEnv(env);
    const azureBlobCfg = options.azureBlobOptions ?? azureBlobOptionsFromEnv(env, options.fetchImpl);
    const objectStore = options.objectStore
      ?? (s3Cfg
        ? createS3ObjectStore(s3Cfg, options.fetchImpl)
        : azureBlobCfg
          ? createAzureBlobObjectStore(azureBlobCfg)
          : (storageKind === 'memory' ? createMemoryObjectStore() : undefined));
    const inlineMax = options.inlineEnvelopeMaxBytes ?? (Number(env.KVS_INLINE_ENVELOPE_MAX_BYTES) || undefined);
    const bundle = createKvRelayBundle(kv, {
      objectStore,
      inlineEnvelopeMaxBytes: inlineMax,
      nowMs: options.nowMs,
    });

    store = bundle.store;
    threadStore = bundle.threadStore;
    notificationStore = bundle.notificationStore;
    receiptStore = bundle.receiptStore;
    complianceStore = bundle.complianceStore;
    blobStore = bundle.blobStore;
    storageRecords = bundle.storageRecords;
    sessionStore = bundle.sessionStore;
    tenantJwtReplayCache = bundle.tenantJwtReplayCache;
    rateLimiter = bundle.rateLimiter;
    getRelaySigningKey = (alg) => bundle.getOrCreateSigningKey(alg);

    runStorageMaintenance = async (customStorage) => {
      if (!customStorage) return { processed: 0 };
      const now = Date.now();
      const due = await bundle.maintenanceQueue.listDue(now, 64);
      let processed = 0;
      for (const item of due) {
        let next = Date.now() + 60_000;
        try {
          next = await maintainCustomUpload(
            customStorage,
            item.scope.slice('blob:'.length),
            (blobId) => blobStore.delete(blobId),
            options.fetchImpl,
          );
          processed++;
        } finally {
          await bundle.maintenanceQueue.reschedule(item, next, Date.now());
        }
      }
      return { processed };
    };
  } else {
    const blobDir = options.blobDir ?? env.BLOB_DIR ?? '/tmp/sorane-delivery-blobs';
    const dbPath = options.dbPath ?? env.DB_PATH ?? '/tmp/sorane-delivery.sqlite';
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    const sharedDb = new DatabaseSync(dbPath);
    sharedDb.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS delivery_storage_records (
        scope TEXT PRIMARY KEY, revision INTEGER NOT NULL, json TEXT NOT NULL, maintenance_at INTEGER
      );
      CREATE INDEX IF NOT EXISTS delivery_storage_due ON delivery_storage_records(maintenance_at, scope);
      CREATE TABLE IF NOT EXISTS delivery_sys_keys (
        name TEXT PRIMARY KEY, value_json TEXT NOT NULL
      );
    `);

    const journal = createAuditJournal(
      (sql, ...args) => sharedDb.prepare(sql).run(...args),
      (sql, cutoff) => sharedDb.prepare(sql).all(cutoff),
    );
    auditOptions = {
      readCryptoAudit: async () => journal.read(),
      onAuditEvent(event) {
        try {
          sharedDb.exec('BEGIN IMMEDIATE');
          try {
            journal.append([event]);
            sharedDb.exec('COMMIT');
          } catch (error) {
            sharedDb.exec('ROLLBACK');
            throw error;
          }
        } catch {
          console.error('crypto_audit_write_failed');
        }
      },
    };
    store = createSqliteDeliveryRelayStore(sharedDb);
    threadStore = createSqliteDeliveryThreadStore(sharedDb);
    notificationStore = createSqliteNotificationStore(sharedDb);
    receiptStore = createSqliteReceiptStore(sharedDb);
    complianceStore = createSqliteComplianceStore(sharedDb);
    blobStore = createFileBlobStore(blobDir);

    const readStorage = sharedDb.prepare('SELECT revision, json FROM delivery_storage_records WHERE scope = ?');
    const createStorage = sharedDb.prepare('INSERT OR IGNORE INTO delivery_storage_records VALUES (?, 1, ?, ?)');
    const updateStorage = sharedDb.prepare(
      'UPDATE delivery_storage_records SET revision = revision + 1, json = ?, maintenance_at = ? WHERE scope = ? AND revision = ?',
    );
    const dueStorage = sharedDb.prepare(`
      SELECT scope, revision FROM delivery_storage_records
      WHERE maintenance_at <= ? ORDER BY maintenance_at, scope LIMIT 64
    `);
    const rescheduleStorage = sharedDb.prepare(
      'UPDATE delivery_storage_records SET maintenance_at = ? WHERE scope = ? AND revision = ?',
    );
    const getSysKey = sharedDb.prepare('SELECT value_json FROM delivery_sys_keys WHERE name = ? LIMIT 1');
    const insertSysKey = sharedDb.prepare('INSERT OR IGNORE INTO delivery_sys_keys (name, value_json) VALUES (?, ?)');

    let cachedKey;
    getRelaySigningKey = (alg) => {
      cachedKey ??= (async () => {
        const row = getSysKey.get('receipt-signing-key');
        if (row) return JSON.parse(String(row.value_json));
        const generated = await generateRelaySigningKey(alg);
        insertSysKey.run('receipt-signing-key', JSON.stringify(generated));
        const stored = getSysKey.get('receipt-signing-key');
        return stored ? JSON.parse(String(stored.value_json)) : generated;
      })().catch((err) => {
        cachedKey = undefined;
        throw err;
      });
      return cachedKey;
    };

    storageRecords = {
      async read(scope) { return readStorage.get(scope) ?? null; },
      async write(scope, revision, json) {
        const due = storageMaintenanceAt(scope, json);
        const result = revision === 0 ? createStorage.run(scope, json, due) : updateStorage.run(json, due, scope, revision);
        return result.changes === 1;
      },
    };

    const localRateBuckets = new Map();
    rateLimiter = {
      async admit(clientKey, limit, nowMs) {
        if (limit <= 0) return true;
        const win = Math.floor(nowMs / 60_000);
        if (localRateBuckets.size > 10_000) {
          for (const [k, v] of localRateBuckets) {
            if (v.win < win) localRateBuckets.delete(k);
          }
          if (localRateBuckets.size > 50_000) {
            const oldest = localRateBuckets.keys().next().value;
            if (oldest !== undefined) localRateBuckets.delete(oldest);
          }
        }
        const cur = localRateBuckets.get(clientKey);
        if (!cur || cur.win < win) {
          localRateBuckets.set(clientKey, { win, count: 1 });
          return true;
        }
        if (cur.count >= limit) return false;
        cur.count += 1;
        return true;
      },
    };

    runStorageMaintenance = async (customStorage) => {
      if (!customStorage) return { processed: 0 };
      let processed = 0;
      for (const item of dueStorage.all(Date.now())) {
        let next = Date.now() + 60_000;
        try {
          next = await maintainCustomUpload(
            customStorage,
            item.scope.slice('blob:'.length),
            (blobId) => blobStore.delete(blobId),
            options.fetchImpl,
          );
          processed++;
        } finally {
          rescheduleStorage.run(next, item.scope, item.revision);
        }
      }
      return { processed };
    };

    cleanupResources = () => {
      if (runningMaintenance) void runningMaintenance.finally(() => sharedDb.close());
      else sharedDb.close();
    };
  }

  const relayOptions = {
    ...auditOptions,
    ...deliveryRelayOptionsFromEnv(env, {
      storageRecords,
      blobStore,
      notificationStore,
      receiptStore,
      sessionStore,
      tenantJwtReplayCache,
      complianceStore,
      getRelaySigningKey,
      s3Presign: options.s3Presign,
      trustedIssuerJwks: options.trustedIssuerJwks,
      tenantAuthTokens: options.tenantAuthTokens,
      blindAliasReadToken: options.blindAliasReadToken,
    }),
    ...(options.fetchImpl ? { fetchImpl: options.fetchImpl } : {}),
    ...(options.nowMs ? { nowMs: options.nowMs } : {}),
    threadStore,
  };

  // In local sqlite mode, keep periodic GC & storage maintenance timers.
  // In immutable KVS mode, TTL handles expiration and POST /internal/maintenance/storage handles cleanup.
  if (!useKvs) {
    if (relayOptions.customStorage) {
      const maintTimer = setInterval(() => {
        if (runningMaintenance) return;
        runningMaintenance = runStorageMaintenance(relayOptions.customStorage)
          .catch((error) => {
            console.error('Storage maintenance failed:', error instanceof Error ? error.name : 'unknown error');
          })
          .finally(() => { runningMaintenance = undefined; });
      }, 30_000);
      maintTimer.unref?.();
      backgroundTimers.push(maintTimer);
    }
    const gcTimer = setInterval(() => {
      const now = Date.now();
      try {
        store.pruneExpiredChallenges(now);
        store.pruneAllExpiredEnvelopes(now - DEFAULT_DELIVERY_TTL_MS);
        void complianceStore?.purgeExpiredAccessAudit(now).catch(() => {});
        void blobStore.pruneExpired?.(now).catch(() => {});
      } catch {
        // Ignore transient GC errors on shutdown
      }
    }, 60_000);
    gcTimer.unref?.();
    backgroundTimers.push(gcTimer);
  }

  const server = createServer(async (req, res) => {
    const address = server.address();
    const localPort = typeof address === 'object' && address ? address.port : port;
    const origin = configuredRelayOrigin ?? `http://127.0.0.1:${localPort}`;
    const reqPath = req.url ?? '/';
    const url = `${origin}${reqPath}`;

    if (reqPath === '/healthz' && (req.method === 'GET' || req.method === 'HEAD')) {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(req.method === 'HEAD' ? undefined : JSON.stringify({
        ok: true,
        service: 'sorane-delivery-relay',
        storage: storageKind,
        immutable,
      }));
      return;
    }

    if (reqPath === '/internal/maintenance/storage' && req.method === 'POST') {
      if (!maintenanceAuthToken) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'maintenance_not_configured' }));
        return;
      }
      const authHeader = typeof req.headers.authorization === 'string' ? req.headers.authorization : '';
      const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (!provided || !timingSafeEqualStr(provided, maintenanceAuthToken)) {
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'unauthorized' }));
        return;
      }
      try {
        const result = await runStorageMaintenance(relayOptions.customStorage);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, ...result }));
      } catch (err) {
        console.error('Storage maintenance failed:', err instanceof Error ? err.message : String(err));
        res.writeHead(500, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'maintenance_failed' }));
      }
      return;
    }

    try {
      const parsedPathname = new URL(url).pathname;
      const rateLimitScope = deliveryApiRateLimitScope(req.method ?? 'GET', parsedPathname);
      if (
        rateLimitPerMin > 0
        && rateLimiter
        && rateLimitScope
      ) {
        const clientKey = `${rateLimitScope}:${resolveClientKey(req, trustProxy)}`;
        const now = options.nowMs ? options.nowMs() : Date.now();
        if (!await rateLimiter.admit(clientKey, rateLimitPerMin, now)) {
          res.writeHead(429, {
            'content-type': 'application/json',
            'retry-after': '60',
            'access-control-allow-origin': '*',
            'cache-control': 'no-store',
          });
          res.end(JSON.stringify({ error: 'rate_limit_exceeded' }));
          return;
        }
      }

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
      const webRes = await dispatchDeliveryRelay(webReq, store, {
        ...relayOptions,
        peerIp: req.socket?.remoteAddress,
        peerPort: req.socket?.remotePort,
      });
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
      console.error('Unhandled relay error:', err instanceof Error ? err.message : String(err));
      if (res.headersSent || res.destroyed) {
        res.destroy();
        return;
      }
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'internal_error' }));
    }
  });

  server.on('close', () => {
    for (const t of backgroundTimers) clearInterval(t);
    backgroundTimers = [];
    cleanupResources();
  });

  server.listen(port);
  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT ?? 8080);
  const server = startContainerServer({ port });
  console.log(`sorane-delivery-relay listening on :${port}`);
  let shuttingDown = false;
  const shutdown = (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}, draining connections...`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 10_000).unref?.();
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}
