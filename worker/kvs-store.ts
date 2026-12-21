// SPDX-License-Identifier: MIT OR Apache-2.0
// Portable Single-Table Ordered Conditional KVS abstraction and shared relay store bundle.
// Designed for lowest-common-denominator compatibility across Google Firestore, AWS DynamoDB,
// Valkey/Redis, OCI NoSQL, and Azure Cosmos DB, and byte-level schema parity with Rust send-relay-core.

import {
  base64UrlEncodeBytes,
  sha256HexBytes,
  type EndpointManifest,
} from '../protocol/delivery-verify.js';
import type { DelegationScope } from '../protocol/agent-delegation.js';
import { storageMaintenanceAt, type StorageRecordStore } from './custom-storage.js';
import {
  DEFAULT_DELIVERY_TTL_MS,
  DELIVERY_INBOX_PAGE_SIZE,
  generateRelaySigningKey,
  type RelaySigningAlg,
  type AccountBindingRecord,
  type AliasBindingRecord,
  type AuthSessionRecord,
  canReplaceAlias,
  selectReceipt,
  type AuthSessionStore,
  type DeliveryBlobMeta,
  type DeliveryBlobStore,
  type DeliveryNotificationStore,
  type DeliveryReceiptRecord,
  type DeliveryReceiptStore,
  type DeliveryRelayStore,
  type DeliveryStoredEnvelope,
  type RelaySigningKeyPair,
} from './delivery-relay.js';
import type {
  DeliveryThreadMessage,
  DeliveryThreadRecord,
  DeliveryThreadStatus,
  DeliveryThreadStore,
} from './delivery-threads.js';
import type { NotificationSubscriptionRecord } from './notification-dispatcher.js';
import { signS3Request, type S3PresignConfig } from './s3-presign.js';
import { accountSignalTakesPrecedence, type OidcAccountSignal } from './shared-signals.js';
import type { TenantJwtReplayCache } from './vc-verifier.js';
import {
  computeAdminAuditHash,
  GENESIS_ADMIN_AUDIT_HASH,
  type AccessAuditRecord,
  type AdminAuditEntry,
  type DeliveryComplianceStore,
  type LegalHoldRecord,
  type PreservedEvidenceRecord,
  type StoredAbuseReport,
  type SuspensionRecord,
} from './compliance.js';

export const KVS_DEFAULT_INLINE_ENVELOPE_MAX_BYTES = 200 * 1024;
export const KVS_DEFAULT_MAX_INBOX_ENVELOPES = 256;
export const KVS_MAX_THREAD_PARTICIPANTS = 16;
export const KVS_MAX_THREAD_MESSAGES = 200;
export const KVS_STORAGE_MAINT_SHARDS = 16;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder();
const CAS_MAX_ATTEMPTS = 8;

export interface KvItem {
  pk: string;
  sk: string;
  rev: number;
  value: string;
  expiresAtMs?: number;
}

export interface KvRangeOptions {
  gteSk?: string;
  gtSk?: string;
  lteSk?: string;
  ascending?: boolean;
  limit: number;
}

/**
 * Lowest-common-denominator Ordered Conditional KVS interface shared by all cloud drivers.
 * Implementations MUST treat items with `expiresAtMs <= nowMs` as logically absent on every
 * read, range scan, and conditional write (read-time TTL filter).
 */
export interface KvBackend {
  get(pk: string, sk: string, nowMs: number): Promise<KvItem | null>;
  putIfAbsent(pk: string, sk: string, value: string, nowMs: number, expiresAtMs?: number): Promise<boolean>;
  compareAndSwap(
    pk: string,
    sk: string,
    expectedRev: number,
    value: string,
    nowMs: number,
    expiresAtMs?: number,
  ): Promise<boolean>;
  getAndDelete(pk: string, sk: string, nowMs: number): Promise<KvItem | null>;
  delete(pk: string, sk: string): Promise<boolean>;
  deleteIfRev(pk: string, sk: string, expectedRev: number): Promise<boolean>;
  queryRange(pk: string, opts: KvRangeOptions, nowMs: number): Promise<KvItem[]>;
  atomicAddBounded(
    pk: string,
    sk: string,
    delta: number,
    min: number,
    max: number,
    nowMs: number,
    expiresAtMs?: number,
  ): Promise<{ ok: true; value: number } | { ok: false }>;
}

/** Object storage data-plane interface for fallback blobs and Claim Check offloaded envelopes. */
export interface ObjectStore {
  put(key: string, bytes: Uint8Array): Promise<void>;
  get(key: string): Promise<Uint8Array | null>;
  delete(key: string): Promise<boolean>;
}

export function padTimestampHex(ms: number): string {
  const clamped = Number.isFinite(ms) && ms > 0 ? Math.floor(ms) : 0;
  return clamped.toString(16).padStart(16, '0');
}

export function encodeKeySegment(raw: string): string {
  return base64UrlEncodeBytes(utf8Encoder.encode(raw));
}

function maintenanceShardForScope(scope: string): number {
  let acc = 0;
  for (let i = 0; i < scope.length; i++) {
    acc = (acc * 31 + scope.charCodeAt(i)) & 0xff;
  }
  return acc % KVS_STORAGE_MAINT_SHARDS;
}

function isExpired(item: KvItem | undefined, nowMs: number): boolean {
  return item !== undefined && typeof item.expiresAtMs === 'number' && item.expiresAtMs <= nowMs;
}

/** Reference in-memory KvBackend enforcing strict read-time TTL, CAS, and lexicographic SK order. */
export function createMemoryKvBackend(): KvBackend {
  const partitions = new Map<string, Map<string, KvItem>>();

  const getLive = (pk: string, sk: string, nowMs: number): KvItem | null => {
    const part = partitions.get(pk);
    if (!part) return null;
    const item = part.get(sk);
    if (!item) return null;
    if (isExpired(item, nowMs)) {
      part.delete(sk);
      if (part.size === 0) partitions.delete(pk);
      return null;
    }
    return { ...item };
  };

  const setItem = (item: KvItem): void => {
    let part = partitions.get(item.pk);
    if (!part) {
      part = new Map();
      partitions.set(item.pk, part);
    }
    part.set(item.sk, { ...item });
  };

  return {
    async get(pk, sk, nowMs) {
      return getLive(pk, sk, nowMs);
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      if (getLive(pk, sk, nowMs) !== null) return false;
      setItem({ pk, sk, rev: 1, value, ...(expiresAtMs !== undefined ? { expiresAtMs } : {}) });
      return true;
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      const existing = getLive(pk, sk, nowMs);
      if (expectedRev === 0) {
        if (existing !== null) return false;
        setItem({ pk, sk, rev: 1, value, ...(expiresAtMs !== undefined ? { expiresAtMs } : {}) });
        return true;
      }
      if (!existing || existing.rev !== expectedRev) return false;
      setItem({
        pk,
        sk,
        rev: expectedRev + 1,
        value,
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      });
      return true;
    },

    async getAndDelete(pk, sk, nowMs) {
      const existing = getLive(pk, sk, nowMs);
      if (!existing) return null;
      const part = partitions.get(pk);
      part?.delete(sk);
      if (part && part.size === 0) partitions.delete(pk);
      return existing;
    },

    async delete(pk, sk) {
      const part = partitions.get(pk);
      if (!part) return false;
      const deleted = part.delete(sk);
      if (part.size === 0) partitions.delete(pk);
      return deleted;
    },

    async deleteIfRev(pk, sk, expectedRev) {
      const part = partitions.get(pk);
      if (!part) return false;
      const existing = part.get(sk);
      if (!existing || existing.rev !== expectedRev) return false;
      part.delete(sk);
      if (part.size === 0) partitions.delete(pk);
      return true;
    },

    async queryRange(pk, opts, nowMs) {
      const part = partitions.get(pk);
      if (!part) return [];
      const out: KvItem[] = [];
      for (const [sk, item] of part.entries()) {
        if (isExpired(item, nowMs)) {
          part.delete(sk);
          continue;
        }
        if (opts.gteSk !== undefined && sk < opts.gteSk) continue;
        if (opts.gtSk !== undefined && sk <= opts.gtSk) continue;
        if (opts.lteSk !== undefined && sk > opts.lteSk) continue;
        out.push({ ...item });
      }
      if (part.size === 0) partitions.delete(pk);
      const asc = opts.ascending !== false;
      out.sort((a, b) => {
        if (a.sk === b.sk) return 0;
        const cmp = a.sk < b.sk ? -1 : 1;
        return asc ? cmp : -cmp;
      });
      return out.slice(0, Math.max(0, opts.limit));
    },

    async atomicAddBounded(pk, sk, delta, min, max, nowMs, expiresAtMs) {
      const existing = getLive(pk, sk, nowMs);
      const current = existing ? Number((JSON.parse(existing.value) as { value?: unknown }).value ?? 0) : 0;
      const next = current + delta;
      if (!Number.isSafeInteger(next) || next < min || next > max) {
        return { ok: false };
      }
      setItem({
        pk,
        sk,
        rev: (existing?.rev ?? 0) + 1,
        value: JSON.stringify({ value: next }),
        ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
      });
      return { ok: true, value: next };
    },
  };
}

/** Reference in-memory ObjectStore for unit tests and local memory mode. */
export function createMemoryObjectStore(): ObjectStore {
  const objects = new Map<string, Uint8Array>();
  return {
    async put(key, bytes) {
      objects.set(key, new Uint8Array(bytes));
    },
    async get(key) {
      const found = objects.get(key);
      return found ? new Uint8Array(found) : null;
    },
    async delete(key) {
      return objects.delete(key);
    },
  };
}

/** Zero-dependency S3/GCS-compatible ObjectStore using existing SigV4 signing. */
export function createS3ObjectStore(
  config: S3PresignConfig,
  fetchImpl: typeof fetch = fetch,
): ObjectStore {
  return {
    async put(key, bytes) {
      const body = new Uint8Array(bytes);
      const signed = await signS3Request(config, {
        method: 'PUT',
        key,
        body,
        headers: { 'content-type': 'application/octet-stream' },
      });
      const res = await fetchImpl(signed.url, {
        method: 'PUT',
        headers: signed.headers,
        body,
        redirect: 'error',
        signal: AbortSignal.timeout(60_000),
      });
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`ObjectStore PUT failed (${res.status})`);
      }
      await res.body?.cancel().catch(() => {});
    },
    async get(key) {
      const signed = await signS3Request(config, { method: 'GET', key });
      const res = await fetchImpl(signed.url, {
        method: 'GET',
        headers: signed.headers,
        redirect: 'error',
        signal: AbortSignal.timeout(60_000),
      });
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      if (!res.ok) {
        await res.body?.cancel().catch(() => {});
        throw new Error(`ObjectStore GET failed (${res.status})`);
      }
      return new Uint8Array(await res.arrayBuffer());
    },
    async delete(key) {
      const signed = await signS3Request(config, { method: 'DELETE', key });
      const res = await fetchImpl(signed.url, {
        method: 'DELETE',
        headers: signed.headers,
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      });
      await res.body?.cancel().catch(() => {});
      if (res.status === 404) return false;
      if (!res.ok) throw new Error(`ObjectStore DELETE failed (${res.status})`);
      return true;
    },
  };
}

interface StoredInboxRecord {
  envelope_id: string;
  recipient_bucket: string;
  received_at: number;
  format: 'sdd1';
  inline?: string;
  storage_key?: string;
  byte_length: number;
}

interface StoredEnvIdRecord {
  received_at: number;
  sk: string;
  verified_sender?: boolean;
}

interface StoredBlobRecord {
  owner: string;
  recipients: string[];
  size_bytes: number;
  storage_id?: string;
  multipart_part_bytes?: number;
  expires_at?: number;
  object_key?: string;
}

interface StoredSessionJson {
  did: string;
  bucket: string;
  expires_at: number;
  delegated?: boolean;
  actor_did?: string;
  actor_bucket?: string;
  signing_key_id?: string;
  delegation_digest?: string;
  scopes?: string[];
}

interface StoredThreadJson extends DeliveryThreadRecord {
  message_count: number;
}

export interface StorageMaintenanceItem {
  shard: number;
  sk: string;
  scope: string;
  expectedRev: number;
}

export interface StorageMaintenanceQueue {
  listDue(nowMs: number, limit?: number): Promise<StorageMaintenanceItem[]>;
  reschedule(item: StorageMaintenanceItem, nextDueMs: number | null, nowMs: number): Promise<void>;
}

export interface RelayRateLimiter {
  admit(clientKey: string, limitPerMinute: number, nowMs: number): Promise<boolean>;
}

export interface KvRelayBundleOptions {
  objectStore?: ObjectStore;
  inlineEnvelopeMaxBytes?: number;
  maxInboxEnvelopes?: number;
  nowMs?: () => number;
}

export interface KvRelayBundle {
  store: DeliveryRelayStore;
  threadStore: DeliveryThreadStore;
  notificationStore: DeliveryNotificationStore;
  receiptStore: DeliveryReceiptStore;
  complianceStore: DeliveryComplianceStore;
  blobStore: DeliveryBlobStore;
  storageRecords: StorageRecordStore;
  maintenanceQueue: StorageMaintenanceQueue;
  sessionStore: AuthSessionStore;
  tenantJwtReplayCache: TenantJwtReplayCache;
  rateLimiter: RelayRateLimiter;
  getOrCreateSigningKey(alg?: RelaySigningAlg): Promise<RelaySigningKeyPair>;
}

/**
 * Builds all soraneSend relay stores on top of a single `KvBackend` (+ optional `ObjectStore`),
 * implementing the shared Node/Rust KVS schema, Claim Check offload, and atomic CAS invariants.
 */
export function createKvRelayBundle(
  kv: KvBackend,
  options: KvRelayBundleOptions = {},
): KvRelayBundle {
  const objectStore = options.objectStore;
  const inlineMaxBytes = options.inlineEnvelopeMaxBytes ?? KVS_DEFAULT_INLINE_ENVELOPE_MAX_BYTES;
  const maxInboxEnvelopes = options.maxInboxEnvelopes ?? KVS_DEFAULT_MAX_INBOX_ENVELOPES;
  const clock = options.nowMs ?? (() => Date.now());

  const store: DeliveryRelayStore = {
    async putManifest(keyHash, manifest) {
      const pk = `manifest#${keyHash}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, '_', now);
        if (existing) {
          const parsed = JSON.parse(existing.value) as { seq: number };
          if (manifest.seq <= parsed.seq) return 'stale_seq';
        }
        const ok = await kv.compareAndSwap(
          pk,
          '_',
          existing?.rev ?? 0,
          JSON.stringify({ seq: manifest.seq, manifest }),
          now,
        );
        if (ok) return 'stored';
      }
      throw new Error('Concurrent manifest update exceeded retries');
    },

    async getManifest(keyHash) {
      const item = await kv.get(`manifest#${keyHash}`, '_', clock());
      if (!item) return null;
      const parsed = JSON.parse(item.value) as { manifest?: EndpointManifest };
      return parsed.manifest ?? null;
    },

    async bindAccount(record) {
      const pk = `account#${encodeKeySegment(record.subject)}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, '_', now);
        if (await kv.compareAndSwap(pk, '_', existing?.rev ?? 0, JSON.stringify(record), now)) {
          return;
        }
      }
      throw new Error('Concurrent account bind exceeded retries');
    },

    async getAccountBinding(subject) {
      const item = await kv.get(`account#${encodeKeySegment(subject)}`, '_', clock());
      return item ? (JSON.parse(item.value) as AccountBindingRecord) : null;
    },

    oidcAccountSignals: {
      async getOidcAccountSignal(issuer, sub) {
        const item = await kv.get(`ssf#${encodeKeySegment(issuer)}#${encodeKeySegment(sub)}`, '_', clock());
        return item ? JSON.parse(item.value) as OidcAccountSignal : undefined;
      },
      async recordOidcAccountSignal(issuer, sub, next) {
        const pk = `ssf#${encodeKeySegment(issuer)}#${encodeKeySegment(sub)}`;
        for (let i = 0; i < CAS_MAX_ATTEMPTS; i++) {
          const now = clock();
          const item = await kv.get(pk, '_', now);
          if (item && !accountSignalTakesPrecedence(next, JSON.parse(item.value))) return;
          if (await kv.compareAndSwap(pk, '_', item?.rev ?? 0, JSON.stringify(next), now)) return;
        }
        throw new Error('signal update contention');
      },
    },
    async bindAlias(record, previous) {
      const pk = `alias#${encodeKeySegment(record.alias_key)}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, '_', now);
        if (!canReplaceAlias(existing ? JSON.parse(existing.value) : null, record, previous)) return false;
        if (await kv.compareAndSwap(pk, '_', existing?.rev ?? 0, JSON.stringify(record), now)) return true;
      }
      throw new Error('Concurrent alias bind exceeded retries');
    },

    async getAliasBinding(aliasKey) {
      const item = await kv.get(`alias#${encodeKeySegment(aliasKey)}`, '_', clock());
      return item ? (JSON.parse(item.value) as AliasBindingRecord) : null;
    },

    async deleteAliasBinding(aliasKey, ownerDid) {
      const pk = `alias#${encodeKeySegment(aliasKey)}`;
      const item = await kv.get(pk, '_', clock());
      return !!item && JSON.parse(item.value).did === ownerDid && await kv.deleteIfRev(pk, '_', item.rev);
    },

    async putChallenge(nonce, recipientBucket, expiresAt) {
      const pk = `chal#${nonce}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, '_', now);
        const ok = await kv.compareAndSwap(
          pk,
          '_',
          existing?.rev ?? 0,
          JSON.stringify({ bucket: recipientBucket, expires_at: expiresAt }),
          now,
          expiresAt,
        );
        if (ok) return;
      }
      throw new Error('Concurrent challenge write exceeded retries');
    },

    async consumeChallenge(nonce, recipientBucket, now) {
      const pk = `chal#${nonce}`;
      const item = await kv.get(pk, '_', now);
      if (!item) return false;
      const data = JSON.parse(item.value) as { bucket?: string; expires_at?: number };
      return data.bucket === recipientBucket && Number(data.expires_at ?? 0) > now
        && await kv.deleteIfRev(pk, '_', item.rev);
    },

    async putEnvelopes(recipientBucket, items, now, verifiedSender = false) {
      const ttlAt = now + DEFAULT_DELIVERY_TTL_MS;
      const maxUnverified = Math.min(64, maxInboxEnvelopes);
      const accepted: string[] = [];
      const duplicates: string[] = [];
      const seenBatch = new Set<string>();

      const reconcileInboxCount = async (): Promise<void> => {
        const liveRows = await kv.queryRange(
          `inbox#${recipientBucket}`,
          { ascending: true, limit: maxInboxEnvelopes + 1 },
          now,
        );
        const liveCount = liveRows.length;
        for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
          const cur = await kv.get(`inbox_cnt#${recipientBucket}`, '_', now);
          const ok = await kv.compareAndSwap(
            `inbox_cnt#${recipientBucket}`,
            '_',
            cur?.rev ?? 0,
            JSON.stringify({ value: liveCount }),
            now,
            ttlAt,
          );
          if (ok) return;
        }
      };

      const reconcileUnverifiedCount = async (): Promise<void> => {
        const liveRows = await kv.queryRange(
          `inbox#${recipientBucket}`,
          { ascending: true, limit: maxInboxEnvelopes + 1 },
          now,
        );
        let liveUnverified = 0;
        for (const row of liveRows) {
          const rec = JSON.parse(row.value) as StoredInboxRecord;
          const envMetaRaw = await kv.get(`envid#${recipientBucket}#${rec.envelope_id}`, '_', now);
          if (envMetaRaw) {
            const envMeta = JSON.parse(envMetaRaw.value) as StoredEnvIdRecord;
            if (!envMeta.verified_sender) liveUnverified++;
          }
        }
        for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
          const cur = await kv.get(`inbox_unverified_cnt#${recipientBucket}`, '_', now);
          const ok = await kv.compareAndSwap(
            `inbox_unverified_cnt#${recipientBucket}`,
            '_',
            cur?.rev ?? 0,
            JSON.stringify({ value: liveUnverified }),
            now,
            ttlAt,
          );
          if (ok) return;
        }
      };

      for (const item of items) {
        if (seenBatch.has(item.envelope_id)) {
          duplicates.push(item.envelope_id);
          continue;
        }
        seenBatch.add(item.envelope_id);

        const dedupPk = `envid#${recipientBucket}#${item.envelope_id}`;
        const existing = await kv.get(dedupPk, '_', now);
        if (existing) {
          duplicates.push(item.envelope_id);
          continue;
        }

        if (!verifiedSender) {
          let unvRes = await kv.atomicAddBounded(
            `inbox_unverified_cnt#${recipientBucket}`,
            '_',
            1,
            0,
            maxUnverified,
            now,
            ttlAt,
          );
          if (!unvRes.ok) {
            await reconcileUnverifiedCount();
            unvRes = await kv.atomicAddBounded(
              `inbox_unverified_cnt#${recipientBucket}`,
              '_',
              1,
              0,
              maxUnverified,
              now,
              ttlAt,
            );
          }
          if (!unvRes.ok) {
            return { accepted, duplicates, quotaExceeded: true };
          }
        }

        let countRes = await kv.atomicAddBounded(
          `inbox_cnt#${recipientBucket}`,
          '_',
          1,
          0,
          maxInboxEnvelopes,
          now,
          ttlAt,
        );
        if (!countRes.ok) {
          // TTL-expired envelopes do not decrement inbox_cnt automatically; reconcile against live rows once.
          await reconcileInboxCount();
          countRes = await kv.atomicAddBounded(
            `inbox_cnt#${recipientBucket}`,
            '_',
            1,
            0,
            maxInboxEnvelopes,
            now,
            ttlAt,
          );
        }
        if (!countRes.ok) {
          if (!verifiedSender) {
            await kv.atomicAddBounded(`inbox_unverified_cnt#${recipientBucket}`, '_', -1, 0, maxUnverified, now, ttlAt);
          }
          return { accepted, duplicates, quotaExceeded: true };
        }

        const sk = `${padTimestampHex(now)}#${item.envelope_id}`;
        const reserved = await kv.putIfAbsent(
          dedupPk,
          '_',
          JSON.stringify({ received_at: now, sk, verified_sender: verifiedSender } satisfies StoredEnvIdRecord),
          now,
          ttlAt,
        );
        if (!reserved) {
          await kv.atomicAddBounded(`inbox_cnt#${recipientBucket}`, '_', -1, 0, maxInboxEnvelopes, now, ttlAt);
          if (!verifiedSender) {
            await kv.atomicAddBounded(`inbox_unverified_cnt#${recipientBucket}`, '_', -1, 0, maxUnverified, now, ttlAt);
          }
          duplicates.push(item.envelope_id);
          continue;
        }

        const rawBytes = utf8Encoder.encode(item.envelope);
        let storedRecord: StoredInboxRecord;
        if (rawBytes.byteLength > inlineMaxBytes && objectStore) {
          const storageKey = `envelopes/${recipientBucket}/${item.envelope_id}`;
          try {
            await objectStore.put(storageKey, rawBytes);
          } catch (err) {
            await kv.delete(dedupPk, '_');
            await kv.atomicAddBounded(`inbox_cnt#${recipientBucket}`, '_', -1, 0, maxInboxEnvelopes, now, ttlAt);
            throw err;
          }
          storedRecord = {
            envelope_id: item.envelope_id,
            recipient_bucket: recipientBucket,
            received_at: now,
            format: 'sdd1',
            storage_key: storageKey,
            byte_length: rawBytes.byteLength,
          };
        } else {
          storedRecord = {
            envelope_id: item.envelope_id,
            recipient_bucket: recipientBucket,
            received_at: now,
            format: 'sdd1',
            inline: item.envelope,
            byte_length: rawBytes.byteLength,
          };
        }

        const inserted = await kv.putIfAbsent(
          `inbox#${recipientBucket}`,
          sk,
          JSON.stringify(storedRecord),
          now,
          ttlAt,
        );
        if (!inserted) {
          await kv.atomicAddBounded(`inbox_cnt#${recipientBucket}`, '_', -1, 0, maxInboxEnvelopes, now, ttlAt);
          duplicates.push(item.envelope_id);
          continue;
        }
        accepted.push(item.envelope_id);
      }

      return { accepted, duplicates };
    },

    async listInbox(recipientBucket, since, cursor) {
      const now = clock();
      const gteSk = `${padTimestampHex(since)}#`;
      const gtSk = cursor ? `${padTimestampHex(cursor.receivedAt)}#${cursor.envelopeId}` : undefined;
      const rows = await kv.queryRange(
        `inbox#${recipientBucket}`,
        { gteSk, ...(gtSk !== undefined ? { gtSk } : {}), ascending: true, limit: DELIVERY_INBOX_PAGE_SIZE + 1 },
        now,
      );
      const out: DeliveryStoredEnvelope[] = [];
      const fetched = await Promise.all(
        rows.map(async (row) => {
          const rec = JSON.parse(row.value) as StoredInboxRecord;
          let envelope = rec.inline;
          if (envelope === undefined && rec.storage_key) {
            if (!objectStore) return null;
            const bytes = await objectStore.get(rec.storage_key);
            if (!bytes) return null;
            envelope = utf8Decoder.decode(bytes);
          }
          if (envelope === undefined) return null;
          return {
            envelope_id: rec.envelope_id,
            recipient_bucket: rec.recipient_bucket,
            envelope,
            received_at: rec.received_at,
          } satisfies DeliveryStoredEnvelope;
        }),
      );
      for (const item of fetched) {
        if (item) out.push(item);
      }
      return out;
    },

    async hasEnvelope(recipientBucket, envelopeId) {
      const now = clock();
      const index = await kv.get(`envid#${recipientBucket}#${envelopeId}`, '_', now);
      return !!index && !!await kv.get(`inbox#${recipientBucket}`, (JSON.parse(index.value) as StoredEnvIdRecord).sk, now);
    },

    async ackEnvelopes(recipientBucket, envelopeIds) {
      const now = clock();
      const removed: string[] = [];
      const uniqueIds = [...new Set(envelopeIds)];
      for (const id of uniqueIds) {
        const dedupItem = await kv.getAndDelete(`envid#${recipientBucket}#${id}`, '_', now);
        if (!dedupItem) continue;
        const meta = JSON.parse(dedupItem.value) as StoredEnvIdRecord;
        const inboxItem = await kv.getAndDelete(`inbox#${recipientBucket}`, meta.sk, now);
        if (inboxItem) {
          const rec = JSON.parse(inboxItem.value) as StoredInboxRecord;
          if (rec.storage_key && objectStore) {
            await objectStore.delete(rec.storage_key).catch(() => {});
          }
        }
        await kv.atomicAddBounded(
          `inbox_cnt#${recipientBucket}`,
          '_',
          -1,
          0,
          maxInboxEnvelopes,
          now,
          now + DEFAULT_DELIVERY_TTL_MS,
        );
        if (!meta.verified_sender) {
          await kv.atomicAddBounded(
            `inbox_unverified_cnt#${recipientBucket}`,
            '_',
            -1,
            0,
            Math.min(64, maxInboxEnvelopes),
            now,
            now + DEFAULT_DELIVERY_TTL_MS,
          );
        }
        removed.push(id);
      }
      return removed;
    },

    async pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      const now = clock();
      const lteSk = `${padTimestampHex(cutoffMs)}#\uffff`;
      const rows = await kv.queryRange(
        `inbox#${recipientBucket}`,
        { lteSk, ascending: true, limit: 256 },
        now,
      );
      let removed = 0;
      for (const row of rows) {
        const rec = JSON.parse(row.value) as StoredInboxRecord;
        if (rec.received_at > cutoffMs) continue;
        const deleted = await kv.delete(`inbox#${recipientBucket}`, row.sk);
        await kv.delete(`envid#${recipientBucket}#${rec.envelope_id}`, '_');
        if (rec.storage_key && objectStore) {
          await objectStore.delete(rec.storage_key).catch(() => {});
        }
        if (deleted) {
          removed++;
        }
      }
      // Always reconcile inbox_cnt with live rows so TTL-expired items never cause permanent quota drift.
      const liveRows = await kv.queryRange(
        `inbox#${recipientBucket}`,
        { ascending: true, limit: maxInboxEnvelopes + 1 },
        now,
      );
      const curCnt = await kv.get(`inbox_cnt#${recipientBucket}`, '_', now);
      if (curCnt) {
        await kv.compareAndSwap(
          `inbox_cnt#${recipientBucket}`,
          '_',
          curCnt.rev,
          JSON.stringify({ value: liveRows.length }),
          now,
          now + DEFAULT_DELIVERY_TTL_MS,
        );
      }
      return removed;
    },
  };

  const upsertParticipantIndex = async (record: DeliveryThreadRecord, now: number): Promise<void> => {
    const serialized = JSON.stringify(record);
    await Promise.all(
      record.participants.map(async (bucket) => {
        const pk = `pthr#${bucket}`;
        for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
          const existing = await kv.get(pk, record.thread_id, now);
          if (existing) {
            const cur = JSON.parse(existing.value) as DeliveryThreadRecord;
            if (cur.updated_at > record.updated_at) return;
          }
          if (await kv.compareAndSwap(pk, record.thread_id, existing?.rev ?? 0, serialized, now)) {
            return;
          }
        }
      }),
    );
  };

  const threadStore: DeliveryThreadStore = {
    async createThread(record, initialMessage) {
      const now = clock();
      const participants = [...new Set(record.participants)];
      if (participants.length > KVS_MAX_THREAD_PARTICIPANTS) {
        return 'full';
      }
      const stored: StoredThreadJson = {
        ...record,
        participants,
        message_count: initialMessage ? 1 : 0,
      };
      const created = await kv.putIfAbsent(`thr#${record.thread_id}`, '_', JSON.stringify(stored), now);
      if (!created) return 'duplicate';
      if (initialMessage) {
        await kv.putIfAbsent(
          `tmsgid#${record.thread_id}#${initialMessage.message_id}`,
          '_',
          JSON.stringify({ created_at: initialMessage.created_at }),
          now,
        );
        await kv.putIfAbsent(
          `tmsg#${record.thread_id}`,
          `${padTimestampHex(initialMessage.created_at)}#${initialMessage.message_id}`,
          JSON.stringify(initialMessage),
          now,
        );
      }
      const cleanRecord: DeliveryThreadRecord = {
        thread_id: record.thread_id,
        procedure: record.procedure,
        participants,
        status: record.status,
        created_at: record.created_at,
        updated_at: record.updated_at,
      };
      await upsertParticipantIndex(cleanRecord, now);
      return 'created';
    },

    async getThread(threadId) {
      const item = await kv.get(`thr#${threadId}`, '_', clock());
      if (!item) return null;
      const parsed = JSON.parse(item.value) as StoredThreadJson;
      return {
        thread_id: parsed.thread_id,
        procedure: parsed.procedure,
        participants: [...parsed.participants],
        status: parsed.status,
        created_at: parsed.created_at,
        updated_at: parsed.updated_at,
      };
    },

    async appendMessage({ message, nextStatus, inviteBucket }) {
      const now = clock();
      const thrPk = `thr#${message.thread_id}`;
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(thrPk, '_', now);
        if (!existing) return { ok: false, reason: 'not_found' };
        const parsed = JSON.parse(existing.value) as StoredThreadJson;
        if (!parsed.participants.includes(message.sender_bucket)) {
          return { ok: false, reason: 'forbidden' };
        }
        const msgIdPk = `tmsgid#${message.thread_id}#${message.message_id}`;
        if (await kv.get(msgIdPk, '_', now)) {
          return {
            ok: true,
            thread: {
              thread_id: parsed.thread_id,
              procedure: parsed.procedure,
              participants: [...parsed.participants],
              status: parsed.status,
              created_at: parsed.created_at,
              updated_at: parsed.updated_at,
            },
            duplicate: true,
          };
        }
        const addsParticipant = Boolean(inviteBucket && !parsed.participants.includes(inviteBucket));
        if (
          parsed.message_count >= KVS_MAX_THREAD_MESSAGES
          || (addsParticipant && parsed.participants.length >= KVS_MAX_THREAD_PARTICIPANTS)
        ) {
          return { ok: false, reason: 'full' };
        }

        const nextParticipants = addsParticipant && inviteBucket
          ? [...parsed.participants, inviteBucket]
          : [...parsed.participants];
        const nextStored: StoredThreadJson = {
          thread_id: parsed.thread_id,
          procedure: parsed.procedure,
          participants: nextParticipants,
          status: nextStatus,
          created_at: parsed.created_at,
          updated_at: message.created_at,
          message_count: parsed.message_count + 1,
        };

        const claimedMsg = await kv.putIfAbsent(
          msgIdPk,
          '_',
          JSON.stringify({ created_at: message.created_at }),
          now,
        );
        if (!claimedMsg) {
          return {
            ok: true,
            thread: {
              thread_id: parsed.thread_id,
              procedure: parsed.procedure,
              participants: [...parsed.participants],
              status: parsed.status,
              created_at: parsed.created_at,
              updated_at: parsed.updated_at,
            },
            duplicate: true,
          };
        }

        const swapped = await kv.compareAndSwap(thrPk, '_', existing.rev, JSON.stringify(nextStored), now);
        if (!swapped) {
          await kv.delete(msgIdPk, '_');
          continue;
        }

        await kv.putIfAbsent(
          `tmsg#${message.thread_id}`,
          `${padTimestampHex(message.created_at)}#${message.message_id}`,
          JSON.stringify(message),
          now,
        );
        const thread: DeliveryThreadRecord = {
          thread_id: nextStored.thread_id,
          procedure: nextStored.procedure,
          participants: nextParticipants,
          status: nextStored.status,
          created_at: nextStored.created_at,
          updated_at: nextStored.updated_at,
        };
        await upsertParticipantIndex(thread, now);
        return { ok: true, thread, duplicate: false };
      }
      throw new Error('Concurrent thread append exceeded retries');
    },

    async listMessages(threadId, since) {
      const rows = await kv.queryRange(
        `tmsg#${threadId}`,
        { gteSk: `${padTimestampHex(since)}#`, ascending: true, limit: KVS_MAX_THREAD_MESSAGES + 1 },
        clock(),
      );
      return rows.map((row) => JSON.parse(row.value) as DeliveryThreadMessage);
    },

    async listThreadsForParticipant(bucket, status) {
      const rows = await kv.queryRange(`pthr#${bucket}`, { ascending: true, limit: 256 }, clock());
      const out: DeliveryThreadRecord[] = [];
      for (const row of rows) {
        const rec = JSON.parse(row.value) as DeliveryThreadRecord;
        if (status && rec.status !== status) continue;
        out.push(rec);
      }
      out.sort((a, b) => b.updated_at - a.updated_at);
      return out;
    },
  };

  const notificationStore: DeliveryNotificationStore = {
    async putSubscription(record) {
      const pk = `notif#${record.recipient_bucket}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, record.subscription_id, now);
        if (await kv.compareAndSwap(pk, record.subscription_id, existing?.rev ?? 0, JSON.stringify(record), now)) {
          return;
        }
      }
      throw new Error('Concurrent notification subscription write exceeded retries');
    },

    async listSubscriptions(recipientBucket) {
      const rows = await kv.queryRange(`notif#${recipientBucket}`, { ascending: true, limit: 32 }, clock());
      return rows
        .map((row) => JSON.parse(row.value) as NotificationSubscriptionRecord)
        .sort((a, b) => a.created_at - b.created_at);
    },

    async deleteSubscription(recipientBucket, subscriptionId) {
      return kv.delete(`notif#${recipientBucket}`, subscriptionId);
    },
  };

  const receiptStore: DeliveryReceiptStore = {
    async upsertReceipt(envelopeId, patch) {
      const pk = `rcpt#${envelopeId}`;
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const item = await kv.get(pk, patch.recipient_bucket, now);
        const legacy = !item ? await kv.get(pk, '_', now) : null;
        const row = item ?? legacy;
        const parsed = row ? (JSON.parse(row.value) as DeliveryReceiptRecord) : null;
        const existing = parsed?.recipient_bucket === patch.recipient_bucket ? parsed : null;
        if (
          existing
          && (existing.recipient_bucket !== patch.recipient_bucket
            || (patch.submission_receipt && existing.submission_receipt)
            || (patch.delivery_receipt && existing.delivery_receipt))
        ) {
          return existing;
        }
        const merged: DeliveryReceiptRecord = {
          envelope_id: envelopeId,
          recipient_bucket: patch.recipient_bucket,
          ...(patch.sender_bucket ?? existing?.sender_bucket
            ? { sender_bucket: patch.sender_bucket ?? existing?.sender_bucket }
            : {}),
          ...(patch.submission_receipt ?? existing?.submission_receipt
            ? { submission_receipt: patch.submission_receipt ?? existing?.submission_receipt }
            : {}),
          ...(patch.delivery_receipt ?? existing?.delivery_receipt
            ? { delivery_receipt: patch.delivery_receipt ?? existing?.delivery_receipt }
            : {}),
          ...(patch.recipient_receipt ?? existing?.recipient_receipt
            ? { recipient_receipt: patch.recipient_receipt ?? existing?.recipient_receipt }
            : {}),
          updated_at: patch.updated_at,
        };
        if (await kv.compareAndSwap(pk, patch.recipient_bucket, item?.rev ?? 0, JSON.stringify(merged), now)) {
          return merged;
        }
      }
      throw new Error('Concurrent receipt upsert exceeded retries');
    },

    async getReceipts(envelopeId, recipientBucket, callerBucket) {
      const pk = `rcpt#${envelopeId}`;
      const now = clock();
      const legacy = await kv.get(pk, '_', now);
      if (!recipientBucket && callerBucket) {
        const own = await kv.get(pk, callerBucket, now) ?? legacy;
        if (own) {
          const record = JSON.parse(own.value) as DeliveryReceiptRecord;
          if (record.recipient_bucket === callerBucket) return record;
        }
      }
      const list = recipientBucket
        ? [await kv.get(pk, recipientBucket, now), legacy].filter((row) => row !== null)
        : await kv.queryRange(pk, { ascending: false, limit: 256 }, now);
      const records = new Map<string, DeliveryReceiptRecord>();
      for (const row of list) {
        const receipt = JSON.parse(row.value) as DeliveryReceiptRecord;
        if (!records.has(receipt.recipient_bucket) || row.sk !== '_') records.set(receipt.recipient_bucket, receipt);
      }
      return selectReceipt(Array.from(records.values()), recipientBucket, callerBucket);
    },
  };

  const releaseOwnerQuota = async (owner: string, sizeBytes: number, now: number): Promise<void> => {
    if (sizeBytes <= 0) return;
    await kv.atomicAddBounded(
      `quota#${owner}`,
      '_',
      -sizeBytes,
      0,
      Number.MAX_SAFE_INTEGER,
      now,
    );
  };

  const reconcileOwnerQuota = async (owner: string, now: number): Promise<void> => {
    const pk = `owner_blob#${owner}`;
    let liveBytes = 0;
    let lastSk: string | undefined;
    for (let page = 0; page < 32; page++) {
      const rows = await kv.queryRange(
        pk,
        { ...(lastSk !== undefined ? { gtSk: lastSk } : {}), ascending: true, limit: 256 },
        now,
      );
      if (rows.length === 0) break;
      for (const row of rows) {
        try {
          const parsed = JSON.parse(row.value) as { size_bytes?: number };
          if (typeof parsed.size_bytes === 'number' && parsed.size_bytes > 0) {
            liveBytes += parsed.size_bytes;
          }
        } catch {
          // ignore malformed entry
        }
      }
      lastSk = rows[rows.length - 1]?.sk;
      if (rows.length < 256) break;
    }
    for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
      const cur = await kv.get(`quota#${owner}`, '_', now);
      const ok = await kv.compareAndSwap(
        `quota#${owner}`,
        '_',
        cur?.rev ?? 0,
        JSON.stringify({ value: liveBytes }),
        now,
      );
      if (ok) return;
    }
  };

  const reserveBlobMeta = async (
    blobId: string,
    owner: string,
    sizeBytes: number,
    limits: {
      maxOwnerBytes: number;
      recipients?: string[];
      expiresAt?: number;
      multipartPartBytes?: number;
      storageId?: string;
    },
    objectKey?: string,
  ): Promise<'stored' | 'duplicate' | 'conflict' | 'quota'> => {
    const now = clock();
    const pk = `blob#${blobId}`;
    const existingItem = await kv.get(pk, '_', now);
    if (existingItem) {
      const existing = JSON.parse(existingItem.value) as StoredBlobRecord;
      if (existing.owner !== owner || existing.size_bytes !== sizeBytes) return 'conflict';
      if (limits.recipients && limits.recipients.length > 0) {
        const mergedRecipients = [...new Set([...existing.recipients, ...limits.recipients])];
        if (mergedRecipients.length !== existing.recipients.length) {
          await kv.compareAndSwap(
            pk,
            '_',
            existingItem.rev,
            JSON.stringify({ ...existing, recipients: mergedRecipients }),
            now,
            existing.expires_at,
          );
        }
      }
      return 'duplicate';
    }

    let quotaRes = await kv.atomicAddBounded(
      `quota#${owner}`,
      '_',
      sizeBytes,
      0,
      limits.maxOwnerBytes,
      now,
    );
    if (!quotaRes.ok) {
      // TTL-expired blobs do not decrement quota#<owner> automatically; reconcile against live owner_blob index once.
      await reconcileOwnerQuota(owner, now);
      quotaRes = await kv.atomicAddBounded(
        `quota#${owner}`,
        '_',
        sizeBytes,
        0,
        limits.maxOwnerBytes,
        now,
      );
    }
    if (!quotaRes.ok) return 'quota';

    const rec: StoredBlobRecord = {
      owner,
      recipients: [...new Set(limits.recipients ?? [])],
      size_bytes: sizeBytes,
      ...(limits.storageId ? { storage_id: limits.storageId } : {}),
      ...(limits.multipartPartBytes ? { multipart_part_bytes: limits.multipartPartBytes } : {}),
      ...(typeof limits.expiresAt === 'number' ? { expires_at: limits.expiresAt } : {}),
      ...(objectKey ? { object_key: objectKey } : {}),
    };
    const created = await kv.putIfAbsent(pk, '_', JSON.stringify(rec), now, limits.expiresAt);
    if (!created) {
      await releaseOwnerQuota(owner, sizeBytes, now);
      const winner = await kv.get(pk, '_', now);
      if (winner) {
        const parsed = JSON.parse(winner.value) as StoredBlobRecord;
        return parsed.owner === owner ? 'duplicate' : 'conflict';
      }
      return 'conflict';
    }
    await kv.putIfAbsent(
      `owner_blob#${owner}`,
      blobId,
      JSON.stringify({ size_bytes: sizeBytes }),
      now,
      limits.expiresAt,
    );
    return 'stored';
  };

  const blobStore: DeliveryBlobStore = {
    async put(blobId, bytes, owner, limits) {
      if (!objectStore) {
        throw new Error('ObjectStore is required for direct blob PUT in KVS mode');
      }
      const objectKey = `blobs/${blobId}`;
      const outcome = await reserveBlobMeta(blobId, owner, bytes.byteLength, limits, objectKey);
      if (outcome !== 'stored') return outcome;
      try {
        await objectStore.put(objectKey, bytes);
      } catch (err) {
        const deleted = await kv.getAndDelete(`blob#${blobId}`, '_', clock());
        if (deleted) {
          await kv.delete(`owner_blob#${owner}`, blobId);
          await releaseOwnerQuota(owner, bytes.byteLength, clock());
        }
        throw err;
      }
      return 'stored';
    },

    async reserveBlob(blobId, owner, sizeBytes, limits) {
      return reserveBlobMeta(blobId, owner, sizeBytes, limits, `blobs/${blobId}`);
    },

    async getBlobMeta(blobId) {
      const item = await kv.get(`blob#${blobId}`, '_', clock());
      if (!item) return null;
      const rec = JSON.parse(item.value) as StoredBlobRecord;
      return {
        owner: rec.owner,
        recipients: rec.recipients,
        sizeBytes: rec.size_bytes,
        ...(rec.storage_id ? { storageId: rec.storage_id } : {}),
        ...(rec.multipart_part_bytes ? { multipartPartBytes: rec.multipart_part_bytes } : {}),
        ...(typeof rec.expires_at === 'number' ? { expiresAt: rec.expires_at } : {}),
      } satisfies DeliveryBlobMeta;
    },

    async get(blobId) {
      if (!objectStore) return null;
      const item = await kv.get(`blob#${blobId}`, '_', clock());
      if (!item) return null;
      const rec = JSON.parse(item.value) as StoredBlobRecord;
      return objectStore.get(rec.object_key ?? `blobs/${blobId}`);
    },

    async ownerOf(blobId) {
      const item = await kv.get(`blob#${blobId}`, '_', clock());
      if (!item) return null;
      return (JSON.parse(item.value) as StoredBlobRecord).owner;
    },

    async canDelete(blobId, callerBucket) {
      const item = await kv.get(`blob#${blobId}`, '_', clock());
      if (!item) return false;
      const rec = JSON.parse(item.value) as StoredBlobRecord;
      return rec.owner === callerBucket || rec.recipients.includes(callerBucket);
    },

    async ackRecipient(blobId, callerBucket) {
      const now = clock();
      const pk = `blob#${blobId}`;
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const item = await kv.get(pk, '_', now);
        if (!item) return 'not_found';
        const rec = JSON.parse(item.value) as StoredBlobRecord;
        if (rec.owner === callerBucket) {
          if (await kv.deleteIfRev(pk, '_', item.rev)) {
            await kv.delete(`owner_blob#${rec.owner}`, blobId);
            await releaseOwnerQuota(rec.owner, rec.size_bytes, now);
            if (objectStore) await objectStore.delete(rec.object_key ?? `blobs/${blobId}`).catch(() => {});
            return 'deleted';
          }
          continue;
        }
        if (!rec.recipients.includes(callerBucket)) {
          return 'forbidden';
        }
        const remaining = rec.recipients.filter((r) => r !== callerBucket);
        if (remaining.length === 0) {
          if (await kv.deleteIfRev(pk, '_', item.rev)) {
            await kv.delete(`owner_blob#${rec.owner}`, blobId);
            await releaseOwnerQuota(rec.owner, rec.size_bytes, now);
            if (objectStore) await objectStore.delete(rec.object_key ?? `blobs/${blobId}`).catch(() => {});
            return 'deleted';
          }
          continue;
        }
        const updated: StoredBlobRecord = { ...rec, recipients: remaining };
        if (await kv.compareAndSwap(pk, '_', item.rev, JSON.stringify(updated), now, rec.expires_at)) {
          return 'retained';
        }
      }
      throw new Error('Concurrent blob ackRecipient exceeded retries');
    },

    async delete(blobId) {
      const now = clock();
      const deleted = await kv.getAndDelete(`blob#${blobId}`, '_', now);
      if (!deleted) return false;
      const rec = JSON.parse(deleted.value) as StoredBlobRecord;
      await kv.delete(`owner_blob#${rec.owner}`, blobId);
      await releaseOwnerQuota(rec.owner, rec.size_bytes, now);
      if (objectStore) {
        await objectStore.delete(rec.object_key ?? `blobs/${blobId}`).catch(() => {});
      }
      return true;
    },
  };

  const storageRecords: StorageRecordStore = {
    async read(scope) {
      const item = await kv.get(`srec#${scope}`, '_', clock());
      return item ? { revision: item.rev, json: item.value } : null;
    },

    async write(scope, expectedRevision, json) {
      const now = clock();
      const ok = await kv.compareAndSwap(`srec#${scope}`, '_', expectedRevision, json, now);
      if (!ok) return false;
      const due = storageMaintenanceAt(scope, json, now);
      if (due !== null) {
        const shard = maintenanceShardForScope(scope);
        const blobId = scope.slice('blob:'.length);
        const sk = `${padTimestampHex(due)}#${blobId}`;
        await kv.putIfAbsent(
          `smaint#${shard}`,
          sk,
          JSON.stringify({ scope, expected_rev: expectedRevision + 1 }),
          now,
        );
      }
      return true;
    },
  };

  const maintenanceQueue: StorageMaintenanceQueue = {
    async listDue(nowMs, limit = 64) {
      const lteSk = `${padTimestampHex(nowMs)}#\uffff`;
      const out: StorageMaintenanceItem[] = [];
      for (let shard = 0; shard < KVS_STORAGE_MAINT_SHARDS && out.length < limit; shard++) {
        const rows = await kv.queryRange(
          `smaint#${shard}`,
          { lteSk, ascending: true, limit: limit - out.length },
          nowMs,
        );
        for (const row of rows) {
          const parsed = JSON.parse(row.value) as { scope: string; expected_rev: number };
          out.push({
            shard,
            sk: row.sk,
            scope: parsed.scope,
            expectedRev: parsed.expected_rev,
          });
        }
      }
      return out;
    },

    async reschedule(item, nextDueMs, nowMs) {
      await kv.delete(`smaint#${item.shard}`, item.sk);
      if (nextDueMs !== null) {
        const blobId = item.scope.slice('blob:'.length);
        const nextSk = `${padTimestampHex(nextDueMs)}#${blobId}`;
        await kv.putIfAbsent(
          `smaint#${item.shard}`,
          nextSk,
          JSON.stringify({ scope: item.scope, expected_rev: item.expectedRev }),
          nowMs,
        );
      }
    },
  };

  const sessionStore: AuthSessionStore = {
    async put(token, record, nowMs) {
      const serialized: StoredSessionJson = {
        did: record.did,
        bucket: record.bucket,
        expires_at: record.expiresAt,
        ...(record.delegated ? { delegated: true } : {}),
        ...(record.actorDid ? { actor_did: record.actorDid } : {}),
        ...(record.actorBucket ? { actor_bucket: record.actorBucket } : {}),
        ...(record.signingKeyId ? { signing_key_id: record.signingKeyId } : {}),
        ...(record.delegationDigest ? { delegation_digest: record.delegationDigest } : {}),
        ...(record.scopes ? { scopes: Array.from(record.scopes) } : {}),
      };
      const pk = `sess#${token}`;
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await kv.get(pk, '_', nowMs);
        if (await kv.compareAndSwap(pk, '_', existing?.rev ?? 0, JSON.stringify(serialized), nowMs, record.expiresAt)) {
          return;
        }
      }
    },

    async get(token, nowMs) {
      const item = await kv.get(`sess#${token}`, '_', nowMs);
      if (!item) return null;
      const parsed = JSON.parse(item.value) as StoredSessionJson;
      if (parsed.expires_at <= nowMs) {
        await kv.delete(`sess#${token}`, '_');
        return null;
      }
      return {
        did: parsed.did,
        bucket: parsed.bucket,
        expiresAt: parsed.expires_at,
        ...(parsed.delegated ? { delegated: true } : {}),
        ...(parsed.actor_did ? { actorDid: parsed.actor_did } : {}),
        ...(parsed.actor_bucket ? { actorBucket: parsed.actor_bucket } : {}),
        ...(parsed.signing_key_id ? { signingKeyId: parsed.signing_key_id } : {}),
        ...(parsed.delegation_digest ? { delegationDigest: parsed.delegation_digest } : {}),
        ...(Array.isArray(parsed.scopes) ? { scopes: new Set(parsed.scopes as DelegationScope[]) } : {}),
      } satisfies AuthSessionRecord;
    },

    async delete(token) {
      await kv.delete(`sess#${token}`, '_');
    },
  };

  const tenantJwtReplayCache: TenantJwtReplayCache = {
    async claim(key, expiresAtSec, nowSec) {
      const digest = await sha256HexBytes(utf8Encoder.encode(key));
      return kv.putIfAbsent(
        `nonce#jti#${digest}`,
        '_',
        JSON.stringify({ used: true }),
        nowSec * 1000,
        expiresAtSec * 1000,
      );
    },
  };

  const rateLimiter: RelayRateLimiter = {
    async admit(clientKey, limitPerMinute, nowMs) {
      if (limitPerMinute <= 0) return true;
      const windowMin = Math.floor(nowMs / 60_000);
      const expiresAtMs = (windowMin + 2) * 60_000;
      const clientHash = await sha256HexBytes(utf8Encoder.encode(clientKey));
      const res = await kv.atomicAddBounded(
        `rl#${clientHash}#${windowMin}`,
        '_',
        1,
        0,
        limitPerMinute,
        nowMs,
        expiresAtMs,
      );
      return res.ok;
    },
  };

  let cachedSigningKey: Promise<RelaySigningKeyPair> | null = null;
  const getOrCreateSigningKey = (alg?: RelaySigningAlg): Promise<RelaySigningKeyPair> => {
    cachedSigningKey ??= (async () => {
      const now = clock();
      const existing = await kv.get('sys#receipt_signing_key', '_', now);
      if (existing) {
        return JSON.parse(existing.value) as RelaySigningKeyPair;
      }
      const generated = await generateRelaySigningKey(alg);
      const created = await kv.putIfAbsent('sys#receipt_signing_key', '_', JSON.stringify(generated), now);
      if (created) return generated;
      const winner = await kv.get('sys#receipt_signing_key', '_', now);
      if (winner) return JSON.parse(winner.value) as RelaySigningKeyPair;
      return generated;
    })().catch((err) => {
      cachedSigningKey = null;
      throw err;
    });
    return cachedSigningKey;
  };

  const complianceStore = createKvComplianceStore(kv, clock);

  return {
    store,
    threadStore,
    notificationStore,
    receiptStore,
    complianceStore,
    blobStore,
    storageRecords,
    maintenanceQueue,
    sessionStore,
    tenantJwtReplayCache,
    rateLimiter,
    getOrCreateSigningKey,
  };
}

/**
 * Portable 5-cloud KVS implementation of DeliveryComplianceStore (Firestore, DynamoDB,
 * Valkey/Redis, OCI NoSQL, Azure Cosmos DB). Uses CAS-serialized head pointer for strict
 * tamper-evident `seq` + `prev_hash` admin audit chaining.
 */
export function createKvComplianceStore(
  kv: KvBackend,
  clock: () => number = () => Date.now(),
): DeliveryComplianceStore {
  const padSeq = (n: number) => String(n).padStart(16, '0');
  const padTs = (n: number) => String(Math.max(0, Math.floor(n))).padStart(16, '0');

  const kvUpsert = async (
    pk: string,
    sk: string,
    value: string,
    nowMs: number,
    expiresAtMs?: number,
  ): Promise<void> => {
    for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
      const existing = await kv.get(pk, sk, nowMs);
      if (!existing) {
        if (await kv.putIfAbsent(pk, sk, value, nowMs, expiresAtMs)) return;
      } else {
        if (await kv.compareAndSwap(pk, sk, existing.rev, value, nowMs, expiresAtMs)) return;
      }
    }
    throw new Error(`KVS compliance upsert exceeded CAS retries for ${pk}/${sk}`);
  };

  return {
    async putSuspension(record) {
      const now = clock();
      const sk = `${record.target_kind}#${record.target_id}`;
      await kvUpsert('comp_susp#all', sk, JSON.stringify(record), now, record.expires_at);
    },
    async getSuspension(targetKind, targetId, nowMs) {
      const sk = `${targetKind}#${targetId}`;
      const row = await kv.get('comp_susp#all', sk, nowMs);
      if (!row) return null;
      const rec = JSON.parse(row.value) as SuspensionRecord;
      if (rec.expires_at !== undefined && rec.expires_at <= nowMs) {
        await kv.delete('comp_susp#all', sk);
        return null;
      }
      return rec;
    },
    async deleteSuspension(targetKind, targetId) {
      return kv.delete('comp_susp#all', `${targetKind}#${targetId}`);
    },
    async listSuspensions(nowMs, limit = 500) {
      const rows = await kv.queryRange('comp_susp#all', { ascending: true, limit }, nowMs);
      const out: SuspensionRecord[] = [];
      for (const r of rows) {
        const rec = JSON.parse(r.value) as SuspensionRecord;
        if (rec.expires_at === undefined || rec.expires_at > nowMs) out.push(rec);
      }
      return out;
    },

    async recordInfringementStrike(keyHash, caseRef, nowMs) {
      const pk = `comp_strike#${keyHash}`;
      const sk = `${padTs(nowMs)}#${crypto.randomUUID()}`;
      await kv.putIfAbsent(pk, sk, JSON.stringify({ case_ref: caseRef, recorded_at: nowMs }), nowMs);
      const rows = await kv.queryRange(pk, { ascending: true, limit: 256 }, nowMs);
      return rows.length;
    },
    async getInfringementStrikes(keyHash) {
      const rows = await kv.queryRange(`comp_strike#${keyHash}`, { ascending: true, limit: 256 }, clock());
      return rows.length;
    },

    async putLegalHold(record) {
      await kvUpsert('comp_hold#all', record.hold_id, JSON.stringify(record), clock(), record.expires_at);
    },
    async getActiveLegalHolds(targetKind, targetId, nowMs) {
      const rows = await kv.queryRange('comp_hold#all', { ascending: true, limit: 500 }, nowMs);
      const out: LegalHoldRecord[] = [];
      for (const r of rows) {
        const rec = JSON.parse(r.value) as LegalHoldRecord;
        if (rec.target_kind === targetKind && rec.target_id === targetId && rec.expires_at > nowMs) {
          out.push(rec);
        }
      }
      return out;
    },
    async deleteLegalHold(holdId) {
      return kv.delete('comp_hold#all', holdId);
    },
    async preserveEvidence(record) {
      const pk = `comp_pres#${record.target_kind}#${record.target_id}`;
      const sk = `${padTs(record.preserved_at)}#${record.preserve_id}`;
      await kv.putIfAbsent(pk, sk, JSON.stringify(record), clock(), record.expires_at);
    },
    async listPreservedEvidence(targetKind, targetId) {
      const pk = `comp_pres#${targetKind}#${targetId}`;
      const rows = await kv.queryRange(pk, { ascending: true, limit: 200 }, clock());
      return rows.map((r) => JSON.parse(r.value) as PreservedEvidenceRecord);
    },

    async appendAccessAudit(record) {
      const sk = `${padTs(record.occurred_at_ms)}#${record.event_id}`;
      const val = JSON.stringify(record);
      await kv.putIfAbsent(`comp_audit_t#${record.target_id}`, sk, val, clock(), record.expires_at);
      if (record.actor_bucket) {
        await kv.putIfAbsent(`comp_audit_a#${record.actor_bucket}`, sk, val, clock(), record.expires_at);
      }
    },
    async queryAccessAudit(filter) {
      const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
      const pk = filter.target_id
        ? `comp_audit_t#${filter.target_id}`
        : filter.actor_bucket
          ? `comp_audit_a#${filter.actor_bucket}`
          : null;
      if (!pk) return [];
      const rows = await kv.queryRange(
        pk,
        {
          ...(filter.from_ms !== undefined ? { gteSk: `${padTs(filter.from_ms)}#` } : {}),
          ...(filter.to_ms !== undefined ? { lteSk: `${padTs(filter.to_ms)}#~` } : {}),
          ascending: true,
          limit,
        },
        clock(),
      );
      return rows
        .map((r) => JSON.parse(r.value) as AccessAuditRecord)
        .filter((r) => (!filter.actor_bucket || r.actor_bucket === filter.actor_bucket)
          && (!filter.target_id || r.target_id === filter.target_id));
    },
    async purgeExpiredAccessAudit() {
      // Native KVS TTL handles automatic expiry on comp_audit_t#* and comp_audit_a#* items.
      return 0;
    },

    async appendAdminAudit(input) {
      const now = clock();
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const head = await kv.get('comp_admin#head', '_', now);
        const prev = head
          ? (JSON.parse(head.value) as { seq: number; entry_hash: string })
          : { seq: 0, entry_hash: GENESIS_ADMIN_AUDIT_HASH };
        const seq = prev.seq + 1;
        const base: Omit<AdminAuditEntry, 'entry_hash'> = {
          ...input,
          seq,
          prev_hash: prev.entry_hash,
        };
        const entry_hash = await computeAdminAuditHash(base);
        const entry: AdminAuditEntry = { ...base, entry_hash };
        const headJson = JSON.stringify({ seq, entry_hash });
        const ok = head
          ? await kv.compareAndSwap('comp_admin#head', '_', head.rev, headJson, now)
          : await kv.putIfAbsent('comp_admin#head', '_', headJson, now);
        if (ok) {
          await kv.putIfAbsent('comp_admin#chain', padSeq(seq), JSON.stringify(entry), now);
          return entry;
        }
      }
      throw new Error('Concurrent admin audit append exceeded CAS retries');
    },
    async listAdminAudit(limit = 200) {
      const cap = Math.min(Math.max(limit, 1), 1000);
      const rows = await kv.queryRange('comp_admin#chain', { ascending: false, limit: cap }, clock());
      return rows
        .reverse()
        .map((r) => JSON.parse(r.value) as AdminAuditEntry);
    },

    async putAbuseReport(record) {
      const sk = `${padTs(record.submitted_at)}#${record.report_id}`;
      await kv.putIfAbsent('comp_abuse#all', sk, JSON.stringify(record), clock());
    },
    async listAbuseReports(limit = 200) {
      const cap = Math.min(Math.max(limit, 1), 1000);
      const rows = await kv.queryRange('comp_abuse#all', { ascending: false, limit: cap }, clock());
      return rows.map((r) => JSON.parse(r.value) as StoredAbuseReport);
    },
  };
}
