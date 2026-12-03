// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Google Cloud Firestore REST API v1 driver implementing KvBackend.
// Uses a single collection (`sdd_kv` by default) with one composite index `(pk ASC, sk ASC)`
// and one native TTL policy on `expireAt`. Schema is byte-identical to Rust `firestore_kv.rs`.

import { base64UrlEncodeBytes, sha256HexBytes } from '../protocol/delivery-verify.js';
import type { KvBackend, KvItem, KvRangeOptions } from './kvs-store.js';

const utf8Encoder = new TextEncoder();
const MAX_DOC_PART_CHARS = 250;
const TX_MAX_ATTEMPTS = 6;
const DEFAULT_GCP_METADATA_TOKEN_URL =
  'http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token';

export interface FirestoreRestKvOptions {
  projectId: string;
  databaseId?: string;
  collection?: string;
  /** Override base REST endpoint (e.g. `http://127.0.0.1:8080/v1` for Firestore Emulator). */
  apiBaseUrl?: string;
  /** Optional static Bearer token or async token supplier (defaults to GCP metadata server). */
  getAccessToken?: () => Promise<string | null>;
  fetchImpl?: typeof fetch;
}

interface FirestoreValue {
  stringValue?: string;
  integerValue?: string;
  timestampValue?: string;
}

interface FirestoreDocument {
  name?: string;
  fields?: Record<string, FirestoreValue>;
}

async function encodeDocPart(raw: string): Promise<string> {
  const bytes = utf8Encoder.encode(raw);
  const b64 = base64UrlEncodeBytes(bytes);
  if (b64.length <= MAX_DOC_PART_CHARS) return b64;
  return `h_${await sha256HexBytes(bytes)}`;
}

/**
 * Deterministic Firestore document ID shared by Node and Rust drivers.
 * Uses `.` as separator because unpadded base64url uses `[A-Za-z0-9_-]`.
 */
export async function encodeFirestoreDocId(pk: string, sk: string): Promise<string> {
  return `${await encodeDocPart(pk)}.${await encodeDocPart(sk)}`;
}

function encodeFields(item: KvItem): Record<string, FirestoreValue> {
  const fields: Record<string, FirestoreValue> = {
    pk: { stringValue: item.pk },
    sk: { stringValue: item.sk },
    rev: { integerValue: String(item.rev) },
    val: { stringValue: item.value },
  };
  if (typeof item.expiresAtMs === 'number' && Number.isFinite(item.expiresAtMs)) {
    fields.expires_at_ms = { integerValue: String(Math.floor(item.expiresAtMs)) };
    fields.expireAt = { timestampValue: new Date(Math.floor(item.expiresAtMs)).toISOString() };
  }
  return fields;
}

function decodeDocument(doc: FirestoreDocument | undefined): KvItem | null {
  const f = doc?.fields;
  if (!f) return null;
  const pk = f.pk?.stringValue;
  const sk = f.sk?.stringValue;
  const revRaw = f.rev?.integerValue;
  const value = f.val?.stringValue;
  if (typeof pk !== 'string' || typeof sk !== 'string' || typeof revRaw !== 'string' || typeof value !== 'string') {
    return null;
  }
  const rev = Number(revRaw);
  if (!Number.isSafeInteger(rev) || rev < 1) return null;
  const expRaw = f.expires_at_ms?.integerValue;
  const expiresAtMs = typeof expRaw === 'string' ? Number(expRaw) : undefined;
  return {
    pk,
    sk,
    rev,
    value,
    ...(typeof expiresAtMs === 'number' && Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
  };
}

function isLogicallyExpired(item: KvItem, nowMs: number): boolean {
  return typeof item.expiresAtMs === 'number' && item.expiresAtMs <= nowMs;
}

export function createGcpMetadataTokenProvider(
  fetchImpl: typeof fetch = fetch,
  metadataUrl = DEFAULT_GCP_METADATA_TOKEN_URL,
): () => Promise<string | null> {
  let cached: { token: string; expiresAtMs: number } | null = null;
  return async () => {
    const now = Date.now();
    if (cached && cached.expiresAtMs - 60_000 > now) {
      return cached.token;
    }
    const res = await fetchImpl(metadataUrl, {
      headers: { 'Metadata-Flavor': 'Google' },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) {
      throw new Error(`GCP metadata token fetch failed (${res.status})`);
    }
    const body = (await res.json()) as { access_token?: string; expires_in?: number };
    if (typeof body.access_token !== 'string' || !body.access_token) {
      throw new Error('GCP metadata server returned no access_token');
    }
    const ttlMs = Math.max(60, Number(body.expires_in ?? 300)) * 1000;
    cached = { token: body.access_token, expiresAtMs: now + ttlMs };
    return cached.token;
  };
}

export function firestoreOptionsFromEnv(
  env: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
): FirestoreRestKvOptions | null {
  const projectId = typeof env.FIRESTORE_PROJECT_ID === 'string' && env.FIRESTORE_PROJECT_ID.trim()
    ? env.FIRESTORE_PROJECT_ID.trim()
    : typeof env.GOOGLE_CLOUD_PROJECT === 'string' && env.GOOGLE_CLOUD_PROJECT.trim()
      ? env.GOOGLE_CLOUD_PROJECT.trim()
      : null;
  if (!projectId) return null;

  const databaseId = typeof env.FIRESTORE_DATABASE_ID === 'string' && env.FIRESTORE_DATABASE_ID.trim()
    ? env.FIRESTORE_DATABASE_ID.trim()
    : '(default)';
  const collection = typeof env.FIRESTORE_COLLECTION === 'string' && env.FIRESTORE_COLLECTION.trim()
    ? env.FIRESTORE_COLLECTION.trim()
    : 'sdd_kv';
  const emulatorHost = typeof env.FIRESTORE_EMULATOR_HOST === 'string' && env.FIRESTORE_EMULATOR_HOST.trim()
    ? env.FIRESTORE_EMULATOR_HOST.trim()
    : null;
  const staticToken = typeof env.FIRESTORE_ACCESS_TOKEN === 'string' && env.FIRESTORE_ACCESS_TOKEN.trim()
    ? env.FIRESTORE_ACCESS_TOKEN.trim()
    : null;

  return {
    projectId,
    databaseId,
    collection,
    ...(emulatorHost
      ? {
          apiBaseUrl: emulatorHost.startsWith('http://') || emulatorHost.startsWith('https://')
            ? `${emulatorHost.replace(/\/+$/, '')}/v1`
            : `http://${emulatorHost}/v1`,
          getAccessToken: async () => staticToken ?? 'owner',
        }
      : {
          getAccessToken: staticToken ? async () => staticToken : createGcpMetadataTokenProvider(fetchImpl),
        }),
    fetchImpl,
  };
}

export function createFirestoreRestKvBackend(options: FirestoreRestKvOptions): KvBackend {
  const fetchImpl = options.fetchImpl ?? fetch;
  const databaseId = options.databaseId ?? '(default)';
  const collection = options.collection ?? 'sdd_kv';
  const apiBase = (options.apiBaseUrl ?? 'https://firestore.googleapis.com/v1').replace(/\/+$/, '');
  const dbRoot = `projects/${encodeURIComponent(options.projectId)}/databases/${encodeURIComponent(databaseId)}`;
  const docsParent = `${dbRoot}/documents`;
  const getToken = options.getAccessToken ?? createGcpMetadataTokenProvider(fetchImpl);

  const authHeaders = async (): Promise<Record<string, string>> => {
    const token = await getToken();
    return {
      'content-type': 'application/json',
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    };
  };

  const docNameFor = async (pk: string, sk: string): Promise<string> => {
    const docId = await encodeFirestoreDocId(pk, sk);
    return `${docsParent}/${encodeURIComponent(collection)}/${encodeURIComponent(docId)}`;
  };

  const beginTx = async (): Promise<string> => {
    const res = await fetchImpl(`${apiBase}/${docsParent}:beginTransaction`, {
      method: 'POST',
      headers: await authHeaders(),
      body: JSON.stringify({ options: { readWrite: {} } }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) {
      throw new Error(`Firestore beginTransaction failed (${res.status})`);
    }
    const data = (await res.json()) as { transaction?: string };
    if (typeof data.transaction !== 'string') {
      throw new Error('Firestore beginTransaction returned no transaction token');
    }
    return data.transaction;
  };

  const rollbackTx = async (transaction: string): Promise<void> => {
    await fetchImpl(`${apiBase}/${docsParent}:rollback`, {
      method: 'POST',
      headers: await authHeaders(),
      body: JSON.stringify({ transaction }),
      signal: AbortSignal.timeout(10_000),
    }).catch(() => {});
  };

  const getInTx = async (docName: string, transaction: string): Promise<KvItem | null> => {
    const res = await fetchImpl(`${apiBase}/${docsParent}:batchGet`, {
      method: 'POST',
      headers: await authHeaders(),
      body: JSON.stringify({ documents: [docName], transaction }),
      signal: AbortSignal.timeout(15_000),
    });
    if (!res.ok) {
      throw new Error(`Firestore batchGet failed (${res.status})`);
    }
    const items = (await res.json()) as Array<{ found?: FirestoreDocument; missing?: string }>;
    const first = Array.isArray(items) ? items[0] : undefined;
    return first?.found ? decodeDocument(first.found) : null;
  };

  const commitTx = async (transaction: string, writes: unknown[]): Promise<'committed' | 'aborted'> => {
    const res = await fetchImpl(`${apiBase}/${docsParent}:commit`, {
      method: 'POST',
      headers: await authHeaders(),
      body: JSON.stringify({ transaction, writes }),
      signal: AbortSignal.timeout(15_000),
    });
    if (res.status === 409 || res.status === 400) {
      const text = await res.text().catch(() => '');
      if (res.status === 409 || text.includes('ABORTED') || text.includes('FAILED_PRECONDITION')) {
        return 'aborted';
      }
      throw new Error(`Firestore commit failed (${res.status}): ${text}`);
    }
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Firestore commit failed (${res.status}): ${text}`);
    }
    return 'committed';
  };

  const runSingleDocTx = async <T>(
    pk: string,
    sk: string,
    fn: (
      docName: string,
      existing: KvItem | null,
    ) => { commit: false; result: T } | { commit: true; writes: unknown[]; result: T },
  ): Promise<T> => {
    const docName = await docNameFor(pk, sk);
    for (let attempt = 0; attempt < TX_MAX_ATTEMPTS; attempt++) {
      const tx = await beginTx();
      try {
        const existing = await getInTx(docName, tx);
        const plan = fn(docName, existing);
        if (!plan.commit) {
          await rollbackTx(tx);
          return plan.result;
        }
        const status = await commitTx(tx, plan.writes);
        if (status === 'committed') return plan.result;
      } catch (err) {
        await rollbackTx(tx);
        throw err;
      }
    }
    throw new Error('Firestore transaction aborted after max retries');
  };

  return {
    async get(pk, sk, nowMs) {
      const docName = await docNameFor(pk, sk);
      const res = await fetchImpl(`${apiBase}/${docName}`, {
        method: 'GET',
        headers: await authHeaders(),
        signal: AbortSignal.timeout(15_000),
      });
      if (res.status === 404) {
        await res.body?.cancel().catch(() => {});
        return null;
      }
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`Firestore GET failed (${res.status}): ${text}`);
      }
      const item = decodeDocument((await res.json()) as FirestoreDocument);
      if (!item || isLogicallyExpired(item, nowMs)) return null;
      return item;
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      return runSingleDocTx(pk, sk, (docName, existing) => {
        if (existing && !isLogicallyExpired(existing, nowMs)) {
          return { commit: false, result: false };
        }
        const next: KvItem = { pk, sk, rev: 1, value, ...(expiresAtMs !== undefined ? { expiresAtMs } : {}) };
        return {
          commit: true,
          writes: [{ update: { name: docName, fields: encodeFields(next) } }],
          result: true,
        };
      });
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      return runSingleDocTx(pk, sk, (docName, existing) => {
        const live = existing && !isLogicallyExpired(existing, nowMs) ? existing : null;
        if (expectedRev === 0) {
          if (live !== null) return { commit: false, result: false };
          const next: KvItem = { pk, sk, rev: 1, value, ...(expiresAtMs !== undefined ? { expiresAtMs } : {}) };
          return {
            commit: true,
            writes: [{ update: { name: docName, fields: encodeFields(next) } }],
            result: true,
          };
        }
        if (!live || live.rev !== expectedRev) {
          return { commit: false, result: false };
        }
        const next: KvItem = {
          pk,
          sk,
          rev: expectedRev + 1,
          value,
          ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
        };
        return {
          commit: true,
          writes: [{ update: { name: docName, fields: encodeFields(next) } }],
          result: true,
        };
      });
    },

    async getAndDelete(pk, sk, nowMs) {
      return runSingleDocTx<KvItem | null>(pk, sk, (docName, existing) => {
        if (!existing) return { commit: false, result: null };
        const live = !isLogicallyExpired(existing, nowMs) ? existing : null;
        return {
          commit: true,
          writes: [{ delete: docName }],
          result: live,
        };
      });
    },

    async delete(pk, sk) {
      return runSingleDocTx(pk, sk, (docName, existing) => {
        if (!existing) return { commit: false, result: false };
        return {
          commit: true,
          writes: [{ delete: docName }],
          result: true,
        };
      });
    },

    async deleteIfRev(pk, sk, expectedRev) {
      return runSingleDocTx(pk, sk, (docName, existing) => {
        if (!existing || existing.rev !== expectedRev) {
          return { commit: false, result: false };
        }
        return {
          commit: true,
          writes: [{ delete: docName }],
          result: true,
        };
      });
    },

    async queryRange(pk, opts: KvRangeOptions, nowMs) {
      const filters: unknown[] = [
        {
          fieldFilter: {
            field: { fieldPath: 'pk' },
            op: 'EQUAL',
            value: { stringValue: pk },
          },
        },
      ];
      if (opts.gteSk !== undefined) {
        filters.push({
          fieldFilter: {
            field: { fieldPath: 'sk' },
            op: 'GREATER_THAN_OR_EQUAL',
            value: { stringValue: opts.gteSk },
          },
        });
      }
      if (opts.gtSk !== undefined) {
        filters.push({
          fieldFilter: {
            field: { fieldPath: 'sk' },
            op: 'GREATER_THAN',
            value: { stringValue: opts.gtSk },
          },
        });
      }
      if (opts.lteSk !== undefined) {
        filters.push({
          fieldFilter: {
            field: { fieldPath: 'sk' },
            op: 'LESS_THAN_OR_EQUAL',
            value: { stringValue: opts.lteSk },
          },
        });
      }

      const direction = opts.ascending === false ? 'DESCENDING' : 'ASCENDING';
      const fetchLimit = Math.min(512, Math.max(opts.limit, opts.limit * 2));
      const out: KvItem[] = [];
      let pageCursorSk: string | undefined;

      for (let page = 0; page < 16 && out.length < opts.limit; page++) {
        const pageFilters = [...filters];
        if (pageCursorSk !== undefined) {
          pageFilters.push({
            fieldFilter: {
              field: { fieldPath: 'sk' },
              op: direction === 'ASCENDING' ? 'GREATER_THAN' : 'LESS_THAN',
              value: { stringValue: pageCursorSk },
            },
          });
        }
        const res = await fetchImpl(`${apiBase}/${docsParent}:runQuery`, {
          method: 'POST',
          headers: await authHeaders(),
          body: JSON.stringify({
            structuredQuery: {
              from: [{ collectionId: collection }],
              where: pageFilters.length === 1 ? pageFilters[0] : { compositeFilter: { op: 'AND', filters: pageFilters } },
              orderBy: [{ field: { fieldPath: 'sk' }, direction }],
              limit: fetchLimit,
            },
          }),
          redirect: 'error',
          signal: AbortSignal.timeout(15_000),
        });
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          throw new Error(`Firestore runQuery failed (${res.status}): ${text}`);
        }
        const rows = (await res.json()) as Array<{ document?: FirestoreDocument }>;
        let docCount = 0;
        let lastSk: string | undefined;
        for (const row of rows) {
          if (!row.document) continue;
          docCount++;
          const item = decodeDocument(row.document);
          if (!item) continue;
          lastSk = item.sk;
          if (isLogicallyExpired(item, nowMs)) continue;
          out.push(item);
          if (out.length >= opts.limit) break;
        }
        if (docCount < fetchLimit || !lastSk || lastSk === pageCursorSk) {
          break;
        }
        pageCursorSk = lastSk;
      }
      return out;
    },

    async atomicAddBounded(pk, sk, delta, min, max, nowMs, expiresAtMs) {
      return runSingleDocTx<{ ok: true; value: number } | { ok: false }>(pk, sk, (docName, existing) => {
        const live = existing && !isLogicallyExpired(existing, nowMs) ? existing : null;
        const current = live ? Number((JSON.parse(live.value) as { value?: unknown }).value ?? 0) : 0;
        const nextVal = current + delta;
        if (!Number.isSafeInteger(nextVal) || nextVal < min || nextVal > max) {
          return { commit: false, result: { ok: false } };
        }
        const next: KvItem = {
          pk,
          sk,
          rev: (live?.rev ?? 0) + 1,
          value: JSON.stringify({ value: nextVal }),
          ...(expiresAtMs !== undefined ? { expiresAtMs } : {}),
        };
        return {
          commit: true,
          writes: [{ update: { name: docName, fields: encodeFields(next) } }],
          result: { ok: true, value: nextVal },
        };
      });
    },
  };
}
