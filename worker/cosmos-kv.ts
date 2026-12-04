// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Azure Cosmos DB for NoSQL REST KvBackend using Web Crypto HMAC-SHA256
// (master key) or Azure Managed Identity (IMDS / Entra ID Bearer token).
// Single container `sdd_kv` partitioned by `/pk` with native TTL (`defaultTtl: -1`).
// Byte-compatible with `crates/send-relay-bin/src/cosmos_kv.rs` and `worker/kvs-store.ts`.

import type { KvBackend, KvItem, KvRangeOptions } from './kvs-store.js';

export interface CosmosKvOptions {
  /** Cosmos DB account endpoint (e.g. https://<account>.documents.azure.com). */
  endpoint: string;
  /** Database ID (default: 'send'). */
  databaseId?: string;
  /** Container ID (default: 'sdd_kv'). */
  containerId?: string;
  /** Base64-encoded Cosmos DB master key (SharedKey HMAC-SHA256). */
  masterKey?: string;
  /** Static Entra ID / AAD Bearer token (uses `type=aad&ver=1.0&sig=<token>`). */
  aadToken?: string;
  /** Optional async Entra ID token provider (e.g. Azure IMDS Managed Identity). */
  getAadToken?: () => Promise<string>;
  fetchImpl?: typeof fetch;
}

interface CosmosDoc {
  id?: string;
  pk?: string;
  sk?: string;
  rev?: number | string;
  val?: string;
  expires_at_ms?: number | string | null;
  ttl?: number;
  _etag?: string;
}

const COSMOS_API_VERSION = '2018-12-31';
const CAS_MAX_ATTEMPTS = 8;

function base64UrlEncodeUtf8(raw: string): string {
  const bytes = new TextEncoder().encode(raw);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

async function sha256Hex(raw: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw));
  return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Deterministic Cosmos DB document `id` from `sk` (Cosmos forbids `/`, `\`, `?`, `#` in `id`).
 * Byte-identical to `encode_cosmos_doc_id` in `crates/send-relay-bin/src/cosmos_kv.rs`.
 */
export async function encodeCosmosDocId(sk: string): Promise<string> {
  const b64u = base64UrlEncodeUtf8(sk);
  if (b64u.length <= 200) return b64u;
  return `h_${await sha256Hex(sk)}`;
}

async function signCosmosMasterKey(
  masterKeyBase64: string,
  verb: string,
  resourceType: string,
  resourceLink: string,
  rfc1123Date: string,
): Promise<string> {
  const keyBin = atob(masterKeyBase64.trim());
  const keyBytes = new Uint8Array(keyBin.length);
  for (let i = 0; i < keyBin.length; i++) keyBytes[i] = keyBin.charCodeAt(i);
  const keyBuf = new ArrayBuffer(keyBytes.byteLength);
  new Uint8Array(keyBuf).set(keyBytes);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const payload =
    `${verb.toLowerCase()}\n${resourceType.toLowerCase()}\n${resourceLink}\n` +
    `${rfc1123Date.toLowerCase()}\n\n`;
  const sigBuf = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(payload));
  const sigBytes = new Uint8Array(sigBuf);
  let sigBin = '';
  for (let i = 0; i < sigBytes.length; i++) sigBin += String.fromCharCode(sigBytes[i]);
  const sigB64 = btoa(sigBin);
  return encodeURIComponent(`type=master&ver=1.0&sig=${sigB64}`);
}

export function createAzureImdsTokenProvider(
  resource: string,
  fetchImpl: typeof fetch = fetch,
): () => Promise<string> {
  let cached: { token: string; expiresAtMs: number } | null = null;
  return async () => {
    const now = Date.now();
    if (cached && cached.expiresAtMs - 60_000 > now) return cached.token;
    const url =
      `http://169.254.169.254/metadata/identity/oauth2/token` +
      `?api-version=2018-02-01&resource=${encodeURIComponent(resource)}`;
    const res = await fetchImpl(url, {
      headers: { metadata: 'true' },
      signal: AbortSignal.timeout(5_000),
    });
    if (!res.ok) {
      throw new Error(`Azure IMDS token fetch failed (${res.status})`);
    }
    const data = (await res.json()) as { access_token?: string; expires_in?: string | number };
    if (!data.access_token) {
      throw new Error('Azure IMDS returned no access_token');
    }
    const ttlSec = Math.max(60, Number(data.expires_in ?? 300));
    cached = { token: data.access_token, expiresAtMs: now + ttlSec * 1000 };
    return cached.token;
  };
}

function isExpired(item: KvItem, nowMs: number): boolean {
  return item.expiresAtMs !== undefined && item.expiresAtMs <= nowMs;
}

function encodeDoc(id: string, item: KvItem, nowMs: number): Record<string, unknown> {
  const out: Record<string, unknown> = {
    id,
    pk: item.pk,
    sk: item.sk,
    rev: Math.floor(item.rev),
    val: item.value,
  };
  if (item.expiresAtMs !== undefined && Number.isFinite(item.expiresAtMs)) {
    const expMs = Math.max(0, Math.floor(item.expiresAtMs));
    out.expires_at_ms = expMs;
    out.ttl = Math.max(1, Math.ceil(Math.max(1, expMs - nowMs) / 1000));
  } else {
    out.ttl = -1;
  }
  return out;
}

function decodeDoc(raw: CosmosDoc | undefined | null): { item: KvItem; etag: string } | null {
  if (!raw || typeof raw !== 'object') return null;
  if (typeof raw.pk !== 'string' || typeof raw.sk !== 'string' || typeof raw.val !== 'string') return null;
  const rev = typeof raw.rev === 'number' ? raw.rev : Number.parseInt(String(raw.rev ?? ''), 10);
  if (!Number.isFinite(rev) || rev < 1) return null;
  const expRaw = raw.expires_at_ms;
  const expiresAtMs =
    expRaw !== undefined && expRaw !== null && String(expRaw).length > 0
      ? Number.parseInt(String(expRaw), 10)
      : undefined;
  return {
    item: {
      pk: raw.pk,
      sk: raw.sk,
      rev,
      value: raw.val,
      ...(expiresAtMs !== undefined && Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
    },
    etag: typeof raw._etag === 'string' ? raw._etag : '',
  };
}

export function cosmosOptionsFromEnv(
  env: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
): CosmosKvOptions | null {
  const endpoint = typeof env.COSMOS_ENDPOINT === 'string' && env.COSMOS_ENDPOINT.trim()
    ? env.COSMOS_ENDPOINT.trim()
    : '';
  if (!endpoint) return null;
  const databaseId = typeof env.COSMOS_DATABASE === 'string' && env.COSMOS_DATABASE.trim()
    ? env.COSMOS_DATABASE.trim()
    : 'send';
  const containerId = typeof env.COSMOS_CONTAINER === 'string' && env.COSMOS_CONTAINER.trim()
    ? env.COSMOS_CONTAINER.trim()
    : 'sdd_kv';
  const masterKey = typeof env.COSMOS_KEY === 'string' && env.COSMOS_KEY.trim()
    ? env.COSMOS_KEY.trim()
    : undefined;
  const aadToken = typeof env.COSMOS_AAD_TOKEN === 'string' && env.COSMOS_AAD_TOKEN.trim()
    ? env.COSMOS_AAD_TOKEN.trim()
    : undefined;
  return {
    endpoint,
    databaseId,
    containerId,
    ...(masterKey ? { masterKey } : {}),
    ...(aadToken ? { aadToken } : {}),
    ...(!masterKey && !aadToken
      ? { getAadToken: createAzureImdsTokenProvider(endpoint.replace(/\/+$/, ''), fetchImpl) }
      : {}),
    fetchImpl,
  };
}

export function createCosmosKvBackend(options: CosmosKvOptions): KvBackend {
  const fetchImpl = options.fetchImpl ?? fetch;
  const endpoint = options.endpoint.replace(/\/+$/, '');
  const db = options.databaseId ?? 'send';
  const coll = options.containerId ?? 'sdd_kv';
  const collLink = `dbs/${db}/colls/${coll}`;
  const getAad =
    options.getAadToken ??
    (options.aadToken ? async () => options.aadToken! : undefined);

  const buildHeaders = async (
    verb: string,
    resourceLink: string,
    pk: string,
    extra: Record<string, string> = {},
  ): Promise<Record<string, string>> => {
    const xMsDate = new Date().toUTCString();
    let authorization: string;
    if (options.masterKey) {
      authorization = await signCosmosMasterKey(options.masterKey, verb, 'docs', resourceLink, xMsDate);
    } else if (getAad) {
      const tok = await getAad();
      authorization = encodeURIComponent(`type=aad&ver=1.0&sig=${tok}`);
    } else {
      throw new Error('Cosmos DB requires masterKey or AAD token provider');
    }
    return {
      authorization,
      'x-ms-date': xMsDate,
      'x-ms-version': COSMOS_API_VERSION,
      'x-ms-documentdb-partitionkey': JSON.stringify([pk]),
      ...extra,
    };
  };

  const getRawDoc = async (pk: string, sk: string): Promise<{ id: string; item: KvItem; etag: string } | null> => {
    const id = await encodeCosmosDocId(sk);
    const link = `${collLink}/docs/${id}`;
    const res = await fetchImpl(`${endpoint}/${link}`, {
      method: 'GET',
      headers: await buildHeaders('GET', link, pk),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
    if (res.status === 404) return null;
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`Cosmos GET failed (${res.status}): ${text}`);
    }
    const parsed = decodeDoc((await res.json()) as CosmosDoc);
    if (!parsed) return null;
    const etag = parsed.etag || res.headers.get('etag') || '';
    return { id, item: parsed.item, etag };
  };

  const backend: KvBackend = {
    async get(pk, sk, nowMs) {
      const row = await getRawDoc(pk, sk);
      if (!row || isExpired(row.item, nowMs)) return null;
      return row.item;
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      const id = await encodeCosmosDocId(sk);
      const doc = encodeDoc(id, { pk, sk, rev: 1, value, expiresAtMs }, nowMs);
      const res = await fetchImpl(`${endpoint}/${collLink}/docs`, {
        method: 'POST',
        headers: await buildHeaders('POST', collLink, pk, { 'content-type': 'application/json' }),
        body: JSON.stringify(doc),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return true;
      if (res.status !== 409) {
        const text = await res.text().catch(() => '');
        throw new Error(`Cosmos POST failed (${res.status}): ${text}`);
      }
      // Conflict: check whether the blocking document is already expired at nowMs
      const existing = await getRawDoc(pk, sk);
      if (!existing || !isExpired(existing.item, nowMs) || !existing.etag) return false;
      const link = `${collLink}/docs/${id}`;
      const putRes = await fetchImpl(`${endpoint}/${link}`, {
        method: 'PUT',
        headers: await buildHeaders('PUT', link, pk, {
          'content-type': 'application/json',
          'if-match': existing.etag,
        }),
        body: JSON.stringify(doc),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (putRes.ok) return true;
      if (putRes.status === 412 || putRes.status === 404) return false;
      const text = await putRes.text().catch(() => '');
      throw new Error(`Cosmos expired overwrite failed (${putRes.status}): ${text}`);
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      if (expectedRev === 0) {
        return backend.putIfAbsent(pk, sk, value, nowMs, expiresAtMs);
      }
      const existing = await getRawDoc(pk, sk);
      if (!existing || isExpired(existing.item, nowMs) || existing.item.rev !== expectedRev || !existing.etag) {
        return false;
      }
      const link = `${collLink}/docs/${existing.id}`;
      const doc = encodeDoc(
        existing.id,
        { pk, sk, rev: expectedRev + 1, value, expiresAtMs },
        nowMs,
      );
      const res = await fetchImpl(`${endpoint}/${link}`, {
        method: 'PUT',
        headers: await buildHeaders('PUT', link, pk, {
          'content-type': 'application/json',
          'if-match': existing.etag,
        }),
        body: JSON.stringify(doc),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return true;
      if (res.status === 412 || res.status === 404) return false;
      const text = await res.text().catch(() => '');
      throw new Error(`Cosmos PUT failed (${res.status}): ${text}`);
    },

    async getAndDelete(pk, sk, nowMs) {
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await getRawDoc(pk, sk);
        if (!existing) return null;
        if (!existing.etag) return null;
        const link = `${collLink}/docs/${existing.id}`;
        const res = await fetchImpl(`${endpoint}/${link}`, {
          method: 'DELETE',
          headers: await buildHeaders('DELETE', link, pk, { 'if-match': existing.etag }),
          redirect: 'error',
          signal: AbortSignal.timeout(15_000),
        });
        if (res.ok) {
          return isExpired(existing.item, nowMs) ? null : existing.item;
        }
        if (res.status === 404 || res.status === 412) continue;
        const text = await res.text().catch(() => '');
        throw new Error(`Cosmos DELETE failed (${res.status}): ${text}`);
      }
      return null;
    },

    async delete(pk, sk) {
      const id = await encodeCosmosDocId(sk);
      const link = `${collLink}/docs/${id}`;
      const res = await fetchImpl(`${endpoint}/${link}`, {
        method: 'DELETE',
        headers: await buildHeaders('DELETE', link, pk),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return true;
      if (res.status === 404) return false;
      const text = await res.text().catch(() => '');
      throw new Error(`Cosmos DELETE failed (${res.status}): ${text}`);
    },

    async deleteIfRev(pk, sk, expectedRev) {
      const existing = await getRawDoc(pk, sk);
      if (!existing || existing.item.rev !== expectedRev || !existing.etag) return false;
      const link = `${collLink}/docs/${existing.id}`;
      const res = await fetchImpl(`${endpoint}/${link}`, {
        method: 'DELETE',
        headers: await buildHeaders('DELETE', link, pk, { 'if-match': existing.etag }),
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.ok) return true;
      if (res.status === 404 || res.status === 412) return false;
      const text = await res.text().catch(() => '');
      throw new Error(`Cosmos DELETE IF_MATCH failed (${res.status}): ${text}`);
    },

    async queryRange(pk, opts: KvRangeOptions, nowMs) {
      const where = ['c.pk = @pk'];
      const parameters: Array<{ name: string; value: string }> = [{ name: '@pk', value: pk }];
      if (opts.gteSk !== undefined) {
        where.push('c.sk >= @gte');
        parameters.push({ name: '@gte', value: opts.gteSk });
      }
      if (opts.gtSk !== undefined) {
        where.push('c.sk > @gt');
        parameters.push({ name: '@gt', value: opts.gtSk });
      }
      if (opts.lteSk !== undefined) {
        where.push('c.sk <= @lte');
        parameters.push({ name: '@lte', value: opts.lteSk });
      }
      const dir = opts.ascending !== false ? 'ASC' : 'DESC';
      const query = `SELECT * FROM c WHERE ${where.join(' AND ')} ORDER BY c.sk ${dir}`;

      const out: KvItem[] = [];
      let continuation: string | null = null;
      const pageLimit = Math.min(512, Math.max(opts.limit * 2, opts.limit));

      for (let page = 0; page < 32 && out.length < opts.limit; page++) {
        const res: Response = await fetchImpl(`${endpoint}/${collLink}/docs`, {
          method: 'POST',
          headers: await buildHeaders('POST', collLink, pk, {
            'content-type': 'application/query+json',
            'x-ms-documentdb-isquery': 'True',
            'x-ms-max-item-count': String(pageLimit),
            ...(continuation ? { 'x-ms-continuation': continuation } : {}),
          }),
          body: JSON.stringify({ query, parameters }),
          redirect: 'error',
          signal: AbortSignal.timeout(15_000),
        });
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          throw new Error(`Cosmos Query failed (${res.status}): ${text}`);
        }
        continuation = res.headers.get('x-ms-continuation');
        const data = (await res.json()) as { Documents?: CosmosDoc[] };
        for (const raw of data.Documents ?? []) {
          const decoded = decodeDoc(raw);
          if (!decoded || isExpired(decoded.item, nowMs)) continue;
          out.push(decoded.item);
          if (out.length >= opts.limit) break;
        }
        if (!continuation) break;
      }
      return out;
    },

    async atomicAddBounded(pk, sk, delta, min, max, nowMs, expiresAtMs) {
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await backend.get(pk, sk, nowMs);
        let current = 0;
        if (existing) {
          try {
            const parsed = JSON.parse(existing.value) as { value?: number };
            if (typeof parsed.value === 'number' && Number.isFinite(parsed.value)) {
              current = parsed.value;
            }
          } catch {
            current = 0;
          }
        }
        const nextVal = current + delta;
        if (nextVal < min || nextVal > max) return { ok: false };
        const ok = await backend.compareAndSwap(
          pk,
          sk,
          existing?.rev ?? 0,
          JSON.stringify({ value: nextVal }),
          nowMs,
          expiresAtMs,
        );
        if (ok) return { ok: true, value: nextVal };
      }
      throw new Error('Cosmos atomicAddBounded exceeded retries');
    },
  };

  return backend;
}
