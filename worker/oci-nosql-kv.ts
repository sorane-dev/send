// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Oracle Cloud Infrastructure (OCI) NoSQL Database Cloud Service REST KvBackend.
// Supports native OCI RSA-SHA256 HTTP Signatures (via node:crypto) and Bearer / sidecar tokens.
// Byte-compatible with `crates/send-relay-bin/src/oci_nosql_kv.rs` and `worker/kvs-store.ts`.

import { createHash, createSign } from 'node:crypto';
import type { KvBackend, KvItem, KvRangeOptions } from './kvs-store.js';

export interface OciRsaAuthConfig {
  tenancyOcid: string;
  userOcid: string;
  fingerprint: string;
  privateKeyPem: string;
}

export interface OciNoSqlKvOptions {
  /** OCI NoSQL endpoint origin (e.g. https://nosql.ap-tokyo-1.oci.oraclecloud.com). */
  endpoint: string;
  /** OCI Compartment OCID. */
  compartmentId: string;
  /** Table name or table OCID (default: 'sdd_kv'). */
  tableName?: string;
  /** Native OCI RSA-SHA256 HTTP Signature credentials. */
  rsaAuth?: OciRsaAuthConfig;
  /** Alternative Bearer token (OCI NoSQL proxy / Instance Principal signer sidecar). */
  authToken?: string;
  fetchImpl?: typeof fetch;
}

interface OciRowPayload {
  pk?: string;
  sk?: string;
  rev?: number | string;
  val?: string;
  expires_at_ms?: number | string | null;
}

const CAS_MAX_ATTEMPTS = 8;

function isExpired(item: KvItem, nowMs: number): boolean {
  return item.expiresAtMs !== undefined && item.expiresAtMs <= nowMs;
}

function encodeRow(item: KvItem): Record<string, unknown> {
  const out: Record<string, unknown> = {
    pk: item.pk,
    sk: item.sk,
    rev: Math.floor(item.rev),
    val: item.value,
  };
  if (item.expiresAtMs !== undefined && Number.isFinite(item.expiresAtMs)) {
    out.expires_at_ms = Math.max(0, Math.floor(item.expiresAtMs));
  }
  return out;
}

function decodeRow(raw: OciRowPayload | undefined | null): KvItem | null {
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
    pk: raw.pk,
    sk: raw.sk,
    rev,
    value: raw.val,
    ...(expiresAtMs !== undefined && Number.isFinite(expiresAtMs) ? { expiresAtMs } : {}),
  };
}

function signOciHttpRequest(
  auth: OciRsaAuthConfig,
  method: string,
  fullUrl: string,
  headers: Record<string, string>,
  body?: string,
): Record<string, string> {
  const parsed = new URL(fullUrl);
  const dateHeader = new Date().toUTCString();
  const target = `${parsed.pathname}${parsed.search}`;
  const out: Record<string, string> = {
    ...headers,
    date: dateHeader,
    host: parsed.host,
  };
  const headerNames = ['(request-target)', 'date', 'host'];
  const signingLines = [
    `(request-target): ${method.toLowerCase()} ${target}`,
    `date: ${dateHeader}`,
    `host: ${parsed.host}`,
  ];
  if (body !== undefined) {
    const bodyBuf = Buffer.from(body, 'utf8');
    const sha256B64 = createHash('sha256').update(bodyBuf).digest('base64');
    out['x-content-sha256'] = sha256B64;
    out['content-length'] = String(bodyBuf.byteLength);
    if (!out['content-type']) out['content-type'] = 'application/json';
    headerNames.push('x-content-sha256', 'content-type', 'content-length');
    signingLines.push(
      `x-content-sha256: ${sha256B64}`,
      `content-type: ${out['content-type']}`,
      `content-length: ${out['content-length']}`,
    );
  }
  const signer = createSign('RSA-SHA256');
  signer.update(signingLines.join('\n'));
  const signature = signer.sign(auth.privateKeyPem, 'base64');
  const keyId = `${auth.tenancyOcid}/${auth.userOcid}/${auth.fingerprint}`;
  out.authorization =
    `Signature version="1",keyId="${keyId}",algorithm="rsa-sha256",` +
    `headers="${headerNames.join(' ')}",signature="${signature}"`;
  delete out.host;
  return out;
}

export function ociNoSqlOptionsFromEnv(
  env: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
): OciNoSqlKvOptions | null {
  const endpoint = typeof env.OCI_NOSQL_ENDPOINT === 'string' && env.OCI_NOSQL_ENDPOINT.trim()
    ? env.OCI_NOSQL_ENDPOINT.trim()
    : typeof env.OCI_REGION === 'string' && env.OCI_REGION.trim() && typeof env.OCI_COMPARTMENT_ID === 'string' && env.OCI_COMPARTMENT_ID.trim()
      ? `https://nosql.${env.OCI_REGION.trim()}.oci.oraclecloud.com`
      : '';
  const compartmentId = typeof env.OCI_COMPARTMENT_ID === 'string' ? env.OCI_COMPARTMENT_ID.trim() : '';
  if (!endpoint || !compartmentId) return null;

  const tableName = typeof env.OCI_NOSQL_TABLE === 'string' && env.OCI_NOSQL_TABLE.trim()
    ? env.OCI_NOSQL_TABLE.trim()
    : 'sdd_kv';
  const authToken = typeof env.OCI_NOSQL_AUTH_TOKEN === 'string' && env.OCI_NOSQL_AUTH_TOKEN.trim()
    ? env.OCI_NOSQL_AUTH_TOKEN.trim()
    : undefined;
  const tenancyOcid = typeof env.OCI_TENANCY_OCID === 'string' ? env.OCI_TENANCY_OCID.trim() : '';
  const userOcid = typeof env.OCI_USER_OCID === 'string' ? env.OCI_USER_OCID.trim() : '';
  const fingerprint = typeof env.OCI_KEY_FINGERPRINT === 'string' ? env.OCI_KEY_FINGERPRINT.trim() : '';
  const privateKeyPem = typeof env.OCI_PRIVATE_KEY_PEM === 'string' ? env.OCI_PRIVATE_KEY_PEM.trim() : '';

  return {
    endpoint,
    compartmentId,
    tableName,
    ...(tenancyOcid && userOcid && fingerprint && privateKeyPem
      ? { rsaAuth: { tenancyOcid, userOcid, fingerprint, privateKeyPem } }
      : {}),
    ...(authToken ? { authToken } : {}),
    fetchImpl,
  };
}

export function createOciNoSqlKvBackend(options: OciNoSqlKvOptions): KvBackend {
  const fetchImpl = options.fetchImpl ?? fetch;
  const endpoint = options.endpoint.replace(/\/+$/, '');
  const tableName = options.tableName ?? 'sdd_kv';
  if (!/^[A-Za-z_][A-Za-z0-9_.-]{0,127}$/.test(tableName)) {
    throw new Error(`Invalid OCI NoSQL tableName: ${tableName}`);
  }
  const compartmentId = options.compartmentId;
  const tablePath = `/20190828/tables/${encodeURIComponent(tableName)}/rows`;

  const requestOci = async (
    method: string,
    pathAndQuery: string,
    bodyObj?: Record<string, unknown>,
    extraHeaders: Record<string, string> = {},
  ): Promise<Response> => {
    const url = `${endpoint}${pathAndQuery}`;
    const body = bodyObj !== undefined ? JSON.stringify(bodyObj) : undefined;
    let headers: Record<string, string> = {
      ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
      ...extraHeaders,
    };
    if (options.rsaAuth) {
      headers = signOciHttpRequest(options.rsaAuth, method, url, headers, body);
    } else if (options.authToken) {
      headers.authorization = `Bearer ${options.authToken}`;
    }
    return fetchImpl(url, {
      method,
      headers,
      ...(body !== undefined ? { body } : {}),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  };

  const rowKeyQuery = (pk: string, sk: string): string => {
    const params = new URLSearchParams();
    params.append('compartmentId', compartmentId);
    params.append('key', `pk:${pk}`);
    params.append('key', `sk:${sk}`);
    return params.toString();
  };

  const getRawRow = async (pk: string, sk: string): Promise<{ item: KvItem; version: string } | null> => {
    const qs = `${rowKeyQuery(pk, sk)}&consistency=ABSOLUTE`;
    const res = await requestOci('GET', `${tablePath}?${qs}`);
    if (res.status === 404) return null;
    if (!res.ok) {
      const text = await res.text().catch(() => '');
      throw new Error(`OCI NoSQL GetRow failed (${res.status}): ${text}`);
    }
    const data = (await res.json()) as { value?: OciRowPayload; version?: string };
    const item = decodeRow(data.value);
    if (!item) return null;
    const version = data.version ?? res.headers.get('etag') ?? '';
    return { item, version };
  };

  const ttlDaysFromExpiry = (nowMs: number, expiresAtMs?: number): { ttl?: number; isTtlUseTableDefault: boolean } => {
    if (expiresAtMs === undefined || !Number.isFinite(expiresAtMs)) {
      return { ttl: 0, isTtlUseTableDefault: false };
    }
    const remainingMs = Math.max(1, Math.floor(expiresAtMs) - Math.floor(nowMs));
    // OCI NoSQL REST ttl unit is days (0 = no expiry); read-time expires_at_ms enforces exact ms.
    const days = Math.max(1, Math.ceil(remainingMs / 86_400_000));
    return { ttl: days, isTtlUseTableDefault: false };
  };

  const backend: KvBackend = {
    async get(pk, sk, nowMs) {
      const row = await getRawRow(pk, sk);
      if (!row || isExpired(row.item, nowMs)) return null;
      return row.item;
    },

    async putIfAbsent(pk, sk, value, nowMs, expiresAtMs) {
      const ttlCfg = ttlDaysFromExpiry(nowMs, expiresAtMs);
      const res = await requestOci('PUT', tablePath, {
        compartmentId,
        option: 'IF_ABSENT',
        value: encodeRow({ pk, sk, rev: 1, value, expiresAtMs }),
        ...ttlCfg,
      });
      if (res.ok) {
        const data = (await res.json()) as { version?: string };
        if (typeof data.version === 'string' && data.version.length > 0) return true;
      } else if (res.status !== 412 && res.status !== 409) {
        const text = await res.text().catch(() => '');
        throw new Error(`OCI NoSQL PutRow IF_ABSENT failed (${res.status}): ${text}`);
      }

      // Check whether the blocking row is already expired at nowMs; if so, overwrite via IF_VERSION.
      const existing = await getRawRow(pk, sk);
      if (!existing || !isExpired(existing.item, nowMs)) return false;
      const ov = await requestOci('PUT', tablePath, {
        compartmentId,
        option: 'IF_VERSION',
        matchVersion: existing.version,
        value: encodeRow({ pk, sk, rev: 1, value, expiresAtMs }),
        ...ttlCfg,
      });
      if (!ov.ok) {
        if (ov.status === 412 || ov.status === 409) return false;
        const text = await ov.text().catch(() => '');
        throw new Error(`OCI NoSQL PutRow expired overwrite failed (${ov.status}): ${text}`);
      }
      const data = (await ov.json()) as { version?: string };
      return typeof data.version === 'string' && data.version.length > 0;
    },

    async compareAndSwap(pk, sk, expectedRev, value, nowMs, expiresAtMs) {
      if (expectedRev === 0) {
        return backend.putIfAbsent(pk, sk, value, nowMs, expiresAtMs);
      }
      const existing = await getRawRow(pk, sk);
      if (!existing || isExpired(existing.item, nowMs) || existing.item.rev !== expectedRev) {
        return false;
      }
      const ttlCfg = ttlDaysFromExpiry(nowMs, expiresAtMs);
      const res = await requestOci('PUT', tablePath, {
        compartmentId,
        option: 'IF_VERSION',
        matchVersion: existing.version,
        value: encodeRow({ pk, sk, rev: expectedRev + 1, value, expiresAtMs }),
        ...ttlCfg,
      });
      if (!res.ok) {
        if (res.status === 412 || res.status === 409) return false;
        const text = await res.text().catch(() => '');
        throw new Error(`OCI NoSQL PutRow IF_VERSION failed (${res.status}): ${text}`);
      }
      const data = (await res.json()) as { version?: string };
      return typeof data.version === 'string' && data.version.length > 0;
    },

    async getAndDelete(pk, sk, nowMs) {
      for (let attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
        const existing = await getRawRow(pk, sk);
        if (!existing) return null;
        const res = await requestOci(
          'DELETE',
          `${tablePath}?${rowKeyQuery(pk, sk)}`,
          undefined,
          existing.version ? { 'if-match': existing.version } : {},
        );
        if (res.status === 404 || res.status === 412) continue;
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          throw new Error(`OCI NoSQL DeleteRow failed (${res.status}): ${text}`);
        }
        const data = (await res.json()) as { isSuccess?: boolean };
        if (data.isSuccess) {
          return isExpired(existing.item, nowMs) ? null : existing.item;
        }
      }
      return null;
    },

    async delete(pk, sk) {
      const res = await requestOci('DELETE', `${tablePath}?${rowKeyQuery(pk, sk)}`);
      if (res.status === 404) return false;
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`OCI NoSQL DeleteRow failed (${res.status}): ${text}`);
      }
      const data = (await res.json()) as { isSuccess?: boolean };
      return Boolean(data.isSuccess);
    },

    async deleteIfRev(pk, sk, expectedRev) {
      const existing = await getRawRow(pk, sk);
      if (!existing || existing.item.rev !== expectedRev) return false;
      const res = await requestOci(
        'DELETE',
        `${tablePath}?${rowKeyQuery(pk, sk)}`,
        undefined,
        existing.version ? { 'if-match': existing.version } : {},
      );
      if (res.status === 404 || res.status === 412) return false;
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`OCI NoSQL DeleteRow IF_VERSION failed (${res.status}): ${text}`);
      }
      const data = (await res.json()) as { isSuccess?: boolean };
      return Boolean(data.isSuccess);
    },

    async queryRange(pk, opts: KvRangeOptions, nowMs) {
      const decls = ['$pk STRING'];
      const where = ['pk = $pk'];
      const variables: Record<string, unknown> = { $pk: pk };
      if (opts.gteSk !== undefined) {
        decls.push('$gte STRING');
        where.push('sk >= $gte');
        variables.$gte = opts.gteSk;
      }
      if (opts.gtSk !== undefined) {
        decls.push('$gt STRING');
        where.push('sk > $gt');
        variables.$gt = opts.gtSk;
      }
      if (opts.lteSk !== undefined) {
        decls.push('$lte STRING');
        where.push('sk <= $lte');
        variables.$lte = opts.lteSk;
      }
      const dir = opts.ascending !== false ? 'ASC' : 'DESC';
      const statement = `DECLARE ${decls.join('; ')}; SELECT pk, sk, rev, val, expires_at_ms FROM ${tableName} WHERE ${where.join(' AND ')} ORDER BY sk ${dir}`;

      const out: KvItem[] = [];
      let nextPage: string | null = null;
      const pageLimit = Math.min(512, Math.max(opts.limit * 2, opts.limit, 1));
      for (let page = 0; page < 32 && out.length < opts.limit; page++) {
        const params = new URLSearchParams({ limit: String(pageLimit) });
        if (nextPage) params.set('page', nextPage);
        const res = await requestOci('POST', `/20190828/query?${params.toString()}`, {
          compartmentId,
          statement,
          consistency: 'ABSOLUTE',
          variables,
        });
        if (!res.ok) {
          const text = await res.text().catch(() => '');
          throw new Error(`OCI NoSQL Query failed (${res.status}): ${text}`);
        }
        const data = (await res.json()) as { items?: OciRowPayload[] };
        for (const raw of data.items ?? []) {
          const item = decodeRow(raw);
          if (!item || isExpired(item, nowMs)) continue;
          out.push(item);
          if (out.length >= opts.limit) break;
        }
        nextPage = res.headers.get('opc-next-page');
        if (!nextPage) break;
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
      throw new Error('OCI NoSQL atomicAddBounded exceeded retries');
    },
  };

  return backend;
}
