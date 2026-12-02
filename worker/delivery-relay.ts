// SPDX-License-Identifier: MIT OR Apache-2.0
// Portable, zero-knowledge Distributed Document Delivery v2 relay core.
// Uses only Web Standard APIs (Request/Response/crypto.subtle) so it runs identically
// on Cloudflare Workers, Firebase Cloud Functions, or Government Cloud containers.

import {
  base64UrlDecodeBytes,
  keyHashFromDid,
  publicJwkFromDidJwk,
  sha256HexBytes,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
  type EndpointManifest,
  type KeySuccessionCert,
} from '../protocol/delivery-verify.js';
import {
  corporateAliasKey,
  type TrustLevel,
} from '../protocol/alias-normalization.js';
import {
  fetchGitAccountProfile,
  type FetchLike,
  type GitProviderKind,
} from './git-provider.js';
import {
  verifyOidcIdToken,
  type OidcJwks,
  type OidcProviderKind,
} from './oidc-provider.js';
import {
  extractTenantDomainsAndIssuers,
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  verifyAliasVcAttestation,
  verifyTenantBearerJwt,
  type TrustedIssuerJwksMap,
} from './vc-verifier.js';
import { BodyTooLargeError, readBody, readJsonObject } from './request-body.js';
import {
  createMemoryDeliveryThreadStore,
  handleDeliveryThreadRoutes,
  type DeliveryThreadMessage,
  type DeliveryThreadMessageKind,
  type DeliveryThreadRecord,
  type DeliveryThreadStatus,
  type DeliveryThreadStore,
} from './delivery-threads.js';

export {
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  createMemoryDeliveryThreadStore,
  type DeliveryThreadMessage,
  type DeliveryThreadMessageKind,
  type DeliveryThreadRecord,
  type DeliveryThreadStatus,
  type DeliveryThreadStore,
};

export interface DeliveryEnvelopeInput {
  envelope_id: string;
  envelope: string;
}

export interface DeliveryStoredEnvelope extends DeliveryEnvelopeInput {
  recipient_bucket: string;
  received_at: number;
}

export interface AccountBindingRecord {
  subject: string;
  provider: GitProviderKind | OidcProviderKind;
  host: string;
  username: string;
  display_name: string;
  org_domain?: string;
  did: string;
  key_hash: string;
  updated_at: number;
}

export interface AliasAttestation {
  kind: 'git_oauth' | 'oidc' | 'vc' | 'self_asserted';
  provider?: string;
  issuer?: string;
  subject?: string;
  format?: 'sd-jwt' | 'mdoc' | 'domain-linkage' | 'corp-registry' | 'jwt_vc';
  verified_at: number;
  credential_digest?: string;
}

export interface AliasBindingRecord {
  alias_key: string;
  did: string;
  key_hash: string;
  trust_level: TrustLevel;
  display_name: string;
  org_domain?: string;
  tenant_id?: string;
  attestation: AliasAttestation;
  updated_at: number;
}

export interface DeliveryRelayStore {
  putManifest(keyHash: string, manifest: EndpointManifest): Promise<'stored' | 'stale_seq'>;
  getManifest(keyHash: string): Promise<EndpointManifest | null>;
  bindAccount(record: AccountBindingRecord): Promise<void>;
  getAccountBinding(subject: string): Promise<AccountBindingRecord | null>;
  bindAlias(record: AliasBindingRecord): Promise<void>;
  getAliasBinding(aliasKey: string): Promise<AliasBindingRecord | null>;
  deleteAliasBinding(aliasKey: string): Promise<boolean>;
  putChallenge(nonce: string, recipientBucket: string, expiresAt: number): Promise<void>;
  consumeChallenge(nonce: string, recipientBucket: string, now: number): Promise<boolean>;
  putEnvelopes(
    recipientBucket: string,
    items: DeliveryEnvelopeInput[],
    now: number,
  ): Promise<{ accepted: string[]; duplicates: string[] }>;
  listInbox(recipientBucket: string, since: number): Promise<DeliveryStoredEnvelope[]>;
  ackEnvelopes(recipientBucket: string, envelopeIds: string[]): Promise<number>;
  pruneExpiredEnvelopes?(recipientBucket: string, cutoffMs: number): Promise<number>;
}

export interface BlobPutLimits {
  /** Most bytes one owner may hold, counting this blob. */
  maxOwnerBytes: number;
  /** Optional recipient buckets authorized by the uploader to delete this blob upon ack. */
  recipients?: string[];
  /** Optional expiration timestamp (epoch ms) after which the blob may be pruned. */
  expiresAt?: number;
}

/**
 * - `stored`: new blob, owned by `owner`.
 * - `duplicate`: the blob already exists and `owner` owns it (same bytes, since ids are content hashes): nothing changes.
 * - `conflict`: the blob already exists under another owner.
 * - `quota`: storing it would take `owner` past `maxOwnerBytes`.
 * - `full`: the store's own ceiling (when it has one) is reached.
 * Implementations decide ownership with an exclusive create, and count quota with the new blob already reserved, so
 * concurrent uploads cannot both become owner or together pass the quota (they may both be refused instead).
 */
export type BlobPutOutcome = 'stored' | 'duplicate' | 'conflict' | 'quota' | 'full';

export interface DeliveryBlobStore {
  put(blobId: string, bytes: Uint8Array, owner: string, limits: BlobPutLimits): Promise<BlobPutOutcome>;
  get(blobId: string): Promise<Uint8Array | null>;
  /** Bucket of the key that uploaded the blob; null if missing or uploaded before owners were recorded. */
  ownerOf(blobId: string): Promise<string | null>;
  /** True if `bucket` (uploader or uploader-authorized recipient) may delete `blobId`. */
  canDelete?(blobId: string, bucket: string): Promise<boolean>;
  /** Reference-counted ACK for CC blobs: removes `bucket` from recipients and deletes only when empty or owner. */
  ackRecipient?(blobId: string, bucket: string): Promise<'deleted' | 'retained' | 'forbidden' | 'not_found'>;
  delete(blobId: string): Promise<boolean>;
  pruneExpired?(nowMs: number): Promise<number>;
}

const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const MAX_BATCH_ITEMS = 50;
const MAX_ENVELOPE_CHARS = 128 * 1024;
const MAX_BLOB_BYTES = 25 * 1024 * 1024;
// Per uploading key. Keys are free to mint, so this bounds one sender, not the store; the in-memory store has its own ceiling.
export const MAX_BLOB_BYTES_PER_KEY = 200 * 1024 * 1024;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const DEFAULT_DELIVERY_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const CORS_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, DELETE, OPTIONS',
  'access-control-allow-headers': 'content-type, authorization, x-delivery-did, x-delivery-nonce, x-delivery-sig',
  'cache-control': 'no-store',
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
    },
  });
}

function randomNonceHex(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/**
 * Picks the issuers and keys an ID token is checked against. The JWKS location and the
 * issuers are never taken from the request: a caller could otherwise point the relay at
 * its own keys and mint a token for any e-mail address or subject. Google uses its fixed
 * preset (or the JWKS the server was configured with); other providers are accepted only
 * when the server was configured with their JWKS.
 */
export function trustedOidcVerifySources(
  provider: OidcProviderKind,
  requestedIssuers: string[] | undefined,
  serverJwks: OidcJwks | undefined,
): { acceptedIssuers?: string[]; jwks?: OidcJwks } | null {
  if (provider === 'google') {
    return { jwks: serverJwks };
  }
  if (!serverJwks) return null;
  return { acceptedIssuers: requestedIssuers, jwks: serverJwks };
}

export function normalizeAliasKeyInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('github:')) {
    const login = trimmed.slice('github:'.length).trim().toLowerCase();
    return /^[a-z0-9._-]{1,64}$/.test(login) ? `github:${login}` : null;
  }
  if (trimmed.startsWith('gitlab:')) {
    const rest = trimmed.slice('gitlab:'.length).trim();
    const colon = rest.indexOf(':');
    if (colon <= 0) return null;
    const host = rest.slice(0, colon).trim().toLowerCase();
    const user = rest.slice(colon + 1).trim().toLowerCase();
    if (!/^[a-z0-9.-]{1,120}$/.test(host) || !/^[a-z0-9._-]{1,64}$/.test(user)) return null;
    return `gitlab:${host}:${user}`;
  }
  if (trimmed.startsWith('google:email:')) {
    const email = trimmed.slice('google:email:'.length).trim().toLowerCase();
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? `google:email:${email}` : null;
  }
  if (trimmed.startsWith('google:hd:')) {
    const domain = trimmed.slice('google:hd:'.length).trim().toLowerCase();
    return /^[a-z0-9.-]{1,120}$/.test(domain) ? `google:hd:${domain}` : null;
  }
  if (trimmed.startsWith('corp:jp:')) {
    const corpRaw = trimmed.slice('corp:jp:'.length).trim();
    try {
      return corporateAliasKey(corpRaw);
    } catch {
      return null;
    }
  }
  if (trimmed.startsWith('person:blind:')) {
    const hex = trimmed.slice('person:blind:'.length).trim().toLowerCase();
    return HEX_SHA256_RE.test(hex) ? `person:blind:${hex}` : null;
  }
  if (/^[a-z][a-z0-9_-]{1,31}:[^\s]{1,200}$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

export function createMemoryDeliveryRelayStore(): DeliveryRelayStore {
  const manifests = new Map<string, EndpointManifest>();
  const accounts = new Map<string, AccountBindingRecord>();
  const aliases = new Map<string, AliasBindingRecord>();
  const challenges = new Map<string, { bucket: string; expiresAt: number }>();
  const inboxes = new Map<string, Map<string, DeliveryStoredEnvelope>>();

  return {
    async putManifest(keyHash, manifest) {
      const existing = manifests.get(keyHash);
      if (existing && manifest.seq <= existing.seq) {
        return 'stale_seq';
      }
      manifests.set(keyHash, manifest);
      return 'stored';
    },
    async getManifest(keyHash) {
      return manifests.get(keyHash) ?? null;
    },
    async bindAccount(record) {
      accounts.set(record.subject, record);
    },
    async getAccountBinding(subject) {
      return accounts.get(subject) ?? null;
    },
    async bindAlias(record) {
      aliases.set(record.alias_key, record);
    },
    async getAliasBinding(aliasKey) {
      return aliases.get(aliasKey) ?? null;
    },
    async deleteAliasBinding(aliasKey) {
      return aliases.delete(aliasKey);
    },
    async putChallenge(nonce, recipientBucket, expiresAt) {
      challenges.set(nonce, { bucket: recipientBucket, expiresAt });
    },
    async consumeChallenge(nonce, recipientBucket, now) {
      const entry = challenges.get(nonce);
      if (!entry) return false;
      challenges.delete(nonce);
      return entry.bucket === recipientBucket && entry.expiresAt > now;
    },
    async putEnvelopes(recipientBucket, items, now) {
      let bucket = inboxes.get(recipientBucket);
      if (!bucket) {
        bucket = new Map();
        inboxes.set(recipientBucket, bucket);
      }
      const accepted: string[] = [];
      const duplicates: string[] = [];
      for (const item of items) {
        if (bucket.has(item.envelope_id)) {
          duplicates.push(item.envelope_id);
          continue;
        }
        bucket.set(item.envelope_id, {
          ...item,
          recipient_bucket: recipientBucket,
          received_at: now,
        });
        accepted.push(item.envelope_id);
      }
      return { accepted, duplicates };
    },
    async listInbox(recipientBucket, since) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return [];
      return Array.from(bucket.values())
        .filter((item) => item.received_at >= since)
        .sort((a, b) => a.received_at - b.received_at);
    },
    async ackEnvelopes(recipientBucket, envelopeIds) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return 0;
      let removed = 0;
      for (const id of envelopeIds) {
        if (bucket.delete(id)) removed++;
      }
      return removed;
    },
    async pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return 0;
      let removed = 0;
      for (const [id, item] of bucket.entries()) {
        if (item.received_at <= cutoffMs) {
          bucket.delete(id);
          removed++;
        }
      }
      return removed;
    },
  };
}

const MAX_CHALLENGE_DID_CHARS = 4096;
const MAX_CHALLENGE_NONCE_CHARS = 256;
const MAX_CHALLENGE_SIG_CHARS = 32768;
const MAX_AUTH_SESSIONS_PER_STORE = 10_000;

const storeAuthSessions = new WeakMap<
  DeliveryRelayStore,
  Map<string, { did: string; bucket: string; expiresAt: number }>
>();

function getAuthSessionMap(store: DeliveryRelayStore): Map<string, { did: string; bucket: string; expiresAt: number }> {
  let map = storeAuthSessions.get(store);
  if (!map) {
    map = new Map();
    storeAuthSessions.set(store, map);
  }
  return map;
}

async function verifyChallengeCredentials(
  did: string,
  nonce: string,
  sigB64: string,
  store: DeliveryRelayStore,
  nowMs: number,
): Promise<{ ok: true; did: string; bucket: string } | { ok: false; response: Response }> {
  if (did.length > MAX_CHALLENGE_DID_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_did' }, 400) };
  }
  if (nonce.length > MAX_CHALLENGE_NONCE_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_nonce' }, 401) };
  }
  if (sigB64.length > MAX_CHALLENGE_SIG_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_challenge_signature' }, 401) };
  }

  let bucket: string;
  let pubJwk;
  try {
    pubJwk = publicJwkFromDidJwk(did);
    bucket = await keyHashFromDid(did);
  } catch {
    return { ok: false, response: jsonResponse({ error: 'invalid_did' }, 400) };
  }

  try {
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(sigB64), pubJwk);
    const signedText = new TextDecoder().decode(verified.payload);
    if (signedText !== `${nonce}:${bucket}`) {
      return { ok: false, response: jsonResponse({ error: 'challenge_payload_mismatch' }, 401) };
    }
  } catch {
    return { ok: false, response: jsonResponse({ error: 'invalid_challenge_signature' }, 401) };
  }

  const validNonce = await store.consumeChallenge(nonce, bucket, nowMs);
  if (!validNonce) {
    return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_nonce' }, 401) };
  }

  return { ok: true, did, bucket };
}

async function verifyKeyChallenge(
  request: Request,
  store: DeliveryRelayStore,
  nowMs: number,
): Promise<{ ok: true; did: string; bucket: string } | { ok: false; response: Response }> {
  const authHeader = request.headers.get('authorization') ?? '';
  if (authHeader.startsWith('Bearer sdd_sess_')) {
    const token = authHeader.slice(7).trim();
    const sessions = getAuthSessionMap(store);
    const sess = sessions.get(token);
    if (!sess || sess.expiresAt <= nowMs) {
      if (sess) sessions.delete(token);
      return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_session' }, 401) };
    }
    return { ok: true, did: sess.did, bucket: sess.bucket };
  }

  const did = request.headers.get('x-delivery-did') ?? '';
  const nonce = request.headers.get('x-delivery-nonce') ?? '';
  const sigB64 = request.headers.get('x-delivery-sig') ?? '';
  if (!did || !nonce || !sigB64) {
    return { ok: false, response: jsonResponse({ error: 'missing_challenge_headers' }, 401) };
  }
  return verifyChallengeCredentials(did, nonce, sigB64, store, nowMs);
}

const defaultStore = createMemoryDeliveryRelayStore();

export function createMemoryBlobStore(maxTotalBytes = 256 * 1024 * 1024): DeliveryBlobStore {
  const blobs = new Map<string, { bytes: Uint8Array; owner: string; recipients: Set<string>; expiresAt?: number }>();
  const ownerBytes = new Map<string, number>();
  let totalBytes = 0;
  const deleteEntry = (blobId: string): boolean => {
    const entry = blobs.get(blobId);
    if (!entry) return false;
    blobs.delete(blobId);
    totalBytes -= entry.bytes.byteLength;
    const left = (ownerBytes.get(entry.owner) ?? 0) - entry.bytes.byteLength;
    if (left > 0) ownerBytes.set(entry.owner, left);
    else ownerBytes.delete(entry.owner);
    return true;
  };
  return {
    // No await inside: the check and the write happen in one turn, so concurrent uploads cannot interleave.
    async put(blobId, bytes, owner, limits) {
      const existing = blobs.get(blobId);
      if (existing) {
        if (existing.owner !== owner) return 'conflict';
        if (limits.recipients) {
          for (const r of limits.recipients) existing.recipients.add(r);
        }
        return 'duplicate';
      }
      const used = ownerBytes.get(owner) ?? 0;
      if (used + bytes.byteLength > limits.maxOwnerBytes) return 'quota';
      if (totalBytes + bytes.byteLength > maxTotalBytes) return 'full';
      blobs.set(blobId, {
        bytes,
        owner,
        recipients: new Set(limits.recipients ?? []),
        expiresAt: limits.expiresAt,
      });
      ownerBytes.set(owner, used + bytes.byteLength);
      totalBytes += bytes.byteLength;
      return 'stored';
    },
    async get(blobId) {
      return blobs.get(blobId)?.bytes ?? null;
    },
    async ownerOf(blobId) {
      return blobs.get(blobId)?.owner ?? null;
    },
    async canDelete(blobId, bucket) {
      const entry = blobs.get(blobId);
      if (!entry) return false;
      return entry.owner === bucket || entry.recipients.has(bucket);
    },
    async ackRecipient(blobId, bucket) {
      const entry = blobs.get(blobId);
      if (!entry) return 'not_found';
      if (entry.owner === bucket) {
        deleteEntry(blobId);
        return 'deleted';
      }
      if (!entry.recipients.has(bucket)) {
        return 'forbidden';
      }
      entry.recipients.delete(bucket);
      if (entry.recipients.size === 0) {
        deleteEntry(blobId);
        return 'deleted';
      }
      return 'retained';
    },
    async delete(blobId) {
      return deleteEntry(blobId);
    },
    async pruneExpired(nowMs) {
      let removed = 0;
      for (const [id, entry] of blobs.entries()) {
        if (typeof entry.expiresAt === 'number' && entry.expiresAt <= nowMs) {
          if (deleteEntry(id)) removed++;
        }
      }
      return removed;
    },
  };
}

const defaultBlobStore = createMemoryBlobStore();
const defaultThreadStore = createMemoryDeliveryThreadStore();

export interface DeliveryRelayOptions {
  fetchImpl?: FetchLike;
  nowMs?: () => number;
  blobStore?: DeliveryBlobStore;
  /** Per-key blob byte cap (defaults to MAX_BLOB_BYTES_PER_KEY). */
  maxBlobBytesPerKey?: number;
  threadStore?: DeliveryThreadStore;
  oidcJwks?: OidcJwks;
  oidcAudience?: string;
  trustedIssuerJwks?: TrustedIssuerJwksMap;
  trustedIssuers?: string[];
  issuerFetch?: typeof fetch;
  /** The `aud` an SD-JWT key-binding JWT must name; defaults to the request's origin. */
  vcAudience?: string | string[];
  tenantAuthTokens?: Record<string, string>;
  blindAliasReadToken?: string;
  verifyVcAttestation?: (input: {
    aliasKey: string;
    did: string;
    attestation: Record<string, unknown>;
  }) => Promise<{ verifiedName?: string; orgDomain?: string; credentialDigest?: string } | null>;
}

export function parseTenantAuthTokensEnv(raw?: string): Record<string, string> | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string' && v.trim()) out[k] = v.trim();
    }
    return Object.keys(out).length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}

export function deliveryRelayOptionsFromEnv(
  env: Record<string, unknown>,
  extra: Pick<DeliveryRelayOptions, 'blobStore' | 'threadStore' | 'trustedIssuerJwks' | 'trustedIssuers' | 'tenantAuthTokens' | 'blindAliasReadToken' | 'oidcAudience'> = {},
): DeliveryRelayOptions {
  const jwksRaw = typeof env.VC_TRUSTED_ISSUER_JWKS === 'string' ? env.VC_TRUSTED_ISSUER_JWKS : undefined;
  const issuersRaw = typeof env.TRUSTED_VC_ISSUERS === 'string' ? env.TRUSTED_VC_ISSUERS : undefined;
  const tenantRaw = typeof env.DELIVERY_TENANT_AUTH_TOKENS === 'string' ? env.DELIVERY_TENANT_AUTH_TOKENS : undefined;
  const blindRaw = typeof env.DELIVERY_BLIND_READ_TOKEN === 'string' && env.DELIVERY_BLIND_READ_TOKEN.trim()
    ? env.DELIVERY_BLIND_READ_TOKEN.trim()
    : undefined;
  const oidcAudienceRaw = typeof env.GOOGLE_OAUTH_CLIENT_ID === 'string' && env.GOOGLE_OAUTH_CLIENT_ID.trim()
    ? env.GOOGLE_OAUTH_CLIENT_ID.trim()
    : undefined;
  return {
    ...(extra.blobStore ? { blobStore: extra.blobStore } : {}),
    ...(extra.threadStore ? { threadStore: extra.threadStore } : {}),
    ...(extra.oidcAudience ?? oidcAudienceRaw ? { oidcAudience: extra.oidcAudience ?? oidcAudienceRaw } : {}),
    trustedIssuerJwks: extra.trustedIssuerJwks ?? parseTrustedIssuerJwksEnv(jwksRaw),
    trustedIssuers: extra.trustedIssuers ?? parseTrustedIssuersEnv(issuersRaw),
    tenantAuthTokens: extra.tenantAuthTokens ?? parseTenantAuthTokensEnv(tenantRaw),
    blindAliasReadToken: extra.blindAliasReadToken ?? blindRaw,
  };
}

export async function dispatchDeliveryRelay(
  request: Request,
  store: DeliveryRelayStore = defaultStore,
  options: DeliveryRelayOptions = {},
): Promise<Response | null> {
  const url = new URL(request.url);
  if (!url.pathname.startsWith('/api/delivery/v1/')) {
    return null;
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const blobStore = options.blobStore ?? defaultBlobStore;
  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const blobMatch = url.pathname.match(/^\/api\/delivery\/v1\/blobs\/([a-f0-9]{64})$/);
  if (blobMatch) {
    const blobId = blobMatch[1];
    if (request.method === 'PUT') {
      // Uploads are signed like every other relay write, so each blob has an owner (plus optional authorized recipients).
      const auth = await verifyKeyChallenge(request, store, nowMs);
      if (!auth.ok) return auth.response;
      const rawBuf = await readBody(request, MAX_BLOB_BYTES).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (rawBuf === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (rawBuf.byteLength === 0) return jsonResponse({ error: 'empty_blob' }, 400);
      const bytes = new Uint8Array(rawBuf);
      const actualHash = await sha256HexBytes(bytes);
      if (actualHash !== blobId) {
        return jsonResponse({ error: 'blob_hash_mismatch' }, 400);
      }
      await blobStore.pruneExpired?.(nowMs);
      const rawRecipients = request.headers.get('x-delivery-recipients') ?? '';
      const recipients = rawRecipients
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter((s) => HEX_SHA256_RE.test(s))
        .slice(0, 16);
      const outcome = await blobStore.put(blobId, bytes, auth.bucket, {
        maxOwnerBytes: options.maxBlobBytesPerKey ?? MAX_BLOB_BYTES_PER_KEY,
        ...(recipients.length > 0 ? { recipients } : {}),
        expiresAt: nowMs + DEFAULT_DELIVERY_TTL_MS,
      });
      if (outcome === 'conflict') return jsonResponse({ error: 'blob_owned_by_another_key' }, 409);
      if (outcome === 'quota') return jsonResponse({ error: 'blob_quota_exceeded' }, 507);
      if (outcome === 'full') return jsonResponse({ error: 'blob_store_full' }, 507);
      return jsonResponse({ ok: true, blob_id: blobId, status: outcome }, outcome === 'stored' ? 201 : 200);
    }
    if (request.method === 'GET') {
      const bytes = await blobStore.get(blobId);
      if (!bytes) return jsonResponse({ error: 'blob_not_found' }, 404);
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      return new Response(copy.buffer, {
        status: 200,
        headers: {
          'content-type': 'application/octet-stream',
          'etag': `"${blobId}"`,
          ...CORS_HEADERS,
        },
      });
    }
    if (request.method === 'DELETE') {
      const auth = await verifyKeyChallenge(request, store, nowMs);
      if (!auth.ok) return auth.response;
      const owner = await blobStore.ownerOf(blobId);
      if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
      const allowed = blobStore.canDelete
        ? await blobStore.canDelete(blobId, auth.bucket)
        : owner === auth.bucket;
      if (!allowed) return jsonResponse({ error: 'forbidden' }, 403);
      const deleted = await blobStore.delete(blobId);
      return jsonResponse({ ok: true, deleted }, 200);
    }
  }

  if (url.pathname === '/api/delivery/v1/challenge' && request.method === 'GET') {
    const bucket = (url.searchParams.get('recipient_bucket') ?? '').toLowerCase();
    if (!HEX_SHA256_RE.test(bucket)) {
      return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
    }
    const nonce = randomNonceHex();
    await store.putChallenge(nonce, bucket, nowMs + CHALLENGE_TTL_MS);
    return jsonResponse({ nonce, recipient_bucket: bucket, expires_in_ms: CHALLENGE_TTL_MS }, 200);
  }

  if (url.pathname === '/api/delivery/v1/auth/session' && request.method === 'POST') {
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);
    const did = typeof body.did === 'string' ? body.did : '';
    const nonce = typeof body.nonce === 'string' ? body.nonce : '';
    const sig = typeof body.sig === 'string' ? body.sig : '';
    if (!did || !nonce || !sig) {
      return jsonResponse({ error: 'invalid_session_request' }, 400);
    }
    const auth = await verifyChallengeCredentials(did, nonce, sig, store, nowMs);
    if (!auth.ok) return auth.response;

    const sessions = getAuthSessionMap(store);
    for (const [k, v] of sessions.entries()) {
      if (v.expiresAt <= nowMs) sessions.delete(k);
    }
    if (sessions.size >= MAX_AUTH_SESSIONS_PER_STORE) {
      const oldestKey = sessions.keys().next().value;
      if (oldestKey) sessions.delete(oldestKey);
    }
    const token = `sdd_sess_${randomNonceHex()}${randomNonceHex()}`;
    sessions.set(token, {
      did: auth.did,
      bucket: auth.bucket,
      expiresAt: nowMs + CHALLENGE_TTL_MS,
    });
    return jsonResponse({
      ok: true,
      token,
      did: auth.did,
      recipient_bucket: auth.bucket,
      expires_in_ms: CHALLENGE_TTL_MS,
    }, 200);
  }

  const manifestMatch = url.pathname.match(/^\/api\/delivery\/v1\/manifests\/([a-f0-9]{64})$/);
  if (manifestMatch) {
    const keyHash = manifestMatch[1];
    if (request.method === 'GET') {
      const manifest = await store.getManifest(keyHash);
      if (!manifest) return jsonResponse({ error: 'manifest_not_found' }, 404);
      return jsonResponse(manifest, 200);
    }
    if (request.method === 'PUT') {
      const body = await readJsonObject(request, 64 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

      const manifest = body as unknown as EndpointManifest;
      try {
        await verifySignedManifest(manifest, nowSec);
        const computedHash = await keyHashFromDid(manifest.subject_did);
        if (computedHash !== keyHash) {
          return jsonResponse({ error: 'key_hash_mismatch' }, 400);
        }
      } catch (err) {
        return jsonResponse(
          { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
          400,
        );
      }

      const outcome = await store.putManifest(keyHash, manifest);
      if (outcome === 'stale_seq') {
        return jsonResponse({ error: 'stale_manifest_seq' }, 409);
      }
      return jsonResponse({ ok: true, key_hash: keyHash, seq: manifest.seq }, 200);
    }
  }

  const succeedMatch = url.pathname.match(/^\/api\/delivery\/v1\/manifests\/([a-f0-9]{64})\/succeed$/);
  if (succeedMatch && request.method === 'POST') {
    const oldKeyHash = succeedMatch[1];
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const cert = body.cert as KeySuccessionCert | undefined;
    const newManifest = body.new_manifest as EndpointManifest | undefined;
    const oldManifest = body.old_manifest as EndpointManifest | undefined;
    if (!cert || !newManifest) {
      return jsonResponse({ error: 'invalid_succession_request' }, 400);
    }

    let newKeyHash: string;
    try {
      await verifyKeySuccessionCert(cert);
      const computedOldHash = await keyHashFromDid(cert.old_did);
      if (computedOldHash !== oldKeyHash) {
        return jsonResponse({ error: 'key_hash_mismatch' }, 400);
      }
      await verifySignedManifest(newManifest, nowSec);
      if (newManifest.subject_did !== cert.new_did) {
        return jsonResponse({ error: 'new_manifest_did_mismatch' }, 400);
      }
      newKeyHash = await keyHashFromDid(newManifest.subject_did);
      if (oldManifest !== undefined) {
        await verifySignedManifest(oldManifest, nowSec);
        if (oldManifest.subject_did !== cert.old_did) {
          return jsonResponse({ error: 'old_manifest_did_mismatch' }, 400);
        }
        if (
          oldManifest.successor
          && (
            oldManifest.successor.old_did !== cert.old_did
            || oldManifest.successor.new_did !== cert.new_did
            || oldManifest.successor.issued_at !== cert.issued_at
            || oldManifest.successor.old_sig !== cert.old_sig
            || oldManifest.successor.new_sig !== cert.new_sig
          )
        ) {
          return jsonResponse({ error: 'old_manifest_successor_mismatch' }, 400);
        }
      }
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_succession', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }

    if (oldManifest !== undefined) {
      const oldOutcome = await store.putManifest(oldKeyHash, oldManifest);
      if (oldOutcome === 'stale_seq') {
        return jsonResponse({ error: 'stale_manifest_seq' }, 409);
      }
    }
    const newOutcome = await store.putManifest(newKeyHash, newManifest);
    if (newOutcome === 'stale_seq') {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }

    const migratedAliases: string[] = [];
    if (Array.isArray(body.alias_keys)) {
      for (const rawKey of body.alias_keys) {
        if (typeof rawKey !== 'string' || !rawKey.trim()) continue;
        const existing = await store.getAliasBinding(rawKey);
        if (existing && existing.key_hash === oldKeyHash) {
          await store.bindAlias({
            ...existing,
            key_hash: newKeyHash,
            did: cert.new_did,
            updated_at: nowMs,
          });
          migratedAliases.push(rawKey);
        }
      }
    }

    return jsonResponse({
      ok: true,
      old_key_hash: oldKeyHash,
      new_key_hash: newKeyHash,
      new_seq: newManifest.seq,
      migrated_aliases: migratedAliases,
    }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts/bind' && request.method === 'POST') {
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const provider = body.provider === 'github' || body.provider === 'gitlab' ? body.provider : null;
    const host = typeof body.host === 'string' ? body.host : undefined;
    const accessToken = typeof body.access_token === 'string' ? body.access_token : '';
    const manifest = body.manifest as EndpointManifest | undefined;
    if (!provider || !accessToken || !manifest) {
      return jsonResponse({ error: 'invalid_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifySignedManifest(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }

    let profile;
    try {
      profile = await fetchGitAccountProfile(provider, accessToken, host, options.fetchImpl);
    } catch (err) {
      return jsonResponse(
        { error: 'provider_auth_failed', detail: err instanceof Error ? err.message : String(err) },
        401,
      );
    }

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    await store.putManifest(keyHash, manifest);
    const record: AccountBindingRecord = {
      subject: profile.subject,
      provider: profile.provider,
      host: profile.host,
      username: profile.username,
      display_name: profile.displayName,
      did: manifest.subject_did,
      key_hash: keyHash,
      updated_at: nowMs,
    };
    await store.bindAccount(record);
    const aliasKey = normalizeAliasKeyInput(profile.subject);
    if (aliasKey) {
      await store.bindAlias({
        alias_key: aliasKey,
        did: manifest.subject_did,
        key_hash: keyHash,
        trust_level: 'idp_verified',
        display_name: profile.displayName,
        attestation: {
          kind: 'git_oauth',
          provider: profile.provider,
          subject: profile.subject,
          verified_at: nowMs,
        },
        updated_at: nowMs,
      });
    }
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts/bind-oidc' && request.method === 'POST') {
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const provider = (
      body.provider === 'google'
      || body.provider === 'gbizid'
      || body.provider === 'digital-auth'
      || body.provider === 'oidc'
    ) ? body.provider : null;
    const idToken = typeof body.id_token === 'string' ? body.id_token : '';
    const expectedAudience = typeof body.expected_audience === 'string' ? body.expected_audience : '';
    const expectedNonce = typeof body.expected_nonce === 'string' ? body.expected_nonce : undefined;
    const acceptedIssuers = Array.isArray(body.accepted_issuers)
      ? body.accepted_issuers.filter((i): i is string => typeof i === 'string')
      : undefined;
    const manifest = body.manifest as EndpointManifest | undefined;

    if (!provider || !idToken || !expectedAudience || !manifest) {
      return jsonResponse({ error: 'invalid_oidc_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifySignedManifest(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }

    const sources = trustedOidcVerifySources(provider, acceptedIssuers, options.oidcJwks);
    if (!sources) {
      return jsonResponse({ error: 'oidc_provider_not_configured' }, 400);
    }

    let identity;
    try {
      identity = await verifyOidcIdToken(idToken, {
        provider,
        expectedAudience,
        expectedNonce,
        acceptedIssuers: sources.acceptedIssuers,
        jwks: sources.jwks,
        fetchImpl: options.fetchImpl,
        nowSec,
      });
    } catch (err) {
      return jsonResponse(
        { error: 'oidc_auth_failed', detail: err instanceof Error ? err.message : String(err) },
        401,
      );
    }

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    await store.putManifest(keyHash, manifest);
    const record: AccountBindingRecord = {
      subject: identity.subject,
      provider: identity.provider,
      host: identity.orgDomain ?? identity.issuer,
      username: identity.username,
      display_name: identity.displayName,
      org_domain: identity.orgDomain,
      did: manifest.subject_did,
      key_hash: keyHash,
      updated_at: nowMs,
    };
    await store.bindAccount(record);
    const oidcAliasKey = normalizeAliasKeyInput(
      identity.provider === 'google' && identity.email
        ? `google:email:${identity.email}`
        : identity.subject,
    );
    if (oidcAliasKey) {
      await store.bindAlias({
        alias_key: oidcAliasKey,
        did: manifest.subject_did,
        key_hash: keyHash,
        trust_level: 'idp_verified',
        display_name: identity.displayName,
        org_domain: identity.orgDomain,
        attestation: {
          kind: 'oidc',
          provider: identity.provider,
          issuer: identity.issuer,
          subject: identity.subject,
          verified_at: nowMs,
        },
        updated_at: nowMs,
      });
    }
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts' && request.method === 'GET') {
    const subject = url.searchParams.get('subject') ?? '';
    if (!subject) return jsonResponse({ error: 'missing_subject' }, 400);
    const binding = await store.getAccountBinding(subject);
    if (!binding) return jsonResponse({ error: 'account_not_found' }, 404);
    const manifest = await store.getManifest(binding.key_hash);
    return jsonResponse({ binding, manifest }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/bind' && request.method === 'POST') {
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const manifest = body.manifest as EndpointManifest | undefined;
    if (!manifest) {
      return jsonResponse({ error: 'invalid_alias_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifySignedManifest(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }

    const rawAlias = typeof body.alias_key === 'string' ? body.alias_key : '';
    const requestedAliasKey = rawAlias ? normalizeAliasKeyInput(rawAlias) : null;
    if (rawAlias && !requestedAliasKey) {
      return jsonResponse({ error: 'invalid_alias_key' }, 400);
    }

    const tenantId = typeof body.tenant_id === 'string' && body.tenant_id.trim()
      ? body.tenant_id.trim()
      : undefined;
    const requestedDisplayName = typeof body.display_name === 'string' ? body.display_name.trim() : '';
    const requestedOrgDomain = typeof body.org_domain === 'string' && body.org_domain.trim()
      ? body.org_domain.trim().toLowerCase()
      : undefined;

    let aliasKey = requestedAliasKey;
    let trustLevel: TrustLevel;
    let displayName = requestedDisplayName;
    let orgDomain = requestedOrgDomain;
    let attestation: AliasAttestation;

    const provider = typeof body.provider === 'string' ? body.provider : '';
    if (provider === 'github' || provider === 'gitlab') {
      const accessToken = typeof body.access_token === 'string' ? body.access_token : '';
      const host = typeof body.host === 'string' ? body.host : undefined;
      if (!accessToken) {
        return jsonResponse({ error: 'invalid_alias_bind_request' }, 400);
      }
      let profile;
      try {
        profile = await fetchGitAccountProfile(provider, accessToken, host, options.fetchImpl);
      } catch (err) {
        return jsonResponse(
          { error: 'provider_auth_failed', detail: err instanceof Error ? err.message : String(err) },
          401,
        );
      }
      const derivedKey = normalizeAliasKeyInput(profile.subject);
      if (!derivedKey || (aliasKey && aliasKey !== derivedKey)) {
        return jsonResponse({ error: 'alias_key_mismatch' }, 403);
      }
      aliasKey = derivedKey;
      trustLevel = 'idp_verified';
      displayName = displayName || profile.displayName;
      attestation = {
        kind: 'git_oauth',
        provider: profile.provider,
        subject: profile.subject,
        verified_at: nowMs,
      };
    } else if (provider === 'google' || provider === 'gbizid' || provider === 'digital-auth' || provider === 'oidc') {
      const idToken = typeof body.id_token === 'string' ? body.id_token : '';
      const expectedAudience = typeof body.expected_audience === 'string' ? body.expected_audience : '';
      const expectedNonce = typeof body.expected_nonce === 'string' ? body.expected_nonce : undefined;
      const acceptedIssuers = Array.isArray(body.accepted_issuers)
        ? body.accepted_issuers.filter((i): i is string => typeof i === 'string')
        : undefined;
      if (!idToken || !expectedAudience) {
        return jsonResponse({ error: 'invalid_oidc_bind_request' }, 400);
      }
      const sources = trustedOidcVerifySources(provider, acceptedIssuers, options.oidcJwks);
      if (!sources) {
        return jsonResponse({ error: 'oidc_provider_not_configured' }, 400);
      }
      let identity;
      try {
        identity = await verifyOidcIdToken(idToken, {
          provider,
          expectedAudience,
          expectedNonce,
          acceptedIssuers: sources.acceptedIssuers,
          jwks: sources.jwks,
          fetchImpl: options.fetchImpl,
          nowSec,
        });
      } catch (err) {
        return jsonResponse(
          { error: 'oidc_auth_failed', detail: err instanceof Error ? err.message : String(err) },
          401,
        );
      }

      if (aliasKey?.startsWith('google:hd:')) {
        if (!identity.orgDomain || aliasKey !== `google:hd:${identity.orgDomain.toLowerCase()}`) {
          return jsonResponse({ error: 'alias_key_mismatch' }, 403);
        }
      } else if (aliasKey?.startsWith('google:email:')) {
        if (!identity.email || aliasKey !== `google:email:${identity.email.toLowerCase()}`) {
          return jsonResponse({ error: 'alias_key_mismatch' }, 403);
        }
      } else if (aliasKey?.startsWith('corp:jp:')) {
        if (provider !== 'gbizid' && provider !== 'digital-auth' && provider !== 'oidc') {
          return jsonResponse({ error: 'corp_requires_attestation' }, 403);
        }
      } else if (!aliasKey) {
        aliasKey = normalizeAliasKeyInput(
          identity.provider === 'google' && identity.email
            ? `google:email:${identity.email}`
            : identity.subject,
        );
      }
      if (!aliasKey) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      trustLevel = 'idp_verified';
      displayName = displayName || identity.displayName;
      orgDomain = orgDomain ?? identity.orgDomain;
      attestation = {
        kind: 'oidc',
        provider: identity.provider,
        issuer: identity.issuer,
        subject: identity.subject,
        verified_at: nowMs,
      };
    } else if (body.trust_level === 'vc_attested') {
      if (!aliasKey) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      const rawAttestation = (body.attestation && typeof body.attestation === 'object')
        ? (body.attestation as Record<string, unknown>)
        : null;
      const format = rawAttestation?.format;
      if (
        !rawAttestation
        || (format !== 'sd-jwt' && format !== 'mdoc' && format !== 'domain-linkage' && format !== 'corp-registry' && format !== 'jwt_vc')
      ) {
        return jsonResponse({ error: 'invalid_vc_attestation' }, 400);
      }
      let credentialDigest = typeof rawAttestation.credential_digest === 'string'
        ? rawAttestation.credential_digest.toLowerCase()
        : undefined;
      if (options.verifyVcAttestation) {
        let vcResult;
        try {
          vcResult = await options.verifyVcAttestation({
            aliasKey,
            did: manifest.subject_did,
            attestation: rawAttestation,
          });
        } catch (err) {
          return jsonResponse(
            { error: 'vc_verification_failed', detail: err instanceof Error ? err.message : String(err) },
            401,
          );
        }
        if (!vcResult) {
          return jsonResponse({ error: 'vc_verification_failed' }, 401);
        }
        displayName = displayName || vcResult.verifiedName || '';
        orgDomain = orgDomain ?? vcResult.orgDomain;
        credentialDigest = vcResult.credentialDigest ?? credentialDigest;
      } else {
        let vcResult;
        try {
          vcResult = await verifyAliasVcAttestation({
            aliasKey,
            did: manifest.subject_did,
            attestation: rawAttestation,
            trustedIssuerJwks: options.trustedIssuerJwks,
            trustedIssuers: options.trustedIssuers,
            issuerFetch: options.issuerFetch,
            keyBindingAudience: options.vcAudience ?? url.origin,
            nowSec,
          });
        } catch (err) {
          return jsonResponse(
            { error: 'vc_verification_failed', detail: err instanceof Error ? err.message : String(err) },
            401,
          );
        }
        // The key-binding nonce must be a challenge this relay issued to the holder's bucket
        // (GET /challenge), used once: a recorded presentation cannot be replayed.
        if (vcResult.keyBindingNonce && !(await store.consumeChallenge(vcResult.keyBindingNonce, keyHash, nowMs))) {
          return jsonResponse({ error: 'vc_verification_failed', detail: 'invalid_or_expired_nonce' }, 401);
        }
        displayName = displayName || vcResult.verifiedName || '';
        orgDomain = orgDomain ?? vcResult.orgDomain;
        credentialDigest = vcResult.credentialDigest;
      }
      // A credential attests the holder's own alias; it does not take an alias another DID holds.
      const heldBinding = await store.getAliasBinding(aliasKey);
      if (heldBinding && heldBinding.did !== manifest.subject_did) {
        return jsonResponse({ error: 'alias_already_bound' }, 409);
      }
      trustLevel = 'vc_attested';
      attestation = {
        kind: 'vc',
        format,
        credential_digest: credentialDigest,
        verified_at: nowMs,
      };
    } else {
      if (!aliasKey) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      if (aliasKey.startsWith('corp:jp:')) {
        return jsonResponse({ error: 'corp_requires_attestation' }, 403);
      }
      if (
        aliasKey.startsWith('github:')
        || aliasKey.startsWith('gitlab:')
        || aliasKey.startsWith('google:')
      ) {
        return jsonResponse({ error: 'idp_alias_requires_verification' }, 403);
      }
      if (aliasKey.startsWith('person:blind:') && !tenantId) {
        return jsonResponse({ error: 'blind_alias_requires_tenant_id' }, 400);
      }
      trustLevel = 'self_asserted';
      attestation = {
        kind: 'self_asserted',
        verified_at: nowMs,
      };
    }

    if (aliasKey.startsWith('person:blind:') && !tenantId) {
      return jsonResponse({ error: 'blind_alias_requires_tenant_id' }, 400);
    }

    if (trustLevel === 'self_asserted') {
      // A self-asserted claim proves nothing about the alias, so it may not take an alias
      // away from another DID.
      const existing = await store.getAliasBinding(aliasKey);
      if (existing && existing.did !== manifest.subject_did) {
        return jsonResponse({ error: 'alias_already_bound' }, 409);
      }
    }

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    await store.putManifest(keyHash, manifest);
    const record: AliasBindingRecord = {
      alias_key: aliasKey,
      did: manifest.subject_did,
      key_hash: keyHash,
      trust_level: trustLevel,
      display_name: displayName || aliasKey,
      ...(orgDomain ? { org_domain: orgDomain } : {}),
      ...(tenantId ? { tenant_id: tenantId } : {}),
      attestation,
      updated_at: nowMs,
    };
    await store.bindAlias(record);
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/bind' && request.method === 'DELETE') {
    const auth = await verifyKeyChallenge(request, store, nowMs);
    if (!auth.ok) return auth.response;

    let rawAlias = url.searchParams.get('alias') ?? '';
    if (!rawAlias) {
      const body = await readJsonObject(request, 16 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (body && typeof body.alias_key === 'string') {
        rawAlias = body.alias_key;
      }
    }
    const aliasKey = normalizeAliasKeyInput(rawAlias);
    if (!aliasKey) return jsonResponse({ error: 'invalid_alias_key' }, 400);

    const existing = await store.getAliasBinding(aliasKey);
    if (!existing) return jsonResponse({ error: 'alias_not_found' }, 404);
    if (existing.did !== auth.did) {
      return jsonResponse({ error: 'alias_owner_mismatch' }, 403);
    }
    await store.deleteAliasBinding(aliasKey);
    return jsonResponse({ ok: true, alias_key: aliasKey, deleted: true }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/resolve' && request.method === 'GET') {
    const rawAlias = url.searchParams.get('alias') ?? '';
    const aliasKey = normalizeAliasKeyInput(rawAlias);
    if (!aliasKey) return jsonResponse({ error: 'invalid_alias_key' }, 400);

    const isBlind = aliasKey.startsWith('person:blind:');
    const authHeader = request.headers.get('authorization') ?? '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const hasKeyChallenge = request.headers.has('x-delivery-did')
      && request.headers.has('x-delivery-nonce')
      && request.headers.has('x-delivery-sig');

    if (isBlind && !bearer && !hasKeyChallenge) {
      return jsonResponse({ error: 'blind_alias_requires_tenant_auth' }, 401);
    }

    const binding = await store.getAliasBinding(aliasKey);
    if (isBlind) {
      let authorized = false;
      if (bearer) {
        if (options.blindAliasReadToken && timingSafeEqualStr(bearer, options.blindAliasReadToken)) {
          authorized = true;
        } else if (binding?.tenant_id && options.tenantAuthTokens?.[binding.tenant_id]) {
          authorized = timingSafeEqualStr(bearer, options.tenantAuthTokens[binding.tenant_id]);
        }
        if (!authorized && binding) {
          const tenantJwt = await verifyTenantBearerJwt({
            token: bearer,
            tenantId: binding.tenant_id,
            orgDomain: binding.org_domain,
            audience: options.vcAudience ?? url.origin,
            trustedIssuerJwks: options.trustedIssuerJwks,
            fetchImpl: options.issuerFetch,
            nowSec,
          });
          if (tenantJwt) {
            authorized = true;
          } else if (options.oidcAudience) {
            try {
              const verifiedOidc = await verifyOidcIdToken(bearer, {
                provider: 'google',
                expectedAudience: options.oidcAudience,
                jwks: options.oidcJwks,
                fetchImpl: options.fetchImpl,
                nowSec,
              });
              const { domains } = extractTenantDomainsAndIssuers(binding.tenant_id, binding.org_domain);
              if (verifiedOidc.orgDomain && domains.includes(verifiedOidc.orgDomain.toLowerCase())) {
                authorized = true;
              }
            } catch {
              // Fall through to 401 blind_alias_requires_tenant_auth
            }
          }
        }
      } else if (hasKeyChallenge) {
        const auth = await verifyKeyChallenge(request, store, nowMs);
        if (!auth.ok) return auth.response;
        if (binding && auth.did === binding.did) {
          authorized = true;
        }
      }
      if (!authorized) {
        return jsonResponse({ error: 'blind_alias_requires_tenant_auth' }, 401);
      }
    }

    if (!binding) return jsonResponse({ error: 'alias_not_found' }, 404);
    const manifest = await store.getManifest(binding.key_hash);
    return jsonResponse({
      alias_key: binding.alias_key,
      did: binding.did,
      key_hash: binding.key_hash,
      trust_level: binding.trust_level,
      verified_name: binding.display_name,
      org_domain: binding.org_domain,
      tenant_id: binding.tenant_id,
      attestation: binding.attestation,
      updated_at: binding.updated_at,
      manifest,
    }, 200);
  }

  if (url.pathname === '/api/delivery/v1/submit' && request.method === 'POST') {
    const body = await readJsonObject(request, 2 * 1024 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const recipientBucket = typeof body.recipient_bucket === 'string' ? body.recipient_bucket.toLowerCase() : '';
    if (!HEX_SHA256_RE.test(recipientBucket)) {
      return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
    }
    if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > MAX_BATCH_ITEMS) {
      return jsonResponse({ error: 'invalid_items' }, 400);
    }

    const validItems: DeliveryEnvelopeInput[] = [];
    for (const raw of body.items) {
      if (!raw || typeof raw !== 'object') return jsonResponse({ error: 'invalid_item' }, 400);
      const item = raw as Record<string, unknown>;
      const envelopeId = typeof item.envelope_id === 'string' ? item.envelope_id.toLowerCase() : '';
      const envelope = typeof item.envelope === 'string' ? item.envelope : '';
      if (
        !HEX_SHA256_RE.test(envelopeId)
        || (!envelope.startsWith('sdd1:') && !envelope.startsWith('spot1:'))
        || envelope.length > MAX_ENVELOPE_CHARS
      ) {
        return jsonResponse({ error: 'invalid_envelope' }, 400);
      }
      validItems.push({ envelope_id: envelopeId, envelope });
    }

    const result = await store.putEnvelopes(recipientBucket, validItems, nowMs);
    return jsonResponse({ ok: true, recipient_bucket: recipientBucket, ...result }, 200);
  }

  if (url.pathname === '/api/delivery/v1/inbox' && request.method === 'GET') {
    const auth = await verifyKeyChallenge(request, store, nowMs);
    if (!auth.ok) return auth.response;
    await store.pruneExpiredEnvelopes?.(auth.bucket, nowMs - DEFAULT_DELIVERY_TTL_MS);
    const sinceParam = Number(url.searchParams.get('since') ?? '0');
    const since = Number.isFinite(sinceParam) && sinceParam >= 0 ? sinceParam : 0;
    const items = await store.listInbox(auth.bucket, since);
    return jsonResponse({ recipient_did: auth.did, recipient_bucket: auth.bucket, items }, 200);
  }

  if (url.pathname === '/api/delivery/v1/inbox/ack' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs);
    if (!auth.ok) return auth.response;
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body || !Array.isArray(body.envelope_ids)) {
      return jsonResponse({ error: 'invalid_envelope_ids' }, 400);
    }
    const ids = body.envelope_ids
      .filter((id): id is string => typeof id === 'string' && HEX_SHA256_RE.test(id))
      .slice(0, MAX_BATCH_ITEMS);
    const removed = await store.ackEnvelopes(auth.bucket, ids);
    let blobsDeleted = 0;
    if (removed > 0 && Array.isArray(body.blob_ids)) {
      const blobIds = body.blob_ids
        .filter((id): id is string => typeof id === 'string' && HEX_SHA256_RE.test(id))
        .slice(0, MAX_BATCH_ITEMS);
      for (const blobId of blobIds) {
        if (blobStore.ackRecipient) {
          const outcome = await blobStore.ackRecipient(blobId, auth.bucket);
          if (outcome === 'deleted') blobsDeleted++;
          continue;
        }
        const owner = await blobStore.ownerOf(blobId);
        if (owner === null) continue;
        const allowed = blobStore.canDelete
          ? await blobStore.canDelete(blobId, auth.bucket)
          : owner === auth.bucket;
        if (allowed && (await blobStore.delete(blobId))) {
          blobsDeleted++;
        }
      }
    }
    return jsonResponse({ ok: true, removed, blobs_deleted: blobsDeleted }, 200);
  }

  const threadResponse = await handleDeliveryThreadRoutes(
    request,
    url,
    () => verifyKeyChallenge(request, store, nowMs),
    options.threadStore ?? defaultThreadStore,
    nowMs,
    jsonResponse,
  );
  if (threadResponse) return threadResponse;

  return jsonResponse({ error: 'not_found' }, 404);
}
