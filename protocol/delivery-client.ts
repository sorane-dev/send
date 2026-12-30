// SPDX-License-Identifier: MIT OR Apache-2.0
// Disaster-resilient multi-node client for Distributed Document Delivery v2.
// Supports fallback / parallel fan-out submission and idempotent multi-relay inbox aggregation.

import { base64UrlEncode } from './cose-envelope.js';
import {
  assessAttachmentSafety,
  FileBlockedBySafetyPolicyError,
  type BeforeSaveScanHook,
} from './file-safety.js';
import {
  blobChunkLayout,
  createSignedManifest,
  decryptBlobBytes,
  decryptBlobChunks,
  DEFAULT_BLOB_CHUNK_SIZE,
  IncrementalSha256,
  rechunkBlobStream,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  encryptBlobChunks,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
  signCoseSign1,
  type DeliveryBlobRef,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EncryptedBlobChunk,
  type EndpointManifest,
  type RelayEndpoint,
  type SealedDeliveryEnvelope,
  type SubmissionPolicy,
} from './delivery-envelope.js';
import { verifySignedManifest } from './delivery-verify.js';
import { DEFAULT_PUBLIC_RELAY_URL } from './findability.js';
import {
  collectFromDropRelay,
  deleteFromDropRelay,
  isAdHocDropProvider,
  submitToDropRelay,
  type DropAuthOptions,
} from './drop-transport.js';
import type {
  DeliveryReceiptCredential,
  RecipientReceiptSubject,
  RelayDeliveryReceiptSubject,
  SubmissionReceiptSubject,
} from './delivery-receipt.js';
import type {
  AgentDelegationCredential,
  DelegationScope,
} from './agent-delegation.js';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface RelayDeliveryAttempt {
  url: string;
  provider: RelayEndpoint['provider'];
  ok: boolean;
  status?: number;
  error?: string;
  submissionReceipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
}

export interface MultiRelaySubmitResult {
  envelopeId: string;
  succeeded: RelayDeliveryAttempt[];
  failed: RelayDeliveryAttempt[];
}

export interface CollectedInboxItem {
  envelope_id: string;
  envelope: string;
  received_at: number;
  sources: string[];
}

function normalizeRelayBase(url: string): string {
  const base = url.replace(/\/+$/g, '');
  // Early Web manifests used the public site's origin as the delivery endpoint.
  return base === DEFAULT_PUBLIC_RELAY_URL ? `${base}/api/delivery/v1` : base;
}

export const COSE_ONE_SHOT_LIMIT_BYTES = 512 * 1024;
export const MULTIPART_BLOB_THRESHOLD_BYTES = 10 * 1024 * 1024;

export async function fetchRelayChallenge(
  relayBaseUrl: string,
  recipientBucket: string,
  purpose?: 'oidc' | 'pow',
  fetchImpl: FetchLike = fetch,
): Promise<string> {
  if (!/^[a-f0-9]{64}$/.test(recipientBucket)) throw new Error('Invalid challenge bucket');
  const base = normalizeRelayBase(relayBaseUrl);
  const query = new URLSearchParams({ recipient_bucket: recipientBucket });
  if (purpose) query.set('purpose', purpose);
  const response = await fetchImpl(`${base}/challenge?${query}`, { redirect: 'error' });
  if (!response.ok) throw new Error(`Challenge request failed: ${response.status}`);
  const { nonce } = await response.json() as { nonce?: unknown };
  if (typeof nonce !== 'string' || !nonce || nonce.length > 256) throw new Error('Invalid relay challenge');
  return nonce;
}

export async function deliverEnvelopeToRelays(
  manifest: EndpointManifest,
  sealed: SealedDeliveryEnvelope,
  options: {
    mode?: 'fallback' | 'fanout';
    binary?: boolean;
    fetchImpl?: FetchLike;
    dropAuth?: DropAuthOptions;
    intakeProof?: (relay: RelayEndpoint, recipientBucket: string) => Promise<{
      senderAlias?: string;
      proofOfWork?: string;
      oid4vp?: string;
    }>;
    auth?: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
  } = {},
): Promise<MultiRelaySubmitResult> {
  const mode = options.mode ?? 'fallback';
  const fetchImpl = options.fetchImpl ?? fetch;
  const bucket = await keyHashFromDid(manifest.subject_did);
  const relays = [...manifest.relays].sort((a, b) => a.priority - b.priority);

  const submitOne = async (relay: RelayEndpoint): Promise<RelayDeliveryAttempt> => {
    try {
      if (isAdHocDropProvider(relay.provider)) {
        const policy = manifest.submission_policy;
        if (policy?.require_oid4vp || policy?.min_trust_level !== undefined || (policy?.pow_difficulty ?? 0) !== 0) {
          return { url: relay.url, provider: relay.provider, ok: false, status: 403,
            error: 'This delivery route cannot enforce the recipient intake policy' };
        }
        await submitToDropRelay(relay, bucket, sealed, options.dropAuth, fetchImpl);
        return { url: relay.url, provider: relay.provider, ok: true, status: 200 };
      }

      const base = normalizeRelayBase(relay.url);
      const authHeaders = options.auth
        ? await buildChallengeHeaders(options.auth.rootPrivateJwk, options.auth.rootPublicJwk, base, fetchImpl)
        : {};
      const endpoint = `${base}/submit`;
      const proof = await options.intakeProof?.(relay, bucket);
      const intakeHeaders = {
        ...(proof?.senderAlias ? { 'x-delivery-sender-alias': proof.senderAlias } : {}),
        ...(proof?.proofOfWork ? { 'x-delivery-pow': proof.proofOfWork } : {}),
        ...(proof?.oid4vp ? { 'x-delivery-oid4vp': proof.oid4vp } : {}),
      };
      const res = options.binary
        ? await fetchImpl(endpoint, {
            method: 'POST',
            redirect: 'error',
            headers: {
              'content-type': 'application/cose',
              'x-delivery-recipient-bucket': bucket,
              ...authHeaders,
              ...intakeHeaders,
            },
            body: (() => {
              const copy = new Uint8Array(sealed.bytes.byteLength);
              copy.set(sealed.bytes);
              return copy.buffer;
            })(),
          })
        : await fetchImpl(endpoint, {
            method: 'POST',
            redirect: 'error',
            headers: { 'content-type': 'application/json', ...authHeaders, ...intakeHeaders },
            body: JSON.stringify({
              recipient_bucket: bucket,
              items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
            }),
          });
      if (!res.ok) {
        return { url: relay.url, provider: relay.provider, ok: false, status: res.status };
      }
      const json = (await res.json().catch(() => null)) as {
        submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
      } | null;
      return {
        url: relay.url,
        provider: relay.provider,
        ok: true,
        status: res.status,
        ...(json?.submission_receipt ? { submissionReceipt: json.submission_receipt } : {}),
      };
    } catch (err) {
      return {
        url: relay.url,
        provider: relay.provider,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
      };
    }
  };

  const succeeded: RelayDeliveryAttempt[] = [];
  const failed: RelayDeliveryAttempt[] = [];

  if (mode === 'fanout') {
    const results = await Promise.all(relays.map((r) => submitOne(r)));
    for (const r of results) {
      if (r.ok) succeeded.push(r);
      else failed.push(r);
    }
  } else {
    for (const relay of relays) {
      const res = await submitOne(relay);
      if (res.ok) {
        succeeded.push(res);
        break;
      }
      failed.push(res);
    }
  }

  if (succeeded.length === 0) {
    throw new Error(`All relay deliveries failed (${failed.length} attempted)`);
  }

  return {
    envelopeId: sealed.envelopeId,
    succeeded,
    failed,
  };
}

export interface StorageBucketProfile {
  id: string;
  label: string;
  endpoint: string;
  bucket: string;
  region: string;
  forcePathStyle: boolean;
  maxFileBytes: number;
  active: boolean;
}

export interface RegisterStorageBucketInput {
  label: string;
  endpoint: string;
  bucket: string;
  region: string;
  force_path_style?: boolean;
  access_key_id: string;
  secret_access_key: string;
}

type StorageBucketRequest =
  | { method: 'GET' }
  | { method: 'POST'; body: RegisterStorageBucketInput }
  | { method: 'PATCH'; body: { storage_id: string | null } }
  | { method: 'DELETE'; body: { storage_id: string } };

type StorageBucketResponse<T> = T extends { method: 'GET' }
  ? { buckets: StorageBucketProfile[]; default_id: string | null }
  : T extends { method: 'POST' } ? { bucket: StorageBucketProfile } : { ok: true };

export class StorageBucketRequestError extends Error {
  constructor(readonly status: number) {
    super(`Storage bucket request failed: ${status}`);
  }
}

export async function requestStorageBuckets<T extends StorageBucketRequest>(
  relay: RelayEndpoint,
  request: T,
  options: {
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    fetchImpl?: FetchLike;
  },
): Promise<StorageBucketResponse<T>> {
  const base = normalizeRelayBase(relay.url);
  const fetchImpl = options.fetchImpl ?? fetch;
  const auth = await buildChallengeHeaders(options.auth.rootPrivateJwk, options.auth.rootPublicJwk, base, fetchImpl);
  const response = await fetchImpl(`${base}/storage/buckets`, {
    method: request.method,
    headers: { ...auth, ...('body' in request ? { 'content-type': 'application/json' } : {}) },
    ...('body' in request ? { body: JSON.stringify(request.body) } : {}),
  });
  if (!response.ok) throw new StorageBucketRequestError(response.status);
  return response.json() as Promise<StorageBucketResponse<T>>;
}

export async function sealAndDeliverDocumentAuto(
  params: {
    senderPrivateJwk: DeliverySigningPrivateJwk;
    senderPublicJwk: DeliverySigningPublicJwk;
    recipientManifest: EndpointManifest;
    docId: string;
    filename: string;
    mimeType: string;
    kind?: string;
    oneShotLimitBytes?: number;
    multipartThresholdBytes?: number;
    chunkSize?: number;
    concurrency?: number;
    /** A profile ID from the destination relay, or 'default' to use the sender's profile default. */
    storageBucketId?: string;
  } & (
    | { bytes: Uint8Array; source?: never; size?: never }
    | { bytes?: never; source: Blob; size?: never }
    | { bytes?: never; source: Exclude<MultipartPlainSource, Blob>; size: number }
  ),
  options: {
    mode?: 'fallback' | 'fanout';
    binary?: boolean;
    fetchImpl?: FetchLike;
    dropAuth?: DropAuthOptions;
  } = {},
): Promise<{
  tier: 'inline' | 'presign_single' | 'multipart';
  result: MultiRelaySubmitResult;
  blobRef?: DeliveryBlobRef;
}> {
  const oneShotLimit = params.oneShotLimitBytes ?? COSE_ONE_SHOT_LIMIT_BYTES;
  const multipartThreshold = params.multipartThresholdBytes ?? MULTIPART_BLOB_THRESHOLD_BYTES;
  const binary = options.binary ?? true;
  const auth = { rootPrivateJwk: params.senderPrivateJwk, rootPublicJwk: params.senderPublicJwk };
  const recipientBucket = await keyHashFromDid(params.recipientManifest.subject_did);

  const source = params.source;
  const blob = typeof Blob !== 'undefined' && source instanceof Blob ? source : undefined;
  const size = params.bytes?.byteLength ?? blob?.size ?? params.size;
  if (size === undefined || !Number.isSafeInteger(size) || size < 0) {
    throw new Error('Plaintext size must be a non-negative safe integer');
  }
  const oneShot = params.bytes ?? (blob && !params.storageBucketId && size < multipartThreshold ? new Uint8Array(await blob.arrayBuffer()) : undefined);
  if (!params.storageBucketId && oneShot && size <= oneShotLimit) {
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: params.senderPrivateJwk,
      senderPublicJwk: params.senderPublicJwk,
      recipientManifest: params.recipientManifest,
      docId: params.docId,
      contentType: params.mimeType,
      payload: {
        kind: params.kind ?? 'document',
        filename: params.filename,
        body_bytes: base64UrlEncode(oneShot),
      },
    });
    if (sealed.bytes.byteLength <= oneShotLimit) {
      const result = await deliverEnvelopeToRelays(params.recipientManifest, sealed, {
        ...options,
        binary,
        auth,
      });
      return { tier: 'inline', result };
    }
  }

  const httpRelays = [...params.recipientManifest.relays]
    .filter((r) => !isAdHocDropProvider(r.provider))
    .sort((a, b) => a.priority - b.priority);
  if (httpRelays.length === 0) {
    throw new Error('No HTTP relay available for blob offload');
  }

  await verifySignedManifest(params.recipientManifest);
  let blobRef: DeliveryBlobRef;
  let tier: 'presign_single' | 'multipart';

  if (!params.storageBucketId && oneShot && size < multipartThreshold) {
    tier = 'presign_single';
    const { encryptedBytes, ref } = await encryptBlobBytes(oneShot, {
      filename: params.filename,
      mimeType: params.mimeType,
    });
    await uploadEncryptedBlobViaPresign(httpRelays[0], ref.blob_id, encryptedBytes, {
      fetchImpl: options.fetchImpl,
      auth,
      recipientBuckets: [recipientBucket],
    });
    blobRef = ref;
  } else {
    if (params.chunkSize && params.chunkSize + 16 > 64 * 1024 ** 2) {
      throw new Error('Chunk exceeds the interoperable 64 MiB ciphertext limit');
    }
    tier = 'multipart';
    blobRef = await uploadEncryptedBlobChunksViaMultipart(
      httpRelays[0],
      source ?? [params.bytes!],
      {
        docId: params.docId,
        filename: params.filename,
        mimeType: params.mimeType,
        totalPlainBytesEstimate: size,
        chunkSize: params.chunkSize,
      },
      {
        fetchImpl: options.fetchImpl,
        auth,
        recipientBuckets: [recipientBucket],
        concurrency: params.concurrency,
        singlePass: true,
        storageBucketId: params.storageBucketId,
      },
    );
  }

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: params.senderPrivateJwk,
    senderPublicJwk: params.senderPublicJwk,
    recipientManifest: params.recipientManifest,
    docId: params.docId,
    contentType: 'application/json',
    payload: {
      kind: params.kind ?? 'document',
      filename: params.filename,
      blob_ref: blobRef,
    },
  });
  const result = await deliverEnvelopeToRelays({
    ...params.recipientManifest,
    relays: [httpRelays[0]],
  }, sealed, { ...options, binary, auth });
  return { tier, result, blobRef };
}

export interface ProcessedEnvelopeRecord {
  envelopeId: string;
  ackedAt: number;
  expiresAt: number;
  pendingRelays: string[];
}

export interface ProcessedEnvelopeStore {
  has(envelopeId: string): boolean;
  get(envelopeId: string): ProcessedEnvelopeRecord | null;
  record(envelopeId: string, pendingRelays: string[], nowMs?: number, ttlMs?: number): void;
  markAcked(envelopeId: string, relayUrl: string): void;
  prune(nowMs?: number): number;
  list(): ProcessedEnvelopeRecord[];
}

const DEFAULT_TOMBSTONE_TTL_MS = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_TOMBSTONE_STORAGE_KEY = 'sorane.delivery.processedEnvelopes.v1';

export function createProcessedEnvelopeStore(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
  storageKey = DEFAULT_TOMBSTONE_STORAGE_KEY,
): ProcessedEnvelopeStore {
  const targetStorage = storage === undefined
    ? (typeof localStorage !== 'undefined' ? localStorage : null)
    : storage;
  const entries = new Map<string, ProcessedEnvelopeRecord>();

  if (targetStorage) {
    try {
      const raw = targetStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as ProcessedEnvelopeRecord[];
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item && typeof item.envelopeId === 'string' && typeof item.expiresAt === 'number') {
              entries.set(item.envelopeId, {
                envelopeId: item.envelopeId,
                ackedAt: Number(item.ackedAt ?? 0),
                expiresAt: item.expiresAt,
                pendingRelays: Array.isArray(item.pendingRelays) ? item.pendingRelays : [],
              });
            }
          }
        }
      }
    } catch {
      // Ignore corrupt localStorage entries
    }
  }

  const persist = (): void => {
    if (!targetStorage) return;
    try {
      targetStorage.setItem(storageKey, JSON.stringify(Array.from(entries.values())));
    } catch {
      // Ignore storage quota errors
    }
  };

  return {
    has(envelopeId) {
      return entries.has(envelopeId);
    },
    get(envelopeId) {
      return entries.get(envelopeId) ?? null;
    },
    record(envelopeId, pendingRelays, nowMs = Date.now(), ttlMs = DEFAULT_TOMBSTONE_TTL_MS) {
      entries.set(envelopeId, {
        envelopeId,
        ackedAt: nowMs,
        expiresAt: nowMs + ttlMs,
        pendingRelays: Array.from(new Set(pendingRelays)),
      });
      persist();
    },
    markAcked(envelopeId, relayUrl) {
      const existing = entries.get(envelopeId);
      if (!existing) return;
      existing.pendingRelays = existing.pendingRelays.filter((u) => u !== relayUrl);
      persist();
    },
    prune(nowMs = Date.now()) {
      let removed = 0;
      for (const [id, rec] of entries.entries()) {
        if (rec.expiresAt <= nowMs) {
          entries.delete(id);
          removed++;
        }
      }
      if (removed > 0) persist();
      return removed;
    },
    list() {
      return Array.from(entries.values());
    },
  };
}

export async function exchangeAuthSession(
  rootPrivateJwk: DeliverySigningPrivateJwk,
  rootPublicJwk: DeliverySigningPublicJwk,
  relayBaseUrl: string,
  fetchImpl: FetchLike = fetch,
): Promise<{ token: string; did: string; recipientBucket: string; expiresInMs: number; headers: Record<string, string> }> {
  const did = didJwkFromPublicJwk(rootPublicJwk);
  const bucket = await keyHashFromDid(did);
  const base = normalizeRelayBase(relayBaseUrl);
  const chRes = await fetchImpl(`${base}/challenge?recipient_bucket=${bucket}`);
  if (!chRes.ok) {
    throw new Error(`Challenge request failed: ${chRes.status}`);
  }
  const chJson = (await chRes.json()) as { nonce: string };
  const payload = new TextEncoder().encode(`${chJson.nonce}:${bucket}`);
  const sigBytes = await signCoseSign1(payload, rootPrivateJwk, { kid: `${did}#root` });
  const sig = base64UrlEncode(sigBytes);
  const sessRes = await fetchImpl(`${base}/auth/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ did, nonce: chJson.nonce, sig }),
  });
  if (!sessRes.ok) {
    throw new Error(`Auth session exchange failed: ${sessRes.status}`);
  }
  const sessJson = (await sessRes.json()) as { token: string; expires_in_ms: number };
  return {
    token: sessJson.token,
    did,
    recipientBucket: bucket,
    expiresInMs: sessJson.expires_in_ms,
    headers: { authorization: `Bearer ${sessJson.token}` },
  };
}

export async function exchangeDelegatedAuthSession(params: {
  principalDid: string;
  agentPrivateJwk: DeliverySigningPrivateJwk;
  agentPublicJwk: DeliverySigningPublicJwk;
  signingKeyId: string;
  delegationVc: AgentDelegationCredential;
  relayBaseUrl: string;
  fetchImpl?: FetchLike;
}): Promise<{
  token: string;
  did: string;
  recipientBucket: string;
  actorDid: string;
  actorBucket: string;
  signingKeyId: string;
  delegationDigest: string;
  scopes: DelegationScope[];
  expiresInMs: number;
  headers: Record<string, string>;
}> {
  const fetchImpl = params.fetchImpl ?? fetch;
  const principalBucket = await keyHashFromDid(params.principalDid);
  const actorDid = didJwkFromPublicJwk(params.agentPublicJwk);
  const actorBucket = await keyHashFromDid(actorDid);
  const base = normalizeRelayBase(params.relayBaseUrl);
  const nonce = await fetchRelayChallenge(base, principalBucket, undefined, fetchImpl);
  const payload = new TextEncoder().encode(`${nonce}:${principalBucket}:${actorBucket}`);
  const sigBytes = await signCoseSign1(payload, params.agentPrivateJwk, {
    kid: `${params.principalDid}${params.signingKeyId}`,
  });
  const sig = base64UrlEncode(sigBytes);
  const sessRes = await fetchImpl(`${base}/auth/session`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      did: params.principalDid,
      actor_did: actorDid,
      signing_key_id: params.signingKeyId,
      nonce,
      sig,
      delegation_vc: params.delegationVc,
    }),
  });
  if (!sessRes.ok) {
    const errText = await sessRes.text().catch(() => '');
    throw new Error(`Delegated auth session exchange failed: ${sessRes.status} ${errText}`);
  }
  const sessJson = (await sessRes.json()) as {
    token: string;
    delegation_digest: string;
    scopes: DelegationScope[];
    expires_in_ms: number;
  };
  return {
    token: sessJson.token,
    did: params.principalDid,
    recipientBucket: principalBucket,
    actorDid,
    actorBucket,
    signingKeyId: params.signingKeyId,
    delegationDigest: sessJson.delegation_digest,
    scopes: sessJson.scopes,
    expiresInMs: sessJson.expires_in_ms,
    headers: { authorization: `Bearer ${sessJson.token}` },
  };
}

export async function buildChallengeHeaders(
  rootPrivateJwk: DeliverySigningPrivateJwk,
  rootPublicJwk: DeliverySigningPublicJwk,
  relayBaseUrl: string,
  fetchImpl: FetchLike = fetch,
): Promise<Record<string, string>> {
  const did = didJwkFromPublicJwk(rootPublicJwk);
  const bucket = await keyHashFromDid(did);
  const base = normalizeRelayBase(relayBaseUrl);
  const nonce = await fetchRelayChallenge(base, bucket, undefined, fetchImpl);
  const payload = new TextEncoder().encode(`${nonce}:${bucket}`);
  const sigBytes = await signCoseSign1(payload, rootPrivateJwk, { kid: `${did}#root` });
  const sig = base64UrlEncode(sigBytes);
  // Large PQC signatures (e.g. SLH-DSA-SHA2-128f ~23 KB base64url) exceed HTTP header limits;
  // automatically exchange them in the POST /auth/session body for a compact Bearer token.
  if (sig.length > 6000) {
    const sessRes = await fetchImpl(`${base}/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ did, nonce: nonce, sig }),
    });
    if (sessRes.ok) {
      const sessJson = (await sessRes.json()) as { token: string };
      return { authorization: `Bearer ${sessJson.token}` };
    }
  }
  return {
    'x-delivery-did': did,
    'x-delivery-nonce': nonce,
    'x-delivery-sig': sig,
  };
}

export async function collectInboxFromRelays(
  relays: RelayEndpoint[],
  rootPrivateJwk: DeliverySigningPrivateJwk,
  rootPublicJwk: DeliverySigningPublicJwk,
  options: {
    since?: number;
    fetchImpl?: FetchLike;
    dropAuth?: DropAuthOptions;
    processedStore?: ProcessedEnvelopeStore;
    nowMs?: () => number;
  } = {},
): Promise<{
  items: CollectedInboxItem[];
  errors: Array<{ url: string; error: string }>;
  reackedCount: number;
}> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const since = options.since ?? 0;
  const deduped = new Map<string, CollectedInboxItem>();
  const errors: Array<{ url: string; error: string }> = [];
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(rootPublicJwk));
  const processedStore = options.processedStore;
  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  processedStore?.prune(nowMs);
  let reackedCount = 0;

  for (const relay of relays) {
    try {
      let receivedItems: Array<{ envelope_id: string; envelope: string; received_at: number }>;
      if (isAdHocDropProvider(relay.provider)) {
        receivedItems = await collectFromDropRelay(relay, recipientBucket, options.dropAuth, fetchImpl);
      } else {
        const base = normalizeRelayBase(relay.url);
        const pages: typeof receivedItems = [];
        const seen = new Set<string>();
        let cursor: string | undefined;
        do {
          const headers = await buildChallengeHeaders(rootPrivateJwk, rootPublicJwk, base, fetchImpl);
          const query = new URLSearchParams({ since: String(since) });
          if (cursor) query.set('cursor', cursor);
          const res = await fetchImpl(`${base}/inbox?${query}`, { headers });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          const data = await res.json() as { items: typeof receivedItems; next_cursor?: string };
          pages.push(...data.items);
          cursor = data.next_cursor;
          if (cursor) {
            if (!/^\d{1,16}:[a-f0-9]{64}$/.test(cursor) || seen.has(cursor) || seen.size >= 128) {
              throw new Error('Invalid or excessive relay inbox pagination');
            }
            seen.add(cursor);
          }
        } while (cursor);
        receivedItems = pages;
      }

      const zombieIds: string[] = [];
      for (const item of receivedItems) {
        if (processedStore?.has(item.envelope_id)) {
          zombieIds.push(item.envelope_id);
          continue;
        }
        const existing = deduped.get(item.envelope_id);
        if (existing) {
          existing.sources.push(relay.url);
        } else {
          deduped.set(item.envelope_id, {
            envelope_id: item.envelope_id,
            envelope: item.envelope,
            received_at: item.received_at,
            sources: [relay.url],
          });
        }
      }

      // Opportunistic Re-Ack for zombie envelopes on recovered relays
      if (zombieIds.length > 0 && processedStore) {
        if (isAdHocDropProvider(relay.provider)) {
          for (const zid of zombieIds) {
            try {
              const deleted = await deleteFromDropRelay(relay, recipientBucket, zid, options.dropAuth, fetchImpl);
              if (deleted) {
                processedStore.markAcked(zid, relay.url);
                reackedCount += 1;
              }
            } catch {
              // Ignore transient drop GC errors
            }
          }
        } else {
          const base = normalizeRelayBase(relay.url);
          for (let i = 0; i < zombieIds.length; i += 50) {
            const batch = zombieIds.slice(i, i + 50);
            try {
              const headers = await buildChallengeHeaders(rootPrivateJwk, rootPublicJwk, base, fetchImpl);
              const ackRes = await fetchImpl(`${base}/inbox/ack`, {
                method: 'POST',
                headers: { 'content-type': 'application/json', ...headers },
                body: JSON.stringify({ envelope_ids: batch }),
              });
              if (ackRes.ok) {
                for (const id of batch) processedStore.markAcked(id, relay.url);
                reackedCount += batch.length;
              }
            } catch {
              // Ignore transient opportunistic re-ack failures.
            }
          }
        }
      }
    } catch (err) {
      errors.push({ url: relay.url, error: err instanceof Error ? err.message : String(err) });
    }
  }

  return {
    items: Array.from(deduped.values()).sort((a, b) => a.received_at - b.received_at),
    errors,
    reackedCount,
  };
}

/**
 * A blob id is the SHA-256 of the encrypted bytes, as 64 lowercase hex digits. It comes from the sender's envelope
 * (`blob_ref.blob_id`) and goes into the relay URL, so anything else ("../inbox", "x?y", "a/b") would make the client
 * request another path of the recipient's relays: refuse it before any request.
 */
function assertBlobId(blobId: string): void {
  if (!/^[0-9a-f]{64}$/.test(blobId)) {
    throw new Error('Invalid blob id (expected 64 lowercase hex digits)');
  }
}

export async function uploadEncryptedBlobToRelays(
  relays: RelayEndpoint[],
  blobId: string,
  encryptedBytes: Uint8Array,
  options: {
    mode?: 'fallback' | 'fanout';
    fetchImpl?: FetchLike;
    /** The sender's root key: relays record it as the blob's owner. */
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    /** Optional recipient key hashes authorized to delete this blob on inbox/ack. */
    recipientBuckets?: string[];
  },
): Promise<{ blobId: string; succeeded: string[]; failed: string[] }> {
  assertBlobId(blobId);
  const mode = options.mode ?? 'fallback';
  const fetchImpl = options.fetchImpl ?? fetch;
  const targets = [...relays]
    .filter((r) => !isAdHocDropProvider(r.provider))
    .sort((a, b) => a.priority - b.priority);

  const succeeded: string[] = [];
  const failed: string[] = [];
  const recipientBuckets = (options.recipientBuckets ?? []).filter((b) => /^[a-f0-9]{64}$/.test(b));

  const uploadOne = async (relay: RelayEndpoint): Promise<boolean> => {
    const endpoint = `${normalizeRelayBase(relay.url)}/blobs/${blobId}`;
    const bodyCopy = new Uint8Array(encryptedBytes.byteLength);
    bodyCopy.set(encryptedBytes);
    try {
      const challenge = await buildChallengeHeaders(
        options.auth.rootPrivateJwk,
        options.auth.rootPublicJwk,
        relay.url,
        fetchImpl,
      );
      const res = await fetchImpl(endpoint, {
        method: 'PUT',
        headers: {
          'content-type': 'application/octet-stream',
          ...(recipientBuckets.length > 0 ? { 'x-delivery-recipients': recipientBuckets.join(',') } : {}),
          ...challenge,
        },
        body: bodyCopy.buffer,
      });
      return res.ok;
    } catch {
      return false;
    }
  };

  if (mode === 'fanout') {
    const results = await Promise.all(targets.map(async (r) => ({ url: r.url, ok: await uploadOne(r) })));
    for (const r of results) {
      if (r.ok) succeeded.push(r.url);
      else failed.push(r.url);
    }
  } else {
    for (const relay of targets) {
      if (await uploadOne(relay)) {
        succeeded.push(relay.url);
        break;
      }
      failed.push(relay.url);
    }
  }

  if (succeeded.length === 0) {
    throw new Error(`All blob uploads failed for ${blobId}`);
  }
  return { blobId, succeeded, failed };
}

export async function ackInboxEnvelopes(
  relays: RelayEndpoint[],
  rootPrivateJwk: DeliverySigningPrivateJwk,
  rootPublicJwk: DeliverySigningPublicJwk,
  envelopeIds: string[],
  options: {
    blobIds?: string[];
    recipientReceipts?: Record<string, DeliveryReceiptCredential<RecipientReceiptSubject>>;
    fetchImpl?: FetchLike;
    dropAuth?: DropAuthOptions;
    processedStore?: ProcessedEnvelopeStore;
    nowMs?: () => number;
  } = {},
): Promise<{
  removed: number;
  blobsDeleted: number;
  deliveryReceipts: Array<DeliveryReceiptCredential<RelayDeliveryReceiptSubject>>;
}> {
  const uniqueIds = Array.from(new Set(envelopeIds.filter((id) => /^[a-f0-9]{64}$/.test(id))));
  if (uniqueIds.length === 0) {
    return { removed: 0, blobsDeleted: 0, deliveryReceipts: [] };
  }
  const uniqueBlobs = Array.from(new Set((options.blobIds ?? []).filter((id) => /^[a-f0-9]{64}$/.test(id))));
  const fetchImpl = options.fetchImpl ?? fetch;
  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(rootPublicJwk));
  let removed = 0;
  let blobsDeleted = 0;
  const deliveryReceipts: Array<DeliveryReceiptCredential<RelayDeliveryReceiptSubject>> = [];
  const pendingRelays: string[] = [];

  for (const relay of relays) {
    if (isAdHocDropProvider(relay.provider)) {
      if (!options.dropAuth) {
        pendingRelays.push(relay.url);
        continue;
      }
      let allDeleted = true;
      for (const eid of uniqueIds) {
        try {
          const ok = await deleteFromDropRelay(relay, recipientBucket, eid, options.dropAuth, fetchImpl);
          if (ok) removed += 1;
        } catch {
          allDeleted = false;
        }
      }
      if (!allDeleted) pendingRelays.push(relay.url);
      continue;
    }

    try {
      const base = normalizeRelayBase(relay.url);
      const headers = await buildChallengeHeaders(rootPrivateJwk, rootPublicJwk, base, fetchImpl);
      const res = await fetchImpl(`${base}/inbox/ack`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...headers },
        body: JSON.stringify({
          envelope_ids: uniqueIds,
          ...(uniqueBlobs.length > 0 ? { blob_ids: uniqueBlobs } : {}),
          ...(options.recipientReceipts ? { recipient_receipts: options.recipientReceipts } : {}),
        }),
      });
      if (res.ok) {
        const json = (await res.json()) as {
          removed?: number;
          blobs_deleted?: number;
          delivery_receipts?: Array<DeliveryReceiptCredential<RelayDeliveryReceiptSubject>>;
        };
        removed += Number(json.removed ?? 0);
        blobsDeleted += Number(json.blobs_deleted ?? 0);
        if (Array.isArray(json.delivery_receipts)) {
          deliveryReceipts.push(...json.delivery_receipts);
        }
      } else {
        pendingRelays.push(relay.url);
      }
    } catch {
      pendingRelays.push(relay.url);
    }
  }

  if (options.processedStore) {
    for (const eid of uniqueIds) {
      options.processedStore.record(eid, pendingRelays, nowMs);
    }
  }

  return { removed, blobsDeleted, deliveryReceipts };
}

export async function fetchDeliveryReceipts(
  relay: RelayEndpoint,
  envelopeId: string,
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk },
  fetchImpl: FetchLike = fetch,
  recipientBucket?: string,
): Promise<{
  envelope_id: string;
  recipient_bucket: string;
  sender_bucket?: string;
  submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  delivery_receipt?: DeliveryReceiptCredential<RelayDeliveryReceiptSubject>;
  recipient_receipt?: DeliveryReceiptCredential<RecipientReceiptSubject>;
}> {
  if (!/^[a-f0-9]{64}$/.test(envelopeId)) {
    throw new Error(`Invalid envelopeId: ${envelopeId}`);
  }
  const base = normalizeRelayBase(relay.url);
  const headers = await buildChallengeHeaders(auth.rootPrivateJwk, auth.rootPublicJwk, base, fetchImpl);
  if (recipientBucket !== undefined && !/^[a-f0-9]{64}$/.test(recipientBucket)) {
    throw new Error('Invalid receipt recipient bucket');
  }
  const query = recipientBucket ? `?recipient_bucket=${recipientBucket}` : '';
  const res = await fetchImpl(`${base}/receipts/${envelopeId}${query}`, { method: 'GET', headers });
  if (!res.ok) {
    throw new Error(`Failed to fetch receipts (${res.status})`);
  }
  return (await res.json()) as {
    envelope_id: string;
    recipient_bucket: string;
    sender_bucket?: string;
    submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
    delivery_receipt?: DeliveryReceiptCredential<RelayDeliveryReceiptSubject>;
    recipient_receipt?: DeliveryReceiptCredential<RecipientReceiptSubject>;
  };
}

export async function registerNotificationSubscription(
  relay: RelayEndpoint,
  subscription: {
    channel: 'web_push' | 'webhook' | 'email_gateway';
    endpoint: string;
    p256dh?: string;
    auth?: string;
    webhook_secret?: string;
    subscription_id?: string;
  },
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk },
  fetchImpl: FetchLike = fetch,
): Promise<{ subscription_id: string; channel: string; endpoint: string; created_at: number }> {
  const base = normalizeRelayBase(relay.url);
  const headers = await buildChallengeHeaders(auth.rootPrivateJwk, auth.rootPublicJwk, base, fetchImpl);
  const res = await fetchImpl(`${base}/notifications/subscriptions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(subscription),
  });
  if (!res.ok) {
    throw new Error(`Failed to register notification subscription (${res.status})`);
  }
  const json = (await res.json()) as {
    subscription: { subscription_id: string; channel: string; endpoint: string; created_at: number };
  };
  return json.subscription;
}

export async function unregisterNotificationSubscription(
  relay: RelayEndpoint,
  subscriptionId: string,
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk },
  fetchImpl: FetchLike = fetch,
): Promise<boolean> {
  const base = normalizeRelayBase(relay.url);
  const headers = await buildChallengeHeaders(auth.rootPrivateJwk, auth.rootPublicJwk, base, fetchImpl);
  const res = await fetchImpl(`${base}/notifications/subscriptions`, {
    method: 'DELETE',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({ subscription_id: subscriptionId }),
  });
  if (!res.ok) return false;
  const json = (await res.json()) as { deleted?: boolean };
  return Boolean(json.deleted);
}

export async function deleteEncryptedBlobFromRelays(
  relays: RelayEndpoint[],
  blobId: string,
  options: {
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    fetchImpl?: FetchLike;
  },
): Promise<{ deletedFrom: string[] }> {
  assertBlobId(blobId);
  const fetchImpl = options.fetchImpl ?? fetch;
  const deletedFrom: string[] = [];
  for (const relay of relays) {
    if (isAdHocDropProvider(relay.provider)) continue;
    try {
      const base = normalizeRelayBase(relay.url);
      const headers = await buildChallengeHeaders(
        options.auth.rootPrivateJwk,
        options.auth.rootPublicJwk,
        base,
        fetchImpl,
      );
      const res = await fetchImpl(`${base}/blobs/${blobId}`, {
        method: 'DELETE',
        headers,
      });
      if (res.ok) {
        deletedFrom.push(relay.url);
      }
    } catch {
      // Ignore transient delete failures
    }
  }
  return { deletedFrom };
}

function isPrivateOrLoopbackIpv4(octets: number[]): boolean {
  const [a, b] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 169 && b === 254) return true; // Link-local / cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a >= 224) return true; // Multicast / reserved
  return false;
}

function parseIpv4Literal(host: string): number[] | null {
  const parts = host.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function isBlockedIpv6Literal(v6Raw: string): boolean {
  const v6 = v6Raw.toLowerCase();
  if (
    v6 === '::' ||
    v6 === '::1' ||
    v6.startsWith('fc') ||
    v6.startsWith('fd') ||
    v6.startsWith('fe8') ||
    v6.startsWith('fe9') ||
    v6.startsWith('fea') ||
    v6.startsWith('feb') ||
    v6.startsWith('ff')
  ) {
    return true;
  }
  if (v6.startsWith('::ffff:')) {
    const tail = v6.slice('::ffff:'.length);
    const ipv4 = parseIpv4Literal(tail);
    if (ipv4) return isPrivateOrLoopbackIpv4(ipv4);
    // Hex-encoded IPv4-mapped IPv6 (e.g. ::ffff:7f00:1) — conservatively block
    return true;
  }
  return false;
}

/**
 * Returns true if the given IPv4 or IPv6 literal belongs to loopback, private, CGNAT,
 * link-local, ULA, multicast, or reserved ranges.
 */
export function isBlockedIpAddress(ip: string): boolean {
  const clean = ip.trim().replace(/^\[|\]$/g, '');
  const ipv4 = parseIpv4Literal(clean);
  if (ipv4) return isPrivateOrLoopbackIpv4(ipv4);
  if (clean.includes(':')) return isBlockedIpv6Literal(clean);
  return false;
}

/**
 * Validates that a remote URL (Pull `blob_url` or notification endpoint) is HTTPS
 * on the default port (443) and does not point to localhost, internal domains,
 * loopback, private networks, CGNAT, ULA, or cloud metadata IPs.
 */
export function validateSafeHttpsUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error(`Unsafe URL scheme: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('URL must not contain embedded credentials');
  }
  if (parsed.port && parsed.port !== '443') {
    throw new Error(`Non-default HTTPS port is not allowed: ${parsed.port}`);
  }
  const host = parsed.hostname.replace(/\.+$/g, '').toLowerCase();
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal')
  ) {
    throw new Error(`Unsafe internal/loopback hostname: ${host}`);
  }
  const ipv4 = parseIpv4Literal(host);
  if (ipv4 && isPrivateOrLoopbackIpv4(ipv4)) {
    throw new Error(`Unsafe private/loopback IPv4 address: ${host}`);
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    const v6 = host.slice(1, -1);
    if (isBlockedIpv6Literal(v6)) {
      throw new Error(`Unsafe private/loopback IPv6 address: ${host}`);
    }
  }
  return parsed;
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

/**
 * Validates an outbound HTTPS URL both statically and via DNS resolution, rejecting
 * any domain that resolves to a private, loopback, CGNAT, ULA, or link-local IP.
 * In Node.js runtimes uses `node:dns/promises` automatically when `dnsLookup` is omitted.
 */
export async function validateSafeHttpsUrlWithDns(
  rawUrl: string,
  options: { dnsLookup?: DnsLookupFn } = {},
): Promise<{ url: URL; addresses: string[] }> {
  const url = validateSafeHttpsUrl(rawUrl);
  const host = url.hostname.replace(/^\[|\]$/g, '').replace(/\.+$/g, '');

  let lookupFn = options.dnsLookup;
  if (!lookupFn) {
    try {
      const dnsMod = await import('node:dns/promises');
      lookupFn = async (h: string) => dnsMod.lookup(h, { all: true });
    } catch {
      // Browser environment without node:dns — static checks already enforced above.
      return { url, addresses: [] };
    }
  }

  const records = await lookupFn(host);
  if (!records || records.length === 0) {
    throw new Error(`DNS resolution returned no addresses for ${host}`);
  }
  const addresses: string[] = [];
  for (const rec of records) {
    if (isBlockedIpAddress(rec.address)) {
      throw new Error(`Resolved private or loopback IP rejected: ${rec.address}`);
    }
    addresses.push(rec.address);
  }
  return { url, addresses };
}

export async function downloadEncryptedBlobFromRelays(
  relays: RelayEndpoint[],
  blobId: string,
  options: {
    fetchImpl?: FetchLike;
    auth?: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
  } = {},
): Promise<Uint8Array> {
  assertBlobId(blobId);
  const fetchImpl = options.fetchImpl ?? fetch;
  const targets = [...relays]
    .filter((r) => !isAdHocDropProvider(r.provider))
    .sort((a, b) => a.priority - b.priority);

  for (const relay of targets) {
    const base = normalizeRelayBase(relay.url);
    const endpoint = `${base}/blobs/${blobId}`;
    try {
      const headers = options.auth
        ? await buildChallengeHeaders(options.auth.rootPrivateJwk, options.auth.rootPublicJwk, base, fetchImpl)
        : undefined;
      const res = await fetchImpl(endpoint, { method: 'GET', ...(headers ? { headers } : {}) });
      if (res.ok) {
        return new Uint8Array(await res.arrayBuffer());
      }
    } catch {
      // Try next mirror relay
    }
  }
  throw new Error(`Unable to download blob ${blobId} from any relay`);
}

export async function uploadEncryptedBlobViaPresign(
  relay: RelayEndpoint,
  blobId: string,
  encryptedBytes: Uint8Array,
  options: {
    fetchImpl?: FetchLike;
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    recipientBuckets?: string[];
    oid4vpProofHeader?: string;
  },
): Promise<{ blobId: string; method: 'presign' | 'direct' }> {
  assertBlobId(blobId);
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relay.url);
  const recipientBuckets = (options.recipientBuckets ?? []).filter((b) => /^[a-f0-9]{64}$/.test(b));

  const bodyCopy = new Uint8Array(encryptedBytes.byteLength);
  bodyCopy.set(encryptedBytes);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bodyCopy.buffer));
  const sha256Base64 = btoa(String.fromCharCode(...digest));

  const challenge = await buildChallengeHeaders(
    options.auth.rootPrivateJwk,
    options.auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const presignRes = await fetchImpl(`${base}/blobs/presign-upload`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(options.oid4vpProofHeader ? { 'x-delivery-oid4vp': options.oid4vpProofHeader } : {}),
      ...challenge,
    },
    body: JSON.stringify({
      blob_id: blobId,
      size_bytes: encryptedBytes.byteLength,
      sha256_base64: sha256Base64,
      ...(recipientBuckets.length > 0 ? { recipients: recipientBuckets } : {}),
    }),
  });

  if (presignRes.status === 501 || presignRes.status === 404) {
    // Fallback to direct worker PUT for relays without S3 presign configured
    const fallbackChallenge = await buildChallengeHeaders(
      options.auth.rootPrivateJwk,
      options.auth.rootPublicJwk,
      base,
      fetchImpl,
    );
    const putRes = await fetchImpl(`${base}/blobs/${blobId}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/octet-stream',
        ...(recipientBuckets.length > 0 ? { 'x-delivery-recipients': recipientBuckets.join(',') } : {}),
        ...fallbackChallenge,
      },
      body: bodyCopy.buffer,
    });
    if (!putRes.ok) {
      throw new Error(`Fallback blob PUT failed: ${putRes.status}`);
    }
    return { blobId, method: 'direct' };
  }

  if (!presignRes.ok) {
    throw new Error(`Presign upload failed: ${presignRes.status}`);
  }
  const presignJson = (await presignRes.json()) as {
    upload_url: string;
    required_headers?: Record<string, string>;
  };
  assertSafePresignedUrl(presignJson.upload_url, base);
  const s3Res = await fetchImpl(presignJson.upload_url, {
    method: 'PUT',
    redirect: 'error',
    headers: { ...(presignJson.required_headers ?? {}) },
    body: bodyCopy.buffer,
  });
  if (!s3Res.ok) {
    throw new Error(`S3 presigned PUT failed: ${s3Res.status}`);
  }
  return { blobId, method: 'presign' };
}

function isLoopbackHttpUrl(raw: string): boolean {
  try {
    const u = new URL(raw);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    const h = u.hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '[::1]' || h === '::1';
  } catch {
    return false;
  }
}

function assertSafePresignedUrl(presignedUrl: string, relayBaseUrl: string): void {
  if (isLoopbackHttpUrl(relayBaseUrl) && isLoopbackHttpUrl(presignedUrl)) {
    return;
  }
  validateSafeHttpsUrl(presignedUrl);
}

export async function downloadEncryptedBlobViaPresign(
  relays: RelayEndpoint[],
  blobId: string,
  options: {
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    fetchImpl?: FetchLike;
  },
): Promise<Uint8Array> {
  return fetchBlobViaPresign(relays, blobId, options, async (res) => new Uint8Array(await res.arrayBuffer()));
}

async function fetchBlobViaPresign<T>(
  relays: RelayEndpoint[],
  blobId: string,
  options: {
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    fetchImpl?: FetchLike;
  },
  accept: (response: Response) => Promise<T>,
): Promise<T> {
  assertBlobId(blobId);
  const fetchImpl = options.fetchImpl ?? fetch;
  const targets = [...relays]
    .filter((r) => !isAdHocDropProvider(r.provider))
    .sort((a, b) => a.priority - b.priority);

  for (const relay of targets) {
    const base = normalizeRelayBase(relay.url);
    try {
      const challenge = await buildChallengeHeaders(
        options.auth.rootPrivateJwk,
        options.auth.rootPublicJwk,
        base,
        fetchImpl,
      );
      const presignRes = await fetchImpl(`${base}/blobs/${blobId}/presign-download`, {
        method: 'GET',
        headers: challenge,
      });
      if (presignRes.status === 501 || presignRes.status === 404) {
        const directChallenge = await buildChallengeHeaders(
          options.auth.rootPrivateJwk,
          options.auth.rootPublicJwk,
          base,
          fetchImpl,
        );
        const directRes = await fetchImpl(`${base}/blobs/${blobId}`, {
          method: 'GET',
          headers: directChallenge,
        });
        if (directRes.ok) {
          return await accept(directRes);
        }
        continue;
      }
      if (!presignRes.ok) continue;
      const { download_url } = (await presignRes.json()) as { download_url: string };
      assertSafePresignedUrl(download_url, base);
      const s3Res = await fetchImpl(download_url, { method: 'GET', redirect: 'error' });
      if (s3Res.ok) {
        return await accept(s3Res);
      }
    } catch {
      // Try next mirror relay
    }
  }
  throw new Error(`Unable to download blob ${blobId} from any relay`);
}

export class BlobQuarantinedError extends Error {
  constructor(message = 'Sender-hosted blob_url fetch blocked by quarantine policy') {
    super(message);
    this.name = 'BlobQuarantinedError';
  }
}

function isTrustSufficient(
  minLevel: SubmissionPolicy['min_trust_level'],
  actual: 'vc_attested' | 'idp_verified' | 'self_asserted',
): boolean {
  if (!minLevel || minLevel === 'self_asserted') return true;
  if (minLevel === 'idp_verified') return actual === 'idp_verified' || actual === 'vc_attested';
  return actual === 'vc_attested';
}

export interface BlobDownloadOptions {
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
  fetchImpl?: FetchLike;
  policy?: SubmissionPolicy;
  senderTrustLevel?: 'vc_attested' | 'idp_verified' | 'self_asserted';
  userApproved?: boolean;
  /** When true, also enforces quarantine_unknown_senders for relay-hosted Push blobs. */
  quarantinePushAttachments?: boolean;
  /** Optional client-side malware/safety scan hook executed on decrypted bytes before committing output. */
  onBeforeSaveScan?: BeforeSaveScanHook;
}

async function fetchBlobFromRef<T>(
  relays: RelayEndpoint[],
  ref: DeliveryBlobRef,
  options: BlobDownloadOptions,
  accept: (response: Response) => Promise<T>,
): Promise<T> {
  assertBlobId(ref.blob_id);
  const senderTrust = options.senderTrustLevel ?? 'self_asserted';
  const mustQuarantine = Boolean(ref.blob_url || options.quarantinePushAttachments);
  if (mustQuarantine && !options.userApproved && options.policy?.quarantine_unknown_senders &&
      !isTrustSufficient(options.policy.min_trust_level ?? 'idp_verified', senderTrust)) {
    throw new BlobQuarantinedError(
      ref.blob_url
        ? 'Sender-hosted blob_url fetch blocked by quarantine policy'
        : 'Push attachment download blocked by quarantine policy for unverified sender',
    );
  }
  if (ref.blob_url) {
    const safeUrl = validateSafeHttpsUrl(ref.blob_url);
    const res = await (options.fetchImpl ?? fetch)(safeUrl.toString(), { method: 'GET', redirect: 'error' });
    if (!res.ok) throw new Error(`Sender-hosted blob fetch failed: ${res.status}`);
    return accept(res);
  }
  return fetchBlobViaPresign(relays, ref.blob_id, options, accept);
}

/** Buffered compatibility API for callers that need the encrypted bytes. */
export async function downloadBlobFromRef(
  relays: RelayEndpoint[],
  ref: DeliveryBlobRef,
  options: BlobDownloadOptions,
): Promise<Uint8Array> {
  return fetchBlobFromRef(relays, ref, options, async (res) => {
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (ref.blob_url) {
      const digest = new IncrementalSha256().update(bytes).digestHex();
      if (digest !== (ref.cipher_sha256 ?? ref.blob_id)) {
        throw new Error(`Sender-hosted blob digest mismatch: got ${digest}`);
      }
    }
    return bytes;
  });
}

/** The destination is closed after verification, or aborted on failure. Use a transactional sink to publish atomically. */
export async function downloadBlobToWritable(
  relays: RelayEndpoint[],
  ref: DeliveryBlobRef,
  docId: string,
  destination: WritableStream<Uint8Array>,
  options: BlobDownloadOptions & { maxChunkBytes?: number },
): Promise<void> {
  const writer = destination.getWriter();
  try {
    const chunked = ref.chunk_size !== undefined || ref.chunk_count !== undefined;
    const layout = chunked ? blobChunkLayout(ref) : { chunkSize: ref.size, chunkCount: 1 };
    const frameSize = Math.min(ref.size, layout.chunkSize) + 16;
    const maxChunkBytes = options.maxChunkBytes ?? 64 * 1024 ** 2;
    if (!Number.isSafeInteger(frameSize) || frameSize < 16 ||
        !Number.isSafeInteger(maxChunkBytes) || maxChunkBytes < frameSize) {
      throw new Error('Blob requires a larger ciphertext chunk buffer');
    }
    const body = await fetchBlobFromRef(relays, ref, options, async (res) => {
      if (!res.body) throw new Error('Missing blob response body');
      return res.body;
    });
    const fragments = exactLength(byteStream(body), ref.size + 16 * layout.chunkCount);
    const frames = rechunkBlobStream(fragments, frameSize);
    async function* encryptedChunks() {
      for await (const { chunk } of frames) yield chunk;
    }
    let scannedHead = false;
    const scanChunkIfFirst = async (plain: Uint8Array) => {
      if (scannedHead || !options.onBeforeSaveScan) return;
      scannedHead = true;
      const filename = ref.filename || 'attachment.bin';
      const assessment = assessAttachmentSafety({
        filename,
        declaredMimeType: ref.mime_type,
        headBytes: plain.subarray(0, Math.min(plain.length, 512)),
      });
      const decision = await options.onBeforeSaveScan({
        filename: assessment.sanitizedFilename,
        declaredMimeType: ref.mime_type,
        bytes: plain,
        assessment,
      });
      if (!decision.allowed) {
        throw new FileBlockedBySafetyPolicyError(
          decision.reason || 'Attachment blocked by client-side safety/AV scan policy',
          assessment,
        );
      }
    };
    if (chunked) {
      for await (const plain of decryptBlobChunks(encryptedChunks(), ref, docId)) {
        await scanChunkIfFirst(plain);
        await writer.write(plain);
      }
    } else {
      for await (const encrypted of encryptedChunks()) {
        const plain = await decryptBlobBytes(encrypted, ref, docId);
        await scanChunkIfFirst(plain);
        await writer.write(plain);
      }
    }
    await writer.close();
  } catch (error) {
    await writer.abort(error).catch(() => undefined);
    throw error;
  } finally {
    writer.releaseLock();
  }
}

export interface Oid4vpPullRequest {
  verifierDid: string;
  nonce: string;
  expiresAtSec: number;
  acceptedVcTypes?: string[];
}

export interface Oid4vpPullResponse {
  requesterDid: string;
  cnfDid: string;
  audDid: string;
  nonce: string;
  vcType: string;
  sigValid: boolean;
}

/**
 * Verifies an OID4VP pull-access authorization response against replay, cross-verifier (`aud`)
 * replay, key-binding (`cnf`), expiry, and accepted VC type constraints (matches Lean `verifyOid4vpAuthz`).
 */
export function verifyOid4vpPullResponse(
  req: Oid4vpPullRequest,
  resp: Oid4vpPullResponse,
  options: { nowSec?: number; seenNonces?: Set<string> } = {},
): { ok: true } | { ok: false; reason: string } {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (!resp.sigValid) return { ok: false, reason: 'invalid_signature' };
  if (resp.nonce !== req.nonce) return { ok: false, reason: 'nonce_mismatch' };
  if (options.seenNonces?.has(req.nonce)) return { ok: false, reason: 'nonce_replayed' };
  if (nowSec >= req.expiresAtSec) return { ok: false, reason: 'request_expired' };
  if (resp.cnfDid !== resp.requesterDid) return { ok: false, reason: 'key_binding_mismatch' };
  if (resp.audDid !== req.verifierDid) return { ok: false, reason: 'audience_mismatch' };
  if (req.acceptedVcTypes && req.acceptedVcTypes.length > 0 && !req.acceptedVcTypes.includes(resp.vcType)) {
    return { ok: false, reason: 'vc_type_not_accepted' };
  }
  options.seenNonces?.add(req.nonce);
  return { ok: true };
}

async function* byteStream(source: ReadableStream<Uint8Array>): AsyncGenerator<Uint8Array> {
  const reader = source.getReader();
  let finished = false;
  try {
    while (true) {
      const result = await reader.read();
      if (result.done) {
        finished = true;
        return;
      }
      yield result.value;
    }
  } finally {
    try {
      if (!finished) await reader.cancel().catch(() => undefined);
    } finally {
      reader.releaseLock();
    }
  }
}

async function* exactLength(
  source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  size: number,
): AsyncGenerator<Uint8Array> {
  let remaining = size;
  for await (const bytes of source) {
    remaining -= bytes.byteLength;
    if (remaining < 0) throw new Error('Blob stream exceeds its declared size');
    yield bytes;
  }
  if (remaining !== 0) throw new Error('Blob stream is shorter than its declared size');
}

export type MultipartPlainSource =
  | AsyncIterable<Uint8Array>
  | Iterable<Uint8Array>
  | ReadableStream<Uint8Array>
  | (() => AsyncIterable<Uint8Array> | Iterable<Uint8Array> | ReadableStream<Uint8Array>)
  | Blob;

async function retryMultipartChallenge(input: string, init: RequestInit | undefined, fetchImpl: FetchLike): Promise<Response> {
  for (let attempt = 0; ; attempt++) {
    const res = await fetchImpl(input, init);
    if (res.status !== 429 || attempt >= 3) return res;
    const retryAfter = res.headers.get('retry-after');
    const delay = retryAfter === null ? NaN : Number(retryAfter);
    if (!Number.isFinite(delay) || delay < 0 || delay > 60) return res;
    await res.body?.cancel().catch(() => undefined);
    await new Promise((resolve) => setTimeout(resolve, delay * 1000 + Math.random() * 250));
  }
}

export async function uploadEncryptedBlobChunksViaMultipart(
  relay: RelayEndpoint,
  plainSource: MultipartPlainSource,
  meta: { docId: string; filename: string; mimeType: string; totalPlainBytesEstimate: number; chunkSize?: number },
  options: {
    fetchImpl?: FetchLike;
    auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
    recipientBuckets?: string[];
    concurrency?: number;
    singlePass?: boolean;
    oid4vpProofHeader?: string;
    storageBucketId?: string;
  },
): Promise<DeliveryBlobRef> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relay.url);
  const challengeFetch: FetchLike = (input, init) => input.startsWith(`${base}/challenge?`)
    ? retryMultipartChallenge(input, init, fetchImpl)
    : fetchImpl(input, init);
  const recipientBuckets = (options.recipientBuckets ?? []).filter((b) => /^[a-f0-9]{64}$/.test(b));
  const concurrency = options.concurrency ?? 3;
  if (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > 8) {
    throw new Error('Multipart concurrency must be an integer from 1 to 8');
  }
  const singlePass = options.singlePass === true || options.storageBucketId !== undefined;
  const size = meta.totalPlainBytesEstimate;
  const maxParts = 10_000;
  if (!Number.isSafeInteger(size) || size < 0) throw new Error('Invalid multipart plaintext size');
  const chunkSize = meta.chunkSize ?? Math.max(DEFAULT_BLOB_CHUNK_SIZE, Math.ceil(size / maxParts));
  const chunkCount = Math.max(1, Math.ceil(size / chunkSize));
  const maxPartSize = 5 * 1024 ** 3;
  const estimatedCipherBytes = size + 16 * chunkCount;
  if (!Number.isSafeInteger(chunkSize) || chunkSize <= 0 ||
      chunkCount > maxParts || chunkSize + 16 > maxPartSize ||
      !Number.isSafeInteger(estimatedCipherBytes)) {
    throw new Error('Multipart source exceeds the selected chunk size or S3 part limits');
  }

  const isBlobSource = (s: MultipartPlainSource): s is Blob =>
    typeof Blob !== 'undefined' && s instanceof Blob;
  const isReplayable = typeof plainSource === 'function' || isBlobSource(plainSource);
  const openStream = (): AsyncIterable<Uint8Array> | Iterable<Uint8Array> => {
    if (isBlobSource(plainSource)) return byteStream(plainSource.stream());
    const input = typeof plainSource === 'function' ? plainSource() : plainSource;
    return 'getReader' in input ? byteStream(input) : input;
  };

  let ref: DeliveryBlobRef | undefined;
  let totalCipherBytes = 0;
  let bufferedChunks: EncryptedBlobChunk[] | null = null;
  let rawKey: Uint8Array | undefined;
  let noncePrefix: Uint8Array | undefined;

  if (singlePass) {
    totalCipherBytes = estimatedCipherBytes;
  } else if (isReplayable) {
    // True constant-memory Pass 1: derive deterministic blob_id & totalCipherBytes without retaining chunks.
    rawKey = crypto.getRandomValues(new Uint8Array(32));
    noncePrefix = crypto.getRandomValues(new Uint8Array(8));
    const pass1 = encryptBlobChunks(openStream(), { ...meta, chunkSize, rawKey, noncePrefix });
    while (true) {
      const step = await pass1.next();
      if (step.done) {
        ref = step.value;
        break;
      }
      totalCipherBytes += step.value.encryptedChunk.byteLength;
    }
  } else {
    // Single-use iterable fallback: buffer encrypted chunks once to know blob_id up front.
    bufferedChunks = [];
    const gen = encryptBlobChunks(openStream(), { ...meta, chunkSize });
    while (true) {
      const step = await gen.next();
      if (step.done) {
        ref = step.value;
        break;
      }
      totalCipherBytes += step.value.encryptedChunk.byteLength;
      bufferedChunks.push(step.value);
    }
  }

  const blobId = ref?.blob_id ?? Array.from(crypto.getRandomValues(new Uint8Array(32)),
    (byte) => byte.toString(16).padStart(2, '0')).join('');
  const initChallenge = await buildChallengeHeaders(
    options.auth.rootPrivateJwk,
    options.auth.rootPublicJwk,
    base,
    challengeFetch,
  );
  const initRes = await fetchImpl(`${base}/blobs/multipart/initiate`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...initChallenge,
      ...(options.oid4vpProofHeader ? { 'x-delivery-oid4vp': options.oid4vpProofHeader } : {}),
    },
    body: JSON.stringify({
      blob_id: blobId,
      total_size_bytes: totalCipherBytes,
      ...(singlePass ? { part_size_bytes: chunkSize + 16 } : {}),
      ...(options.storageBucketId && options.storageBucketId !== 'default' ? { storage_id: options.storageBucketId } : {}),
      ...(recipientBuckets.length > 0 ? { recipients: recipientBuckets } : {}),
    }),
  });
  if (!initRes.ok) {
    throw new Error(`Multipart initiate failed: ${initRes.status}`);
  }
  const { upload_id: uploadId, max_presign_parts: maxPresignParts, part_grant: initialGrant } = await initRes.json() as {
    upload_id: string;
    max_presign_parts?: number;
    part_grant?: string;
  };
  const batchSize = typeof maxPresignParts === 'number' && Number.isSafeInteger(maxPresignParts)
    ? Math.max(1, Math.min(concurrency, maxPresignParts))
    : 1;

  interface SignedPart {
    part_number: number;
    upload_url: string;
    required_headers?: Record<string, string>;
  }

  let partGrant = initialGrant;
  const signParts = async (chunks: EncryptedBlobChunk[], batch: boolean): Promise<SignedPart[]> => {
    const parts = chunks.map((chunk) => ({
      part_number: chunk.chunkIndex + 1,
      part_size_bytes: chunk.encryptedChunk.byteLength,
      sha256_base64: chunk.sha256Base64,
    }));
    const request = (headers: Record<string, string>, grant?: string) => fetchImpl(`${base}/blobs/multipart/presign-part`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({
        blob_id: blobId, upload_id: uploadId, ...(batch ? { parts } : parts[0]),
        ...(grant ? { part_grant: grant } : {}),
      }),
    });
    const currentGrant = partGrant;
    let res = currentGrant ? await request({}, currentGrant) : undefined;
    if (res?.status === 401) {
      await res.body?.cancel().catch(() => undefined);
      if (partGrant === currentGrant) partGrant = undefined;
      res = undefined;
    }
    if (!res) {
      const headers = await buildChallengeHeaders(options.auth.rootPrivateJwk, options.auth.rootPublicJwk, base, challengeFetch);
      res = await request(headers);
    }
    if (!res.ok) throw new Error(`Presign parts failed: ${res.status}`);
    const signed = await res.json() as SignedPart & { parts?: SignedPart[]; part_grant?: string };
    if (signed.part_grant) partGrant = signed.part_grant;
    if (batch && !Array.isArray(signed.parts)) throw new Error('Missing signed parts');
    return batch ? signed.parts! : [signed];
  };

  const uploadPart = async (chunk: EncryptedBlobChunk, signed: SignedPart | undefined) => {
    const partNumber = chunk.chunkIndex + 1;
    let url = signed;
    for (let attempt = 0; ; attempt++) {
      if (url?.part_number !== partNumber) throw new Error(`Missing signature for part ${partNumber}`);
      assertSafePresignedUrl(url.upload_url, base);
      // Keep the same ciphertext buffer across retries, including when a new signature is obtained.
      const res = await fetchImpl(url.upload_url, {
        method: 'PUT',
        redirect: 'error',
        headers: url.required_headers,
        body: chunk.encryptedChunk,
      }).catch((error) => {
        if (!(error instanceof TypeError) || attempt >= 2) throw error;
        return null;
      });
      if (res?.ok) {
        const etag = res.headers.get('etag');
        if (!etag) throw new Error(`Missing ETag for part ${partNumber}; expose ETag in the storage CORS policy`);
        await res.body?.cancel().catch(() => undefined);
        return { part_number: partNumber, etag };
      }
      if (attempt >= 2 || (res && res.status !== 403 && res.status !== 429 && res.status < 500)) {
        throw new Error(`S3 part ${partNumber} PUT failed: ${res?.status ?? 'network error'}`);
      }
      await res?.body?.cancel().catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 200 * 2 ** attempt + Math.random() * 100));
      if (res?.status === 403) url = (await signParts([chunk], batchSize > 1))[0];
    }
  };

  const completedParts: Array<{ part_number: number; etag: string }> = [];
  let generator: ReturnType<typeof encryptBlobChunks> | undefined;
  let pending: EncryptedBlobChunk[] = [];
  const flush = async () => {
    const chunks = pending;
    pending = [];
    if (!chunks.length) return;
    const upload = batchSize > 1
      ? await signParts(chunks, true).then((signed) => chunks.map((chunk, index) => uploadPart(chunk, signed[index])))
      : chunks.map(async (chunk) => uploadPart(chunk, (await signParts([chunk], false))[0]));
    // Let all started PUTs settle before completing or aborting the storage upload.
    for (const result of await Promise.allSettled(upload)) {
      if (result.status === 'rejected') throw result.reason;
      completedParts.push(result.value);
    }
  };
  const enqueue = async (chunk: EncryptedBlobChunk) => {
    pending.push(chunk);
    if (pending.length === (batchSize > 1 ? batchSize : concurrency)) await flush();
  };

  try {
    if (bufferedChunks) {
      for (const chunk of bufferedChunks) await enqueue(chunk);
    } else {
      const input = singlePass ? exactLength(openStream(), size) : openStream();
      generator = encryptBlobChunks(input, { ...meta, chunkSize, rawKey, noncePrefix });
      while (true) {
        const step = await generator.next();
        if (step.done) {
          if (singlePass) ref = { ...step.value, blob_id: blobId, cipher_sha256: step.value.blob_id };
          else if (ref?.blob_id !== step.value.blob_id) throw new Error('Multipart source changed between passes');
          break;
        }
        await enqueue(step.value);
      }
    }
    await flush();
    if (!ref) throw new Error('Multipart encryption did not produce a blob reference');
    completedParts.sort((a, b) => a.part_number - b.part_number);

    for (let attempt = 0; ; attempt++) {
      const completeChallenge = await buildChallengeHeaders(
        options.auth.rootPrivateJwk, options.auth.rootPublicJwk, base, challengeFetch,
      );
      const response = await fetchImpl(`${base}/blobs/multipart/complete`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...completeChallenge },
        body: JSON.stringify({ blob_id: blobId, upload_id: uploadId, parts: completedParts }),
      }).catch((error) => {
        if (!initialGrant || !(error instanceof TypeError) || attempt >= 2) throw error;
        return null;
      });
      if (response?.ok) break;
      if (!initialGrant || attempt >= 2 || (response && response.status !== 502)) {
        throw new Error(`Multipart complete failed: ${response?.status ?? 'network error'}`);
      }
      await response?.body?.cancel().catch(() => undefined);
      await new Promise((resolve) => setTimeout(resolve, 250 * 2 ** attempt));
    }
    return ref;
  } catch (err) {
    await generator?.return(ref!).catch(() => undefined);
    const abortChallenge = await buildChallengeHeaders(
      options.auth.rootPrivateJwk,
      options.auth.rootPublicJwk,
      base,
      challengeFetch,
    ).catch(() => null);
    if (abortChallenge) {
      await fetchImpl(`${base}/blobs/multipart/abort`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...abortChallenge },
        body: JSON.stringify({ blob_id: blobId, upload_id: uploadId }),
      }).catch(() => undefined);
    }
    throw err;
  }
}

export type ThreadStatus =
  | 'submitted'
  | 'needs_clarification'
  | 'escalated'
  | 'resubmitted'
  | 'accepted';

export type ThreadMessageKind =
  | 'submission'
  | 'validation_report'
  | 'clarification_request'
  | 'handoff'
  | 'acceptance';

export interface ThreadRecord {
  thread_id: string;
  procedure: string;
  participants: string[];
  status: ThreadStatus;
  created_at: number;
  updated_at: number;
}

export interface ThreadMessageItem {
  message_id: string;
  thread_id: string;
  sender_bucket: string;
  kind: ThreadMessageKind;
  envelope: string;
  created_at: number;
}

export interface ThreadAuth {
  rootPrivateJwk: DeliverySigningPrivateJwk;
  rootPublicJwk: DeliverySigningPublicJwk;
}

export async function createDeliveryThread(
  relayBaseUrl: string,
  auth: ThreadAuth,
  input: {
    threadId: string;
    procedure: string;
    participants: string[];
    messageId?: string;
    envelope?: string;
  },
  options: { fetchImpl?: FetchLike } = {},
): Promise<ThreadRecord> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relayBaseUrl);
  const headers = await buildChallengeHeaders(
    auth.rootPrivateJwk,
    auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const res = await fetchImpl(`${base}/threads`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({
      thread_id: input.threadId,
      procedure: input.procedure,
      participants: input.participants,
      ...(input.messageId ? { message_id: input.messageId } : {}),
      ...(input.envelope ? { envelope: input.envelope } : {}),
    }),
  });
  if (!res.ok) {
    throw new Error(`Thread creation failed (${res.status}): ${await res.text()}`);
  }
  const data = (await res.json()) as { thread: ThreadRecord };
  return data.thread;
}

export async function postDeliveryThreadMessage(
  relayBaseUrl: string,
  auth: ThreadAuth,
  input: {
    threadId: string;
    messageId: string;
    kind: ThreadMessageKind;
    envelope: string;
    inviteBucket?: string;
  },
  options: { fetchImpl?: FetchLike } = {},
): Promise<{ thread: ThreadRecord; duplicate: boolean }> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relayBaseUrl);
  const headers = await buildChallengeHeaders(
    auth.rootPrivateJwk,
    auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const res = await fetchImpl(`${base}/threads/message`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify({
      thread_id: input.threadId,
      message_id: input.messageId,
      kind: input.kind,
      envelope: input.envelope,
      ...(input.inviteBucket ? { invite_bucket: input.inviteBucket } : {}),
    }),
  });
  if (!res.ok) {
    throw new Error(`Thread message post failed (${res.status}): ${await res.text()}`);
  }
  const data = (await res.json()) as { thread: ThreadRecord; duplicate: boolean };
  return { thread: data.thread, duplicate: data.duplicate };
}

export async function getDeliveryThread(
  relayBaseUrl: string,
  auth: ThreadAuth,
  threadId: string,
  options: { since?: number; fetchImpl?: FetchLike } = {},
): Promise<{ thread: ThreadRecord; items: ThreadMessageItem[] }> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relayBaseUrl);
  const headers = await buildChallengeHeaders(
    auth.rootPrivateJwk,
    auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const since = options.since ?? 0;
  const res = await fetchImpl(
    `${base}/threads?thread_id=${encodeURIComponent(threadId)}&since=${since}`,
    { headers },
  );
  if (!res.ok) {
    throw new Error(`Thread fetch failed (${res.status}): ${await res.text()}`);
  }
  return (await res.json()) as { thread: ThreadRecord; items: ThreadMessageItem[] };
}

export async function listDeliveryThreads(
  relayBaseUrl: string,
  auth: ThreadAuth,
  options: { status?: ThreadStatus; fetchImpl?: FetchLike } = {},
): Promise<ThreadRecord[]> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const base = normalizeRelayBase(relayBaseUrl);
  const headers = await buildChallengeHeaders(
    auth.rootPrivateJwk,
    auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const qs = options.status ? `?status=${encodeURIComponent(options.status)}` : '';
  const res = await fetchImpl(`${base}/threads/list${qs}`, { headers });
  if (!res.ok) {
    throw new Error(`Thread list failed (${res.status}): ${await res.text()}`);
  }
  const data = (await res.json()) as { items: ThreadRecord[] };
  return data.items;
}

function sortHttpRelays(relays: RelayEndpoint[]): RelayEndpoint[] {
  const httpOnly = relays.filter((r) => !isAdHocDropProvider(r.provider));
  if (httpOnly.length === 0) {
    throw new Error('No HTTP relay endpoints configured for thread operation');
  }
  return [...httpOnly].sort((a, b) => a.priority - b.priority);
}

export async function createDeliveryThreadOnRelays(
  relays: RelayEndpoint[],
  auth: ThreadAuth,
  input: {
    threadId: string;
    procedure: string;
    participants: string[];
    messageId?: string;
    envelope?: string;
  },
  options: { mode?: 'fallback' | 'fanout'; fetchImpl?: FetchLike } = {},
): Promise<{ thread: ThreadRecord; results: Array<{ relay: string; ok: boolean; error?: string }> }> {
  const targets = sortHttpRelays(relays);
  const mode = options.mode ?? 'fallback';

  if (mode === 'fanout') {
    let firstThread: ThreadRecord | null = null;
    const results = await Promise.all(
      targets.map(async (relay) => {
        try {
          const thread = await createDeliveryThread(relay.url, auth, input, { fetchImpl: options.fetchImpl });
          if (!firstThread) firstThread = thread;
          return { relay: relay.url, ok: true };
        } catch (err) {
          return { relay: relay.url, ok: false, error: err instanceof Error ? err.message : String(err) };
        }
      }),
    );
    if (!firstThread) {
      throw new Error(`All relays failed to create thread: ${results.map((r) => r.error).join('; ')}`);
    }
    return { thread: firstThread, results };
  }

  const results: Array<{ relay: string; ok: boolean; error?: string }> = [];
  for (const relay of targets) {
    try {
      const thread = await createDeliveryThread(relay.url, auth, input, { fetchImpl: options.fetchImpl });
      results.push({ relay: relay.url, ok: true });
      return { thread, results };
    } catch (err) {
      results.push({ relay: relay.url, ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  }
  throw new Error(`All relays failed to create thread: ${results.map((r) => r.error).join('; ')}`);
}

export async function postDeliveryThreadMessageOnRelays(
  relays: RelayEndpoint[],
  auth: ThreadAuth,
  input: {
    threadId: string;
    messageId: string;
    kind: ThreadMessageKind;
    envelope: string;
    inviteBucket?: string;
  },
  options: { mode?: 'fallback' | 'fanout'; fetchImpl?: FetchLike } = {},
): Promise<{ thread: ThreadRecord; duplicate: boolean; results: Array<{ relay: string; ok: boolean; duplicate?: boolean; error?: string }> }> {
  const targets = sortHttpRelays(relays);
  const mode = options.mode ?? 'fallback';

  if (mode === 'fanout') {
    let first: { thread: ThreadRecord; duplicate: boolean } | null = null;
    const results = await Promise.all(
      targets.map(async (relay) => {
        try {
          const res = await postDeliveryThreadMessage(relay.url, auth, input, { fetchImpl: options.fetchImpl });
          if (!first) first = res;
          return { relay: relay.url, ok: true, duplicate: res.duplicate };
        } catch (err) {
          return { relay: relay.url, ok: false, error: err instanceof Error ? err.message : String(err) };
        }
      }),
    );
    if (!first) {
      throw new Error(`All relays failed to post thread message: ${results.map((r) => r.error).join('; ')}`);
    }
    const chosen: { thread: ThreadRecord; duplicate: boolean } = first;
    return { thread: chosen.thread, duplicate: chosen.duplicate, results };
  }

  const results: Array<{ relay: string; ok: boolean; duplicate?: boolean; error?: string }> = [];
  for (const relay of targets) {
    try {
      const res = await postDeliveryThreadMessage(relay.url, auth, input, { fetchImpl: options.fetchImpl });
      results.push({ relay: relay.url, ok: true, duplicate: res.duplicate });
      return { thread: res.thread, duplicate: res.duplicate, results };
    } catch (err) {
      results.push({ relay: relay.url, ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  }
  throw new Error(`All relays failed to post thread message: ${results.map((r) => r.error).join('; ')}`);
}

const THREAD_STATUS_RANK: Record<ThreadStatus, number> = {
  submitted: 0,
  needs_clarification: 1,
  escalated: 2,
  resubmitted: 3,
  accepted: 4,
};

export function joinThreadStatus(a: ThreadStatus, b: ThreadStatus): ThreadStatus {
  if (a === 'accepted' || b === 'accepted') return 'accepted';
  return THREAD_STATUS_RANK[b] > THREAD_STATUS_RANK[a] ? b : a;
}

function mergeThreadRecords(a: ThreadRecord, b: ThreadRecord): ThreadRecord {
  const newest = b.updated_at > a.updated_at ? b : a;
  return {
    ...newest,
    participants: Array.from(new Set([...a.participants, ...b.participants])),
    status: joinThreadStatus(a.status, b.status),
    created_at: Math.min(a.created_at, b.created_at),
    updated_at: Math.max(a.updated_at, b.updated_at),
  };
}

export async function getDeliveryThreadFromRelays(
  relays: RelayEndpoint[],
  auth: ThreadAuth,
  threadId: string,
  options: { since?: number; fetchImpl?: FetchLike } = {},
): Promise<{ thread: ThreadRecord; items: ThreadMessageItem[]; errors: Array<{ relay: string; error: string }> }> {
  const targets = sortHttpRelays(relays);
  const errors: Array<{ relay: string; error: string }> = [];
  let mergedThread: ThreadRecord | null = null;
  const seen = new Map<string, ThreadMessageItem>();

  await Promise.all(
    targets.map(async (relay) => {
      try {
        const res = await getDeliveryThread(relay.url, auth, threadId, options);
        mergedThread = mergedThread ? mergeThreadRecords(mergedThread, res.thread) : res.thread;
        for (const item of res.items) {
          if (!seen.has(item.message_id)) {
            seen.set(item.message_id, item);
          }
        }
      } catch (err) {
        errors.push({ relay: relay.url, error: err instanceof Error ? err.message : String(err) });
      }
    }),
  );

  if (!mergedThread) {
    throw new Error(`All relays failed to fetch thread: ${errors.map((e) => e.error).join('; ')}`);
  }
  const items = [...seen.values()].sort((a, b) => a.created_at - b.created_at);
  return { thread: mergedThread, items, errors };
}

export async function listDeliveryThreadsFromRelays(
  relays: RelayEndpoint[],
  auth: ThreadAuth,
  options: { status?: ThreadStatus; fetchImpl?: FetchLike } = {},
): Promise<{ items: ThreadRecord[]; errors: Array<{ relay: string; error: string }> }> {
  const targets = sortHttpRelays(relays);
  const errors: Array<{ relay: string; error: string }> = [];
  const seen = new Map<string, ThreadRecord>();
  let okCount = 0;

  await Promise.all(
    targets.map(async (relay) => {
      try {
        const items = await listDeliveryThreads(relay.url, auth, options);
        okCount += 1;
        for (const t of items) {
          const prev = seen.get(t.thread_id);
          seen.set(t.thread_id, prev ? mergeThreadRecords(prev, t) : t);
        }
      } catch (err) {
        errors.push({ relay: relay.url, error: err instanceof Error ? err.message : String(err) });
      }
    }),
  );

  if (okCount === 0) {
    throw new Error(`All relays failed to list threads: ${errors.map((e) => e.error).join('; ')}`);
  }
  const items = [...seen.values()].sort((a, b) => b.updated_at - a.updated_at);
  return { items, errors };
}

export interface PairwiseIdentityRecord {
  peerKey: string;
  did: string;
  bucket: string;
  rootPrivateJwk: DeliverySigningPrivateJwk;
  rootPublicJwk: DeliverySigningPublicJwk;
  encPrivateJwk: DeliveryPrivateJwk;
  manifest: EndpointManifest;
  active: boolean;
  createdAt: number;
  lastPolledAt: number;
}

export interface PairwiseIdentityStore {
  get(peerKey: string): PairwiseIdentityRecord | null;
  getOrCreate(
    peerKey: string,
    relays: RelayEndpoint[],
    nowMs?: number,
  ): Promise<PairwiseIdentityRecord>;
  setActive(peerKey: string, active: boolean): void;
  list(options?: { activeOnly?: boolean }): PairwiseIdentityRecord[];
}

const DEFAULT_PAIRWISE_STORAGE_KEY = 'sorane.delivery.pairwiseIdentities.v1';

/**
 * Creates a pairwise identity store. Defaults to memory-only (`storage = null`) so private keys
 * are never silently written in plaintext to `localStorage`; pass an encrypted storage adapter
 * when persistence is needed.
 */
export function createPairwiseIdentityStore(
  storage: Pick<Storage, 'getItem' | 'setItem'> | null = null,
  storageKey = DEFAULT_PAIRWISE_STORAGE_KEY,
): PairwiseIdentityStore {
  const targetStorage = storage;
  const entries = new Map<string, PairwiseIdentityRecord>();

  if (targetStorage) {
    try {
      const raw = targetStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as PairwiseIdentityRecord[];
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item && typeof item.peerKey === 'string' && typeof item.did === 'string' && item.manifest) {
              entries.set(item.peerKey, item);
            }
          }
        }
      }
    } catch {
      // Ignore corrupt localStorage entries
    }
  }

  const persist = (): void => {
    if (!targetStorage) return;
    try {
      targetStorage.setItem(storageKey, JSON.stringify(Array.from(entries.values())));
    } catch {
      // Ignore storage quota errors
    }
  };

  return {
    get(peerKey) {
      return entries.get(peerKey) ?? null;
    },
    async getOrCreate(peerKey, relays, nowMs = Date.now()) {
      const existing = entries.get(peerKey);
      if (existing) return existing;
      const signKp = await generateSigningKeyPair();
      const encKp = await generateEncryptionKeyPair('#enc-1');
      const did = didJwkFromPublicJwk(signKp.publicJwk);
      const bucket = await keyHashFromDid(did);
      const manifest = await createSignedManifest({
        rootPrivateJwk: signKp.privateJwk,
        rootPublicJwk: signKp.publicJwk,
        encryptionKeys: [{ id: encKp.id, alg: encKp.alg, publicKeyJwk: encKp.publicJwk }],
        relays,
        seq: 1,
        now: Math.floor(nowMs / 1000),
      });
      const rec: PairwiseIdentityRecord = {
        peerKey,
        did,
        bucket,
        rootPrivateJwk: signKp.privateJwk,
        rootPublicJwk: signKp.publicJwk,
        encPrivateJwk: encKp.privateJwk,
        manifest,
        active: true,
        createdAt: nowMs,
        lastPolledAt: 0,
      };
      entries.set(peerKey, rec);
      persist();
      return rec;
    },
    setActive(peerKey, active) {
      const rec = entries.get(peerKey);
      if (!rec) return;
      rec.active = active;
      persist();
    },
    list(options = {}) {
      const all = Array.from(entries.values());
      return options.activeOnly ? all.filter((r) => r.active) : all;
    },
  };
}

/**
 * Polls active pairwise identities independently (never linking N buckets in a single HTTP request)
 * with bounded concurrency to avoid O(N) connection spikes while preserving metadata unlinkability.
 */
export async function collectPairwiseInboxes(
  store: PairwiseIdentityStore,
  options: {
    peerKeys?: string[];
    activeOnly?: boolean;
    concurrency?: number;
    since?: number;
    fetchImpl?: FetchLike;
    dropAuth?: DropAuthOptions;
    processedStore?: ProcessedEnvelopeStore;
    nowMs?: () => number;
  } = {},
): Promise<Array<{
  peerKey: string;
  did: string;
  items: CollectedInboxItem[];
  errors: Array<{ url: string; error: string }>;
  reackedCount: number;
}>> {
  const candidates = options.peerKeys
    ? options.peerKeys
        .map((k) => store.get(k))
        .filter((r): r is PairwiseIdentityRecord => Boolean(r))
    : store.list({ activeOnly: options.activeOnly ?? true });

  const concurrency = Math.max(1, Math.min(options.concurrency ?? 4, 16));
  const results: Array<{
    peerKey: string;
    did: string;
    items: CollectedInboxItem[];
    errors: Array<{ url: string; error: string }>;
    reackedCount: number;
  }> = [];

  for (let i = 0; i < candidates.length; i += concurrency) {
    const batch = candidates.slice(i, i + concurrency);
    const batchResults = await Promise.all(
      batch.map(async (rec) => {
        const res = await collectInboxFromRelays(
          rec.manifest.relays,
          rec.rootPrivateJwk,
          rec.rootPublicJwk,
          {
            since: options.since ?? rec.lastPolledAt,
            fetchImpl: options.fetchImpl,
            dropAuth: options.dropAuth,
            processedStore: options.processedStore,
            nowMs: options.nowMs,
          },
        );
        rec.lastPolledAt = options.nowMs ? options.nowMs() : Date.now();
        return {
          peerKey: rec.peerKey,
          did: rec.did,
          ...res,
        };
      }),
    );
    results.push(...batchResults);
  }

  return results;
}
