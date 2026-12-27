// SPDX-License-Identifier: MIT OR Apache-2.0
// RFC Token Status List (`application/statuslist+jwt`) builder/verifier symmetric with
// `buildRosterStatusListCwt` / `checkStatusListCwt` in `protocol/mdoc-issuer.ts`,
// plus relying-party SD-JWT presentation + revocation verification and relay publish/fetch helpers.

import { base64UrlDecode, base64UrlEncode, sha256Hex, toArrayBuffer } from './cose-envelope.js';
import {
  buildChallengeHeaders,
  validateSafeHttpsUrl,
  type FetchLike,
} from './delivery-client.js';
import {
  keyHashFromDid,
  publicJwkFromDidJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
} from './delivery-envelope.js';
import {
  listCredentialsRequiringRevocation,
  type Roster,
  type RosterEntry,
} from './roster.js';
import type { SdJwtSigner } from './sdjwt-issuer.js';

export const STATUS_LIST_JWT_TYP = 'statuslist+jwt';
export const STATUS_LIST_JWT_CONTENT_TYPE = 'application/statuslist+jwt';
export const STATUS_LIST_CWT_CONTENT_TYPE = 'application/statuslist+cwt';

const LIST_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const RESERVED_SD_CLAIMS = new Set([
  'iss', 'sub', 'aud', 'iat', 'exp', 'nbf', 'jti', 'vct', 'vct#integrity',
  'cnf', 'status', '_sd_alg', '_sd', '...', '__proto__', 'constructor', 'prototype',
]);

async function zlibCompress(data: Uint8Array): Promise<Uint8Array> {
  const cs = new CompressionStream('deflate');
  const writer = cs.writable.getWriter();
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  await writer.write(copy);
  await writer.close();
  const ab = await new Response(cs.readable).arrayBuffer();
  return new Uint8Array(ab);
}

async function zlibDecompress(compressed: Uint8Array): Promise<Uint8Array> {
  const ds = new DecompressionStream('deflate');
  const writer = ds.writable.getWriter();
  const copy = new Uint8Array(compressed.byteLength);
  copy.set(compressed);
  await writer.write(copy);
  await writer.close();
  const ab = await new Response(ds.readable).arrayBuffer();
  return new Uint8Array(ab);
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(textEncoder.encode(input)));
  return base64UrlEncode(new Uint8Array(digest));
}

function decodeJwtPartJson(part: string, label: string): Record<string, unknown> {
  let raw: Uint8Array;
  try {
    raw = base64UrlDecode(part);
  } catch (cause) {
    throw new Error(`Invalid base64url in ${label}`, { cause });
  }
  const parsed: unknown = JSON.parse(textDecoder.decode(raw));
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} must be a JSON object`);
  }
  return parsed as Record<string, unknown>;
}

function canonicalP256PublicJwk(jwk: JsonWebKey): JsonWebKey {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Expected a P-256 EC public JWK');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

async function verifyEs256JwtSignature(
  signingInput: string,
  signatureB64u: string,
  publicJwk: JsonWebKey,
): Promise<boolean> {
  const sig = base64UrlDecode(signatureB64u);
  if (sig.byteLength !== 64) return false;
  const key = await crypto.subtle.importKey(
    'jwk',
    canonicalP256PublicJwk(publicJwk),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    toArrayBuffer(sig),
    toArrayBuffer(textEncoder.encode(signingInput)),
  );
}

/**
 * Builds and signs a Token Status List JWT (`application/statuslist+jwt`) reflecting both
 * explicitly revoked credentials and entries that entered `auto_revoke_on_statuses`.
 */
export async function buildRosterStatusListJwt(params: {
  signer: SdJwtSigner;
  roster: Pick<Roster, 'credential_templates'>;
  entries: readonly RosterEntry[];
  statusListUrl: string;
  minCapacity?: number;
  nowSec?: number;
  ttlSec?: number;
}): Promise<{ jwt: string; revokedIndices: number[]; capacity: number; expiresAt: number }> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlSec = params.ttlSec ?? 3600;
  if (!Number.isSafeInteger(ttlSec) || ttlSec <= 0) {
    throw new Error('Invalid status list ttlSec');
  }
  const expiresAt = nowSec + ttlSec;

  const autoDue = new Set(
    listCredentialsRequiringRevocation(params.roster, params.entries)
      .map((item) => item.credential.credential_id),
  );

  const revokedIndices = new Set<number>();
  let maxIndex = Math.max(0, (params.minCapacity ?? 64) - 1);

  for (const entry of params.entries) {
    for (const cred of entry.issued_credentials) {
      if (cred.status_list_url !== params.statusListUrl || cred.status_list_index === undefined) continue;
      if (!Number.isSafeInteger(cred.status_list_index) || cred.status_list_index < 0) continue;
      if (cred.status_list_index > maxIndex) maxIndex = cred.status_list_index;
      if (cred.status === 'revoked' || autoDue.has(cred.credential_id)) {
        revokedIndices.add(cred.status_list_index);
      }
    }
  }

  const byteLen = Math.max(8, Math.ceil((maxIndex + 1) / 8));
  const bitstring = new Uint8Array(byteLen);
  for (const idx of revokedIndices) {
    const bytePos = Math.floor(idx / 8);
    const bitShift = idx % 8;
    bitstring[bytePos] |= 1 << bitShift;
  }

  const compressed = await zlibCompress(bitstring);
  const headerB64u = base64UrlEncode(textEncoder.encode(JSON.stringify({
    alg: 'ES256',
    typ: STATUS_LIST_JWT_TYP,
    kid: params.signer.kid,
  })));
  const payloadB64u = base64UrlEncode(textEncoder.encode(JSON.stringify({
    iss: params.signer.issuerDid,
    sub: params.statusListUrl,
    iat: nowSec,
    exp: expiresAt,
    status_list: {
      bits: 1,
      lst: base64UrlEncode(compressed),
    },
  })));

  const signingInput = `${headerB64u}.${payloadB64u}`;
  const sig = await params.signer.signEs256(textEncoder.encode(signingInput));
  if (sig.byteLength !== 64) {
    throw new Error(`Expected 64-byte raw ES256 signature, got ${sig.byteLength}`);
  }

  return {
    jwt: `${signingInput}.${base64UrlEncode(sig)}`,
    revokedIndices: [...revokedIndices].sort((a, b) => a - b),
    capacity: byteLen * 8,
    expiresAt,
  };
}

/**
 * Verifies a Token Status List JWT signature, issuer, subject URI, freshness, and extracts the
 * 1-bit revocation status at `statusIndex` (`0` = active/valid, `1` = revoked).
 */
export async function verifyStatusListJwt(params: {
  jwt: string;
  expectedStatusListUrl: string;
  expectedIssuerDid: string;
  issuerPublicJwk?: JsonWebKey;
  statusIndex: number;
  nowSec?: number;
}): Promise<{ valid: boolean; statusValue: number; iss: string; iat: number; exp: number }> {
  if (!Number.isSafeInteger(params.statusIndex) || params.statusIndex < 0) {
    throw new Error('Invalid statusIndex');
  }
  const parts = params.jwt.trim().split('.');
  if (parts.length !== 3 || parts.some((p) => !p)) {
    throw new Error('Malformed status list JWT');
  }
  const [headerB64u, payloadB64u, sigB64u] = parts;
  const header = decodeJwtPartJson(headerB64u, 'status list JWT header');
  if (header.alg !== 'ES256' || header.typ !== STATUS_LIST_JWT_TYP) {
    throw new Error(`Unsupported status list JWT header (alg=${String(header.alg)}, typ=${String(header.typ)})`);
  }

  const pubJwk = params.issuerPublicJwk ?? publicJwkFromDidJwk(params.expectedIssuerDid);
  const sigOk = await verifyEs256JwtSignature(`${headerB64u}.${payloadB64u}`, sigB64u, pubJwk);
  if (!sigOk) {
    throw new Error('Status list JWT signature verification failed');
  }

  const payload = decodeJwtPartJson(payloadB64u, 'status list JWT payload');
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (payload.iss !== params.expectedIssuerDid) {
    throw new Error('Status list JWT issuer mismatch');
  }
  if (payload.sub !== params.expectedStatusListUrl) {
    throw new Error('Status list JWT subject URI mismatch');
  }
  const iat = payload.iat;
  const exp = payload.exp;
  if (typeof exp !== 'number' || exp <= nowSec || typeof iat !== 'number' || iat > nowSec + 30) {
    throw new Error('Status list JWT timestamp invalid or expired');
  }

  const sl = payload.status_list;
  if (!sl || typeof sl !== 'object' || Array.isArray(sl)) {
    throw new Error('Missing status_list claim');
  }
  const slObj = sl as Record<string, unknown>;
  if (slObj.bits !== 1 || typeof slObj.lst !== 'string' || !slObj.lst) {
    throw new Error('Unsupported status_list format');
  }
  const bitstring = await zlibDecompress(base64UrlDecode(slObj.lst));
  const bytePos = Math.floor(params.statusIndex / 8);
  const bitShift = params.statusIndex % 8;
  if (bytePos >= bitstring.length) {
    throw new Error('Status list index out of range');
  }
  const statusValue = (bitstring[bytePos] >> bitShift) & 1;
  return { valid: statusValue === 0, statusValue, iss: String(payload.iss), iat, exp };
}

/** Fetches a published Token Status List from a relay or HTTPS endpoint without following redirects. */
export async function fetchStatusListFromRelay(params: {
  statusListUrl: string;
  accept?: string;
  fetchImpl?: FetchLike;
}): Promise<{ contentType: string; bytes: Uint8Array; text: string }> {
  const safeUrl = validateSafeHttpsUrl(params.statusListUrl);
  const fetchImpl = params.fetchImpl ?? fetch;
  const res = await fetchImpl(safeUrl.href, {
    method: 'GET',
    redirect: 'error',
    headers: {
      accept: params.accept ?? `${STATUS_LIST_JWT_CONTENT_TYPE}, ${STATUS_LIST_CWT_CONTENT_TYPE}`,
    },
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch status list (HTTP ${res.status})`);
  }
  const bytes = new Uint8Array(await res.arrayBuffer());
  const contentType = (res.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
  const text = contentType === STATUS_LIST_CWT_CONTENT_TYPE ? '' : textDecoder.decode(bytes);
  return { contentType, bytes, text };
}

/** Publishes a signed Token Status List JWT or CWT to a Send relay endpoint using root challenge auth. */
export async function publishStatusListToRelay(params: {
  relayBaseUrl: string;
  ownerDid: string;
  listId: string;
  contentType: typeof STATUS_LIST_JWT_CONTENT_TYPE | typeof STATUS_LIST_CWT_CONTENT_TYPE;
  body: string | Uint8Array;
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk };
  fetchImpl?: FetchLike;
}): Promise<{ url: string; sha256: string; expiresAt: number }> {
  if (!LIST_ID_RE.test(params.listId)) {
    throw new Error(`Invalid status list id: ${params.listId}`);
  }
  const baseUrl = validateSafeHttpsUrl(params.relayBaseUrl);
  const base = baseUrl.href.replace(/\/+$/, '');
  const fetchImpl = params.fetchImpl ?? fetch;
  const ownerBucket = await keyHashFromDid(params.ownerDid);
  const targetUrl = `${base}/status-lists/${ownerBucket}/${params.listId}`;
  const rawBytes = typeof params.body === 'string' ? textEncoder.encode(params.body) : params.body;
  const authHeaders = await buildChallengeHeaders(
    params.auth.rootPrivateJwk,
    params.auth.rootPublicJwk,
    base,
    fetchImpl,
  );
  const res = await fetchImpl(targetUrl, {
    method: 'PUT',
    redirect: 'error',
    headers: {
      'content-type': params.contentType,
      ...authHeaders,
    },
    body: toArrayBuffer(rawBytes),
  });
  if (!res.ok) {
    throw new Error(`Failed to publish status list (HTTP ${res.status})`);
  }
  const json = (await res.json().catch(() => ({}))) as { sha256?: unknown; expires_at?: unknown };
  const sha256 = typeof json.sha256 === 'string' ? json.sha256 : await sha256Hex(rawBytes);
  const expiresAt = typeof json.expires_at === 'number' ? json.expires_at : 0;
  return { url: targetUrl, sha256, expiresAt };
}

/**
 * Verifies a holder-bound selective-disclosure SD-JWT VC presentation (`<jwt>~<discs>~<kb+jwt>`)
 * and checks revocation status via Token Status List JWT (either provided inline or fetched from
 * `status.status_list.uri`). Throws if the credential is invalid, expired, mismatched, or revoked.
 */
export async function verifySdJwtPresentationWithStatusList(params: {
  presentation: string;
  expectedIssuerDid: string;
  issuerPublicJwk?: JsonWebKey;
  expectedAudience: string;
  expectedNonce: string;
  statusListJwt?: string;
  fetchImpl?: FetchLike;
  nowSec?: number;
}): Promise<{
  valid: true;
  vct: string;
  claims: Record<string, unknown>;
  statusCheck?: { uri: string; idx: number; statusValue: number };
}> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const segments = params.presentation.trim().split('~');
  if (segments.length < 2) {
    throw new Error('Malformed SD-JWT presentation');
  }
  const issuerJwt = segments[0];
  const kbJwt = segments[segments.length - 1];
  const disclosures = segments.slice(1, -1).filter((s) => s.length > 0);
  if (!issuerJwt || !kbJwt) {
    throw new Error('SD-JWT presentation requires issuer JWT and key-binding JWT');
  }

  // 1. Verify issuer JWT
  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3 || jwtParts.some((p) => !p)) {
    throw new Error('Malformed issuer JWT in SD-JWT presentation');
  }
  const [headerB64u, payloadB64u, sigB64u] = jwtParts;
  const header = decodeJwtPartJson(headerB64u, 'SD-JWT issuer header');
  if (header.alg !== 'ES256') {
    throw new Error(`Unsupported SD-JWT alg: ${String(header.alg)}`);
  }
  const issuerPubJwk = params.issuerPublicJwk ?? publicJwkFromDidJwk(params.expectedIssuerDid);
  if (!(await verifyEs256JwtSignature(`${headerB64u}.${payloadB64u}`, sigB64u, issuerPubJwk))) {
    throw new Error('SD-JWT issuer signature verification failed');
  }

  const payload = decodeJwtPartJson(payloadB64u, 'SD-JWT issuer payload');
  if (payload.iss !== params.expectedIssuerDid) {
    throw new Error('SD-JWT issuer mismatch');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('SD-JWT credential has expired');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 30) {
    throw new Error('SD-JWT iat is invalid or in the future');
  }
  const vct = typeof payload.vct === 'string' ? payload.vct : '';

  // 2. Reconstruct selectively disclosed claims
  const sdDigests = new Set(
    Array.isArray(payload._sd) ? payload._sd.filter((d): d is string => typeof d === 'string') : [],
  );
  const seenDigests = new Set<string>();
  const claims = new Map<string, unknown>();
  for (const [k, v] of Object.entries(payload)) {
    if (!RESERVED_SD_CLAIMS.has(k)) claims.set(k, v);
  }
  for (const disc of disclosures) {
    const digest = await sha256Base64Url(disc);
    if (!sdDigests.has(digest) || seenDigests.has(digest)) {
      throw new Error('Invalid or duplicate SD-JWT disclosure');
    }
    seenDigests.add(digest);
    const decoded: unknown = JSON.parse(textDecoder.decode(base64UrlDecode(disc)));
    if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[1] !== 'string') {
      throw new Error('Malformed SD-JWT disclosure entry');
    }
    const claimName = decoded[1];
    if (RESERVED_SD_CLAIMS.has(claimName) || claims.has(claimName)) {
      throw new Error(`Disallowed or colliding SD-JWT claim: ${claimName}`);
    }
    claims.set(claimName, decoded[2]);
  }

  // 3. Verify holder Key-Binding JWT (`kb+jwt`)
  const cnf = payload.cnf;
  if (!cnf || typeof cnf !== 'object' || Array.isArray(cnf) || !(cnf as Record<string, unknown>).jwk) {
    throw new Error('SD-JWT credential missing holder cnf.jwk');
  }
  const holderJwk = canonicalP256PublicJwk((cnf as { jwk: JsonWebKey }).jwk);
  const kbParts = kbJwt.split('.');
  if (kbParts.length !== 3 || kbParts.some((p) => !p)) {
    throw new Error('Malformed key-binding JWT');
  }
  const [kbHeaderB64u, kbPayloadB64u, kbSigB64u] = kbParts;
  const kbHeader = decodeJwtPartJson(kbHeaderB64u, 'KB-JWT header');
  if (kbHeader.alg !== 'ES256' || kbHeader.typ !== 'kb+jwt') {
    throw new Error('Invalid KB-JWT header');
  }
  if (!(await verifyEs256JwtSignature(`${kbHeaderB64u}.${kbPayloadB64u}`, kbSigB64u, holderJwk))) {
    throw new Error('KB-JWT signature verification failed');
  }
  const kbPayload = decodeJwtPartJson(kbPayloadB64u, 'KB-JWT payload');
  if (kbPayload.aud !== params.expectedAudience) {
    throw new Error('KB-JWT audience mismatch');
  }
  if (kbPayload.nonce !== params.expectedNonce) {
    throw new Error('KB-JWT nonce mismatch');
  }
  if (typeof kbPayload.iat !== 'number' || kbPayload.iat > nowSec + 60 || nowSec - kbPayload.iat > 300) {
    throw new Error('KB-JWT timestamp out of accepted window');
  }
  const sdJwtWithoutKb = params.presentation.trim().slice(0, params.presentation.trim().length - kbJwt.length);
  const expectedSdHash = await sha256Base64Url(sdJwtWithoutKb);
  if (kbPayload.sd_hash !== expectedSdHash) {
    throw new Error('KB-JWT sd_hash mismatch');
  }

  // 4. Verify Token Status List revocation state when referenced
  let statusCheck: { uri: string; idx: number; statusValue: number } | undefined;
  const statusObj = payload.status;
  if (statusObj && typeof statusObj === 'object' && !Array.isArray(statusObj)) {
    const sl = (statusObj as Record<string, unknown>).status_list;
    if (sl && typeof sl === 'object' && !Array.isArray(sl)) {
      const uri = (sl as Record<string, unknown>).uri;
      const idx = (sl as Record<string, unknown>).idx;
      if (typeof uri === 'string' && typeof idx === 'number') {
        const listJwt = params.statusListJwt
          ?? (await fetchStatusListFromRelay({
            statusListUrl: uri,
            accept: STATUS_LIST_JWT_CONTENT_TYPE,
            fetchImpl: params.fetchImpl,
          })).text;
        const checked = await verifyStatusListJwt({
          jwt: listJwt,
          expectedStatusListUrl: uri,
          expectedIssuerDid: params.expectedIssuerDid,
          issuerPublicJwk: issuerPubJwk,
          statusIndex: idx,
          nowSec,
        });
        if (!checked.valid) {
          throw new Error('Presented SD-JWT credential has been revoked');
        }
        statusCheck = { uri, idx, statusValue: checked.statusValue };
      }
    }
  }

  return {
    valid: true,
    vct,
    claims: Object.fromEntries(claims),
    ...(statusCheck ? { statusCheck } : {}),
  };
}
