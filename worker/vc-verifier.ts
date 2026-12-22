// SPDX-License-Identifier: MIT OR Apache-2.0
// Production Verifiable Credential (SD-JWT / JWT-VC / Domain Linkage) verifier
// for Distributed Document Delivery v2 alias attestation.
// Uses only Web Standard APIs (crypto.subtle) so it runs identically on
// Cloudflare Workers, Firebase Cloud Functions, and Node.js 26 containers.

import { normalizeJapaneseCorporateNumber } from '../protocol/alias-normalization.js';
import {
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  canonicalPublicP256Jwk,
  didJwkFromPublicJwk,
  sha256HexBytes,
} from '../protocol/delivery-verify.js';
import type { JwkKeyEntry } from './oidc-provider.js';
import { validateRelayTargetUri } from './relay-target.js';
import { BodyTooLargeError, readJsonObject } from './request-body.js';

export type TrustedIssuerJwksMap = Record<string, JwkKeyEntry | JwkKeyEntry[]>;

export interface VerifiedAliasVcResult {
  verifiedName?: string;
  orgDomain?: string;
  credentialDigest: string;
  /** The nonce of the SD-JWT key-binding JWT. The caller must check that it issued it (and
   * consume it), which is what makes a presentation single-use. */
  keyBindingNonce?: string;
}

/** What the SD-JWT key-binding JWT must say: the holder presented the credential to this
 * relay (`aud`), just now (`iat`), in answer to a challenge (`nonce`, checked by the caller). */
export interface KeyBindingPolicy {
  audience: string | readonly string[];
  /** How old `iat` may be, in seconds (default 300). */
  maxAgeSec?: number;
}

/** How far in the future a key-binding `iat` may be, for clock skew (seconds). */
const KB_FUTURE_SKEW_SEC = 60;
const KB_DEFAULT_MAX_AGE_SEC = 300;

export interface VerifiedSdJwt {
  claims: Record<string, unknown>;
  keyBindingNonce: string;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function decodeJsonBase64Url<T>(part: string): T {
  const bytes = base64UrlDecodeBytes(part);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

export function parseTrustedIssuerJwksEnv(raw?: string): TrustedIssuerJwksMap | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    return parsed as TrustedIssuerJwksMap;
  } catch {
    return undefined;
  }
}

async function verifyJwtWithKeys(
  signingInput: string,
  signatureB64: string,
  alg: string | undefined,
  kid: string | undefined,
  keys: JwkKeyEntry[],
): Promise<boolean> {
  if (alg !== 'ES256' && alg !== 'RS256' && alg !== 'ML-DSA-65' && alg !== 'ML-DSA-87') {
    throw new Error(`Unsupported VC alg: ${String(alg)}`);
  }
  const candidates = keys.filter((k) => {
    if (kid && k.kid && k.kid !== kid) return false;
    if (alg === 'ES256') return k.kty === 'EC' && k.crv === 'P-256';
    if (alg === 'ML-DSA-65' || alg === 'ML-DSA-87') return k.kty === 'AKP' && k.alg === alg;
    return k.kty === 'RSA';
  });
  if (candidates.length === 0) return false;

  const dataU8 = new TextEncoder().encode(signingInput);
  const sigU8 = base64UrlDecodeBytes(signatureB64);
  if (alg === 'ML-DSA-65' || alg === 'ML-DSA-87') {
    const { canonicalPublicMlDsaJwk, verifyMlDsa65, verifyMlDsa87 } = await import('../protocol/ml-dsa.js');
    for (const jwk of candidates) {
      try {
        const pub = canonicalPublicMlDsaJwk(jwk as { kty?: unknown; alg?: unknown; pub?: unknown });
        const ok = alg === 'ML-DSA-87'
          ? await verifyMlDsa87(dataU8, sigU8, pub)
          : await verifyMlDsa65(dataU8, sigU8, pub);
        if (ok) return true;
      } catch {
        // Try next candidate key
      }
    }
    return false;
  }

  const dataBytes = toArrayBuffer(dataU8);
  const sigBytes = toArrayBuffer(sigU8);

  for (const jwk of candidates) {
    try {
      const key = alg === 'RS256'
        ? await crypto.subtle.importKey(
            'jwk',
            jwk as JsonWebKey,
            { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
            false,
            ['verify'],
          )
        : await crypto.subtle.importKey(
            'jwk',
            jwk as JsonWebKey,
            { name: 'ECDSA', namedCurve: 'P-256' },
            false,
            ['verify'],
          );
      const ok = await crypto.subtle.verify(
        alg === 'RS256'
          ? { name: 'RSASSA-PKCS1-v1_5' }
          : { name: 'ECDSA', hash: 'SHA-256' },
        key,
        sigBytes,
        dataBytes,
      );
      if (ok) return true;
    } catch {
      // Try next candidate key
    }
  }
  return false;
}

function collectSdDigests(obj: unknown, out: Set<string>): void {
  if (!obj || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (const item of obj) collectSdDigests(item, out);
    return;
  }
  const rec = obj as Record<string, unknown>;
  if (Array.isArray(rec._sd)) {
    for (const d of rec._sd) {
      if (typeof d === 'string') out.add(d);
    }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (k !== '_sd') collectSdDigests(v, out);
  }
}

function validateTimeClaims(claims: Record<string, unknown>, nowSec: number): void {
  // A credential without an expiry would attest an alias forever, past any revocation of
  // what it says; the issuers this relay trusts all set one.
  if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp)) {
    throw new Error('VC has no expiry (exp)');
  }
  if (nowSec > claims.exp + 60) {
    throw new Error('VC has expired');
  }
  if (typeof claims.nbf === 'number' && nowSec + 60 < claims.nbf) {
    throw new Error('VC is not yet valid');
  }
}

export interface IssuerDiscoveryOptions {
  /** Allowlisted issuer identifiers (`https://...`, `did:web:...`, or bare hostnames). */
  trustedIssuers?: readonly string[];
  /** Custom fetch implementation for testing or custom runtimes (defaults to globalThis.fetch). */
  fetchImpl?: typeof fetch;
  /** Override cache TTL in milliseconds (default 10 minutes). */
  cacheTtlMs?: number;
}

const DEFAULT_ISSUER_CACHE_TTL_MS = 10 * 60 * 1000;
// A failed discovery is remembered briefly, so a stream of VCs naming a broken or slow issuer does not refetch each time.
const ISSUER_FAILURE_CACHE_TTL_MS = 60 * 1000;
// did documents, OpenID configurations and JWKS are a few KiB; anything far larger is not one.
const MAX_DISCOVERY_DOCUMENT_BYTES = 64 * 1024;
const issuerKeyCache = new Map<string, { keys: JwkKeyEntry[]; expiresAtMs: number }>();
const issuerFailureCache = new Map<string, { message: string; expiresAtMs: number }>();

export function clearIssuerKeyCache(): void {
  issuerKeyCache.clear();
  issuerFailureCache.clear();
}

export function parseTrustedIssuersEnv(raw?: string): string[] | undefined {
  if (!raw || !raw.trim()) return undefined;
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!Array.isArray(parsed)) return undefined;
      const list = parsed
        .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
        .map((item) => item.trim().replace(/\/+$/, ''));
      return list.length > 0 ? list : undefined;
    } catch {
      return undefined;
    }
  }
  const list = trimmed
    .split(',')
    .map((item) => item.trim().replace(/\/+$/, ''))
    .filter(Boolean);
  return list.length > 0 ? list : undefined;
}

function normalizeIssuerIdentifier(iss: string): string {
  return iss.trim().replace(/\/+$/, '');
}

function isIssuerInAllowlist(iss: string, trustedIssuers?: readonly string[]): boolean {
  if (!trustedIssuers || trustedIssuers.length === 0) return false;
  const normalizedIss = normalizeIssuerIdentifier(iss);
  let issHost = '';
  if (normalizedIss.startsWith('https://')) {
    try {
      issHost = new URL(normalizedIss).host.toLowerCase();
    } catch {
      issHost = '';
    }
  } else if (normalizedIss.startsWith('did:web:')) {
    const firstSeg = normalizedIss.slice('did:web:'.length).split(':')[0] ?? '';
    issHost = decodeURIComponent(firstSeg).toLowerCase();
  }

  // A bare hostname entry stands for the host's own issuer only (`https://host` or `did:web:host`). Issuers under a path
  // (`https://host/tenant`, `did:web:host:tenant`) are separate tenants on a shared host and must be listed exactly.
  const issIsHostRoot = normalizedIss.startsWith('https://')
    ? /^https:\/\/[^/?#]+$/.test(normalizedIss)
    : normalizedIss.startsWith('did:web:') && !normalizedIss.slice('did:web:'.length).includes(':');
  for (const rawEntry of trustedIssuers) {
    const entry = normalizeIssuerIdentifier(rawEntry);
    if (!entry) continue;
    if (entry === normalizedIss) return true;
    if (
      issIsHostRoot
      && !entry.includes('://')
      && !entry.startsWith('did:')
      && !entry.includes('/')
      && issHost
      && entry.toLowerCase() === issHost
    ) {
      return true;
    }
  }
  return false;
}

export function resolveDidWebDocumentUrl(did: string): string {
  if (!did.startsWith('did:web:')) {
    throw new Error(`Unsupported DID method for discovery: ${did}`);
  }
  const rest = did.slice('did:web:'.length);
  const parts = rest.split(':').filter((p) => p.length > 0);
  if (parts.length === 0) {
    throw new Error(`Malformed did:web identifier: ${did}`);
  }
  const host = decodeURIComponent(parts[0]);
  const pathSegments = parts.slice(1).map((seg) => encodeURIComponent(decodeURIComponent(seg)));
  const url = pathSegments.length === 0
    ? `https://${host}/.well-known/did.json`
    : `https://${host}/${pathSegments.join('/')}/did.json`;
  const check = validateRelayTargetUri(url);
  if (!check.ok) {
    throw new Error(`Unsafe did:web target URL: ${check.error}`);
  }
  return check.url.toString();
}

async function fetchJsonSafe(url: string, fetchImpl: typeof fetch): Promise<Record<string, unknown> | null> {
  const check = validateRelayTargetUri(url);
  if (!check.ok) {
    throw new Error(`Unsafe issuer discovery URL: ${check.error}`);
  }
  const init: RequestInit = {
    method: 'GET',
    headers: { accept: 'application/json' },
    redirect: 'error',
  };
  if (typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function') {
    init.signal = AbortSignal.timeout(5000);
  }
  const res = await fetchImpl(check.url.toString(), init);
  if (!res.ok) return null;
  try {
    return await readJsonObject(res, MAX_DISCOVERY_DOCUMENT_BYTES);
  } catch (error) {
    if (error instanceof BodyTooLargeError) throw new Error(`Issuer discovery document too large: ${url}`);
    throw error;
  }
}

/** The keys of a did document that may sign credentials: those its `assertionMethod` lists or references. */
function assertionKeysFromDidDocument(didDoc: Record<string, unknown>, did: string): JwkKeyEntry[] {
  const methods = Array.isArray(didDoc.verificationMethod) ? didDoc.verificationMethod : [];
  const byId = new Map<string, { id?: unknown; publicKeyJwk?: unknown }>();
  const absolute = (id: string) => (id.startsWith('#') ? `${did}${id}` : id);
  for (const vm of methods) {
    if (vm && typeof vm === 'object' && typeof (vm as { id?: unknown }).id === 'string') {
      byId.set(absolute((vm as { id: string }).id), vm as { id?: unknown; publicKeyJwk?: unknown });
    }
  }
  const assertion = Array.isArray(didDoc.assertionMethod) ? didDoc.assertionMethod : [];
  const keys: JwkKeyEntry[] = [];
  for (const ref of assertion) {
    const vmObj = typeof ref === 'string' ? byId.get(absolute(ref)) : ref && typeof ref === 'object' ? ref as { id?: unknown; publicKeyJwk?: unknown } : undefined;
    if (!vmObj || !vmObj.publicKeyJwk || typeof vmObj.publicKeyJwk !== 'object') continue;
    // A method must belong to this DID: `did#fragment` (or a relative `#fragment`).
    const vmId = typeof vmObj.id === 'string' ? absolute(vmObj.id) : '';
    if (!vmId.startsWith(`${did}#`)) continue;
    const jwk = vmObj.publicKeyJwk as JwkKeyEntry;
    if (typeof jwk.kty !== 'string') continue;
    keys.push({ ...jwk, ...(typeof jwk.kid === 'string' && jwk.kid ? {} : { kid: vmId }) });
  }
  return keys;
}

function extractJwksKeys(doc: Record<string, unknown>): JwkKeyEntry[] {
  if (!Array.isArray(doc.keys)) return [];
  return doc.keys.filter((k): k is JwkKeyEntry => Boolean(k && typeof k === 'object' && typeof (k as { kty?: unknown }).kty === 'string'));
}

async function fetchIssuerKeysDynamic(iss: string, fetchImpl: typeof fetch): Promise<JwkKeyEntry[]> {
  if (iss.startsWith('did:web:')) {
    const didUrl = resolveDidWebDocumentUrl(iss);
    const didDoc = await fetchJsonSafe(didUrl, fetchImpl);
    if (!didDoc) {
      throw new Error(`Failed to fetch did:web document for ${iss}`);
    }
    if (didDoc.id !== iss) {
      throw new Error(`did:web document id does not match ${iss}`);
    }
    const keys = assertionKeysFromDidDocument(didDoc, iss);
    if (keys.length === 0) {
      throw new Error(`No assertionMethod publicKeyJwk found in did:web document for ${iss}`);
    }
    return keys;
  }

  if (iss.startsWith('https://')) {
    const base = normalizeIssuerIdentifier(iss);
    const oidcDoc = await fetchJsonSafe(`${base}/.well-known/openid-configuration`, fetchImpl).catch(() => null);
    if (oidcDoc && typeof oidcDoc.jwks_uri === 'string' && oidcDoc.jwks_uri.trim()) {
      // The configuration must be this issuer's own (OpenID Connect Discovery 1.0, section 4.3).
      if (typeof oidcDoc.issuer !== 'string' || normalizeIssuerIdentifier(oidcDoc.issuer) !== base) {
        throw new Error(`OpenID configuration issuer does not match ${iss}`);
      }
      const jwksUri = oidcDoc.jwks_uri.trim();
      let jwksUrl: URL;
      let baseUrl: URL;
      try {
        jwksUrl = new URL(jwksUri);
        baseUrl = new URL(base);
      } catch {
        throw new Error(`Invalid jwks_uri for ${iss}`);
      }
      const jwksHost = jwksUrl.hostname.toLowerCase();
      const baseHost = baseUrl.hostname.toLowerCase();
      const sameOrSubdomain = jwksHost === baseHost || jwksHost.endsWith(`.${baseHost}`);
      if (jwksUrl.protocol !== 'https:' || !sameOrSubdomain || (jwksUrl.port && jwksUrl.port !== '443')) {
        throw new Error(`Unsafe issuer discovery URL: OpenID configuration jwks_uri origin mismatch for ${iss}`);
      }
      const jwksDoc = await fetchJsonSafe(jwksUri, fetchImpl);
      const keys = jwksDoc ? extractJwksKeys(jwksDoc) : [];
      if (keys.length > 0) return keys;
    }
    const jwksDoc = await fetchJsonSafe(`${base}/.well-known/jwks.json`, fetchImpl);
    const keys = jwksDoc ? extractJwksKeys(jwksDoc) : [];
    if (keys.length > 0) return keys;
    throw new Error(`No JWKS keys discovered for ${iss}`);
  }

  throw new Error(`Issuer does not support dynamic discovery: ${iss}`);
}

async function resolveTrustedKeysForIssuer(
  iss: unknown,
  trustedIssuerJwks: TrustedIssuerJwksMap | undefined,
  discovery: IssuerDiscoveryOptions | undefined,
  nowMs: number,
): Promise<JwkKeyEntry[]> {
  if (typeof iss !== 'string' || !iss.trim()) {
    throw new Error('Missing VC issuer (iss)');
  }
  const normalizedIss = normalizeIssuerIdentifier(iss);
  const staticEntry = trustedIssuerJwks?.[iss] ?? trustedIssuerJwks?.[normalizedIss];
  if (staticEntry) {
    return Array.isArray(staticEntry) ? staticEntry : [staticEntry];
  }

  if (!isIssuerInAllowlist(normalizedIss, discovery?.trustedIssuers)) {
    throw new Error(`Untrusted VC issuer: ${iss}`);
  }

  const cacheTtlMs = discovery?.cacheTtlMs ?? DEFAULT_ISSUER_CACHE_TTL_MS;
  const cached = issuerKeyCache.get(normalizedIss);
  if (cached && cached.expiresAtMs > nowMs && cacheTtlMs > 0) {
    return cached.keys;
  }

  const fetchImpl = discovery?.fetchImpl ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') {
    throw new Error('Fetch implementation unavailable for issuer discovery');
  }
  const failed = issuerFailureCache.get(normalizedIss);
  if (failed && failed.expiresAtMs > nowMs && cacheTtlMs > 0) {
    throw new Error(failed.message);
  }
  let keys: JwkKeyEntry[];
  try {
    keys = await fetchIssuerKeysDynamic(normalizedIss, fetchImpl);
  } catch (error) {
    if (cacheTtlMs > 0) {
      const message = error instanceof Error ? error.message : String(error);
      if (issuerFailureCache.size >= 256) issuerFailureCache.clear();
      issuerFailureCache.set(normalizedIss, { message, expiresAtMs: nowMs + ISSUER_FAILURE_CACHE_TTL_MS });
    }
    throw error;
  }
  issuerFailureCache.delete(normalizedIss);
  if (cacheTtlMs > 0) {
    if (issuerKeyCache.size >= 256) issuerKeyCache.clear();
    issuerKeyCache.set(normalizedIss, { keys, expiresAtMs: nowMs + cacheTtlMs });
  }
  return keys;
}

const FORBIDDEN_DISCLOSURE_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  '_sd',
  '_sd_alg',
  'iss',
  'sub',
  'exp',
  'nbf',
  'iat',
  'cnf',
]);

export async function verifySdJwtCredential(
  sdJwtCompact: string,
  expectedHolderDid: string,
  trustedIssuerJwks: TrustedIssuerJwksMap,
  keyBinding: KeyBindingPolicy,
  nowSec = Math.floor(Date.now() / 1000),
  discovery?: IssuerDiscoveryOptions,
): Promise<VerifiedSdJwt> {
  return verifyBoundSdJwt(sdJwtCompact, trustedIssuerJwks, keyBinding, nowSec, { expectedHolderDid, discovery });
}

/** For an OID4VP presentation without a pre-registered holder DID. The key in the
 * trusted issuer's credential is still required to sign the fresh key-binding JWT. */
export async function verifySdJwtPresentation(
  sdJwtCompact: string,
  trustedIssuerJwks: TrustedIssuerJwksMap,
  keyBinding: KeyBindingPolicy,
  nowSec: number,
): Promise<VerifiedSdJwt> {
  return verifyBoundSdJwt(sdJwtCompact, trustedIssuerJwks, keyBinding, nowSec);
}

async function verifyBoundSdJwt(
  sdJwtCompact: string,
  trustedIssuerJwks: TrustedIssuerJwksMap,
  keyBinding: KeyBindingPolicy,
  nowSec: number,
  holder?: { expectedHolderDid: string; discovery?: IssuerDiscoveryOptions },
): Promise<VerifiedSdJwt> {
  const segments = sdJwtCompact.split('~');
  const issuerJwt = segments[0] ?? '';
  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3) {
    throw new Error('Malformed SD-JWT compact string');
  }
  const [headerPart, payloadPart, sigPart] = jwtParts;
  const header = decodeJsonBase64Url<{ alg?: string; kid?: string }>(headerPart);
  const claims = decodeJsonBase64Url<Record<string, unknown>>(payloadPart);

  const issuerKeys = await resolveTrustedKeysForIssuer(claims.iss, trustedIssuerJwks, holder?.discovery, nowSec * 1000);
  const sigOk = await verifyJwtWithKeys(
    `${headerPart}.${payloadPart}`,
    sigPart,
    header.alg,
    header.kid,
    issuerKeys,
  );
  if (!sigOk) {
    throw new Error('SD-JWT issuer signature verification failed');
  }
  validateTimeClaims(claims, nowSec);

  const cnf = claims.cnf as { jwk?: { kty?: string; crv?: string; x?: string; y?: string; alg?: string; pub?: string } } | undefined;
  if (!cnf?.jwk) {
    throw new Error('SD-JWT missing holder-binding cnf.jwk');
  }
  const holderJwk = cnf.jwk.kty === 'AKP'
    ? (await import('../protocol/ml-dsa.js')).canonicalPublicMlDsaJwk(cnf.jwk)
    : canonicalPublicP256Jwk(cnf.jwk);
  if (holder) {
    const holderDid = didJwkFromPublicJwk(holderJwk);
    if (holderDid !== holder.expectedHolderDid) {
      throw new Error(`VC holder-binding mismatch: expected ${holder.expectedHolderDid}, got ${holderDid}`);
    }
  }

  const trailing = segments.slice(1);
  let kbJwt: string | null = null;
  let disclosureSegments = trailing;
  const lastSeg = trailing[trailing.length - 1] ?? '';
  if (lastSeg && lastSeg.split('.').length === 3) {
    kbJwt = lastSeg;
    disclosureSegments = trailing.slice(0, -1);
  }
  const disclosures = disclosureSegments.filter((s) => s.length > 0);

  // Only allow disclosures referenced by top-level `_sd` or `credentialSubject._sd`
  // to populate merged top-level claims, preventing arbitrary nested `_sd` objects from spoofing top-level claims.
  const allowedTopSdDigests = new Set<string>();
  if (Array.isArray(claims._sd)) {
    for (const d of claims._sd) {
      if (typeof d === 'string') allowedTopSdDigests.add(d);
    }
  }
  const credSubObj = claims.credentialSubject && typeof claims.credentialSubject === 'object' && !Array.isArray(claims.credentialSubject)
    ? (claims.credentialSubject as Record<string, unknown>)
    : null;
  if (credSubObj && Array.isArray(credSubObj._sd)) {
    for (const d of credSubObj._sd) {
      if (typeof d === 'string') allowedTopSdDigests.add(d);
    }
  }
  const allSdDigests = new Set<string>();
  collectSdDigests(claims, allSdDigests);

  const mergedClaims: Record<string, unknown> = Object.assign(Object.create(null), claims);
  if (credSubObj) {
    for (const [k, v] of Object.entries(credSubObj)) {
      if (!FORBIDDEN_DISCLOSURE_KEYS.has(k)) {
        mergedClaims[k] = v;
      }
    }
  }

  const seenDigests = new Set<string>();
  for (const rawDisclosure of disclosures) {
    const hashBytes = new Uint8Array(
      await crypto.subtle.digest('SHA-256', toArrayBuffer(new TextEncoder().encode(rawDisclosure))),
    );
    const digest = base64UrlEncodeBytes(hashBytes);
    if (!allSdDigests.has(digest)) {
      throw new Error('SD-JWT disclosure digest mismatch');
    }
    if (seenDigests.has(digest)) {
      throw new Error('Duplicate SD-JWT disclosure');
    }
    seenDigests.add(digest);
    const decoded = decodeJsonBase64Url<unknown>(rawDisclosure);
    if (!Array.isArray(decoded) || decoded.length !== 3 || typeof decoded[1] !== 'string') {
      throw new Error('Malformed SD-JWT disclosure');
    }
    const claimName = decoded[1];
    if (FORBIDDEN_DISCLOSURE_KEYS.has(claimName)) {
      throw new Error(`Forbidden SD-JWT disclosure claim name: ${claimName}`);
    }
    if (allowedTopSdDigests.has(digest)) {
      mergedClaims[claimName] = decoded[2];
    }
  }

  // The key-binding JWT is what shows that the holder (not whoever copied the credential)
  // presents it, here and now; without it a leaked SD-JWT could be replayed.
  if (!kbJwt) {
    throw new Error('SD-JWT key-binding JWT is required');
  }
  {
    const kbParts = kbJwt.split('.');
    const kbHeader = decodeJsonBase64Url<{ alg?: string; typ?: string }>(kbParts[0]);
    if (kbHeader.typ !== 'kb+jwt') {
      throw new Error('SD-JWT key-binding JWT must have typ kb+jwt');
    }
    if (kbHeader.alg !== 'ES256' && kbHeader.alg !== 'ML-DSA-65') {
      throw new Error(`Unsupported key-binding alg: ${String(kbHeader.alg)}`);
    }
    const kbClaims = decodeJsonBase64Url<Record<string, unknown>>(kbParts[1]);
    const kbOk = await verifyJwtWithKeys(
      `${kbParts[0]}.${kbParts[1]}`,
      kbParts[2],
      kbHeader.alg,
      undefined,
      [holderJwk as unknown as JwkKeyEntry],
    );
    if (!kbOk) {
      throw new Error('SD-JWT key-binding signature verification failed');
    }
    const presentedWithoutKb = `${[issuerJwt, ...disclosures].join('~')}~`;
    const expectedSdHashBytes = new Uint8Array(
      await crypto.subtle.digest('SHA-256', toArrayBuffer(new TextEncoder().encode(presentedWithoutKb))),
    );
    const expectedSdHash = base64UrlEncodeBytes(expectedSdHashBytes);
    if (kbClaims.sd_hash !== expectedSdHash) {
      throw new Error('SD-JWT kb-jwt sd_hash mismatch');
    }
    const audiences = typeof keyBinding.audience === 'string' ? [keyBinding.audience] : keyBinding.audience;
    if (typeof kbClaims.aud !== 'string' || !audiences.includes(kbClaims.aud)) {
      throw new Error('SD-JWT kb-jwt aud mismatch');
    }
    const maxAge = keyBinding.maxAgeSec ?? KB_DEFAULT_MAX_AGE_SEC;
    if (
      typeof kbClaims.iat !== 'number'
      || !Number.isFinite(kbClaims.iat)
      || kbClaims.iat > nowSec + KB_FUTURE_SKEW_SEC
      || kbClaims.iat < nowSec - maxAge
    ) {
      throw new Error('SD-JWT kb-jwt iat is missing or not recent');
    }
    if (typeof kbClaims.nonce !== 'string' || !kbClaims.nonce) {
      throw new Error('SD-JWT kb-jwt nonce is missing');
    }
    return { claims: mergedClaims, keyBindingNonce: kbClaims.nonce };
  }
}

export async function verifyJwtVcCredential(
  jwtCompact: string,
  expectedHolderDid: string,
  trustedIssuerJwks: TrustedIssuerJwksMap,
  nowSec = Math.floor(Date.now() / 1000),
  discovery?: IssuerDiscoveryOptions,
): Promise<Record<string, unknown>> {
  const parts = jwtCompact.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT-VC string');
  }
  const [headerPart, payloadPart, sigPart] = parts;
  const header = decodeJsonBase64Url<{ alg?: string; kid?: string }>(headerPart);
  const claims = decodeJsonBase64Url<Record<string, unknown>>(payloadPart);

  const issuerKeys = await resolveTrustedKeysForIssuer(claims.iss, trustedIssuerJwks, discovery, nowSec * 1000);
  const sigOk = await verifyJwtWithKeys(
    `${headerPart}.${payloadPart}`,
    sigPart,
    header.alg,
    header.kid,
    issuerKeys,
  );
  if (!sigOk) {
    throw new Error('JWT-VC issuer signature verification failed');
  }
  validateTimeClaims(claims, nowSec);

  const merged: Record<string, unknown> = { ...claims };
  const vcObj = (claims.vc && typeof claims.vc === 'object') ? (claims.vc as Record<string, unknown>) : null;
  const credSub = (vcObj?.credentialSubject ?? claims.credentialSubject) as Record<string, unknown> | undefined;
  if (credSub && typeof credSub === 'object') {
    Object.assign(merged, credSub);
  }

  const cnf = claims.cnf as { jwk?: { kty?: string; crv?: string; x?: string; y?: string } } | undefined;
  if (cnf?.jwk) {
    const holderDid = didJwkFromPublicJwk(canonicalPublicP256Jwk(cnf.jwk));
    if (holderDid !== expectedHolderDid) {
      throw new Error(`VC holder-binding mismatch: expected ${expectedHolderDid}, got ${holderDid}`);
    }
  } else {
    const subDid = typeof merged.id === 'string' ? merged.id : (typeof claims.sub === 'string' ? claims.sub : '');
    if (subDid !== expectedHolderDid) {
      throw new Error(`VC subject mismatch: expected ${expectedHolderDid}, got ${subDid || 'none'}`);
    }
  }

  return merged;
}

export async function verifyAliasVcAttestation(input: {
  aliasKey: string;
  did: string;
  attestation: Record<string, unknown>;
  trustedIssuerJwks?: TrustedIssuerJwksMap;
  trustedIssuers?: readonly string[];
  issuerFetch?: typeof fetch;
  /** The `aud` an SD-JWT key-binding JWT must name (this relay). */
  keyBindingAudience?: string | readonly string[];
  nowSec?: number;
  acceptedVcTypes?: readonly string[];
}): Promise<VerifiedAliasVcResult> {
  const credential = typeof input.attestation.credential === 'string' ? input.attestation.credential.trim() : '';
  if (!credential) {
    throw new Error('Missing VC credential');
  }
  const hasStaticJwks = Boolean(input.trustedIssuerJwks && Object.keys(input.trustedIssuerJwks).length > 0);
  const hasDynamicIssuers = Boolean(input.trustedIssuers && input.trustedIssuers.length > 0);
  if (!hasStaticJwks && !hasDynamicIssuers) {
    throw new Error('No trusted VC issuer JWKS or issuers configured');
  }

  const discovery: IssuerDiscoveryOptions | undefined = hasDynamicIssuers
    ? { trustedIssuers: input.trustedIssuers, fetchImpl: input.issuerFetch }
    : undefined;
  const staticJwks = input.trustedIssuerJwks ?? {};
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const format = input.attestation.format;
  let claims: Record<string, unknown>;
  let keyBindingNonce: string | undefined;
  if (format === 'sd-jwt' || credential.includes('~')) {
    const audience = input.keyBindingAudience;
    if (!audience || (typeof audience !== 'string' && audience.length === 0)) {
      throw new Error('No key-binding audience configured');
    }
    const verified = await verifySdJwtCredential(
      credential,
      input.did,
      staticJwks,
      { audience },
      nowSec,
      discovery,
    );
    claims = verified.claims;
    keyBindingNonce = verified.keyBindingNonce;
  } else {
    claims = await verifyJwtVcCredential(credential, input.did, staticJwks, nowSec, discovery);
  }

  if (input.acceptedVcTypes?.length &&
    (typeof claims.vct !== 'string' || !input.acceptedVcTypes.includes(claims.vct))) {
    throw new Error('Credential type is not accepted');
  }

  if (input.aliasKey.startsWith('corp:jp:')) {
    const [expectedCorp, department] = input.aliasKey.slice('corp:jp:'.length).split('#');
    if (department && claims.alias_key !== input.aliasKey) throw new Error('VC must bind the exact department alias');
    const rawCorp = claims.corporate_number
      ?? claims.company_number
      ?? claims.corp_id
      ?? claims.legal_entity_id;
    if (typeof rawCorp === 'string') {
      const normalizedCorp = normalizeJapaneseCorporateNumber(rawCorp);
      if (normalizedCorp !== expectedCorp) {
        throw new Error(`VC corporate_number mismatch: expected ${expectedCorp}, got ${normalizedCorp}`);
      }
    } else if (rawCorp != null || claims.alias_key !== input.aliasKey) {
      throw new Error('VC missing corporate_number claim for corp:jp alias');
    }
  } else if (input.aliasKey.startsWith('google:hd:')) {
    const expectedDomain = input.aliasKey.slice('google:hd:'.length).toLowerCase();
    const rawDomain = claims.org_domain ?? claims.domain ?? claims.hd;
    if (typeof rawDomain !== 'string' || rawDomain.trim().toLowerCase() !== expectedDomain) {
      throw new Error('VC domain claim mismatch for google:hd alias');
    }
  } else if (input.aliasKey.startsWith('web:')) {
    const domain = claims.org_domain ?? claims.domain;
    if (typeof domain !== 'string' || domain.trim().toLowerCase() !== input.aliasKey.slice(4)) {
      throw new Error('VC domain claim mismatch for web alias');
    }
  } else if (!input.aliasKey.startsWith('oid4vp:')) {
    // A blind alias is a keyed hash the relay cannot recompute, so the credential itself must
    // name it; otherwise any credential of the holder would vouch for any blind alias.
    if (claims.alias_key !== input.aliasKey) {
      throw new Error('VC does not bind this alias (alias_key)');
    }
  }

  const verifiedName = typeof claims.legal_name === 'string'
    ? claims.legal_name
    : typeof claims.company_name === 'string'
      ? claims.company_name
      : typeof claims.name === 'string'
        ? claims.name
        : typeof claims.display_name === 'string'
          ? claims.display_name
          : (typeof claims.family_name === 'string' && typeof claims.given_name === 'string')
            ? `${claims.family_name} ${claims.given_name}`
            : (typeof claims.surname === 'string' && typeof claims.given_names === 'string')
              ? `${claims.surname} ${claims.given_names}`
              : undefined;

  const rawOrgDomain = claims.org_domain ?? claims.domain ?? claims.hd;
  const orgDomain = typeof rawOrgDomain === 'string' && rawOrgDomain.trim()
    ? rawOrgDomain.trim().toLowerCase()
    : undefined;

  const credentialDigest = await sha256HexBytes(new TextEncoder().encode(credential));
  return {
    verifiedName,
    orgDomain,
    credentialDigest,
    ...(keyBindingNonce ? { keyBindingNonce } : {}),
  };
}

export function extractTenantDomainsAndIssuers(
  tenantId?: string,
  orgDomain?: string,
): { issuers: string[]; domains: string[] } {
  const issuers = new Set<string>();
  const domains = new Set<string>();
  const addDomain = (d: string) => {
    const clean = d.trim().toLowerCase().replace(/\/+$/, '');
    if (!clean || clean.includes('/') || clean.includes(' ')) return;
    domains.add(clean);
    issuers.add(`did:web:${clean}`);
    issuers.add(`https://${clean}`);
  };
  if (orgDomain) addDomain(orgDomain);
  if (tenantId) {
    const t = tenantId.trim();
    if (t.startsWith('did:web:')) {
      issuers.add(t.replace(/\/+$/, ''));
      const firstSeg = t.slice('did:web:'.length).split(':')[0] ?? '';
      try {
        addDomain(decodeURIComponent(firstSeg));
      } catch {
        addDomain(firstSeg);
      }
    } else if (t.startsWith('https://')) {
      issuers.add(t.replace(/\/+$/, ''));
      try {
        addDomain(new URL(t).host);
      } catch {
        // ignore malformed URL
      }
    } else if (t.startsWith('google:hd:')) {
      addDomain(t.slice('google:hd:'.length));
    } else if (t.startsWith('org:')) {
      addDomain(t.slice('org:'.length));
    } else if (t.includes('.')) {
      addDomain(t);
    }
  }
  return { issuers: [...issuers], domains: [...domains] };
}

// A tenant bearer JWT is a proof of possession only if it is fresh and used once: it must say when it was made (iat),
// live at most TENANT_JWT_MAX_LIFETIME_SEC (5 minutes, the relay's challenge TTL), and carry a jti the relay has not seen.
export const TENANT_JWT_MAX_LIFETIME_SEC = 300;
const TENANT_JWT_CLOCK_SKEW_SEC = 60;
const TENANT_JWT_JTI_RE = /^[\x21-\x7e]{16,256}$/;
const TENANT_JWT_REPLAY_CACHE_MAX = 10_000;

/** Remembers used jti values until their token expires. `claim` returns false when the key was already used. */
export interface TenantJwtReplayCache {
  claim(key: string, expiresAtSec: number, nowSec: number): boolean | Promise<boolean>;
}

// Per isolate: a token replayed to another isolate within its (at most 5-minute) lifetime is not caught.
export function createTenantJwtReplayCache(maxEntries = TENANT_JWT_REPLAY_CACHE_MAX): TenantJwtReplayCache {
  const seen = new Map<string, number>();
  return {
    claim(key, expiresAtSec, nowSec) {
      const known = seen.get(key);
      if (known !== undefined && known >= nowSec) return false;
      if (seen.size >= maxEntries) {
        for (const [k, exp] of seen) {
          if (exp < nowSec) seen.delete(k);
        }
        // Still full of live tokens: drop the oldest insertions (Map keeps insertion order).
        for (const k of seen.keys()) {
          if (seen.size < maxEntries) break;
          seen.delete(k);
        }
      }
      seen.delete(key);
      seen.set(key, expiresAtSec);
      return true;
    },
  };
}

const defaultTenantJwtReplayCache = createTenantJwtReplayCache();

function validateTenantJwtFreshness(claims: Record<string, unknown>, nowSec: number): number {
  const { iat, exp } = claims;
  if (typeof iat !== 'number' || !Number.isFinite(iat) || typeof exp !== 'number' || !Number.isFinite(exp)) {
    throw new Error('tenant JWT needs iat and exp');
  }
  if (iat > nowSec + TENANT_JWT_CLOCK_SKEW_SEC) throw new Error('tenant JWT issued in the future');
  if (exp <= iat || exp - iat > TENANT_JWT_MAX_LIFETIME_SEC) throw new Error('tenant JWT lifetime too long');
  if (typeof claims.jti !== 'string' || !TENANT_JWT_JTI_RE.test(claims.jti)) throw new Error('tenant JWT needs a jti');
  return exp;
}

export async function verifyTenantBearerJwt(input: {
  token: string;
  tenantId?: string;
  orgDomain?: string;
  audience: string | readonly string[];
  trustedIssuerJwks?: TrustedIssuerJwksMap;
  fetchImpl?: typeof fetch;
  allowDynamicDiscovery?: boolean;
  nowSec?: number;
  replayCache?: TenantJwtReplayCache;
}): Promise<{ issuer: string; sub?: string } | null> {
  const parts = input.token.split('.');
  if (parts.length !== 3) return null;

  let header: { alg?: string; kid?: string };
  let claims: Record<string, unknown>;
  try {
    header = decodeJsonBase64Url<{ alg?: string; kid?: string }>(parts[0]);
    claims = decodeJsonBase64Url<Record<string, unknown>>(parts[1]);
  } catch {
    return null;
  }

  if (typeof claims.iss !== 'string' || !claims.iss.trim()) return null;
  const normalizedIss = normalizeIssuerIdentifier(claims.iss);
  const { issuers } = extractTenantDomainsAndIssuers(input.tenantId, input.orgDomain);
  if (!issuers.includes(normalizedIss)) return null;

  const expectedAuds = typeof input.audience === 'string' ? [input.audience] : [...input.audience];
  const aud = claims.aud;
  const audMatch = Array.isArray(aud)
    ? aud.some((a) => typeof a === 'string' && expectedAuds.includes(a))
    : typeof aud === 'string' && expectedAuds.includes(aud);
  if (!audMatch) return null;

  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  try {
    validateTimeClaims(claims, nowSec);
    const exp = validateTenantJwtFreshness(claims, nowSec);
    const discovery = input.allowDynamicDiscovery === false
      ? undefined
      : { trustedIssuers: issuers, fetchImpl: input.fetchImpl };
    const keys = await resolveTrustedKeysForIssuer(
      normalizedIss,
      input.trustedIssuerJwks,
      discovery,
      nowSec * 1000,
    );
    const sigOk = await verifyJwtWithKeys(
      `${parts[0]}.${parts[1]}`,
      parts[2],
      header.alg,
      header.kid,
      keys,
    );
    if (!sigOk) return null;
    // Only signed tokens reach the cache, so nobody but the issuer can fill it.
    const cache = input.replayCache ?? defaultTenantJwtReplayCache;
    if (!await cache.claim(`${normalizedIss}\n${claims.jti as string}`, exp + TENANT_JWT_CLOCK_SKEW_SEC, nowSec)) return null;
    return {
      issuer: normalizedIss,
      sub: typeof claims.sub === 'string' ? claims.sub : undefined,
    };
  } catch {
    return null;
  }
}
