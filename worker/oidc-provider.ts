// SPDX-License-Identifier: MIT OR Apache-2.0
// Generic OpenID Connect (OIDC) Relying Party verification module for Distributed Document Delivery.
// Supports Google Account / Google Workspace (hd claim) first, and is designed to plug in
// g-Biz ID and Digital Authentication Service with provider configuration alone.

import { normalizeJapaneseCorporateNumber } from '../protocol/alias-normalization.js';
import { base64UrlDecodeBytes, base64UrlEncodeBytes } from '../protocol/delivery-verify.js';
import type { FetchLike } from './git-provider.js';
import { readJsonObject } from './request-body.js';

export type OidcProviderKind = 'google' | 'gbizid' | 'digital-auth' | 'oidc';
export type GbizAccountType = 'prime' | 'member' | 'entry';

export function extractGbizAccountType(claims: Record<string, unknown>): GbizAccountType | undefined {
  const primary = parseGbizRole(claims.gbizid_account_type);
  const secondary = parseGbizRole(claims.account_type);
  if ('gbizid_account_type' in claims && 'account_type' in claims && primary !== secondary) return undefined;
  return primary ?? secondary;
}

function parseGbizRole(raw: unknown): GbizAccountType | undefined {
  if (typeof raw !== 'string') return undefined;
  const norm = raw.trim().toLowerCase();
  if (norm === 'prime' || norm === 'プライム') return 'prime';
  if (norm === 'member' || norm === 'メンバー') return 'member';
  if (norm === 'entry' || norm === 'エントリー') return 'entry';
  return undefined;
}

export interface OidcProviderPreset {
  kind: OidcProviderKind;
  issuer: string;
  acceptedIssuers: string[];
  authorizeEndpoint: string;
  tokenEndpoint: string;
  jwksUri: string;
}

export interface JwkKeyEntry extends Record<string, unknown> {
  kid?: string;
  kty: string;
  alg?: string;
  use?: string;
  n?: string;
  e?: string;
  crv?: string;
  x?: string;
  y?: string;
}

export interface OidcJwks {
  keys: JwkKeyEntry[];
}

export interface VerifiedOidcIdentity {
  provider: OidcProviderKind;
  issuer: string;
  sub: string;
  subject: string;
  username: string;
  displayName: string;
  email?: string;
  orgDomain?: string;
  corporateNumber?: string;
  accountType?: GbizAccountType;
}

export const GOOGLE_OIDC_PRESET: OidcProviderPreset = {
  kind: 'google',
  issuer: 'https://accounts.google.com',
  acceptedIssuers: ['https://accounts.google.com', 'accounts.google.com'],
  authorizeEndpoint: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenEndpoint: 'https://oauth2.googleapis.com/token',
  jwksUri: 'https://www.googleapis.com/oauth2/v3/certs',
};

const oidcJwksCache = new Map<string, { jwks: OidcJwks; expiresAtMs: number }>();

export function buildOidcAuthorizeUrl(
  preset: Pick<OidcProviderPreset, 'authorizeEndpoint'>,
  params: {
    clientId: string;
    redirectUri: string;
    state: string;
    nonce: string;
    scope?: string;
    codeChallenge?: string;
    hostedDomain?: string;
  },
): string {
  const url = new URL(preset.authorizeEndpoint);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', params.clientId);
  url.searchParams.set('redirect_uri', params.redirectUri);
  url.searchParams.set('scope', params.scope ?? 'openid email profile');
  url.searchParams.set('state', params.state);
  url.searchParams.set('nonce', params.nonce);
  if (params.codeChallenge) {
    url.searchParams.set('code_challenge', params.codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
  }
  if (params.hostedDomain) {
    url.searchParams.set('hd', params.hostedDomain);
  }
  return url.toString();
}

function decodeJwtPart<T>(part: string): T {
  const bytes = base64UrlDecodeBytes(part);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export async function verifyJwtSignature(
  signingInput: string,
  signatureB64: string,
  header: { alg?: string; kid?: string },
  jwks: OidcJwks,
): Promise<void> {
  const alg = header.alg;
  if (alg !== 'RS256' && alg !== 'ES256') {
    throw new Error(`Unsupported OIDC ID Token alg: ${String(alg)}`);
  }

  const candidates = jwks.keys.filter((k) => {
    if ((header.kid && k.kid !== header.kid) || (k.use !== undefined && k.use !== 'sig')
      || (k.alg !== undefined && k.alg !== alg)) return false;
    if (alg === 'RS256') return k.kty === 'RSA';
    return k.kty === 'EC' && k.crv === 'P-256';
  });
  if (candidates.length === 0 || (!header.kid && candidates.length !== 1)) {
    throw new Error(`No matching JWKS key found for kid=${header.kid ?? 'none'} alg=${alg}`);
  }

  const dataBytes = toArrayBuffer(new TextEncoder().encode(signingInput));
  const sigBytes = toArrayBuffer(base64UrlDecodeBytes(signatureB64));

  for (const jwk of candidates) {
    try {
      const key = alg === 'RS256'
        ? await crypto.subtle.importKey(
          'jwk',
          jwk,
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
          false,
          ['verify'],
        )
        : await crypto.subtle.importKey(
          'jwk',
          jwk,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify'],
        );

      const ok = alg === 'RS256'
        ? await crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key, sigBytes, dataBytes)
        : await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBytes, dataBytes);

      if (ok) return;
    } catch {
      // Try next candidate key
    }
  }

  throw new Error('OIDC ID Token signature verification failed');
}

export async function verifyOidcIdToken(
  idToken: string,
  options: {
    provider: OidcProviderKind;
    acceptedIssuers?: string[];
    expectedAudience: string;
    expectedNonce?: string;
    jwks?: OidcJwks;
    jwksUri?: string;
    fetchImpl?: FetchLike;
    codeFlow?: { signingAlgorithm: 'RS256' | 'ES256'; accessToken?: string };
    nowSec?: number;
  },
): Promise<VerifiedOidcIdentity> {
  const parts = idToken.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed JWT');
  }
  const [headerPart, payloadPart, sigPart] = parts;
  const header = decodeJwtPart<{ alg?: string; kid?: string; crit?: unknown }>(headerPart);
  const claims = decodeJwtPart<Record<string, unknown>>(payloadPart);

  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const acceptedIssuers = options.acceptedIssuers
    ?? (options.provider === 'google' ? GOOGLE_OIDC_PRESET.acceptedIssuers : []);
  if (acceptedIssuers.length === 0) {
    throw new Error(`Missing acceptedIssuers for OIDC provider: ${options.provider}`);
  }
  if ((options.codeFlow && header.alg !== options.codeFlow.signingAlgorithm) || header.crit !== undefined || 'b64' in header
    || (header.kid !== undefined && (typeof header.kid !== 'string' || !header.kid))) {
    throw new Error('OIDC ID Token has an invalid JWS header');
  }
  const iss = typeof claims.iss === 'string' ? claims.iss : '';
  if (!acceptedIssuers.includes(iss)) {
    throw new Error(`Invalid OIDC issuer: ${iss}`);
  }

  const aud = claims.aud;
  const audMatches = Array.isArray(aud)
    ? aud.includes(options.expectedAudience)
    : aud === options.expectedAudience;
  if (!audMatches || (Array.isArray(aud) && aud.length !== 1)
    || (claims.azp !== undefined && claims.azp !== options.expectedAudience)) {
    throw new Error('OIDC audience mismatch');
  }

  const exp = claims.exp;
  if (typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= nowSec) {
    throw new Error('OIDC ID Token has expired');
  }
  if (claims.nbf !== undefined && (typeof claims.nbf !== 'number' || !Number.isSafeInteger(claims.nbf) || claims.nbf < 0 || claims.nbf > nowSec + 60)) {
    throw new Error('OIDC ID Token not yet valid');
  }
  if (options.expectedNonce && claims.nonce !== options.expectedNonce) {
    throw new Error('OIDC nonce mismatch');
  }

  if (options.codeFlow) {
    if (typeof claims.iat !== 'number' || !Number.isSafeInteger(claims.iat) || claims.iat > nowSec + 60) {
      throw new Error('OIDC ID Token has an invalid iat');
    }
    if (claims.at_hash !== undefined) {
      if (!options.codeFlow.accessToken) throw new Error('OIDC access token is missing');
      const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(options.codeFlow.accessToken));
      if (claims.at_hash !== base64UrlEncodeBytes(new Uint8Array(digest).subarray(0, 16))) {
        throw new Error('OIDC access token hash mismatch');
      }
    }
  }

  let jwks = options.jwks;
  if (!jwks) {
    const jwksUri = options.jwksUri
      ?? (options.provider === 'google' ? GOOGLE_OIDC_PRESET.jwksUri : '');
    if (!jwksUri) {
      throw new Error('Missing JWKS or jwksUri for OIDC verification');
    }
    const nowMs = nowSec * 1000;
    const cached = !options.fetchImpl ? oidcJwksCache.get(jwksUri) : undefined;
    if (cached && cached.expiresAtMs > nowMs) {
      jwks = cached.jwks;
    } else {
      const fetchImpl = options.fetchImpl ?? fetch;
      const res = await fetchImpl(jwksUri, {
        headers: { accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(5000),
      });
      if (!res.ok) {
        throw new Error(`Failed to fetch JWKS: ${res.status}`);
      }
      const result = await readJsonObject(res, 64 * 1024);
      if (!result || !Array.isArray(result.keys) || result.keys.some((key) => !key || typeof key !== 'object')) {
        throw new Error('Invalid OIDC JWKS');
      }
      jwks = { keys: result.keys };
      if (!options.fetchImpl) {
        if (oidcJwksCache.size > 32) oidcJwksCache.clear();
        oidcJwksCache.set(jwksUri, { jwks, expiresAtMs: nowMs + 10 * 60 * 1000 });
      }
    }
  }

  if (options.codeFlow) {
    const keys = jwks.keys.filter((key) => (key.use === undefined || key.use === 'sig')
      && (key.alg === undefined || key.alg === header.alg)
      && (header.alg === 'RS256' ? key.kty === 'RSA' : key.kty === 'EC' && key.crv === 'P-256'));
    if (!header.kid && keys.length !== 1) throw new Error('OIDC ID Token kid is required');
    jwks = { keys: header.kid ? keys.filter((key) => key.kid === header.kid) : keys };
  }
  await verifyJwtSignature(`${headerPart}.${payloadPart}`, sigPart, header, jwks);

  const sub = typeof claims.sub === 'string' ? claims.sub : '';
  if (!sub || (options.codeFlow && !/^[\x21-\x7e]{1,255}$/.test(sub))) {
    throw new Error('OIDC ID Token missing sub');
  }

  if (options.provider === 'google') {
    const email = typeof claims.email === 'string' ? claims.email.toLowerCase() : '';
    const emailVerified = claims.email_verified === true;
    if (!email || !emailVerified) {
      throw new Error('Google OIDC ID Token requires verified email');
    }
    const hd = typeof claims.hd === 'string' && claims.hd.trim() ? claims.hd.trim().toLowerCase() : undefined;
    const displayName = typeof claims.name === 'string' && claims.name ? claims.name : email;
    return {
      provider: 'google',
      issuer: iss,
      sub,
      subject: `google:email:${email}`,
      username: email,
      displayName,
      email,
      orgDomain: hd,
    };
  }

  const preferredName = typeof claims.name === 'string' && claims.name ? claims.name : sub;
  const email = typeof claims.email === 'string' ? claims.email.toLowerCase() : undefined;
  const rawCorpNo = typeof claims.corporate_number === 'string' ? claims.corporate_number : undefined;
  let corpNo: string | undefined;
  if (rawCorpNo !== undefined) {
    const normalized = normalizeJapaneseCorporateNumber(rawCorpNo);
    if (!normalized) {
      throw new Error('OIDC ID Token has invalid corporate_number');
    }
    corpNo = normalized;
  }
  const accountType = options.provider === 'gbizid' ? extractGbizAccountType(claims) : undefined;
  const subject = options.provider === 'gbizid' && corpNo
    ? `corp:jp:${corpNo}`
    : `${options.provider}:sub:${base64UrlEncodeBytes(new TextEncoder().encode(iss))}:${base64UrlEncodeBytes(new TextEncoder().encode(sub))}`;

  return {
    provider: options.provider,
    issuer: iss,
    sub,
    subject,
    username: email ?? sub,
    displayName: preferredName,
    email,
    orgDomain: typeof claims.hd === 'string' ? claims.hd.toLowerCase() : undefined,
    corporateNumber: corpNo,
    ...(accountType ? { accountType } : {}),
  };
}

/** Maximum lifetime accepted for short-lived admin access tokens (15 minutes, SEC-SYS-09). */
export const MAX_ADMIN_ACCESS_TOKEN_TTL_SEC = 900;

export interface AdminOidcConfig {
  /** Expected OIDC issuer URL (e.g. `https://auth.mikaki.org`). */
  issuer: string;
  /** Optional alternate issuer strings accepted for this IdP. */
  acceptedIssuers?: string[];
  /** Expected `aud` claim for `/internal/admin/*`. */
  audience: string;
  /** Static JWKS (pinned keys / tests) or remote `jwksUri`. */
  jwks?: OidcJwks;
  jwksUri?: string;
  /** Optional allowlist of authorized admin `sub` identifiers (`[]` fails closed). */
  allowedSubjects?: string[];
  /** Optional required OAuth scope token in space-delimited `scope` claim. */
  requiredScope?: string;
  /** Maximum permitted `exp - iat` token lifetime in seconds (defaults to 900). */
  maxTokenTtlSec?: number;
  /** Require RFC 9449 DPoP sender-constrained proof (`DPoP` header + `cnf.jkt`). Defaults to `true`. */
  requireDpop?: boolean;
  /** Require phishing-resistant MFA evidence (`amr` or `acr`). Defaults to `true`. */
  requirePhishingResistantMfa?: boolean;
}

export interface VerifiedAdminPrincipal {
  issuer: string;
  subject: string;
  /** Cryptographically verified audit actor (`${issuer}#${subject}`), never self-asserted. */
  actor: string;
  jkt?: string;
}

export function parseAdminOidcConfig(raw?: string): AdminOidcConfig | undefined {
  if (!raw || !raw.trim()) return undefined;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error('ADMIN_OIDC_CONFIG must be valid JSON');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('ADMIN_OIDC_CONFIG must be a JSON object');
  }
  const obj = parsed as Record<string, unknown>;
  if (typeof obj.issuer !== 'string' || !obj.issuer.trim()) {
    throw new Error('ADMIN_OIDC_CONFIG requires issuer');
  }
  if (typeof obj.audience !== 'string' || !obj.audience.trim()) {
    throw new Error('ADMIN_OIDC_CONFIG requires audience');
  }
  return obj as unknown as AdminOidcConfig;
}

export async function computeEcP256JwkThumbprint(jwk: JwkKeyEntry): Promise<string> {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('DPoP JWK must be a public EC P-256 key');
  }
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical));
  return base64UrlEncodeBytes(new Uint8Array(digest));
}

function hasPhishingResistantMfaEvidence(claims: Record<string, unknown>): boolean {
  if (Array.isArray(claims.amr)) {
    const amr = claims.amr.map((v) => String(v).toLowerCase());
    if (amr.some((m) => m === 'hwk' || m === 'fido' || m === 'webauthn')) {
      return true;
    }
  }
  if (typeof claims.acr === 'string' && /aal3|phishing[-_ ]?resistant|passkey/i.test(claims.acr)) {
    return true;
  }
  return false;
}

async function resolveAdminJwks(
  config: AdminOidcConfig,
  nowSec: number,
  fetchImpl?: FetchLike,
): Promise<OidcJwks> {
  if (config.jwks) return config.jwks;
  if (!config.jwksUri) {
    throw new Error('Missing JWKS or jwksUri for admin OIDC verification');
  }
  const nowMs = nowSec * 1000;
  const cached = !fetchImpl ? oidcJwksCache.get(config.jwksUri) : undefined;
  if (cached && cached.expiresAtMs > nowMs) return cached.jwks;
  const fetcher = fetchImpl ?? fetch;
  const res = await fetcher(config.jwksUri, {
    headers: { accept: 'application/json' },
    redirect: 'manual',
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) throw new Error(`Admin OIDC JWKS fetch failed: HTTP ${res.status}`);
  const jwks = await readJsonObject(res as unknown as Request, 128 * 1024) as unknown as OidcJwks | null;
  if (!jwks || !Array.isArray(jwks.keys)) throw new Error('Invalid admin OIDC JWKS payload');
  if (!fetchImpl) {
    oidcJwksCache.set(config.jwksUri, { jwks, expiresAtMs: nowMs + 3600 * 1000 });
  }
  return jwks;
}

export async function verifyDpopProof(
  dpopJwt: string,
  request: Request,
  accessToken: string,
  nowSec: number,
  replayCache?: Set<string>,
): Promise<{ jkt: string; jti: string }> {
  const parts = dpopJwt.split('.');
  if (parts.length !== 3) throw new Error('Malformed DPoP JWT');
  const [headerPart, payloadPart, sigPart] = parts;
  const header = decodeJwtPart<{ typ?: string; alg?: string; jwk?: JwkKeyEntry; crit?: unknown }>(headerPart);
  if (header.typ !== 'dpop+jwt' || header.alg !== 'ES256' || header.crit !== undefined) {
    throw new Error('Invalid DPoP header');
  }
  const jwk = header.jwk;
  if (!jwk || typeof jwk !== 'object' || 'd' in jwk) {
    throw new Error('DPoP header requires a public EC P-256 JWK');
  }
  const jkt = await computeEcP256JwkThumbprint(jwk);
  await verifyJwtSignature(`${headerPart}.${payloadPart}`, sigPart, { alg: 'ES256' }, { keys: [jwk] });

  const claims = decodeJwtPart<Record<string, unknown>>(payloadPart);
  const url = new URL(request.url);
  const expectedHtu = `${url.origin}${url.pathname}`;
  if (claims.htm !== request.method.toUpperCase()) {
    throw new Error('DPoP htm mismatch');
  }
  if (claims.htu !== expectedHtu) {
    throw new Error('DPoP htu mismatch');
  }
  if (typeof claims.iat !== 'number' || !Number.isSafeInteger(claims.iat) || Math.abs(nowSec - claims.iat) > 60) {
    throw new Error('DPoP iat out of window');
  }
  if (typeof claims.jti !== 'string' || claims.jti.length < 8 || claims.jti.length > 256) {
    throw new Error('DPoP jti invalid');
  }
  const athDigest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(accessToken));
  const expectedAth = base64UrlEncodeBytes(new Uint8Array(athDigest));
  if (claims.ath !== expectedAth) {
    throw new Error('DPoP ath mismatch');
  }
  if (replayCache) {
    if (replayCache.has(claims.jti)) {
      throw new Error('DPoP proof replayed');
    }
    if (replayCache.size > 10_000) replayCache.clear();
    replayCache.add(claims.jti);
  }
  return { jkt, jti: claims.jti };
}

export async function verifyAdminOidcRequest(
  request: Request,
  config: AdminOidcConfig,
  options: { nowSec?: number; fetchImpl?: FetchLike; replayCache?: Set<string> } = {},
): Promise<
  | { ok: true; principal: VerifiedAdminPrincipal }
  | { ok: false; status: 401 | 403; error: string }
> {
  const requireDpop = config.requireDpop !== false;
  const requireMfa = config.requirePhishingResistantMfa !== false;
  const maxTtl = Math.min(config.maxTokenTtlSec ?? MAX_ADMIN_ACCESS_TOKEN_TTL_SEC, MAX_ADMIN_ACCESS_TOKEN_TTL_SEC);
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);

  const authHeader = request.headers.get('authorization') ?? '';
  const match = requireDpop
    ? authHeader.match(/^DPoP\s+(\S+)$/i)
    : authHeader.match(/^Bearer\s+(\S+)$/i);
  if (!match) {
    return { ok: false, status: 401, error: 'unauthorized' };
  }
  const accessToken = match[1];
  const parts = accessToken.split('.');
  if (parts.length !== 3) {
    return { ok: false, status: 401, error: 'invalid_token' };
  }

  let header: { alg?: string; kid?: string; crit?: unknown; b64?: unknown };
  let claims: Record<string, unknown>;
  try {
    header = decodeJwtPart(parts[0]);
    claims = decodeJwtPart(parts[1]);
  } catch {
    return { ok: false, status: 401, error: 'invalid_token' };
  }
  if ((header.alg !== 'ES256' && header.alg !== 'RS256') || header.crit !== undefined || 'b64' in header) {
    return { ok: false, status: 401, error: 'invalid_token' };
  }

  const acceptedIssuers = config.acceptedIssuers ?? [config.issuer];
  const iss = typeof claims.iss === 'string' ? claims.iss : '';
  if (!acceptedIssuers.includes(iss)) {
    return { ok: false, status: 401, error: 'invalid_issuer' };
  }
  const aud = claims.aud;
  const audMatches = Array.isArray(aud)
    ? aud.length === 1 && aud[0] === config.audience
    : aud === config.audience;
  if (!audMatches) {
    return { ok: false, status: 401, error: 'invalid_audience' };
  }
  const sub = typeof claims.sub === 'string' ? claims.sub.trim() : '';
  if (!sub) {
    return { ok: false, status: 401, error: 'invalid_subject' };
  }
  const exp = claims.exp;
  const iat = claims.iat;
  if (
    typeof exp !== 'number' || !Number.isSafeInteger(exp) || exp <= nowSec
    || typeof iat !== 'number' || !Number.isSafeInteger(iat) || iat > nowSec + 60
  ) {
    return { ok: false, status: 401, error: 'token_expired' };
  }
  if (exp - iat <= 0 || exp - iat > maxTtl) {
    return { ok: false, status: 401, error: 'token_ttl_exceeded' };
  }

  try {
    const jwks = await resolveAdminJwks(config, nowSec, options.fetchImpl);
    await verifyJwtSignature(`${parts[0]}.${parts[1]}`, parts[2], header, jwks);
  } catch {
    return { ok: false, status: 401, error: 'invalid_signature' };
  }

  let boundJkt: string | undefined;
  if (requireDpop) {
    const dpopHeader = request.headers.get('dpop')?.trim() ?? '';
    const cnf = claims.cnf && typeof claims.cnf === 'object' ? (claims.cnf as Record<string, unknown>) : undefined;
    const expectedJkt = typeof cnf?.jkt === 'string' ? cnf.jkt : '';
    if (!dpopHeader || !expectedJkt) {
      return { ok: false, status: 401, error: 'invalid_dpop_proof' };
    }
    try {
      const proof = await verifyDpopProof(dpopHeader, request, accessToken, nowSec, options.replayCache);
      if (proof.jkt !== expectedJkt) {
        return { ok: false, status: 401, error: 'invalid_dpop_proof' };
      }
      boundJkt = proof.jkt;
    } catch {
      return { ok: false, status: 401, error: 'invalid_dpop_proof' };
    }
  }

  if (requireMfa && !hasPhishingResistantMfaEvidence(claims)) {
    return { ok: false, status: 403, error: 'phishing_resistant_mfa_required' };
  }
  if (config.requiredScope) {
    const scopes = typeof claims.scope === 'string' ? claims.scope.split(/\s+/).filter(Boolean) : [];
    if (!scopes.includes(config.requiredScope)) {
      return { ok: false, status: 403, error: 'insufficient_scope' };
    }
  }
  if (config.allowedSubjects !== undefined && !config.allowedSubjects.includes(sub)) {
    return { ok: false, status: 403, error: 'admin_subject_not_allowed' };
  }

  return {
    ok: true,
    principal: {
      issuer: iss,
      subject: sub,
      actor: `${iss}#${sub}`,
      ...(boundJkt ? { jkt: boundJkt } : {}),
    },
  };
}
