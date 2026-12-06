// SPDX-License-Identifier: MIT OR Apache-2.0
import {
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  sha256HexBytes,
} from '../protocol/delivery-verify.js';
import type { FetchLike } from './git-provider.js';
import { buildOidcAuthorizeUrl, verifyOidcIdToken, type OidcProviderKind } from './oidc-provider.js';
import { readJsonObject } from './request-body.js';

export const OIDC_REGISTRATION_PATH = '/api/delivery/v1/oauth/oidc';
export const OIDC_REGISTRATION_TTL_MS = 5 * 60 * 1000;
const STATE_RE = /^[a-f0-9]{32}$/;
const encoder = new TextEncoder();

export interface OidcRegistrationConfig {
  issuer: string;
  provider: OidcProviderKind;
  clientId: string;
  clientSecret: string;
  cookieKey: string;
  redirectUri: string;
  signingAlgorithm: 'RS256' | 'ES256';
}

interface RegistrationTarget {
  keyHash: string;
  manifestDigest: string;
  alias: string | null;
}

interface RegistrationTransaction extends RegistrationTarget {
  expiresAt: number;
  nonce: string;
  verifier: string;
  tokenEndpoint: string;
  jwksUri: string;
  userinfoEndpoint?: string;
  responseIssuerRequired: boolean;
}

function endpoint(value: unknown): string {
  if (typeof value !== 'string' || value.length > 512) throw new Error('Invalid OIDC URL');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('OIDC URLs must use HTTPS');
  }
  return value;
}

export function oidcRegistrationConfigFromEnv(env: Record<string, unknown>): OidcRegistrationConfig | undefined {
  const raw = env.DELIVERY_OIDC_REGISTRATION;
  if (typeof raw !== 'string' || !raw.trim()) return undefined;
  try {
    const settings = JSON.parse(raw) as Record<string, unknown>;
    const { provider, issuer, client_id: clientId, redirect_uri: redirectUri, id_token_alg: alg = 'RS256' } = settings;
    const clientSecret = env.DELIVERY_OIDC_CLIENT_SECRET;
    const cookieKey = env.DELIVERY_OIDC_COOKIE_KEY;
    if ((provider !== 'google' && provider !== 'oidc' && provider !== 'gbizid' && provider !== 'digital-auth')
      || typeof clientId !== 'string' || !clientId.trim()
      || typeof clientSecret !== 'string' || !clientSecret.trim()
      || typeof cookieKey !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(cookieKey)
      || (alg !== 'RS256' && alg !== 'ES256')) {
      return undefined;
    }
    const issuerUrl = new URL(endpoint(issuer));
    const redirect = new URL(endpoint(redirectUri));
    if (issuerUrl.search || redirect.search || redirect.pathname !== `${OIDC_REGISTRATION_PATH}/callback`
      || (provider === 'google' && issuer !== 'https://accounts.google.com')) {
      return undefined;
    }
    return { issuer: endpoint(issuer), provider, clientId, clientSecret, cookieKey, redirectUri: endpoint(redirectUri), signingAlgorithm: alg };
  } catch {
    return undefined;
  }
}

function asBuffer(bytes: Uint8Array): ArrayBuffer {
  return Uint8Array.from(bytes).buffer;
}

async function loadJson(fetcher: FetchLike, url: string, init: RequestInit = {}): Promise<Record<string, unknown>> {
  const response = await fetcher(url, {
    ...init,
    redirect: 'manual',
    signal: AbortSignal.timeout(8000),
    headers: { accept: 'application/json', ...init.headers },
  });
  if (!response.ok) {
    await response.body?.cancel();
    throw new Error('OIDC endpoint returned an error');
  }
  const json = await readJsonObject(response, 64 * 1024);
  if (!json) throw new Error('Invalid OIDC endpoint response');
  return json;
}

async function cookieKey(config: OidcRegistrationConfig): Promise<CryptoKey> {
  const key = await crypto.subtle.importKey('raw', asBuffer(base64UrlDecodeBytes(config.cookieKey)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: encoder.encode(JSON.stringify([config.issuer, config.provider, config.clientId, config.redirectUri, config.signingAlgorithm])),
      info: encoder.encode('soraneSend OIDC registration cookie') },
    key, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

function randomToken(): string {
  return base64UrlEncodeBytes(crypto.getRandomValues(new Uint8Array(32)));
}

export async function oidcRegistrationChallengeScope(state: string): Promise<string> {
  return sha256HexBytes(encoder.encode(`send:oidc-registration:${state}`));
}

function registrationCookie(state: string, value: string, maxAge: number): string {
  return `__Host-send-oidc-${state}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}

export async function beginOidcRegistration(
  config: OidcRegistrationConfig,
  target: RegistrationTarget,
  nowMs: number,
  fetcher: FetchLike = fetch,
): Promise<{ state: string; authorizationUrl: string; cookie: string }> {
  const metadata = await loadJson(fetcher, `${config.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`);
  if (metadata.issuer !== config.issuer) throw new Error('OIDC discovery issuer mismatch');
  if (Array.isArray(metadata.code_challenge_methods_supported) && !metadata.code_challenge_methods_supported.includes('S256')) {
    throw new Error('OIDC provider does not advertise S256');
  }
  const state = crypto.randomUUID().replaceAll('-', '');
  const verifier = randomToken();
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(verifier));
  const transaction: RegistrationTransaction = {
    ...target,
    expiresAt: nowMs + OIDC_REGISTRATION_TTL_MS,
    nonce: randomToken(),
    verifier,
    tokenEndpoint: endpoint(metadata.token_endpoint),
    jwksUri: endpoint(metadata.jwks_uri),
    userinfoEndpoint: metadata.userinfo_endpoint === undefined ? undefined : endpoint(metadata.userinfo_endpoint),
    responseIssuerRequired: metadata.authorization_response_iss_parameter_supported === true,
  };
  const authorizationUrl = buildOidcAuthorizeUrl({ authorizeEndpoint: endpoint(metadata.authorization_endpoint) }, {
    clientId: config.clientId,
    redirectUri: config.redirectUri,
    state,
    nonce: transaction.nonce,
    scope: 'openid email profile',
    codeChallenge: base64UrlEncodeBytes(new Uint8Array(digest)),
  });
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: encoder.encode(state) },
    await cookieKey(config),
    encoder.encode(JSON.stringify(transaction)),
  );
  const value = `${base64UrlEncodeBytes(iv)}.${base64UrlEncodeBytes(new Uint8Array(ciphertext))}`;
  if (value.length > 3900) throw new Error('OIDC registration cookie exceeds size limit');
  return { state, authorizationUrl, cookie: registrationCookie(state, value, OIDC_REGISTRATION_TTL_MS / 1000) };
}

export async function readOidcRegistration(
  config: OidcRegistrationConfig,
  request: Request,
  state: string,
  nowMs: number,
): Promise<RegistrationTransaction | null> {
  if (!STATE_RE.test(state)) return null;
  const prefix = `__Host-send-oidc-${state}=`;
  const cookies = (request.headers.get('cookie') ?? '').split(';').map((value) => value.trim());
  const matching = cookies.filter((cookie) => cookie.startsWith(prefix));
  if (matching.length !== 1 || matching[0].length > 4000) return null;
  try {
    const [iv, ciphertext, extra] = matching[0].slice(prefix.length).split('.');
    if (extra !== undefined) return null;
    const clear = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: asBuffer(base64UrlDecodeBytes(iv)), additionalData: encoder.encode(state) },
      await cookieKey(config),
      asBuffer(base64UrlDecodeBytes(ciphertext)),
    );
    const transaction = JSON.parse(new TextDecoder().decode(clear)) as RegistrationTransaction;
    return transaction.expiresAt > nowMs ? transaction : null;
  } catch {
    return null;
  }
}

export async function exchangeOidcRegistrationCode(
  config: OidcRegistrationConfig,
  transaction: RegistrationTransaction,
  query: URLSearchParams,
  nowSec: number,
  fetcher: FetchLike = fetch,
) {
  const code = query.get('code');
  const issuer = query.get('iss');
  if (!code || code.length > 2048 || query.getAll('code').length !== 1 || query.getAll('iss').length > 1
    || ((issuer !== null || transaction.responseIssuerRequired) && issuer !== config.issuer)) {
    throw new Error('Invalid OIDC authorization response');
  }
  const basicPart = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);
  const basicAuth = btoa(`${basicPart(config.clientId)}:${basicPart(config.clientSecret)}`);
  const token = await loadJson(fetcher, transaction.tokenEndpoint, {
    method: 'POST',
    headers: { authorization: `Basic ${basicAuth}`, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'authorization_code',
      redirect_uri: config.redirectUri,
      code,
      code_verifier: transaction.verifier,
    }),
  });
  if (typeof token.id_token !== 'string' || token.error !== undefined) throw new Error('OIDC ID Token is missing');
  const accessToken = typeof token.access_token === 'string' && token.access_token
    && typeof token.token_type === 'string' && token.token_type.toLowerCase() === 'bearer' ? token.access_token : undefined;
  const identity = await verifyOidcIdToken(token.id_token, {
    provider: config.provider,
    acceptedIssuers: [config.issuer],
    expectedAudience: config.clientId,
    expectedNonce: transaction.nonce,
    jwksUri: transaction.jwksUri,
    codeFlow: { signingAlgorithm: config.signingAlgorithm, accessToken },
    fetchImpl: fetcher,
    nowSec,
  });
  if (transaction.userinfoEndpoint) {
    if (!accessToken) throw new Error('OIDC Bearer access token is missing');
    const userinfo = await loadJson(fetcher, transaction.userinfoEndpoint, { headers: { authorization: `Bearer ${accessToken}` } });
    if (userinfo.sub !== identity.sub) throw new Error('OIDC UserInfo subject mismatch');
  }
  return identity;
}

export function oidcRegistrationResult(state: string, result: string, alias?: string): Response {
  const fragment = new URLSearchParams({ oidc_registration: result, ...(alias ? { alias } : {}) });
  return new Response(null, {
    status: 303,
    headers: {
      location: `/app/#${fragment}`,
      'set-cookie': registrationCookie(state, '', 0),
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
    },
  });
}
