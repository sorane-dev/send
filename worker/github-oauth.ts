// SPDX-License-Identifier: MIT OR Apache-2.0
// Stateless GitHub App User-to-Server OAuth PKCE code exchange & expiring token refresh.
// Stores zero tokens, zero codes, and zero user identity on the relay.

import { BodyTooLargeError, readJsonObject } from './request-body.js';

export const GITHUB_OAUTH_ACCESS_TOKEN_URL = 'https://github.com/login/oauth/access_token';
export const GITHUB_API_USER_URL = 'https://api.github.com/user';
const MAX_OAUTH_BODY_BYTES = 4096;
const MAX_GITHUB_JSON_BYTES = 16 * 1024;
const PKCE_VERIFIER_RE = /^[A-Za-z0-9\-._~]{43,128}$/;

export interface GitHubAppOAuthConfig {
  clientId: string;
  clientSecret: string;
  /** Optional strict allowlist of exact redirect URIs. */
  allowedRedirectUris?: ReadonlySet<string>;
}

export function githubAppOAuthConfigFromEnv(env: Record<string, unknown>): GitHubAppOAuthConfig | undefined {
  const clientId = typeof env.GITHUB_APP_CLIENT_ID === 'string' ? env.GITHUB_APP_CLIENT_ID.trim() : '';
  const clientSecret = typeof env.GITHUB_APP_CLIENT_SECRET === 'string' ? env.GITHUB_APP_CLIENT_SECRET.trim() : '';
  if (!clientId || !clientSecret) {
    return undefined;
  }
  const rawAllowed = typeof env.GITHUB_APP_ALLOWED_REDIRECT_URIS === 'string'
    ? env.GITHUB_APP_ALLOWED_REDIRECT_URIS
    : '';
  const allowedList = rawAllowed
    .split(',')
    .map((u) => u.trim())
    .filter(Boolean);
  return {
    clientId,
    clientSecret,
    ...(allowedList.length > 0 ? { allowedRedirectUris: new Set(allowedList) } : {}),
  };
}

function validateRedirectUri(raw: string, allowed?: ReadonlySet<string>): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) return null;
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }
  if (parsed.username || parsed.password || parsed.hash) return null;
  const isLocalDev = parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
  if (parsed.protocol !== 'https:' && !isLocalDev) return null;
  if (allowed && allowed.size > 0 && !allowed.has(trimmed)) {
    return null;
  }
  return trimmed;
}

function noStoreJson(
  body: Record<string, unknown>,
  status: number,
  corsHeaders: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json',
      'cache-control': 'no-store',
      pragma: 'no-cache',
      'x-content-type-options': 'nosniff',
      ...corsHeaders,
    },
  });
}

async function fetchGitHubLoginBestEffort(
  accessToken: string,
  fetchFn: typeof fetch,
): Promise<string | undefined> {
  try {
    const res = await fetchFn(GITHUB_API_USER_URL, {
      method: 'GET',
      headers: {
        accept: 'application/vnd.github+json',
        authorization: `Bearer ${accessToken}`,
        'user-agent': 'Sorane-Send-Relay',
        'x-github-api-version': '2022-11-28',
      },
      redirect: 'error',
      signal: AbortSignal.timeout(8_000),
    });
    if (!res.ok) return undefined;
    const data = await readJsonObject(res, MAX_GITHUB_JSON_BYTES);
    return typeof data?.login === 'string' && data.login.trim() ? data.login.trim() : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Handle stateless GitHub App OAuth PKCE exchange and refresh endpoints:
 * - POST /api/delivery/v1/oauth/github/exchange
 * - POST /api/delivery/v1/oauth/github/refresh
 */
export async function handleGitHubAppOAuthRequest(
  request: Request,
  pathname: string,
  config: GitHubAppOAuthConfig | undefined,
  corsHeaders: Record<string, string>,
  fetchImpl?: typeof fetch,
): Promise<Response | null> {
  const isExchange = pathname === '/api/delivery/v1/oauth/github/exchange';
  const isRefresh = pathname === '/api/delivery/v1/oauth/github/refresh';
  if (!isExchange && !isRefresh) {
    return null;
  }

  if (request.method !== 'POST') {
    return noStoreJson({ error: 'method_not_allowed' }, 405, corsHeaders);
  }

  if (!config) {
    return noStoreJson({ error: 'github_oauth_not_configured' }, 503, corsHeaders);
  }

  let body: Record<string, unknown> | null;
  try {
    body = await readJsonObject(request, MAX_OAUTH_BODY_BYTES);
  } catch (err) {
    if (err instanceof BodyTooLargeError) {
      return noStoreJson({ error: 'payload_too_large' }, 413, corsHeaders);
    }
    return noStoreJson({ error: 'invalid_json' }, 400, corsHeaders);
  }
  if (!body) {
    return noStoreJson({ error: 'invalid_json' }, 400, corsHeaders);
  }

  const upstreamPayload: Record<string, string> = {
    client_id: config.clientId,
    client_secret: config.clientSecret,
  };

  if (isExchange) {
    const code = typeof body.code === 'string' ? body.code.trim() : '';
    const codeVerifier = typeof body.code_verifier === 'string' ? body.code_verifier.trim() : '';
    const rawRedirect = typeof body.redirect_uri === 'string' ? body.redirect_uri : '';
    if (!code || code.length > 256) {
      return noStoreJson({ error: 'invalid_code' }, 400, corsHeaders);
    }
    if (!PKCE_VERIFIER_RE.test(codeVerifier)) {
      return noStoreJson({ error: 'invalid_code_verifier' }, 400, corsHeaders);
    }
    const redirectUri = validateRedirectUri(rawRedirect, config.allowedRedirectUris);
    if (!redirectUri) {
      return noStoreJson({ error: 'invalid_redirect_uri' }, 400, corsHeaders);
    }
    upstreamPayload.code = code;
    upstreamPayload.code_verifier = codeVerifier;
    upstreamPayload.redirect_uri = redirectUri;
  } else {
    const refreshToken = typeof body.refresh_token === 'string' ? body.refresh_token.trim() : '';
    if (!refreshToken || refreshToken.length > 512) {
      return noStoreJson({ error: 'invalid_refresh_token' }, 400, corsHeaders);
    }
    upstreamPayload.grant_type = 'refresh_token';
    upstreamPayload.refresh_token = refreshToken;
  }

  const fetchFn = fetchImpl ?? fetch;
  let upstreamRes: Response;
  try {
    upstreamRes = await fetchFn(GITHUB_OAUTH_ACCESS_TOKEN_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json',
        'user-agent': 'Sorane-Send-Relay',
      },
      body: JSON.stringify(upstreamPayload),
      redirect: 'error',
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    return noStoreJson({ error: 'github_oauth_upstream_unreachable' }, 502, corsHeaders);
  }

  if (!upstreamRes.ok) {
    return noStoreJson({ error: 'github_oauth_upstream_error', upstream_status: upstreamRes.status }, 502, corsHeaders);
  }

  const tokenData = await readJsonObject(upstreamRes, MAX_GITHUB_JSON_BYTES).catch(() => null);
  if (!tokenData) {
    return noStoreJson({ error: 'github_oauth_invalid_response' }, 502, corsHeaders);
  }

  if (typeof tokenData.error === 'string' && tokenData.error) {
    return noStoreJson({
      error: 'github_oauth_rejected',
      github_error: tokenData.error,
    }, 400, corsHeaders);
  }

  const accessToken = typeof tokenData.access_token === 'string' ? tokenData.access_token : '';
  if (!accessToken) {
    return noStoreJson({ error: 'github_oauth_missing_access_token' }, 502, corsHeaders);
  }

  const responsePayload: Record<string, unknown> = {
    access_token: accessToken,
    token_type: typeof tokenData.token_type === 'string' ? tokenData.token_type : 'bearer',
  };
  if (typeof tokenData.expires_in === 'number' && Number.isFinite(tokenData.expires_in) && tokenData.expires_in > 0) {
    responsePayload.expires_in = Math.floor(tokenData.expires_in);
  }
  if (typeof tokenData.refresh_token === 'string' && tokenData.refresh_token) {
    responsePayload.refresh_token = tokenData.refresh_token;
  }
  if (typeof tokenData.refresh_token_expires_in === 'number'
    && Number.isFinite(tokenData.refresh_token_expires_in)
    && tokenData.refresh_token_expires_in > 0) {
    responsePayload.refresh_token_expires_in = Math.floor(tokenData.refresh_token_expires_in);
  }

  if (isExchange) {
    const login = await fetchGitHubLoginBestEffort(accessToken, fetchFn);
    if (login) {
      responsePayload.login = login;
    }
  }

  return noStoreJson(responsePayload, 200, corsHeaders);
}
