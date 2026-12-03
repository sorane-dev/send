// SPDX-License-Identifier: MIT OR Apache-2.0
// Unified GitHub and GitLab (SaaS + self-hosted) provider adapter for
// Distributed Document Delivery account binding and mirror storage.

import {
  apiBaseForHost,
  listGitMirrorFiles,
  normalizeGitHost,
  readGitMirrorFile,
  upsertGitMirrorFile,
  type FetchLike,
  type GitMirrorTarget,
  type GitProviderKind,
} from '../protocol/git-mirror.js';

export {
  apiBaseForHost,
  listGitMirrorFiles,
  normalizeGitHost,
  readGitMirrorFile,
  upsertGitMirrorFile,
  type FetchLike,
  type GitMirrorTarget,
  type GitProviderKind,
};

export interface GitProviderConfig {
  kind: GitProviderKind;
  /** Hostname such as 'github.com', 'gitlab.com', or 'gitlab.example.lg.jp' */
  host: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
}

export interface GitAccountProfile {
  provider: GitProviderKind;
  host: string;
  accountId: string;
  username: string;
  displayName: string;
  /** Canonical account subject string, e.g. 'github:masanork' or 'gitlab:gitlab.com:masanork' */
  subject: string;
}

export function formatAccountSubject(kind: GitProviderKind, host: string, username: string): string {
  const normHost = normalizeGitHost(kind, host);
  const cleanUser = username.trim();
  if (!cleanUser) throw new Error('Empty username');
  if (kind === 'github' && normHost === 'github.com') {
    return `github:${cleanUser}`;
  }
  return `${kind}:${normHost}:${cleanUser}`;
}

export function buildGitAuthorizeUrl(config: GitProviderConfig, state: string): string {
  const normHost = normalizeGitHost(config.kind, config.host);
  const url = new URL(
    config.kind === 'github'
      ? `https://${normHost}/login/oauth/authorize`
      : `https://${normHost}/oauth/authorize`,
  );
  url.searchParams.set('client_id', config.clientId);
  url.searchParams.set('redirect_uri', config.redirectUri);
  url.searchParams.set('state', state);
  if (config.kind === 'github') {
    url.searchParams.set('scope', 'read:user repo gist');
  } else {
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('scope', 'read_user api');
  }
  return url.toString();
}

export async function exchangeGitOAuthCode(
  config: GitProviderConfig,
  code: string,
  fetchImpl: FetchLike = fetch,
): Promise<{ accessToken: string; tokenType: string }> {
  const normHost = normalizeGitHost(config.kind, config.host);
  const tokenUrl = config.kind === 'github'
    ? `https://${normHost}/login/oauth/access_token`
    : `https://${normHost}/oauth/token`;

  const params = new URLSearchParams({
    client_id: config.clientId,
    client_secret: config.clientSecret,
    code,
    redirect_uri: config.redirectUri,
  });
  if (config.kind === 'gitlab') {
    params.set('grant_type', 'authorization_code');
  }

  const res = await fetchImpl(tokenUrl, {
    method: 'POST',
    headers: {
      accept: 'application/json',
      'content-type': 'application/x-www-form-urlencoded',
    },
    body: params.toString(),
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    throw new Error(`OAuth token exchange failed (${config.kind}): ${res.status}`);
  }
  const data = (await res.json()) as Record<string, unknown>;
  const accessToken = typeof data.access_token === 'string' ? data.access_token : '';
  if (!accessToken) {
    throw new Error(`Missing access_token in ${config.kind} OAuth response`);
  }
  return {
    accessToken,
    tokenType: typeof data.token_type === 'string' ? data.token_type : 'bearer',
  };
}

export async function fetchGitAccountProfile(
  kind: GitProviderKind,
  accessToken: string,
  host?: string,
  fetchImpl: FetchLike = fetch,
  allowedHosts?: readonly string[],
): Promise<GitAccountProfile> {
  const effectiveAllowed = allowedHosts && allowedHosts.length > 0
    ? allowedHosts
    : [kind === 'github' ? 'github.com' : 'gitlab.com'];
  const normHost = normalizeGitHost(kind, host, effectiveAllowed);
  const apiBase = apiBaseForHost(kind, normHost);
  const endpoint = `${apiBase}/user`;

  const res = await fetchImpl(endpoint, {
    headers: {
      accept: 'application/json',
      authorization: `Bearer ${accessToken}`,
      'user-agent': 'sorane-delivery/2.0',
    },
    redirect: 'error',
    signal: AbortSignal.timeout(5000),
  });
  if (!res.ok) {
    throw new Error(`Failed to fetch ${kind} user profile: ${res.status}`);
  }
  const data = (await res.json()) as Record<string, unknown>;
  if (kind === 'github') {
    const username = typeof data.login === 'string' ? data.login : '';
    const id = data.id !== undefined ? String(data.id) : '';
    if (!username || !id) throw new Error('Invalid GitHub user payload');
    return {
      provider: 'github',
      host: normHost,
      accountId: id,
      username,
      displayName: typeof data.name === 'string' && data.name ? data.name : username,
      subject: formatAccountSubject('github', normHost, username),
    };
  }

  const username = typeof data.username === 'string' ? data.username : '';
  const id = data.id !== undefined ? String(data.id) : '';
  if (!username || !id) throw new Error('Invalid GitLab user payload');
  return {
    provider: 'gitlab',
    host: normHost,
    accountId: id,
    username,
    displayName: typeof data.name === 'string' && data.name ? data.name : username,
    subject: formatAccountSubject('gitlab', normHost, username),
  };
}
