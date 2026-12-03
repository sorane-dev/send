// SPDX-License-Identifier: MIT OR Apache-2.0
// Browser- and Worker-portable GitHub/GitLab mirror helpers for Distributed Document Delivery.

export type GitProviderKind = 'github' | 'gitlab';

export interface GitMirrorTarget {
  provider: GitProviderKind;
  host: string;
  /** GitHub: 'owner/repo', GitLab: numeric project ID or URL-encoded 'group/project' */
  repository: string;
  branch: string;
  path: string;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

const SAFE_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function isBlockedGitHost(host: string): boolean {
  const h = host.replace(/\.+$/, '').toLowerCase();
  if (
    h === 'localhost'
    || h.endsWith('.localhost')
    || h.endsWith('.local')
    || h.endsWith('.internal')
    || h === 'metadata.google.internal'
  ) {
    return true;
  }
  // Reject IPv4 literals (including private, loopback, link-local, metadata, or raw IPs)
  if (/^\d+(?:\.\d+){0,3}$/.test(h)) {
    return true;
  }
  return false;
}

export function normalizeGitHost(
  kind: GitProviderKind,
  host?: string,
  allowedHosts?: readonly string[],
): string {
  const fallback = kind === 'github' ? 'github.com' : 'gitlab.com';
  const trimmed = (host ?? fallback).trim().replace(/\.+$/, '').toLowerCase();
  if (!SAFE_HOST_RE.test(trimmed) || isBlockedGitHost(trimmed)) {
    throw new Error(`Invalid or blocked git provider host: ${trimmed}`);
  }
  if (allowedHosts && allowedHosts.length > 0) {
    const allowed = new Set(allowedHosts.map((h) => h.trim().replace(/\.+$/, '').toLowerCase()));
    if (!allowed.has(trimmed)) {
      throw new Error(`Untrusted git provider host: ${trimmed}`);
    }
  }
  return trimmed;
}

export function apiBaseForHost(kind: GitProviderKind, host: string): string {
  const normHost = normalizeGitHost(kind, host);
  if (kind === 'github') {
    return normHost === 'github.com' ? 'https://api.github.com' : `https://${normHost}/api/v3`;
  }
  return `https://${normHost}/api/v4`;
}

export async function readGitMirrorFile(
  target: GitMirrorTarget,
  accessToken?: string,
  fetchImpl: FetchLike = fetch,
): Promise<{ content: string; revision: string } | null> {
  const apiBase = apiBaseForHost(target.provider, target.host);
  const headers: Record<string, string> = {
    accept: 'application/json',
    'user-agent': 'sorane-delivery/2.0',
  };
  if (accessToken) {
    headers.authorization = `Bearer ${accessToken}`;
  }

  if (target.provider === 'github') {
    const encodedPath = target.path.split('/').map(encodeURIComponent).join('/');
    const url = `${apiBase}/repos/${target.repository}/contents/${encodedPath}?ref=${encodeURIComponent(target.branch)}`;
    const res = await fetchImpl(url, { headers });
    if (res.status === 404) return null;
    if (!res.ok) throw new Error(`GitHub read failed: ${res.status}`);
    const data = (await res.json()) as Record<string, unknown>;
    const b64 = typeof data.content === 'string' ? data.content.replace(/\s+/g, '') : '';
    const sha = typeof data.sha === 'string' ? data.sha : '';
    return {
      content: new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))),
      revision: sha,
    };
  }

  const projectId = encodeURIComponent(target.repository);
  const filePath = encodeURIComponent(target.path);
  const url = `${apiBase}/projects/${projectId}/repository/files/${filePath}?ref=${encodeURIComponent(target.branch)}`;
  const res = await fetchImpl(url, { headers });
  if (res.status === 404) return null;
  if (!res.ok) throw new Error(`GitLab read failed: ${res.status}`);
  const data = (await res.json()) as Record<string, unknown>;
  const b64 = typeof data.content === 'string' ? data.content.replace(/\s+/g, '') : '';
  const commitId = typeof data.commit_id === 'string' ? data.commit_id : '';
  return {
    content: new TextDecoder().decode(Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))),
    revision: commitId,
  };
}

function utf8ToBase64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export async function upsertGitMirrorFile(
  target: GitMirrorTarget,
  content: string,
  commitMessage: string,
  accessToken: string,
  fetchImpl: FetchLike = fetch,
  options: { createOnly?: boolean } = {},
): Promise<{ revision: string; status: 'created' | 'updated' | 'unchanged' }> {
  const apiBase = apiBaseForHost(target.provider, target.host);
  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/json',
    authorization: `Bearer ${accessToken}`,
    'user-agent': 'sorane-delivery/2.0',
  };

  const existing = await readGitMirrorFile(target, accessToken, fetchImpl);
  if (existing && options.createOnly) {
    return { revision: existing.revision, status: 'unchanged' };
  }
  const contentB64 = utf8ToBase64(content);

  if (target.provider === 'github') {
    const encodedPath = target.path.split('/').map(encodeURIComponent).join('/');
    const url = `${apiBase}/repos/${target.repository}/contents/${encodedPath}`;
    const res = await fetchImpl(url, {
      method: 'PUT',
      headers,
      body: JSON.stringify({
        message: commitMessage,
        content: contentB64,
        branch: target.branch,
        ...(existing?.revision ? { sha: existing.revision } : {}),
      }),
    });
    if (!res.ok) throw new Error(`GitHub write failed: ${res.status}`);
    const data = (await res.json()) as { content?: { sha?: string } };
    return {
      revision: data.content?.sha ?? existing?.revision ?? '',
      status: existing ? 'updated' : 'created',
    };
  }

  const projectId = encodeURIComponent(target.repository);
  const filePath = encodeURIComponent(target.path);
  const url = `${apiBase}/projects/${projectId}/repository/files/${filePath}`;
  const res = await fetchImpl(url, {
    method: existing ? 'PUT' : 'POST',
    headers,
    body: JSON.stringify({
      branch: target.branch,
      content: contentB64,
      encoding: 'base64',
      commit_message: commitMessage,
    }),
  });
  if (!res.ok) throw new Error(`GitLab write failed: ${res.status}`);
  const data = (await res.json()) as { file_path?: string; commit_id?: string };
  return {
    revision: data.commit_id ?? '',
    status: existing ? 'updated' : 'created',
  };
}

export async function deleteGitMirrorFile(
  target: GitMirrorTarget,
  commitMessage: string,
  accessToken: string,
  fetchImpl: FetchLike = fetch,
): Promise<boolean> {
  const existing = await readGitMirrorFile(target, accessToken, fetchImpl);
  if (!existing) return false;

  const apiBase = apiBaseForHost(target.provider, target.host);
  const headers: Record<string, string> = {
    accept: 'application/json',
    'content-type': 'application/json',
    authorization: `Bearer ${accessToken}`,
    'user-agent': 'sorane-delivery/2.0',
  };

  if (target.provider === 'github') {
    const encodedPath = target.path.split('/').map(encodeURIComponent).join('/');
    const url = `${apiBase}/repos/${target.repository}/contents/${encodedPath}`;
    const res = await fetchImpl(url, {
      method: 'DELETE',
      headers,
      body: JSON.stringify({
        message: commitMessage,
        sha: existing.revision,
        branch: target.branch,
      }),
    });
    return res.ok;
  }

  const projectId = encodeURIComponent(target.repository);
  const filePath = encodeURIComponent(target.path);
  const url = `${apiBase}/projects/${projectId}/repository/files/${filePath}`;
  const res = await fetchImpl(url, {
    method: 'DELETE',
    headers,
    body: JSON.stringify({
      branch: target.branch,
      commit_message: commitMessage,
    }),
  });
  return res.ok;
}

export async function listGitMirrorFiles(
  targetDir: Omit<GitMirrorTarget, 'path'> & { path: string },
  accessToken?: string,
  fetchImpl: FetchLike = fetch,
): Promise<Array<{ name: string; path: string }>> {
  const apiBase = apiBaseForHost(targetDir.provider, targetDir.host);
  const headers: Record<string, string> = {
    accept: 'application/json',
    'user-agent': 'sorane-delivery/2.0',
  };
  if (accessToken) {
    headers.authorization = `Bearer ${accessToken}`;
  }

  const dirPath = targetDir.path.replace(/^\/+|\/+$/g, '');
  if (targetDir.provider === 'github') {
    const encodedDir = dirPath ? dirPath.split('/').map(encodeURIComponent).join('/') : '';
    const url = `${apiBase}/repos/${targetDir.repository}/contents/${encodedDir}?ref=${encodeURIComponent(targetDir.branch)}`;
    const res = await fetchImpl(url, { headers });
    if (res.status === 404) return [];
    if (!res.ok) throw new Error(`GitHub list failed: ${res.status}`);
    const data = (await res.json()) as Array<{ type?: string; name?: string; path?: string }>;
    if (!Array.isArray(data)) return [];
    return data
      .filter((item) => item.type === 'file' && typeof item.name === 'string' && typeof item.path === 'string')
      .map((item) => ({ name: item.name!, path: item.path! }));
  }

  const projectId = encodeURIComponent(targetDir.repository);
  const url = `${apiBase}/projects/${projectId}/repository/tree?path=${encodeURIComponent(dirPath)}&ref=${encodeURIComponent(targetDir.branch)}&per_page=100`;
  const res = await fetchImpl(url, { headers });
  if (res.status === 404) return [];
  if (!res.ok) throw new Error(`GitLab list failed: ${res.status}`);
  const data = (await res.json()) as Array<{ type?: string; name?: string; path?: string }>;
  if (!Array.isArray(data)) return [];
  return data
    .filter((item) => item.type === 'blob' && typeof item.name === 'string' && typeof item.path === 'string')
    .map((item) => ({ name: item.name!, path: item.path! }));
}
