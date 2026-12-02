// SPDX-License-Identifier: MIT OR Apache-2.0
// Ad-hoc Dead Drop transport adapters for Distributed Document Delivery v2:
// github-drop, gitlab-drop, and googledrive-drop.
// Allows delivery to continue even when all primary HTTP relays (Cloudflare / Firebase) are unreachable.

import {
  deleteGitMirrorFile,
  listGitMirrorFiles,
  readGitMirrorFile,
  upsertGitMirrorFile,
  type GitMirrorTarget,
} from './git-mirror.js';
import type { RelayEndpoint, SealedDeliveryEnvelope } from './delivery-envelope.js';

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface DropAuthOptions {
  githubToken?: string;
  gitlabToken?: string;
  googleAccessToken?: string;
}

export function isAdHocDropProvider(provider: RelayEndpoint['provider']): boolean {
  return provider === 'github-drop' || provider === 'gitlab-drop' || provider === 'googledrive-drop';
}

function parseGitDropUrl(relay: RelayEndpoint): Omit<GitMirrorTarget, 'path'> & { dir: string } {
  const u = new URL(relay.url);
  if (relay.provider === 'github-drop') {
    if (u.protocol === 'github:') {
      const owner = u.hostname;
      const parts = u.pathname.replace(/^\/+/, '').split('/');
      const repo = parts[0] ?? '';
      const branch = parts[1] ?? 'main';
      const dir = parts.slice(2).join('/') || 'inbox';
      return { provider: 'github', host: 'github.com', repository: `${owner}/${repo}`, branch, dir };
    }
    const m = u.pathname.match(/^\/repos\/([^/]+\/[^/]+)\/contents\/?(.*)$/);
    if (!m) throw new Error(`Invalid github-drop URL: ${relay.url}`);
    return {
      provider: 'github',
      host: u.hostname === 'api.github.com' ? 'github.com' : u.hostname,
      repository: m[1],
      branch: u.searchParams.get('ref') ?? 'main',
      dir: m[2].replace(/\/+$/g, '') || 'inbox',
    };
  }

  if (u.protocol === 'gitlab:') {
    const host = u.hostname;
    const parts = u.pathname.replace(/^\/+/, '').split('/');
    // Format: gitlab://host/group/project/-/branch/dir (or gitlab://host/group/project/branch/dir)
    const dashIdx = parts.indexOf('-');
    if (dashIdx > 0) {
      const repository = parts.slice(0, dashIdx).join('/');
      const branch = parts[dashIdx + 1] ?? 'main';
      const dir = parts.slice(dashIdx + 2).join('/') || 'inbox';
      return { provider: 'gitlab', host, repository, branch, dir };
    }
    const repository = parts.slice(0, 2).join('/');
    const branch = parts[2] ?? 'main';
    const dir = parts.slice(3).join('/') || 'inbox';
    return { provider: 'gitlab', host, repository, branch, dir };
  }

  throw new Error(`Invalid gitlab-drop URL: ${relay.url}`);
}

function parseGoogleDriveDropUrl(urlStr: string): { mode: 'direct' | 'proxy'; folderId: string; proxyBase?: string } {
  if (urlStr.startsWith('googledrive://')) {
    const folderId = urlStr.slice('googledrive://'.length).replace(/^\/+|\/+$/g, '');
    if (!folderId) throw new Error(`Missing folderId in googledrive-drop URL: ${urlStr}`);
    return { mode: 'direct', folderId };
  }
  const u = new URL(urlStr);
  const folderId = u.searchParams.get('folder_id') ?? '';
  if (!folderId) throw new Error(`Missing folder_id in googledrive-drop URL: ${urlStr}`);
  return { mode: 'proxy', folderId, proxyBase: `${u.origin}${u.pathname.replace(/\/+$/g, '')}` };
}

function extractDropEnvelopeId(filename: string, bucket: string): string | null {
  if (!filename.endsWith('.sdd')) return null;
  const fullPrefix = `${bucket}-`;
  if (filename.startsWith(fullPrefix)) {
    return filename.slice(fullPrefix.length, -4);
  }
  const legacyPrefix = `${bucket.slice(0, 12)}-`;
  if (filename.startsWith(legacyPrefix)) {
    return filename.slice(legacyPrefix.length, -4);
  }
  return null;
}

export async function submitToDropRelay(
  relay: RelayEndpoint,
  bucket: string,
  sealed: SealedDeliveryEnvelope,
  auth: DropAuthOptions = {},
  fetchImpl: FetchLike = fetch,
): Promise<void> {
  const filename = `${bucket}-${sealed.envelopeId}.sdd`;

  if (relay.provider === 'github-drop' || relay.provider === 'gitlab-drop') {
    const token = relay.provider === 'github-drop' ? auth.githubToken : auth.gitlabToken;
    if (!token) throw new Error(`Missing access token for ${relay.provider}`);
    const parsed = parseGitDropUrl(relay);
    await upsertGitMirrorFile(
      { ...parsed, path: `${parsed.dir}/${filename}` },
      sealed.envelope,
      `chore(delivery): drop envelope ${sealed.envelopeId.slice(0, 12)}`,
      token,
      fetchImpl,
      { createOnly: true },
    );
    return;
  }

  if (relay.provider === 'googledrive-drop') {
    const parsed = parseGoogleDriveDropUrl(relay.url);
    if (parsed.mode === 'proxy') {
      const res = await fetchImpl(
        `${parsed.proxyBase}/file?folder_id=${encodeURIComponent(parsed.folderId)}&name=${encodeURIComponent(filename)}&mime_type=text%2Fplain`,
        {
          method: 'PUT',
          headers: { 'content-type': 'text/plain; charset=utf-8' },
          body: sealed.envelope,
        },
      );
      if (!res.ok) throw new Error(`googledrive-drop proxy upload failed: ${res.status}`);
      return;
    }

    if (!auth.googleAccessToken) {
      throw new Error('Missing googleAccessToken for direct googledrive-drop');
    }
    const boundary = `sdd_${sealed.envelopeId.slice(0, 16)}`;
    const metadata = JSON.stringify({ name: filename, parents: [parsed.folderId], mimeType: 'text/plain' });
    const multipart = `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${metadata}\r\n--${boundary}\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n${sealed.envelope}\r\n--${boundary}--`;
    const res = await fetchImpl('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart', {
      method: 'POST',
      headers: {
        authorization: `Bearer ${auth.googleAccessToken}`,
        'content-type': `multipart/related; boundary=${boundary}`,
      },
      body: multipart,
    });
    if (!res.ok) throw new Error(`googledrive-drop upload failed: ${res.status}`);
  }
}

export async function collectFromDropRelay(
  relay: RelayEndpoint,
  bucket: string,
  auth: DropAuthOptions = {},
  fetchImpl: FetchLike = fetch,
): Promise<Array<{ envelope_id: string; envelope: string; received_at: number }>> {
  const results: Array<{ envelope_id: string; envelope: string; received_at: number }> = [];

  if (relay.provider === 'github-drop' || relay.provider === 'gitlab-drop') {
    const token = relay.provider === 'github-drop' ? auth.githubToken : auth.gitlabToken;
    const parsed = parseGitDropUrl(relay);
    const files = await listGitMirrorFiles({ ...parsed, path: parsed.dir }, token, fetchImpl);
    for (const f of files) {
      const envelopeId = extractDropEnvelopeId(f.name, bucket);
      if (!envelopeId) continue;
      const fileData = await readGitMirrorFile({ ...parsed, path: f.path }, token, fetchImpl);
      if (fileData?.content) {
        results.push({ envelope_id: envelopeId, envelope: fileData.content.trim(), received_at: 0 });
      }
    }
    return results;
  }

  if (relay.provider === 'googledrive-drop') {
    const parsed = parseGoogleDriveDropUrl(relay.url);
    if (parsed.mode === 'proxy') {
      const listRes = await fetchImpl(`${parsed.proxyBase}/files?folder_id=${encodeURIComponent(parsed.folderId)}`);
      if (!listRes.ok) throw new Error(`googledrive-drop proxy list failed: ${listRes.status}`);
      const listJson = (await listRes.json()) as { files?: Array<{ id: string; name: string }> };
      for (const f of listJson.files ?? []) {
        const envelopeId = extractDropEnvelopeId(f.name, bucket);
        if (!envelopeId) continue;
        const fileRes = await fetchImpl(`${parsed.proxyBase}/file?id=${encodeURIComponent(f.id)}`);
        if (fileRes.ok) {
          results.push({ envelope_id: envelopeId, envelope: (await fileRes.text()).trim(), received_at: 0 });
        }
      }
      return results;
    }

    if (!auth.googleAccessToken) {
      throw new Error('Missing googleAccessToken for direct googledrive-drop');
    }
    const q = `'${parsed.folderId}' in parents and trashed = false`;
    const listRes = await fetchImpl(
      `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name)`,
      { headers: { authorization: `Bearer ${auth.googleAccessToken}` } },
    );
    if (!listRes.ok) throw new Error(`googledrive-drop list failed: ${listRes.status}`);
    const listJson = (await listRes.json()) as { files?: Array<{ id: string; name: string }> };
    for (const f of listJson.files ?? []) {
      const envelopeId = extractDropEnvelopeId(f.name, bucket);
      if (!envelopeId) continue;
      const fileRes = await fetchImpl(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(f.id)}?alt=media`, {
        headers: { authorization: `Bearer ${auth.googleAccessToken}` },
      });
      if (fileRes.ok) {
        results.push({ envelope_id: envelopeId, envelope: (await fileRes.text()).trim(), received_at: 0 });
      }
    }
    return results;
  }

  return results;
}

export async function deleteFromDropRelay(
  relay: RelayEndpoint,
  bucket: string,
  envelopeId: string,
  auth: DropAuthOptions = {},
  fetchImpl: FetchLike = fetch,
): Promise<boolean> {
  if (relay.provider === 'github-drop' || relay.provider === 'gitlab-drop') {
    const token = relay.provider === 'github-drop' ? auth.githubToken : auth.gitlabToken;
    if (!token) return false;
    const parsed = parseGitDropUrl(relay);
    const fullDeleted = await deleteGitMirrorFile(
      { ...parsed, path: `${parsed.dir}/${bucket}-${envelopeId}.sdd` },
      `chore(delivery): gc envelope ${envelopeId.slice(0, 12)}`,
      token,
      fetchImpl,
    );
    if (fullDeleted) return true;
    return deleteGitMirrorFile(
      { ...parsed, path: `${parsed.dir}/${bucket.slice(0, 12)}-${envelopeId}.sdd` },
      `chore(delivery): gc envelope ${envelopeId.slice(0, 12)}`,
      token,
      fetchImpl,
    );
  }

  if (relay.provider === 'googledrive-drop') {
    const parsed = parseGoogleDriveDropUrl(relay.url);
    const matchesTarget = (name: string): boolean => extractDropEnvelopeId(name, bucket) === envelopeId;
    if (parsed.mode === 'proxy') {
      const listRes = await fetchImpl(`${parsed.proxyBase}/files?folder_id=${encodeURIComponent(parsed.folderId)}`);
      if (!listRes.ok) return false;
      const listJson = (await listRes.json()) as { files?: Array<{ id: string; name: string }> };
      let deleted = false;
      for (const f of listJson.files ?? []) {
        if (!matchesTarget(f.name)) continue;
        const delRes = await fetchImpl(`${parsed.proxyBase}/file?id=${encodeURIComponent(f.id)}`, { method: 'DELETE' });
        if (delRes.ok) deleted = true;
      }
      return deleted;
    }

    if (!auth.googleAccessToken) return false;
    const q = `'${parsed.folderId}' in parents and trashed = false`;
    const listRes = await fetchImpl(
      `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name)`,
      { headers: { authorization: `Bearer ${auth.googleAccessToken}` } },
    );
    if (!listRes.ok) return false;
    const listJson = (await listRes.json()) as { files?: Array<{ id: string; name: string }> };
    let deleted = false;
    for (const f of listJson.files ?? []) {
      if (!matchesTarget(f.name)) continue;
      const delRes = await fetchImpl(`https://www.googleapis.com/drive/v3/files/${encodeURIComponent(f.id)}`, {
        method: 'DELETE',
        headers: { authorization: `Bearer ${auth.googleAccessToken}` },
      });
      if (delRes.ok) deleted = true;
    }
    return deleted;
  }

  return false;
}
