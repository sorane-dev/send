// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency Azure Blob Storage ObjectStore adapter supporting Container SAS Tokens
// and SharedKey HMAC-SHA256 (Web Crypto). Byte-compatible with `crates/send-relay-bin/src/azure_blob_store.rs`.

import type { ObjectStore } from './kvs-store.js';

export interface AzureBlobStoreOptions {
  /** Blob service endpoint (e.g. https://<account>.blob.core.windows.net or Azurite URL). */
  endpoint: string;
  /** Container name (default: 'send-blobs'). */
  container?: string;
  /** Storage account name (required for SharedKey HMAC-SHA256 signing). */
  accountName?: string;
  /** Base64-encoded SharedKey (HMAC-SHA256). */
  accountKey?: string;
  /** Container-scoped SAS token query string (without or with leading '?'). */
  sasToken?: string;
  fetchImpl?: typeof fetch;
}

const AZURE_BLOB_VERSION = '2023-11-03';

function encodeBlobPath(key: string): string {
  return key
    .replace(/^\/+/, '')
    .split('/')
    .map((seg) => encodeURIComponent(seg))
    .join('/');
}

async function signAzureSharedKey(
  accountName: string,
  accountKeyBase64: string,
  method: string,
  canonicalizedResource: string,
  headers: Record<string, string>,
  contentLength: string,
  contentType: string,
): Promise<string> {
  const xmsHeaders = Object.entries(headers)
    .filter(([k]) => k.toLowerCase().startsWith('x-ms-'))
    .map(([k, v]) => [k.toLowerCase(), v.trim()] as const)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}:${v}`)
    .join('\n');

  const stringToSign = [
    method.toUpperCase(),
    '', // Content-Encoding
    '', // Content-Language
    contentLength, // Content-Length (empty string if 0)
    '', // Content-MD5
    contentType, // Content-Type
    '', // Date (using x-ms-date)
    '', // If-Modified-Since
    '', // If-Match
    '', // If-None-Match
    '', // If-Unmodified-Since
    '', // Range
    xmsHeaders,
    canonicalizedResource,
  ].join('\n');

  const keyBin = atob(accountKeyBase64.trim());
  const keyBytes = new Uint8Array(keyBin.length);
  for (let i = 0; i < keyBin.length; i++) keyBytes[i] = keyBin.charCodeAt(i);
  const keyBuf = new ArrayBuffer(keyBytes.byteLength);
  new Uint8Array(keyBuf).set(keyBytes);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    keyBuf,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(stringToSign));
  const sigBytes = new Uint8Array(sigBuf);
  let sigBin = '';
  for (let i = 0; i < sigBytes.length; i++) sigBin += String.fromCharCode(sigBytes[i]);
  return `SharedKey ${accountName}:${btoa(sigBin)}`;
}

export function azureBlobOptionsFromEnv(
  env: Record<string, unknown>,
  fetchImpl: typeof fetch = fetch,
): AzureBlobStoreOptions | null {
  const accountName = typeof env.AZURE_STORAGE_ACCOUNT === 'string' && env.AZURE_STORAGE_ACCOUNT.trim()
    ? env.AZURE_STORAGE_ACCOUNT.trim()
    : undefined;
  const endpoint = typeof env.AZURE_STORAGE_ENDPOINT === 'string' && env.AZURE_STORAGE_ENDPOINT.trim()
    ? env.AZURE_STORAGE_ENDPOINT.trim()
    : accountName
      ? `https://${accountName}.blob.core.windows.net`
      : '';
  const accountKey = typeof env.AZURE_STORAGE_ACCOUNT_KEY === 'string' && env.AZURE_STORAGE_ACCOUNT_KEY.trim()
    ? env.AZURE_STORAGE_ACCOUNT_KEY.trim()
    : undefined;
  const sasToken = typeof env.AZURE_STORAGE_SAS_TOKEN === 'string' && env.AZURE_STORAGE_SAS_TOKEN.trim()
    ? env.AZURE_STORAGE_SAS_TOKEN.trim()
    : undefined;
  if (!endpoint || (!sasToken && !(accountName && accountKey))) return null;

  const container = typeof env.AZURE_STORAGE_CONTAINER === 'string' && env.AZURE_STORAGE_CONTAINER.trim()
    ? env.AZURE_STORAGE_CONTAINER.trim()
    : 'send-blobs';
  return {
    endpoint,
    container,
    accountName,
    accountKey,
    sasToken,
    fetchImpl,
  };
}

export function createAzureBlobObjectStore(options: AzureBlobStoreOptions): ObjectStore {
  const fetchImpl = options.fetchImpl ?? fetch;
  const parsedEndpoint = new URL(options.endpoint.replace(/\/+$/, ''));
  const basePath = parsedEndpoint.pathname.replace(/\/+$/, '');
  const container = options.container ?? 'send-blobs';
  const cleanSas = options.sasToken ? options.sasToken.replace(/^\?+/, '') : '';

  const resolveBlobUrlAndResource = (key: string): { url: string; canonicalResource: string } => {
    const encodedKey = encodeBlobPath(key);
    const path = `${basePath}/${encodeURIComponent(container)}/${encodedKey}`;
    const url = cleanSas
      ? `${parsedEndpoint.origin}${path}?${cleanSas}`
      : `${parsedEndpoint.origin}${path}`;
    const account = options.accountName ?? '';
    const hasAccountPrefix = Boolean(
      account && (basePath === `/${account}` || basePath.startsWith(`/${account}/`)),
    );
    const canonicalResource = hasAccountPrefix ? path : `/${account}${path}`;
    return { url, canonicalResource };
  };

  const authHeaders = async (
    method: string,
    canonicalResource: string,
    extra: Record<string, string>,
    contentLength: string,
    contentType: string,
  ): Promise<Record<string, string>> => {
    const headers: Record<string, string> = {
      'x-ms-date': new Date().toUTCString(),
      'x-ms-version': AZURE_BLOB_VERSION,
      ...extra,
    };
    if (!cleanSas && options.accountName && options.accountKey) {
      headers.authorization = await signAzureSharedKey(
        options.accountName,
        options.accountKey,
        method,
        canonicalResource,
        headers,
        contentLength,
        contentType,
      );
    }
    return headers;
  };

  return {
    async put(key, bytes) {
      const { url, canonicalResource } = resolveBlobUrlAndResource(key);
      const bodyBuf = new ArrayBuffer(bytes.byteLength);
      new Uint8Array(bodyBuf).set(bytes);
      const lenStr = bytes.byteLength > 0 ? String(bytes.byteLength) : '';
      const headers = await authHeaders(
        'PUT',
        canonicalResource,
        {
          'x-ms-blob-type': 'BlockBlob',
          'content-type': 'application/octet-stream',
          'content-length': String(bytes.byteLength),
        },
        lenStr,
        'application/octet-stream',
      );
      const res = await fetchImpl(url, {
        method: 'PUT',
        headers,
        body: new Uint8Array(bodyBuf),
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      });
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`Azure Blob PUT failed (${res.status}): ${text}`);
      }
    },

    async get(key) {
      const { url, canonicalResource } = resolveBlobUrlAndResource(key);
      const headers = await authHeaders('GET', canonicalResource, {}, '', '');
      const res = await fetchImpl(url, {
        method: 'GET',
        headers,
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      });
      if (res.status === 404) return null;
      if (!res.ok) {
        const text = await res.text().catch(() => '');
        throw new Error(`Azure Blob GET failed (${res.status}): ${text}`);
      }
      return new Uint8Array(await res.arrayBuffer());
    },

    async delete(key) {
      const { url, canonicalResource } = resolveBlobUrlAndResource(key);
      const headers = await authHeaders('DELETE', canonicalResource, {}, '', '');
      const res = await fetchImpl(url, {
        method: 'DELETE',
        headers,
        redirect: 'error',
        signal: AbortSignal.timeout(15_000),
      });
      if (res.status === 404) return false;
      if (res.ok) return true;
      const text = await res.text().catch(() => '');
      throw new Error(`Azure Blob DELETE failed (${res.status}): ${text}`);
    },
  };
}
