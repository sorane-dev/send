// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency AWS SigV4 Presigned URL & S3 request signer using Web Crypto API.
// Compatible with Cloudflare R2, AWS S3, MinIO, GCS HMAC, and OCI Object Storage.

export interface S3PresignConfig {
  /** S3-compatible endpoint origin (e.g. https://<account>.r2.cloudflarestorage.com). */
  endpoint: string;
  /** AWS region or 'auto' for Cloudflare R2. */
  region: string;
  /** Target bucket name. */
  bucket: string;
  accessKeyId: string;
  secretAccessKey: string;
  /** Use path-style URLs (`endpoint/bucket/key`). Defaults to true for R2/MinIO compatibility. */
  forcePathStyle?: boolean;
}

export interface PresignS3Options {
  method: 'GET' | 'PUT' | 'DELETE' | 'POST';
  key: string;
  expiresInSec?: number;
  queryParams?: Record<string, string>;
  /** Additional headers to bind into X-Amz-SignedHeaders (e.g. content-length, x-amz-checksum-sha256). */
  signedHeaders?: Record<string, string>;
  nowMs?: number;
}

export interface SignedS3UrlResult {
  url: string;
  method: 'GET' | 'PUT' | 'DELETE' | 'POST';
  signedHeaders: Record<string, string>;
  expiresAt: number;
}

function encodeRfc3986(str: string): string {
  return encodeURIComponent(str).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
}

function encodeS3Path(path: string): string {
  return path
    .split('/')
    .map((seg) => encodeRfc3986(seg))
    .join('/');
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

async function sha256HexUtf8(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

async function hmacSha256(key: Uint8Array | string, data: string): Promise<Uint8Array> {
  const keyBytes = typeof key === 'string' ? new TextEncoder().encode(key) : key;
  const rawBuf = new ArrayBuffer(keyBytes.byteLength);
  new Uint8Array(rawBuf).set(keyBytes);
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    rawBuf,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', cryptoKey, new TextEncoder().encode(data));
  return new Uint8Array(sig);
}

async function deriveSigningKey(
  secretAccessKey: string,
  dateStamp: string,
  region: string,
  service: string,
): Promise<Uint8Array> {
  const kDate = await hmacSha256(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, service);
  return hmacSha256(kService, 'aws4_request');
}

function formatAmzDate(nowMs: number): { amzDate: string; dateStamp: string } {
  const iso = new Date(nowMs).toISOString(); // YYYY-MM-DDTHH:mm:ss.sssZ
  const dateStamp = iso.slice(0, 10).replace(/-/g, '');
  const timeStamp = iso.slice(11, 19).replace(/:/g, '');
  return {
    amzDate: `${dateStamp}T${timeStamp}Z`,
    dateStamp,
  };
}

function resolveHostAndUri(config: S3PresignConfig, key: string): { origin: string; host: string; canonicalUri: string } {
  const parsed = new URL(config.endpoint);
  const cleanKey = key.replace(/^\/+/, '');
  const forcePathStyle = config.forcePathStyle ?? true;
  if (forcePathStyle) {
    const basePath = parsed.pathname.replace(/\/+$/, '');
    const rawPath = `${basePath}/${config.bucket}/${cleanKey}`;
    return {
      origin: parsed.origin,
      host: parsed.host,
      canonicalUri: encodeS3Path(rawPath),
    };
  }
  const host = `${config.bucket}.${parsed.host}`;
  const origin = `${parsed.protocol}//${host}`;
  const rawPath = `/${cleanKey}`;
  return {
    origin,
    host,
    canonicalUri: encodeS3Path(rawPath),
  };
}

export async function presignS3Url(
  config: S3PresignConfig,
  options: PresignS3Options,
): Promise<SignedS3UrlResult> {
  const nowMs = options.nowMs ?? Date.now();
  const expiresInSec = Math.max(1, Math.min(86400, Math.floor(options.expiresInSec ?? 300)));
  const { amzDate, dateStamp } = formatAmzDate(nowMs);
  const credentialScope = `${dateStamp}/${config.region}/s3/aws4_request`;
  const { origin, host, canonicalUri } = resolveHostAndUri(config, options.key);

  const normalizedHeaders: Record<string, string> = { host };
  const clientHeaders: Record<string, string> = {};
  if (options.signedHeaders) {
    for (const [k, v] of Object.entries(options.signedHeaders)) {
      const lower = k.trim().toLowerCase();
      if (!lower || lower === 'host') continue;
      const trimmedVal = v.trim();
      normalizedHeaders[lower] = trimmedVal;
      clientHeaders[lower] = trimmedVal;
    }
  }

  const headerKeys = Object.keys(normalizedHeaders).sort();
  const signedHeadersList = headerKeys.join(';');
  const canonicalHeaders = headerKeys.map((k) => `${k}:${normalizedHeaders[k]}\n`).join('');

  const query: Record<string, string> = {
    ...(options.queryParams ?? {}),
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${config.accessKeyId}/${credentialScope}`,
    'X-Amz-Date': amzDate,
    'X-Amz-Expires': String(expiresInSec),
    'X-Amz-SignedHeaders': signedHeadersList,
  };

  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${encodeRfc3986(k)}=${encodeRfc3986(query[k])}`)
    .join('&');

  const canonicalRequest = [
    options.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeadersList,
    'UNSIGNED-PAYLOAD',
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256HexUtf8(canonicalRequest),
  ].join('\n');

  const signingKey = await deriveSigningKey(config.secretAccessKey, dateStamp, config.region, 's3');
  const signature = toHex(await hmacSha256(signingKey, stringToSign));

  const finalUrl = `${origin}${canonicalUri}?${canonicalQuery}&X-Amz-Signature=${signature}`;
  return {
    url: finalUrl,
    method: options.method,
    signedHeaders: clientHeaders,
    expiresAt: nowMs + expiresInSec * 1000,
  };
}

export async function signS3Request(
  config: S3PresignConfig,
  options: {
    method: 'GET' | 'HEAD' | 'PUT' | 'DELETE' | 'POST';
    key: string;
    queryParams?: Record<string, string>;
    headers?: Record<string, string>;
    body?: Uint8Array | string;
    nowMs?: number;
  },
): Promise<{ url: string; headers: Record<string, string> }> {
  const nowMs = options.nowMs ?? Date.now();
  const { amzDate, dateStamp } = formatAmzDate(nowMs);
  const credentialScope = `${dateStamp}/${config.region}/s3/aws4_request`;
  const { origin, host, canonicalUri } = resolveHostAndUri(config, options.key);

  const bodyBytes =
    options.body === undefined
      ? new Uint8Array(0)
      : typeof options.body === 'string'
        ? new TextEncoder().encode(options.body)
        : options.body;
  const bodyBuf = new ArrayBuffer(bodyBytes.byteLength);
  new Uint8Array(bodyBuf).set(bodyBytes);
  const payloadHash = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bodyBuf)));

  const normalizedHeaders: Record<string, string> = {
    host,
    'x-amz-content-sha256': payloadHash,
    'x-amz-date': amzDate,
  };
  if (options.headers) {
    for (const [k, v] of Object.entries(options.headers)) {
      const lower = k.trim().toLowerCase();
      if (lower) normalizedHeaders[lower] = v.trim();
    }
  }

  const headerKeys = Object.keys(normalizedHeaders).sort();
  const signedHeadersList = headerKeys.join(';');
  const canonicalHeaders = headerKeys.map((k) => `${k}:${normalizedHeaders[k]}\n`).join('');

  const query = options.queryParams ?? {};
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${encodeRfc3986(k)}=${encodeRfc3986(query[k])}`)
    .join('&');

  const canonicalRequest = [
    options.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeadersList,
    payloadHash,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256HexUtf8(canonicalRequest),
  ].join('\n');

  const signingKey = await deriveSigningKey(config.secretAccessKey, dateStamp, config.region, 's3');
  const signature = toHex(await hmacSha256(signingKey, stringToSign));

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${config.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeadersList}, Signature=${signature}`;

  const outHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(normalizedHeaders)) {
    if (k !== 'host') outHeaders[k] = v;
  }
  outHeaders['authorization'] = authorization;

  const url = canonicalQuery ? `${origin}${canonicalUri}?${canonicalQuery}` : `${origin}${canonicalUri}`;
  return { url, headers: outHeaders };
}

export function s3PresignConfigFromEnv(env: Record<string, unknown>): S3PresignConfig | undefined {
  const endpoint = typeof env.S3_ENDPOINT === 'string' ? env.S3_ENDPOINT.trim() : '';
  const bucket = typeof env.S3_BUCKET === 'string' ? env.S3_BUCKET.trim() : '';
  const accessKeyId = typeof env.S3_ACCESS_KEY_ID === 'string' ? env.S3_ACCESS_KEY_ID.trim() : '';
  const secretAccessKey = typeof env.S3_SECRET_ACCESS_KEY === 'string' ? env.S3_SECRET_ACCESS_KEY.trim() : '';
  if (!endpoint || !bucket || !accessKeyId || !secretAccessKey) return undefined;
  const region = typeof env.S3_REGION === 'string' && env.S3_REGION.trim() ? env.S3_REGION.trim() : 'auto';
  const forcePathStyle =
    typeof env.S3_FORCE_PATH_STYLE === 'string'
      ? env.S3_FORCE_PATH_STYLE.trim().toLowerCase() !== 'false'
      : true;
  return {
    endpoint,
    region,
    bucket,
    accessKeyId,
    secretAccessKey,
    forcePathStyle,
  };
}

export interface AwsSigV4Credentials {
  accessKeyId: string;
  secretAccessKey: string;
  sessionToken?: string;
}

export interface SignAwsSigV4Options {
  endpoint: string;
  region: string;
  service: string;
  credentials: AwsSigV4Credentials;
  method: 'GET' | 'HEAD' | 'PUT' | 'DELETE' | 'POST';
  path?: string;
  queryParams?: Record<string, string>;
  headers?: Record<string, string>;
  body?: Uint8Array | string;
  /** Whether to include x-amz-content-sha256 header (required for S3, optional for DynamoDB). */
  includeContentSha256Header?: boolean;
  nowMs?: number;
}

/**
 * Zero-dependency generic AWS SigV4 HTTP request signer (DynamoDB, S3, STS, KMS, etc.).
 */
export async function signAwsSigV4Request(
  options: SignAwsSigV4Options,
): Promise<{ url: string; headers: Record<string, string> }> {
  const nowMs = options.nowMs ?? Date.now();
  const { amzDate, dateStamp } = formatAmzDate(nowMs);
  const credentialScope = `${dateStamp}/${options.region}/${options.service}/aws4_request`;
  const parsed = new URL(options.endpoint);
  const basePath = parsed.pathname.replace(/\/+$/, '');
  const reqPath = options.path ? `/${options.path.replace(/^\/+/, '')}` : '';
  const rawPath = `${basePath}${reqPath}` || '/';
  const canonicalUri = encodeS3Path(rawPath);

  const bodyBytes =
    options.body === undefined
      ? new Uint8Array(0)
      : typeof options.body === 'string'
        ? new TextEncoder().encode(options.body)
        : options.body;
  const bodyBuf = new ArrayBuffer(bodyBytes.byteLength);
  new Uint8Array(bodyBuf).set(bodyBytes);
  const payloadHash = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', bodyBuf)));

  const normalizedHeaders: Record<string, string> = {
    host: parsed.host,
    'x-amz-date': amzDate,
  };
  if (options.includeContentSha256Header) {
    normalizedHeaders['x-amz-content-sha256'] = payloadHash;
  }
  if (options.credentials.sessionToken) {
    normalizedHeaders['x-amz-security-token'] = options.credentials.sessionToken.trim();
  }
  if (options.headers) {
    for (const [k, v] of Object.entries(options.headers)) {
      const lower = k.trim().toLowerCase();
      if (lower && lower !== 'host') normalizedHeaders[lower] = v.trim();
    }
  }

  const headerKeys = Object.keys(normalizedHeaders).sort();
  const signedHeadersList = headerKeys.join(';');
  const canonicalHeaders = headerKeys.map((k) => `${k}:${normalizedHeaders[k]}\n`).join('');

  const query = options.queryParams ?? {};
  const canonicalQuery = Object.keys(query)
    .sort()
    .map((k) => `${encodeRfc3986(k)}=${encodeRfc3986(query[k])}`)
    .join('&');

  const canonicalRequest = [
    options.method,
    canonicalUri,
    canonicalQuery,
    canonicalHeaders,
    signedHeadersList,
    payloadHash,
  ].join('\n');

  const stringToSign = [
    'AWS4-HMAC-SHA256',
    amzDate,
    credentialScope,
    await sha256HexUtf8(canonicalRequest),
  ].join('\n');

  const signingKey = await deriveSigningKey(
    options.credentials.secretAccessKey,
    dateStamp,
    options.region,
    options.service,
  );
  const signature = toHex(await hmacSha256(signingKey, stringToSign));

  const authorization =
    `AWS4-HMAC-SHA256 Credential=${options.credentials.accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeadersList}, Signature=${signature}`;

  const outHeaders: Record<string, string> = {};
  for (const [k, v] of Object.entries(normalizedHeaders)) {
    if (k !== 'host') outHeaders[k] = v;
  }
  outHeaders['authorization'] = authorization;

  const url = canonicalQuery
    ? `${parsed.origin}${canonicalUri}?${canonicalQuery}`
    : `${parsed.origin}${canonicalUri}`;
  return { url, headers: outHeaders };
}

