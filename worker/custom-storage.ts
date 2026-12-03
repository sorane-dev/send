// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecodeBytes, base64UrlEncodeBytes } from '../protocol/delivery-verify.js';
import { signS3Request, type S3PresignConfig } from './s3-presign.js';

export const SHARED_FILE_BYTES = 10_000_000;
export const DEFAULT_CUSTOM_FILE_BYTES = 5_000_000_000;
export const VERIFIED_CUSTOM_FILE_BYTES = 10_000_000_000;
export const STORAGE_ID = /^[a-f0-9]{32}$/;

interface StoredValue {
  revision: number;
  json: string;
}

/** One atomically versioned record per account or per blob. */
export interface StorageRecordStore {
  read(key: string): Promise<StoredValue | null>;
  write(key: string, expectedRevision: number, json: string): Promise<boolean>;
}

interface StorageProfile {
  id: string;
  label: string;
  endpoint: string;
  bucket: string;
  region: string;
  forcePathStyle: boolean;
  maxFileBytes: number;
  active: boolean;
  credentials: string;
}

interface ProfileSet {
  profiles: StorageProfile[];
  defaultId?: string;
}

export interface CustomUpload {
  blobId: string;
  owner: string;
  storageId: string;
  uploadId: string;
  expiresAt: number;
  sizeBytes: number;
  partBytes: number;
  state: 'starting' | 'uploading' | 'completing' | 'complete' | 'aborting' | 'deleting' | 'released';
  hashes: Record<string, string>;
  recipients: string[];
  acked: string[];
  commitTag?: string;
}

const CLEANUP_RETRY_MS = 60_000;

export function storageMaintenanceAt(scope: string, json: string, now = Date.now()): number | null {
  if (!scope.startsWith('blob:')) return null;
  const upload = JSON.parse(json) as CustomUpload;
  if (upload.state === 'released') return null;
  if (upload.state === 'aborting' || upload.state === 'deleting') return now + CLEANUP_RETRY_MS;
  return upload.expiresAt;
}

/** Reconcile expired transfers and retry cleanup against the immutable storage profile. */
export async function maintainCustomUpload(
  storage: CustomStorage,
  blobId: string,
  releaseQuota: (id: string) => Promise<boolean>,
  fetchImpl: (input: string, init?: RequestInit) => Promise<Response> = fetch,
  now = Date.now(),
): Promise<number | null> {
  const upload = await storage.changeUpload(blobId, (current) => {
    if (current.state === 'released' || current.state === 'aborting' || current.state === 'deleting' ||
        current.expiresAt > now) return current;
    return { ...current, state: current.state === 'complete' ? 'deleting' : 'aborting' };
  });
  if (!upload || upload.state === 'released') return null;
  if (upload.state !== 'aborting' && upload.state !== 'deleting') return upload.expiresAt;

  const resolved = await storage.resolve(upload.owner, upload.storageId, false);
  if (!resolved) return now + CLEANUP_RETRY_MS;
  const key = `blobs/${blobId}`;
  const deleteFromStorage = async (queryParams?: Record<string, string>) => {
    const signed = await signS3Request(resolved.config, { method: 'DELETE', key, queryParams, nowMs: now });
    const response = await fetchImpl(signed.url, {
      method: 'DELETE', headers: signed.headers, redirect: 'error', signal: AbortSignal.timeout(30_000),
    });
    await response.body?.cancel().catch(() => undefined);
    return response.ok || response.status === 404;
  };
  try {
    if (upload.state === 'aborting' && upload.uploadId && !await deleteFromStorage({ uploadId: upload.uploadId })) {
      return now + CLEANUP_RETRY_MS;
    }
    if (!await deleteFromStorage()) return now + CLEANUP_RETRY_MS;
    await releaseQuota(blobId);
    await storage.changeUpload(blobId, (current) =>
      current.state === 'aborting' || current.state === 'deleting' ? { ...current, state: 'released' } : current);
  } catch {
    return now + CLEANUP_RETRY_MS;
  }
  return null;
}

export function storageProfileSummary(profile: StorageProfile) {
  const { credentials: _credentials, ...summary } = profile;
  return summary;
}

const utf8 = new TextEncoder();
function binding(owner: string, id: string): ArrayBuffer {
  return new Uint8Array(utf8.encode(JSON.stringify(['sorane.custom-storage.v1', owner, id]))).buffer;
}

export function configureCustomStorage(
  env: Record<string, unknown>,
  records?: StorageRecordStore,
): CustomStorage | undefined {
  if (!records || typeof env.S3_CUSTOM_STORAGE_KEY !== 'string') return undefined;
  const key = base64UrlDecodeBytes(env.S3_CUSTOM_STORAGE_KEY.trim());
  if (key.byteLength !== 32) throw new Error('S3_CUSTOM_STORAGE_KEY must be a base64url-encoded 32-byte key');
  const endpoints = (input: unknown) => new Set(typeof input === 'string'
    ? input.split(',').map((value) => value.trim()).filter(Boolean).map((value) => new URL(value).origin)
    : []);
  const verifiedBuckets = new Set(typeof env.S3_CUSTOM_VERIFIED_10GB_BUCKETS === 'string'
    ? env.S3_CUSTOM_VERIFIED_10GB_BUCKETS.split(',').map((entry) => entry.trim()).filter(Boolean)
    : []);
  return new CustomStorage(records, key, endpoints(env.S3_CUSTOM_ENDPOINTS), verifiedBuckets);
}

export class CustomStorage {
  constructor(
    private readonly records: StorageRecordStore,
    private readonly key: Uint8Array,
    private readonly endpoints: ReadonlySet<string>,
    private readonly verifiedBuckets: ReadonlySet<string>,
  ) {}

  private async read<T>(key: string): Promise<{ revision: number; value: T | null }> {
    const record = await this.records.read(key);
    return record ? { revision: record.revision, value: JSON.parse(record.json) as T } : { revision: 0, value: null };
  }

  private async update<T>(
    key: string,
    change: (current: T | null) => T | null,
  ): Promise<T | null> {
    for (let attempt = 0; attempt < 8; attempt++) {
      const current = await this.read<T>(key);
      const next = change(current.value);
      if (next === null || next === current.value) return next;
      if (await this.records.write(key, current.revision, JSON.stringify(next))) return next;
    }
    throw new Error('Storage record changed concurrently');
  }

  async profiles(owner: string): Promise<ProfileSet> {
    return (await this.read<ProfileSet>(`profile:${owner}`)).value ?? { profiles: [] };
  }

  async register(owner: string, input: Record<string, unknown>): Promise<StorageProfile | null> {
    const { label, endpoint, bucket, region, access_key_id: accessKeyId, secret_access_key: secretAccessKey } = input;
    if (typeof endpoint !== 'string' || typeof label !== 'string' || label.length < 1 || label.length > 120 ||
        typeof bucket !== 'string' || !/^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(bucket) ||
        typeof region !== 'string' || !/^[a-z0-9-]{1,64}$/.test(region) ||
        typeof accessKeyId !== 'string' || !/^[A-Za-z0-9_+=-]{1,256}$/.test(accessKeyId) ||
        typeof secretAccessKey !== 'string' || !secretAccessKey || secretAccessKey.length > 512 ||
        (input.force_path_style !== undefined && typeof input.force_path_style !== 'boolean')) return null;
    let url: URL;
    try {
      url = new URL(endpoint);
    } catch {
      return null;
    }
    if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash ||
        url.pathname !== '/' || !this.endpoints.has(url.origin)) return null;

    const id = crypto.randomUUID().replace(/-/g, '');
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await crypto.subtle.importKey('raw', new Uint8Array(this.key).buffer, 'AES-GCM', false, ['encrypt']);
    const encrypted = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: binding(owner, id) },
      key, utf8.encode(JSON.stringify({ accessKeyId, secretAccessKey })));
    const profile: StorageProfile = {
      id, label, endpoint: url.origin, bucket, region,
      forcePathStyle: input.force_path_style !== false,
      active: true,
      maxFileBytes: this.verifiedBuckets.has(`${url.origin}/${bucket}`) ? VERIFIED_CUSTOM_FILE_BYTES : DEFAULT_CUSTOM_FILE_BYTES,
      credentials: `${base64UrlEncodeBytes(iv)}.${base64UrlEncodeBytes(new Uint8Array(encrypted))}`,
    };
    const result = await this.update<ProfileSet>(`profile:${owner}`, (current) => {
      const set = current ?? { profiles: [] };
      if (set.profiles.length >= 32 || set.profiles.some((p) => p.id === id)) return null;
      return { ...set, profiles: [...set.profiles, profile] };
    });
    return result ? profile : null;
  }

  async setDefault(owner: string, id: string | null): Promise<boolean> {
    const result = await this.update<ProfileSet>(`profile:${owner}`, (current) => {
      const set = current ?? { profiles: [] };
      if (id && !set.profiles.some((profile) => profile.id === id && profile.active)) return null;
      return { profiles: set.profiles, ...(id ? { defaultId: id } : {}) };
    });
    return result !== null;
  }

  async disable(owner: string, id: string): Promise<boolean> {
    const result = await this.update<ProfileSet>(`profile:${owner}`, (current) => {
      if (!current || !current.profiles.some((profile) => profile.id === id)) return null;
      return {
        ...(current.defaultId !== id ? { defaultId: current.defaultId } : {}),
        profiles: current.profiles.map((profile) => profile.id === id ? { ...profile, active: false } : profile),
      };
    });
    return result !== null;
  }

  async resolve(owner: string, id: string, activeOnly: boolean): Promise<{
    profile: StorageProfile; config: S3PresignConfig;
  } | null> {
    const profile = (await this.profiles(owner)).profiles.find((item) => item.id === id);
    if (!profile || (activeOnly && !profile.active) || !this.endpoints.has(profile.endpoint)) return null;
    const [iv, ciphertext] = profile.credentials.split('.');
    const key = await crypto.subtle.importKey('raw', new Uint8Array(this.key).buffer, 'AES-GCM', false, ['decrypt']);
    const bytes = await crypto.subtle.decrypt({
      name: 'AES-GCM', iv: new Uint8Array(base64UrlDecodeBytes(iv)).buffer, additionalData: binding(owner, id),
    }, key, new Uint8Array(base64UrlDecodeBytes(ciphertext)).buffer);
    const credentials = JSON.parse(new TextDecoder().decode(bytes)) as Pick<S3PresignConfig, 'accessKeyId' | 'secretAccessKey'>;
    const { endpoint, bucket, region, forcePathStyle } = profile;
    return { profile, config: { endpoint, bucket, region, forcePathStyle, ...credentials } };
  }

  async upload(id: string): Promise<CustomUpload | null> {
    return (await this.read<CustomUpload>(`blob:${id}`)).value;
  }

  async start(id: string, value: CustomUpload): Promise<boolean> {
    return this.records.write(`blob:${id}`, 0, JSON.stringify(value));
  }

  async changeUpload(id: string, change: (current: CustomUpload) => CustomUpload | null): Promise<CustomUpload | null> {
    return this.update<CustomUpload>(`blob:${id}`, (current) => current && change(current));
  }

  async grant(origin: string, blobId: string, upload: CustomUpload, expiresAt: number): Promise<string> {
    const message = JSON.stringify(['sorane.sign-parts.v1', origin, blobId, upload.owner, upload.uploadId, expiresAt]);
    const key = await this.grantKey('sign');
    const signature = await crypto.subtle.sign('HMAC', key, utf8.encode(message));
    return `${expiresAt}.${base64UrlEncodeBytes(new Uint8Array(signature))}`;
  }

  async checkGrant(token: string, origin: string, blobId: string, upload: CustomUpload, now: number): Promise<boolean> {
    const match = token.match(/^(\d{1,16})\.([A-Za-z0-9_-]{43})$/);
    if (!match) return false;
    const expiresAt = Number(match[1]);
    if (!Number.isSafeInteger(expiresAt) || now >= expiresAt || expiresAt > upload.expiresAt) return false;
    const key = await this.grantKey('verify');
    const message = JSON.stringify(['sorane.sign-parts.v1', origin, blobId, upload.owner, upload.uploadId, expiresAt]);
    return crypto.subtle.verify('HMAC', key, new Uint8Array(base64UrlDecodeBytes(match[2])).buffer, utf8.encode(message));
  }

  private async grantKey(usage: 'sign' | 'verify'): Promise<CryptoKey> {
    const master = await crypto.subtle.importKey('raw', new Uint8Array(this.key).buffer, 'HKDF', false, ['deriveKey']);
    return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32),
      info: utf8.encode('sorane.multipart-grant.v1') }, master, { name: 'HMAC', hash: 'SHA-256' }, false, [usage]);
  }
}
