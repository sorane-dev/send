// SPDX-License-Identifier: MIT OR Apache-2.0
// Findability (WebFinger, DNS TXT, send:// URI) & Passkey (WebAuthn PRF) Vault helpers.

import { keyHashFromDid, publicJwkFromDidJwk, verifyCoseSign1 } from './delivery-verify.js';
import { base64UrlEncodeBytes as bytesToBase64Url, base64UrlDecodeBytes as base64UrlToBytes } from './base64url.js';

export const DEFAULT_PUBLIC_RELAY_URL = 'https://send.sorane.dev';
export const WEBFINGER_SEND_REL = 'https://sorane.dev/ns/send-endpoint';

export interface ParsedSendUri {
  keyHash: string;
  did?: string;
  relays: string[];
  displayName?: string;
}

export interface ParsedDnsTxtRecord {
  keyHash: string;
  did?: string;
  relays: string[];
}

export interface WebFingerLink {
  rel: string;
  type?: string;
  href?: string;
}

export interface WebFingerResponse {
  subject: string;
  aliases?: string[];
  links?: WebFingerLink[];
}

export interface WrappedVaultEnvelope {
  schema: 'sorane.send.wrapped-vault.v1';
  kdf: 'webauthn-prf-hkdf-sha256' | 'pbkdf2-sha256';
  credentialId?: string;
  rpId?: string;
  salt: string;
  iv: string;
  ciphertext: string;
  updatedAt: number;
}

function toArrayBuffer(view: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(view.byteLength);
  copy.set(view);
  return copy.buffer;
}

export function isValidKeyHashHex(value: string): boolean {
  return /^[0-9a-f]{64}$/.test(value);
}

export function formatSendUri(input: ParsedSendUri): string {
  if (!isValidKeyHashHex(input.keyHash)) {
    throw new Error('keyHash must be 64 lowercase hex chars');
  }
  const params = new URLSearchParams();
  if (input.did) params.set('did', input.did);
  for (const r of input.relays) {
    if (r) params.append('relay', r);
  }
  if (input.displayName) params.set('name', input.displayName);
  const qs = params.toString();
  return qs ? `send://v1/${input.keyHash}?${qs}` : `send://v1/${input.keyHash}`;
}

export function parseSendUri(uri: string): ParsedSendUri {
  const trimmed = uri.trim();
  if (!trimmed.startsWith('send://v1/')) {
    throw new Error('expected send://v1/<key_hash>');
  }
  const rest = trimmed.slice('send://v1/'.length);
  const qIdx = rest.indexOf('?');
  const keyHash = (qIdx >= 0 ? rest.slice(0, qIdx) : rest).replace(/\/+$/, '');
  if (!isValidKeyHashHex(keyHash)) {
    throw new Error('invalid key_hash in send:// URI');
  }
  const relays: string[] = [];
  let did: string | undefined;
  let displayName: string | undefined;

  if (qIdx >= 0) {
    const params = new URLSearchParams(rest.slice(qIdx + 1));
    const d = params.get('did');
    if (d) {
      if (!d.startsWith('did:jwk:')) throw new Error('invalid did:jwk in send:// URI');
      did = d;
    }
    for (const r of params.getAll('relay')) {
      if (r) relays.push(r);
    }
    const n = params.get('name');
    if (n) displayName = n;
  }
  return { keyHash, did, relays, displayName };
}

export function parseDnsTxtDescriptor(txt: string): ParsedDnsTxtRecord {
  let versionOk = false;
  let keyHash = '';
  let did: string | undefined;
  const relays: string[] = [];

  for (const rawPart of txt.split(';')) {
    const part = rawPart.trim();
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k === 'v' && v === 'sorane-send1') versionOk = true;
    else if (k === 'kh') keyHash = v;
    else if (k === 'did') {
      if (!v.startsWith('did:jwk:')) throw new Error('invalid did:jwk in DNS TXT');
      did = v;
    } else if (k === 'r') {
      for (const r of v.split(',').map((s) => s.trim()).filter(Boolean)) {
        relays.push(r);
      }
    }
  }
  if (!versionOk) throw new Error('missing v=sorane-send1');
  if (!isValidKeyHashHex(keyHash)) throw new Error('missing or invalid kh in DNS TXT');
  return { keyHash, did, relays };
}

const SAFE_WEBFINGER_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function assertSafeFindabilityHttpsUrl(rawUrl: string): URL {
  const u = new URL(rawUrl);
  if (u.protocol !== 'https:') {
    throw new Error(`WebFinger endpoint must use https: ${rawUrl}`);
  }
  if (u.port && u.port !== '443') {
    throw new Error(`WebFinger endpoint must use default port 443: ${rawUrl}`);
  }
  if (u.username || u.password) {
    throw new Error('WebFinger endpoint URL must not include credentials');
  }
  const host = u.hostname.replace(/\.+$/, '').toLowerCase();
  if (
    !SAFE_WEBFINGER_DOMAIN_RE.test(host)
    || host === 'localhost'
    || host.endsWith('.localhost')
    || host.endsWith('.local')
    || host.endsWith('.internal')
    || /^(\d+\.){3}\d+$/.test(host)
  ) {
    throw new Error(`Blocked SSRF host in WebFinger endpoint: ${host}`);
  }
  return u;
}

export async function resolveWebFingerAcct(
  acct: string,
  fetchFn: typeof fetch = fetch,
): Promise<{ subject: string; endpointUrl: string; descriptor: Record<string, unknown> }> {
  const normalized = acct.trim().replace(/^acct:/, '');
  const at = normalized.indexOf('@');
  if (at <= 0 || at === normalized.length - 1 || normalized.includes('/') || normalized.includes('?') || normalized.includes('#')) {
    throw new Error('invalid acct:user@domain');
  }
  const domain = normalized.slice(at + 1).replace(/\.+$/, '').toLowerCase();
  assertSafeFindabilityHttpsUrl(`https://${domain}/.well-known/webfinger`);
  const wfUrl = `https://${domain}/.well-known/webfinger?resource=${encodeURIComponent(`acct:${normalized}`)}`;
  const res = await fetchFn(wfUrl, {
    headers: { accept: 'application/jrd+json, application/json' },
    redirect: 'error',
  });
  if (!res.ok) {
    throw new Error(`webfinger fetch failed: ${res.status}`);
  }
  const wf = (await res.json()) as WebFingerResponse;
  const link = wf.links?.find((l) => l.rel === WEBFINGER_SEND_REL && l.href);
  if (!link?.href) {
    throw new Error('missing sorane send-endpoint link in webfinger');
  }
  assertSafeFindabilityHttpsUrl(link.href);
  const descRes = await fetchFn(link.href, {
    headers: { accept: 'application/json' },
    redirect: 'error',
  });
  if (!descRes.ok) {
    throw new Error(`descriptor fetch failed: ${descRes.status}`);
  }
  const descriptor = (await descRes.json()) as Record<string, unknown>;
  return { subject: wf.subject, endpointUrl: link.href, descriptor };
}

export interface OrganizationDepartmentEndpoint {
  department: string;
  display_name?: string;
  key_hash: string;
  did?: string;
  relays?: Array<{ priority: number; url: string; provider: string }>;
}

export interface OrganizationWellKnownResult {
  domain: string;
  url: string;
  did: string;
  keyHash: string;
  relays: Array<{ priority: number; url: string; provider: string }>;
  departments: OrganizationDepartmentEndpoint[];
  raw: Record<string, unknown>;
}

export async function resolveOrganizationWellKnown(
  domain: string,
  options: { fetchImpl?: typeof fetch; allowInsecureLocalhost?: boolean } = {},
): Promise<OrganizationWellKnownResult> {
  const cleanDomain = domain.trim().replace(/^web:/, '').replace(/\.+$/, '').toLowerCase();
  if (!cleanDomain || /[/?#:@\\]/.test(cleanDomain)) {
    throw new Error(`Invalid organization domain: ${domain}`);
  }
  const wkUrl = `https://${cleanDomain}/.well-known/sorane-send.json`;
  if (!options.allowInsecureLocalhost) {
    assertSafeFindabilityHttpsUrl(wkUrl);
  }
  const fetchFn = options.fetchImpl ?? fetch;
  const res = await fetchFn(wkUrl, {
    headers: { accept: 'application/json' },
    redirect: 'error',
  });
  if (!res.ok) {
    throw new Error(`.well-known/sorane-send.json fetch failed: ${res.status}`);
  }
  const raw = (await res.json()) as Record<string, unknown>;
  if (raw.schema !== 'sorane.delivery.wellknown.v1') {
    throw new Error(`Invalid .well-known schema: ${String(raw.schema)}`);
  }
  const did = typeof raw.did === 'string' ? raw.did : '';
  const keyHash = raw.key_hash;
  function fields(value: unknown, allowed: string[]): asserts value is Record<string, unknown> {
    if (!value || typeof value !== 'object' || Array.isArray(value)
        || Object.keys(value).some(k => !allowed.includes(k))) throw new Error('Invalid descriptor fields');
  }
  function relays(value: unknown = []) {
    if (!Array.isArray(value)) throw new Error('Invalid relays');
    return value.map(item => {
      fields(item, ['priority', 'url', 'provider']);
      const { priority, url, provider } = item;
      if (typeof priority !== 'number' || !Number.isInteger(priority) || priority < 0 || priority > 0xffffffff
          || typeof url !== 'string' || typeof provider !== 'string') throw new Error('Invalid relay');
      if (!options.allowInsecureLocalhost) assertSafeFindabilityHttpsUrl(url);
      return { priority, url, provider };
    });
  }
  fields(raw, ['schema', 'did', 'key_hash', 'relays', 'departments', 'proof']);
  if (typeof keyHash !== 'string' || await keyHashFromDid(did) !== keyHash || typeof raw.proof !== 'string') {
    throw new Error('Missing proof or inconsistent key_hash');
  }
  const rawRelays = relays(raw.relays);
  const rawDepts = raw.departments === undefined ? [] : raw.departments;
  if (!Array.isArray(rawDepts)) throw new Error('Invalid departments');
  const departments: OrganizationDepartmentEndpoint[] = [];
  const seen = new Set<string>();
  for (const item of rawDepts) {
    fields(item, ['department', 'display_name', 'key_hash', 'did', 'relays']);
    const { department, display_name, key_hash, did } = item;
    if (typeof department !== 'string' || !/^[a-z0-9][a-z0-9_-]{0,62}$/.test(department)
        || seen.has(department) || typeof key_hash !== 'string' || !/^[a-f0-9]{64}$/.test(key_hash)
        || (display_name !== undefined && typeof display_name !== 'string')
        || (did !== undefined && (typeof did !== 'string' || await keyHashFromDid(did) !== key_hash))) {
      throw new Error('Invalid department binding');
    }
    seen.add(department);
    const endpoints = relays(item.relays);
    departments.push({
      department, ...(display_name !== undefined ? { display_name } : {}),
      key_hash, ...(did !== undefined ? { did } : {}), ...(endpoints.length ? { relays: endpoints } : {}),
    });
  }
  // Match the field order and empty-list omission of Rust WellKnownSendDescriptor.
  const expected = JSON.stringify({ schema: raw.schema, did, key_hash: keyHash,
    ...(rawRelays.length ? { relays: rawRelays } : {}), ...(departments.length ? { departments } : {}) });
  const verified = await verifyCoseSign1(base64UrlToBytes(raw.proof), publicJwkFromDidJwk(did));
  if (bytesToBase64Url(verified.payload) !== bytesToBase64Url(new TextEncoder().encode(expected))) {
    throw new Error('Descriptor proof mismatch');
  }
  return {
    domain: cleanDomain,
    url: wkUrl,
    did,
    keyHash,
    relays: rawRelays,
    departments,
    raw,
  };
}

export interface SignedWellKnownDescriptor {
  schema: 'sorane.delivery.wellknown.v1';
  did: string;
  key_hash: string;
  relays?: Array<{ priority: number; url: string; provider: string }>;
  departments?: OrganizationDepartmentEndpoint[];
  proof: string;
}

export async function buildSignedWellKnownDescriptor(params: {
  signingPrivateJwk: JsonWebKey & { kty: string; alg?: string; [key: string]: unknown };
  signingPublicJwk: JsonWebKey & { kty: string; alg?: string; [key: string]: unknown };
  relays: Array<{ priority: number; url: string; provider: string }>;
  departments?: OrganizationDepartmentEndpoint[];
}): Promise<SignedWellKnownDescriptor> {
  const { didJwkFromPublicJwk, signCoseSign1 } = await import('./delivery-envelope.js');
  const did = didJwkFromPublicJwk(params.signingPublicJwk as Parameters<typeof didJwkFromPublicJwk>[0]);
  const keyHash = await keyHashFromDid(did);
  const relays = params.relays.map((r) => ({
    priority: r.priority,
    url: r.url,
    provider: r.provider,
  }));
  const departments = (params.departments ?? []).map((d) => ({
    department: d.department,
    ...(d.display_name !== undefined ? { display_name: d.display_name } : {}),
    key_hash: d.key_hash,
    ...(d.did !== undefined ? { did: d.did } : {}),
    ...(d.relays && d.relays.length ? { relays: d.relays.map((r) => ({ priority: r.priority, url: r.url, provider: r.provider })) } : {}),
  }));
  // Match exact field order and empty-list omission of Rust WellKnownSendDescriptor.
  const unsigned = {
    schema: 'sorane.delivery.wellknown.v1' as const,
    did,
    key_hash: keyHash,
    ...(relays.length ? { relays } : {}),
    ...(departments.length ? { departments } : {}),
  };
  const payload = new TextEncoder().encode(JSON.stringify(unsigned));
  const sigBytes = await signCoseSign1(
    payload,
    params.signingPrivateJwk as Parameters<typeof signCoseSign1>[1],
    { kid: `${did}#root` },
  );
  return {
    ...unsigned,
    proof: bytesToBase64Url(sigBytes),
  };
}

export function buildStaticWebFingerDocument(params: {
  domain: string;
  acct?: string;
  did?: string;
  wellKnownUrl?: string;
  aliases?: string[];
}): WebFingerResponse {
  const cleanDomain = params.domain.trim().replace(/^https?:\/\//i, '').replace(/\/+$/, '').replace(/\.+$/, '').toLowerCase();
  if (!cleanDomain || !cleanDomain.includes('.') || /[/?#:@\\\s]/.test(cleanDomain)) {
    throw new Error(`Invalid domain for WebFinger: ${params.domain}`);
  }
  const acct = params.acct
    ? (params.acct.startsWith('acct:') ? params.acct : `acct:${params.acct}`)
    : `acct:send@${cleanDomain}`;
  const href = params.wellKnownUrl || `https://${cleanDomain}/.well-known/sorane-send.json`;
  const aliases = Array.from(new Set([
    ...(params.did ? [params.did] : []),
    ...(params.aliases ?? []),
  ]));
  return {
    subject: acct,
    ...(aliases.length ? { aliases } : {}),
    links: [
      {
        rel: WEBFINGER_SEND_REL,
        type: 'application/json',
        href,
      },
    ],
  };
}

export async function exportWellKnownSiteBundle(params: {
  domain: string;
  acct?: string;
  signingPrivateJwk: JsonWebKey & { kty: string; alg?: string; [key: string]: unknown };
  signingPublicJwk: JsonWebKey & { kty: string; alg?: string; [key: string]: unknown };
  relays: Array<{ priority: number; url: string; provider: string }>;
  departments?: OrganizationDepartmentEndpoint[];
}): Promise<{
  descriptor: SignedWellKnownDescriptor;
  webfinger: WebFingerResponse;
  files: Record<string, string>;
}> {
  const descriptor = await buildSignedWellKnownDescriptor(params);
  const webfinger = buildStaticWebFingerDocument({
    domain: params.domain,
    acct: params.acct,
    did: descriptor.did,
  });
  return {
    descriptor,
    webfinger,
    files: {
      '.well-known/sorane-send.json': `${JSON.stringify(descriptor, null, 2)}\n`,
      '.well-known/webfinger': `${JSON.stringify(webfinger, null, 2)}\n`,
    },
  };
}

export function selectDepartmentEndpoint(
  org: OrganizationWellKnownResult,
  department?: string,
): {
  keyHash: string;
  did?: string;
  relays: Array<{ priority: number; url: string; provider: string }>;
  department?: string;
  displayName?: string;
} {
  if (!department) {
    return {
      keyHash: org.keyHash,
      did: org.did,
      relays: org.relays,
    };
  }
  const match = org.departments.find((d) => d.department === department);
  if (!match) {
    throw new Error(`Department not found in ${org.domain}: ${department}`);
  }
  return {
    keyHash: match.key_hash,
    did: match.did ?? org.did,
    relays: match.relays && match.relays.length ? match.relays : org.relays,
    department: match.department,
    displayName: match.display_name,
  };
}

async function deriveAesKeyFromPrf(prfSecret: Uint8Array, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(prfSecret),
    'HKDF',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: toArrayBuffer(salt),
      info: toArrayBuffer(new TextEncoder().encode('sorane.send.vault.wrap.v1')),
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function deriveAesKeyFromPassphrase(passphrase: string, salt: Uint8Array): Promise<CryptoKey> {
  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(new TextEncoder().encode(passphrase)),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      hash: 'SHA-256',
      salt: toArrayBuffer(salt),
      iterations: 310_000,
    },
    baseKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

export async function wrapVaultWithPrfSecret(
  prfSecret: Uint8Array,
  plaintextJson: string,
  meta?: { credentialId?: string; rpId?: string },
): Promise<WrappedVaultEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKeyFromPrf(prfSecret, salt);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(new TextEncoder().encode(plaintextJson)),
  );
  return {
    schema: 'sorane.send.wrapped-vault.v1',
    kdf: 'webauthn-prf-hkdf-sha256',
    credentialId: meta?.credentialId,
    rpId: meta?.rpId,
    salt: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(new Uint8Array(ct)),
    updatedAt: Math.floor(Date.now() / 1000),
  };
}

export async function unwrapVaultWithPrfSecret(
  prfSecret: Uint8Array,
  envelope: WrappedVaultEnvelope,
): Promise<string> {
  if (envelope.kdf !== 'webauthn-prf-hkdf-sha256') {
    throw new Error(`unexpected kdf: ${envelope.kdf}`);
  }
  const key = await deriveAesKeyFromPrf(prfSecret, base64UrlToBytes(envelope.salt));
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(base64UrlToBytes(envelope.iv)) },
    key,
    toArrayBuffer(base64UrlToBytes(envelope.ciphertext)),
  );
  return new TextDecoder().decode(pt);
}

export async function wrapVaultWithPassphrase(
  passphrase: string,
  plaintextJson: string,
): Promise<WrappedVaultEnvelope> {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveAesKeyFromPassphrase(passphrase, salt);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(new TextEncoder().encode(plaintextJson)),
  );
  return {
    schema: 'sorane.send.wrapped-vault.v1',
    kdf: 'pbkdf2-sha256',
    salt: bytesToBase64Url(salt),
    iv: bytesToBase64Url(iv),
    ciphertext: bytesToBase64Url(new Uint8Array(ct)),
    updatedAt: Math.floor(Date.now() / 1000),
  };
}

export async function unwrapVaultWithPassphrase(
  passphrase: string,
  envelope: WrappedVaultEnvelope,
): Promise<string> {
  if (envelope.kdf !== 'pbkdf2-sha256') {
    throw new Error(`unexpected kdf: ${envelope.kdf}`);
  }
  const key = await deriveAesKeyFromPassphrase(passphrase, base64UrlToBytes(envelope.salt));
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(base64UrlToBytes(envelope.iv)) },
    key,
    toArrayBuffer(base64UrlToBytes(envelope.ciphertext)),
  );
  return new TextDecoder().decode(pt);
}

/** Keep a non-exportable vault key in memory while the local vault is unlocked. */
export async function unlockVaultSession(envelope: WrappedVaultEnvelope, secret: string | Uint8Array) {
  const salt = base64UrlToBytes(envelope.salt);
  const key = envelope.kdf === 'webauthn-prf-hkdf-sha256' && typeof secret !== 'string'
    ? await deriveAesKeyFromPrf(secret, salt)
    : envelope.kdf === 'pbkdf2-sha256' && typeof secret === 'string'
      ? await deriveAesKeyFromPassphrase(secret, salt)
      : null;
  if (!key) throw new Error('Vault unlock method does not match');
  // Bind each binary record to the random id inside the authenticated vault.
  // A record must not decrypt as the root envelope or under another id.
  const recordAad = (id: string) => new TextEncoder().encode(`sorane.send.vault.record.v1:${id}`);
  return {
    async open() {
      const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(base64UrlToBytes(envelope.iv)) },
        key,
        toArrayBuffer(base64UrlToBytes(envelope.ciphertext)),
      );
      return new TextDecoder().decode(plaintext);
    },
    async sealRecord(id: string, bytes: Uint8Array) {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv, additionalData: recordAad(id) }, key, toArrayBuffer(bytes),
      );
      return { iv, ciphertext };
    },
    async openRecord(id: string, record: { iv: Uint8Array; ciphertext: ArrayBuffer }) {
      const plaintext = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(record.iv), additionalData: recordAad(id) }, key, record.ciphertext,
      );
      return new Uint8Array(plaintext);
    },
    async seal(plaintext: string): Promise<WrappedVaultEnvelope> {
      const iv = crypto.getRandomValues(new Uint8Array(12));
      const ciphertext = await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(iv) },
        key,
        toArrayBuffer(new TextEncoder().encode(plaintext)),
      );
      return {
        ...envelope,
        iv: bytesToBase64Url(iv),
        ciphertext: bytesToBase64Url(new Uint8Array(ciphertext)),
        updatedAt: Math.floor(Date.now() / 1000),
      };
    },
  };
}

const FIXED_PRF_EVAL_INPUT = new TextEncoder().encode('sorane.send.vault.prf.v1');

export function isWebAuthnSupported(): boolean {
  return (
    typeof globalThis !== 'undefined' &&
    typeof globalThis.navigator !== 'undefined' &&
    typeof globalThis.navigator.credentials !== 'undefined' &&
    typeof globalThis.PublicKeyCredential !== 'undefined'
  );
}

export async function createPasskeyWithPrf(displayName: string): Promise<{
  credentialId: string;
  prfSupported: boolean;
  prfSecret?: Uint8Array;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn is not available in this browser');
  }
  const userId = crypto.getRandomValues(new Uint8Array(16));
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const cred = (await navigator.credentials.create({
    publicKey: {
      challenge,
      rp: { name: 'soraneSend' },
      user: {
        id: userId,
        name: displayName || 'sorane-send-user',
        displayName: displayName || 'soraneSend User',
      },
      pubKeyCredParams: [
        { type: 'public-key', alg: -7 },
        { type: 'public-key', alg: -257 },
      ],
      authenticatorSelection: {
        residentKey: 'required',
        userVerification: 'required',
      },
      extensions: {
        prf: { eval: { first: FIXED_PRF_EVAL_INPUT } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!cred) throw new Error('Passkey creation cancelled');
  const credentialId = bytesToBase64Url(new Uint8Array(cred.rawId));
  const ext = cred.getClientExtensionResults() as {
    prf?: { enabled?: boolean; results?: { first?: ArrayBuffer } };
  };
  const first = ext.prf?.results?.first;
  if (first) {
    return {
      credentialId,
      prfSupported: true,
      prfSecret: new Uint8Array(first),
    };
  }
  if (ext.prf?.enabled) {
    const evalRes = await evaluatePasskeyPrf(credentialId);
    return {
      credentialId: evalRes.credentialId,
      prfSupported: true,
      prfSecret: evalRes.prfSecret,
    };
  }
  return {
    credentialId,
    prfSupported: false,
    prfSecret: undefined,
  };
}

export async function evaluatePasskeyPrf(credentialId?: string): Promise<{
  credentialId: string;
  prfSecret: Uint8Array;
}> {
  if (!isWebAuthnSupported()) {
    throw new Error('WebAuthn is not available in this browser');
  }
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const allowCredentials: PublicKeyCredentialDescriptor[] | undefined = credentialId
    ? [{ type: 'public-key', id: toArrayBuffer(base64UrlToBytes(credentialId)) }]
    : undefined;

  const assertion = (await navigator.credentials.get({
    publicKey: {
      challenge,
      userVerification: 'required',
      allowCredentials,
      extensions: {
        prf: { eval: { first: FIXED_PRF_EVAL_INPUT } },
      } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;

  if (!assertion) throw new Error('Passkey authentication cancelled');
  const ext = assertion.getClientExtensionResults() as {
    prf?: { results?: { first?: ArrayBuffer } };
  };
  const first = ext.prf?.results?.first;
  if (!first) {
    throw new Error('Authenticator did not return WebAuthn PRF output');
  }
  return {
    credentialId: bytesToBase64Url(new Uint8Array(assertion.rawId)),
    prfSecret: new Uint8Array(first),
  };
}
