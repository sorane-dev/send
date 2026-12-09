// SPDX-License-Identifier: MIT OR Apache-2.0
// Runtime-neutral verification module for Distributed Document Delivery v2.
// Compatible with both Browser DOM and Cloudflare Workers TypeScript environments.

import { base64UrlDecodeBytes, base64UrlEncodeBytes } from './base64url.js';
export { base64UrlDecodeBytes, base64UrlEncodeBytes };
import {
  COSE_ALG_AES_CAMELLIA_CASCADE,
  COSE_ALG_CAMELLIA_256_GCM,
  COSE_ALG_CHACHA20_POLY1305,
  algorithmQuantumSecurityLevel,
  canMintState,
  canVerifyState,
  effectiveAlgorithmState,
  effectiveLifecycleState,
  signingAlgFamilies,
  type AgilityPolicy,
  type CryptoCapabilities,
} from './crypto-agility.js';

import {
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  canonicalPublicMlDsaJwk,
  verifyMlDsa65,
  verifyMlDsa87,
  type MlDsaPublicJwk,
} from './ml-dsa.js';

export {
  COSE_ALG_AES_CAMELLIA_CASCADE,
  COSE_ALG_CAMELLIA_256_GCM,
  COSE_ALG_CHACHA20_POLY1305,
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
};
export type { AgilityPolicy, CryptoCapabilities };

export const ENCRYPTION_ALG_ML_KEM_1024 = 'ML-KEM-1024';
export const ENCRYPTION_ALG_XWING = 'X-Wing';
export const ENCRYPTION_ALG_ECDH_P256 = 'ECDH-ES+HKDF-256';

export const SIGNING_ALG_ES256 = 'ES256';
export const SIGNING_ALG_SLH_DSA_SHA2_128F = 'SLH-DSA-SHA2-128f';
export const SIGNING_ALG_SLH_DSA_SHAKE_128F = 'SLH-DSA-SHAKE-128f';
export const SIGNING_ALG_SLH_DSA_SHA2_256F = 'SLH-DSA-SHA2-256f';
export const SIGNING_ALG_SLH_DSA_SHAKE_256F = 'SLH-DSA-SHAKE-256f';
export const SIGNING_ALG_FN_DSA_512 = 'FN-DSA-512';

export const COSE_ALG_ES256 = -7;
export const COSE_ALG_A256GCM = 3;
export const COSE_ALG_ECDH_ES_HKDF_256 = -29;
export const COSE_ALG_XWING = -65537;
export const COSE_ALG_SLH_DSA_SHA2_128F = -65538;
export const COSE_ALG_FN_DSA_512 = -65539;
export const COSE_ALG_ML_KEM_1024 = -65542;
export const COSE_ALG_SLH_DSA_SHAKE_128F = -65543;
export const COSE_ALG_SLH_DSA_SHA2_256F = -65544;
export const COSE_ALG_SLH_DSA_SHAKE_256F = -65545;

export const XWING_PUBLIC_KEY_BYTES = 1216;
export const XWING_SECRET_KEY_BYTES = 32;
export const XWING_CIPHERTEXT_BYTES = 1120;

export const ML_KEM_1024_PUBLIC_KEY_BYTES = 1568;
export const ML_KEM_1024_SECRET_KEY_BYTES = 64;
export const ML_KEM_1024_CIPHERTEXT_BYTES = 1568;

export const SLH_DSA_SHA2_128F_PUBLIC_KEY_BYTES = 32;
export const SLH_DSA_SHA2_128F_SECRET_KEY_BYTES = 64;
export const SLH_DSA_256F_PUBLIC_KEY_BYTES = 64;
export const SLH_DSA_256F_SECRET_KEY_BYTES = 128;
export const FN_DSA_512_PUBLIC_KEY_BYTES = 897;
export const FN_DSA_512_SECRET_KEY_BYTES = 1281;

export type SlhDsaSigningAlg =
  | typeof SIGNING_ALG_SLH_DSA_SHA2_128F
  | typeof SIGNING_ALG_SLH_DSA_SHAKE_128F
  | typeof SIGNING_ALG_SLH_DSA_SHA2_256F
  | typeof SIGNING_ALG_SLH_DSA_SHAKE_256F;

export interface P256PublicJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  kid?: string;
}

export interface XWingPublicJwk {
  kty: 'AKP';
  alg: 'X-Wing';
  pub: string;
  kid?: string;
}

export interface MlKem1024PublicJwk {
  kty: 'AKP';
  alg: 'ML-KEM-1024';
  pub: string;
  kid?: string;
}

export interface SlhDsaPublicJwk {
  kty: 'AKP';
  alg: SlhDsaSigningAlg;
  pub: string;
  kid?: string;
}

export interface FnDsaPublicJwk {
  kty: 'AKP';
  alg: 'FN-DSA-512';
  pub: string;
  kid?: string;
}

export type DeliveryPublicJwk =
  | P256PublicJwk
  | XWingPublicJwk
  | MlKem1024PublicJwk
  | SlhDsaPublicJwk
  | FnDsaPublicJwk
  | MlDsaPublicJwk;

export interface RelayEndpoint {
  priority: number;
  url: string;
  provider: 'cloudflare' | 'firebase' | 'github-drop' | 'gitlab-drop' | 'googledrive-drop' | 'govcloud' | 'custom';
}

export type ActorType = 'principal' | 'ai_agent' | 'service_bot';

export type DelegationScope =
  | 'inbox:read'
  | 'inbox:ack'
  | 'blob:download'
  | 'blob:upload'
  | 'envelope:draft'
  | 'envelope:send'
  | 'thread:read'
  | 'thread:post:submission'
  | 'thread:post:validation_report'
  | 'thread:post:clarification_request'
  | 'thread:post:handoff'
  | 'thread:post:acceptance'
  | 'notification:read'
  | 'oid4vp:request'
  | 'oid4vp:verify'
  | 'channel:establish'
  | 'roster:read_summary'
  | 'roster:read_general'
  | 'roster:draft'
  | 'roster:commit';

export const ALL_DELEGATION_SCOPES: readonly DelegationScope[] = [
  'inbox:read',
  'inbox:ack',
  'blob:download',
  'blob:upload',
  'envelope:draft',
  'envelope:send',
  'thread:read',
  'thread:post:submission',
  'thread:post:validation_report',
  'thread:post:clarification_request',
  'thread:post:handoff',
  'thread:post:acceptance',
  'notification:read',
  'oid4vp:request',
  'oid4vp:verify',
  'channel:establish',
  'roster:read_summary',
  'roster:read_general',
  'roster:draft',
  'roster:commit',
] as const;

export interface ManifestEncryptionKey {
  id: string;
  alg: string;
  status?: 'active' | 'retiring';
  decrypt_only_until?: number;
  holder_label?: string;
  role?:
    | 'primary'
    | 'duty_officer'
    | 'escrow'
    | 'agent_delegate'
    | 'principal'
    | 'delegate'
    | 'pii_officer'
    | 'counselor'
    | (string & {});
  publicKeyJwk: DeliveryPublicJwk | Record<string, unknown>;
}

export interface ManifestSigningKey {
  id: string;
  alg: string;
  actor_type?: ActorType;
  actor_did?: string;
  agent_label?: string;
  scopes?: DelegationScope[];
  expires_at?: number;
  publicKeyJwk: DeliveryPublicJwk | Record<string, unknown>;
}

export interface KeySuccessionCert {
  old_did: string;
  new_did: string;
  issued_at: number;
  old_sig: string;
  new_sig: string;
}

export interface SubmissionPolicy {
  min_trust_level?: 'vc_attested' | 'idp_verified' | 'self_asserted';
  pow_difficulty?: number;
  quarantine_unknown_senders?: boolean;
  require_oid4vp?: boolean;
  accepted_vc_types?: string[];
  allow_delegated_agents?: boolean;
  require_human_countersign_for_agents?: boolean;
  blocked_agent_payload_kinds?: string[];
  require_pqc_encryption?: boolean;
}

export interface EndpointManifest {
  schema: 'sorane.delivery.manifest.v2';
  subject_did: string;
  seq: number;
  updated_at: number;
  expires_at: number;
  encryption_keys: ManifestEncryptionKey[];
  signing_keys?: ManifestSigningKey[];
  successor?: KeySuccessionCert;
  submission_policy?: SubmissionPolicy;
  crypto_capabilities?: CryptoCapabilities;
  relays: RelayEndpoint[];
  proof: string;
}

export type CborValue =
  | number
  | string
  | Uint8Array
  | CborValue[]
  | Map<number | string, CborValue>;

const COSE_SIGN1_TAG = 18;

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

const toBuffer = toArrayBuffer;



export function concatBytes(...chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export function encodeHeader(major: number, len: number): Uint8Array {
  if (!Number.isSafeInteger(len) || len < 0) {
    throw new Error(`CBOR integer out of safe unsigned range: ${len}`);
  }
  const mt = major << 5;
  if (len < 24) return new Uint8Array([mt | len]);
  if (len <= 0xff) return new Uint8Array([mt | 24, len]);
  if (len <= 0xffff) return new Uint8Array([mt | 25, len >> 8, len & 0xff]);
  if (len <= 0xffffffff) {
    return new Uint8Array([
      mt | 26,
      (len >>> 24) & 0xff,
      (len >>> 16) & 0xff,
      (len >>> 8) & 0xff,
      len & 0xff,
    ]);
  }
  const hi = Math.floor(len / 0x100000000);
  const lo = len >>> 0;
  return new Uint8Array([
    mt | 27,
    (hi >>> 24) & 0xff,
    (hi >>> 16) & 0xff,
    (hi >>> 8) & 0xff,
    hi & 0xff,
    (lo >>> 24) & 0xff,
    (lo >>> 16) & 0xff,
    (lo >>> 8) & 0xff,
    lo & 0xff,
  ]);
}

export function encodeCbor(value: CborValue): Uint8Array {
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new Error('CBOR floats or unsafe integers are not supported');
    if (value >= 0) return encodeHeader(0, value);
    return encodeHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const utf8 = new TextEncoder().encode(value);
    return concatBytes(encodeHeader(3, utf8.length), utf8);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeHeader(2, value.length), value);
  }
  if (Array.isArray(value)) {
    return concatBytes(encodeHeader(4, value.length), ...value.map((item) => encodeCbor(item)));
  }
  if (value instanceof Map) {
    const parts: Uint8Array[] = [encodeHeader(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(encodeCbor(k), encodeCbor(v));
    }
    return concatBytes(...parts);
  }
  throw new Error('Unsupported CBOR value');
}

const MAX_CBOR_DEPTH = 32;

export function decodeCborAt(
  buf: Uint8Array,
  offset: number,
  depth = 0,
): { value: unknown; next: number; tag?: number } {
  if (depth > MAX_CBOR_DEPTH) throw new Error('CBOR nesting exceeds maximum depth');
  if (offset >= buf.length) throw new Error('Unexpected end of CBOR');
  const first = buf[offset];
  const major = first >> 5;
  const ai = first & 0x1f;
  let pos = offset + 1;
  let arg = ai;
  if (ai === 24) {
    if (pos + 1 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = buf[pos++];
  } else if (ai === 25) {
    if (pos + 2 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = (buf[pos] << 8) | buf[pos + 1];
    pos += 2;
  } else if (ai === 26) {
    if (pos + 4 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    pos += 4;
  } else if (ai === 27) {
    if (pos + 8 > buf.length) throw new Error('Unexpected end of CBOR integer');
    const hi = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    const lo = ((buf[pos + 4] << 24) | (buf[pos + 5] << 16) | (buf[pos + 6] << 8) | buf[pos + 7]) >>> 0;
    arg = hi * 0x100000000 + lo;
    if (!Number.isSafeInteger(arg)) {
      throw new Error('CBOR 64-bit integer exceeds JS safe integer range');
    }
    pos += 8;
  } else if (ai >= 28) {
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  switch (major) {
    case 0:
      return { value: arg, next: pos };
    case 1:
      return { value: -1 - arg, next: pos };
    case 2: {
      const end = pos + arg;
      if (end > buf.length) throw new Error('CBOR byte string out of bounds');
      return { value: buf.slice(pos, end), next: end };
    }
    case 3: {
      const end = pos + arg;
      if (end > buf.length) throw new Error('CBOR text string out of bounds');
      return { value: new TextDecoder().decode(buf.slice(pos, end)), next: end };
    }
    case 4: {
      const arr: unknown[] = [];
      for (let i = 0; i < arg; i++) {
        const item = decodeCborAt(buf, pos, depth + 1);
        arr.push(item.value);
        pos = item.next;
      }
      return { value: arr, next: pos };
    }
    case 5: {
      const map = new Map<number | string, unknown>();
      for (let i = 0; i < arg; i++) {
        const k = decodeCborAt(buf, pos, depth + 1);
        if (typeof k.value !== 'number' && typeof k.value !== 'string') {
          throw new Error('Unsupported CBOR map key type');
        }
        if (map.has(k.value)) {
          throw new Error(`Duplicate CBOR map key: ${String(k.value)}`);
        }
        const v = decodeCborAt(buf, k.next, depth + 1);
        map.set(k.value, v.value);
        pos = v.next;
      }
      return { value: map, next: pos };
    }
    case 6: {
      const inner = decodeCborAt(buf, pos, depth + 1);
      return { value: inner.value, next: inner.next, tag: arg };
    }
    default:
      throw new Error(`Unsupported CBOR major type: ${major}`);
  }
}

export function decodeCborExact(buf: Uint8Array): { value: unknown; tag?: number } {
  const decoded = decodeCborAt(buf, 0, 0);
  if (decoded.next !== buf.length) {
    throw new Error('Trailing bytes after CBOR payload');
  }
  return { value: decoded.value, tag: decoded.tag };
}

export function canonicalPublicP256Jwk(jwk: { kty?: unknown; crv?: unknown; x?: unknown; y?: unknown }): P256PublicJwk {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || !jwk.x || typeof jwk.y !== 'string' || !jwk.y) {
    throw new Error('Invalid P-256 JWK');
  }
  return {
    crv: 'P-256',
    kty: 'EC',
    x: jwk.x,
    y: jwk.y,
  };
}

export function canonicalPublicXWingJwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): XWingPublicJwk {
  if (jwk.kty !== 'AKP' || jwk.alg !== ENCRYPTION_ALG_XWING || typeof jwk.pub !== 'string' || !jwk.pub) {
    throw new Error('Invalid X-Wing JWK');
  }
  const pubBytes = base64UrlDecodeBytes(jwk.pub);
  if (pubBytes.length !== XWING_PUBLIC_KEY_BYTES) {
    throw new Error(`Invalid X-Wing public key length: expected ${XWING_PUBLIC_KEY_BYTES}, got ${pubBytes.length}`);
  }
  return {
    alg: ENCRYPTION_ALG_XWING,
    kty: 'AKP',
    pub: jwk.pub,
  };
}

export function canonicalPublicMlKem1024Jwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): MlKem1024PublicJwk {
  if (jwk.kty !== 'AKP' || jwk.alg !== ENCRYPTION_ALG_ML_KEM_1024 || typeof jwk.pub !== 'string' || !jwk.pub) {
    throw new Error('Invalid ML-KEM-1024 JWK');
  }
  const pubBytes = base64UrlDecodeBytes(jwk.pub);
  if (pubBytes.length !== ML_KEM_1024_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid ML-KEM-1024 public key length: expected ${ML_KEM_1024_PUBLIC_KEY_BYTES}, got ${pubBytes.length}`,
    );
  }
  return {
    alg: ENCRYPTION_ALG_ML_KEM_1024,
    kty: 'AKP',
    pub: jwk.pub,
  };
}

export function isSlhDsaSigningAlg(alg: unknown): alg is SlhDsaSigningAlg {
  return (
    alg === SIGNING_ALG_SLH_DSA_SHA2_128F
    || alg === SIGNING_ALG_SLH_DSA_SHAKE_128F
    || alg === SIGNING_ALG_SLH_DSA_SHA2_256F
    || alg === SIGNING_ALG_SLH_DSA_SHAKE_256F
  );
}

export function canonicalPublicSlhDsaJwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): SlhDsaPublicJwk {
  if (jwk.kty !== 'AKP' || !isSlhDsaSigningAlg(jwk.alg) || typeof jwk.pub !== 'string' || !jwk.pub) {
    const label = isSlhDsaSigningAlg(jwk.alg) ? jwk.alg : SIGNING_ALG_SLH_DSA_SHA2_128F;
    throw new Error(`Invalid ${label} JWK`);
  }
  const expectedBytes =
    jwk.alg === SIGNING_ALG_SLH_DSA_SHA2_256F || jwk.alg === SIGNING_ALG_SLH_DSA_SHAKE_256F
      ? SLH_DSA_256F_PUBLIC_KEY_BYTES
      : SLH_DSA_SHA2_128F_PUBLIC_KEY_BYTES;
  const pubBytes = base64UrlDecodeBytes(jwk.pub);
  if (pubBytes.length !== expectedBytes) {
    throw new Error(
      `Invalid ${jwk.alg} public key length: expected ${expectedBytes}, got ${pubBytes.length}`,
    );
  }
  return {
    alg: jwk.alg,
    kty: 'AKP',
    pub: jwk.pub,
  };
}

export function canonicalPublicFnDsaJwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): FnDsaPublicJwk {
  if (jwk.kty !== 'AKP' || jwk.alg !== SIGNING_ALG_FN_DSA_512 || typeof jwk.pub !== 'string' || !jwk.pub) {
    throw new Error('Invalid FN-DSA-512 JWK');
  }
  const pubBytes = base64UrlDecodeBytes(jwk.pub);
  if (pubBytes.length !== FN_DSA_512_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Invalid FN-DSA-512 public key length: expected ${FN_DSA_512_PUBLIC_KEY_BYTES}, got ${pubBytes.length}`,
    );
  }
  return {
    alg: SIGNING_ALG_FN_DSA_512,
    kty: 'AKP',
    pub: jwk.pub,
  };
}

export function canonicalPublicJwk(jwk: Record<string, unknown>): DeliveryPublicJwk {
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') {
    return canonicalPublicP256Jwk(jwk);
  }
  if (jwk.kty === 'AKP' && jwk.alg === ENCRYPTION_ALG_ML_KEM_1024) {
    return canonicalPublicMlKem1024Jwk(jwk);
  }
  if (jwk.kty === 'AKP' && jwk.alg === ENCRYPTION_ALG_XWING) {
    return canonicalPublicXWingJwk(jwk);
  }
  if (jwk.kty === 'AKP' && isSlhDsaSigningAlg(jwk.alg)) {
    return canonicalPublicSlhDsaJwk(jwk);
  }
  if (jwk.kty === 'AKP' && (jwk.alg === SIGNING_ALG_ML_DSA_65 || jwk.alg === SIGNING_ALG_ML_DSA_87)) {
    return canonicalPublicMlDsaJwk(jwk);
  }
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_FN_DSA_512) {
    return canonicalPublicFnDsaJwk(jwk);
  }
  throw new Error(`Unsupported JWK type/algorithm: kty=${String(jwk.kty)} alg=${String(jwk.alg ?? jwk.crv ?? '')}`);
}

export function canonicalPublicSigningJwk(jwk: Record<string, unknown>): P256PublicJwk | SlhDsaPublicJwk | FnDsaPublicJwk | MlDsaPublicJwk {
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') {
    return canonicalPublicP256Jwk(jwk);
  }
  if (jwk.kty === 'AKP' && isSlhDsaSigningAlg(jwk.alg)) {
    return canonicalPublicSlhDsaJwk(jwk);
  }
  if (jwk.kty === 'AKP' && (jwk.alg === SIGNING_ALG_ML_DSA_65 || jwk.alg === SIGNING_ALG_ML_DSA_87)) {
    return canonicalPublicMlDsaJwk(jwk);
  }
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_FN_DSA_512) {
    return canonicalPublicFnDsaJwk(jwk);
  }
  throw new Error(`Unsupported signing JWK for did:jwk: kty=${String(jwk.kty)} alg=${String(jwk.alg ?? jwk.crv ?? '')}`);
}

export function didJwkFromPublicJwk(publicJwk: DeliveryPublicJwk | Record<string, unknown>): string {
  const canonical = canonicalPublicSigningJwk(publicJwk as Record<string, unknown>);
  const bytes = new TextEncoder().encode(JSON.stringify(canonical));
  return `did:jwk:${base64UrlEncodeBytes(bytes)}`;
}

export function publicJwkFromDidJwk(did: string): P256PublicJwk | SlhDsaPublicJwk | FnDsaPublicJwk | MlDsaPublicJwk {
  if (!did.startsWith('did:jwk:')) {
    throw new Error(`Unsupported DID method (expected did:jwk): ${did}`);
  }
  const encoded = did.slice('did:jwk:'.length).split('#')[0];
  const parsed = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(encoded))) as Record<string, unknown>;
  return canonicalPublicSigningJwk(parsed);
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toBuffer(bytes)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function keyHashFromDid(did: string): Promise<string> {
  const canonical = canonicalPublicSigningJwk(publicJwkFromDidJwk(did) as unknown as Record<string, unknown>);
  return sha256HexBytes(new TextEncoder().encode(JSON.stringify(canonical)));
}

interface CoseSign1Verifier {
  verify(signingPublicJwk: Record<string, unknown>, toBeSigned: Uint8Array, signature: Uint8Array): Promise<boolean>;
}

const COSE_SIGN1_VERIFIERS = new Map<number, CoseSign1Verifier>([
  [
    COSE_ALG_ES256,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicP256Jwk(signingPublicJwk);
        const publicKey = await crypto.subtle.importKey(
          'jwk',
          canonical,
          { name: 'ECDSA', namedCurve: 'P-256' },
          false,
          ['verify'],
        );
        return crypto.subtle.verify(
          { name: 'ECDSA', hash: 'SHA-256' },
          publicKey,
          toBuffer(signature),
          toBuffer(toBeSigned),
        );
      },
    },
  ],
  [
    COSE_ALG_SLH_DSA_SHA2_128F,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicSlhDsaJwk(signingPublicJwk);
        if (canonical.alg !== SIGNING_ALG_SLH_DSA_SHA2_128F) return false;
        const { slh_dsa_sha2_128f } = await import('./vendor/slh-dsa.mjs');
        return slh_dsa_sha2_128f.verify(signature, toBeSigned, base64UrlDecodeBytes(canonical.pub));
      },
    },
  ],
  [
    COSE_ALG_SLH_DSA_SHAKE_128F,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicSlhDsaJwk(signingPublicJwk);
        if (canonical.alg !== SIGNING_ALG_SLH_DSA_SHAKE_128F) return false;
        const { slh_dsa_shake_128f } = await import('./vendor/slh-dsa.mjs');
        return slh_dsa_shake_128f.verify(signature, toBeSigned, base64UrlDecodeBytes(canonical.pub));
      },
    },
  ],
  [
    COSE_ALG_SLH_DSA_SHA2_256F,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicSlhDsaJwk(signingPublicJwk);
        if (canonical.alg !== SIGNING_ALG_SLH_DSA_SHA2_256F) return false;
        const { slh_dsa_sha2_256f } = await import('./vendor/slh-dsa.mjs');
        return slh_dsa_sha2_256f.verify(signature, toBeSigned, base64UrlDecodeBytes(canonical.pub));
      },
    },
  ],
  [
    COSE_ALG_SLH_DSA_SHAKE_256F,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicSlhDsaJwk(signingPublicJwk);
        if (canonical.alg !== SIGNING_ALG_SLH_DSA_SHAKE_256F) return false;
        const { slh_dsa_shake_256f } = await import('./vendor/slh-dsa.mjs');
        return slh_dsa_shake_256f.verify(signature, toBeSigned, base64UrlDecodeBytes(canonical.pub));
      },
    },
  ],
  [
    COSE_ALG_ML_DSA_65,
    { verify: (key, message, signature) => verifyMlDsa65(message, signature, key) },
  ],
  [
    COSE_ALG_ML_DSA_87,
    { verify: (key, message, signature) => verifyMlDsa87(message, signature, key) },
  ],
  [
    COSE_ALG_FN_DSA_512,
    {
      async verify(signingPublicJwk, toBeSigned, signature) {
        const canonical = canonicalPublicFnDsaJwk(signingPublicJwk);
        const { falcon512 } = await import('./vendor/fn-dsa.mjs');
        return falcon512.verify(signature, toBeSigned, base64UrlDecodeBytes(canonical.pub));
      },
    },
  ],
]);

function signingAlgNameFromCoseAlg(alg: number): string | null {
  switch (alg) {
    case COSE_ALG_ES256:
      return SIGNING_ALG_ES256;
    case COSE_ALG_SLH_DSA_SHA2_128F:
      return SIGNING_ALG_SLH_DSA_SHA2_128F;
    case COSE_ALG_SLH_DSA_SHAKE_128F:
      return SIGNING_ALG_SLH_DSA_SHAKE_128F;
    case COSE_ALG_SLH_DSA_SHA2_256F:
      return SIGNING_ALG_SLH_DSA_SHA2_256F;
    case COSE_ALG_SLH_DSA_SHAKE_256F:
      return SIGNING_ALG_SLH_DSA_SHAKE_256F;
    case COSE_ALG_ML_DSA_65:
      return SIGNING_ALG_ML_DSA_65;
    case COSE_ALG_ML_DSA_87:
      return SIGNING_ALG_ML_DSA_87;
    case COSE_ALG_FN_DSA_512:
      return SIGNING_ALG_FN_DSA_512;
    default:
      return null;
  }
}

export async function verifyCoseSign1(
  coseBytes: Uint8Array,
  signingPublicJwk: DeliveryPublicJwk | Record<string, unknown>,
  externalAad: Uint8Array = new Uint8Array(0),
  agilityPolicy?: AgilityPolicy,
): Promise<{
  payload: Uint8Array;
  alg: number;
  kid: string | null;
  unprotected: Map<number | string, unknown>;
}> {
  const decoded = decodeCborExact(coseBytes);
  if (decoded.tag !== COSE_SIGN1_TAG || !Array.isArray(decoded.value) || decoded.value.length !== 4) {
    throw new Error('Invalid COSE_Sign1 structure');
  }
  const [protectedBytes, unprotected, payloadBytes, signature] = decoded.value;
  if (
    !(protectedBytes instanceof Uint8Array)
    || !(unprotected instanceof Map)
    || !(payloadBytes instanceof Uint8Array)
    || !(signature instanceof Uint8Array)
  ) {
    throw new Error('Malformed COSE_Sign1 fields');
  }
  const protectedMap = decodeCborExact(protectedBytes).value;
  if (!(protectedMap instanceof Map)) {
    throw new Error('Malformed COSE_Sign1 protected header');
  }
  const alg = protectedMap.get(1);
  if (typeof alg !== 'number') {
    throw new Error('Missing COSE_Sign1 algorithm');
  }
  const verifier = COSE_SIGN1_VERIFIERS.get(alg);
  if (!verifier) {
    throw new Error(`Unsupported COSE_Sign1 algorithm: ${String(alg)}`);
  }
  if (agilityPolicy) {
    const algName = signingAlgNameFromCoseAlg(alg);
    if (!algName || !canVerifyState(effectiveAlgorithmState(agilityPolicy, algName))) {
      throw new Error(`COSE_Sign1 algorithm ${algName ?? String(alg)} is denied by active agility policy`);
    }
  }
  const rawKid = protectedMap.get(4);
  const kid = rawKid instanceof Uint8Array ? new TextDecoder().decode(rawKid) : null;

  const toBeSigned = encodeCbor(['Signature1', protectedBytes, externalAad, payloadBytes]);
  const ok = await verifier.verify(signingPublicJwk as Record<string, unknown>, toBeSigned, signature);
  if (!ok) {
    throw new Error('COSE_Sign1 signature verification failed');
  }
  return { payload: payloadBytes, alg, kid, unprotected };
}

function canonicalManifestEncryptionKey(k: ManifestEncryptionKey): ManifestEncryptionKey {
  if (typeof k.id !== 'string' || !k.id) {
    throw new Error('Manifest encryption key missing id');
  }
  if (typeof k.alg !== 'string' || !k.alg) {
    throw new Error(`Manifest encryption key ${k.id} missing alg`);
  }
  if (!k.publicKeyJwk || typeof k.publicKeyJwk !== 'object') {
    throw new Error(`Manifest encryption key ${k.id} missing publicKeyJwk`);
  }
  const extra: Partial<ManifestEncryptionKey> = {};
  if (k.status !== undefined) extra.status = k.status;
  if (k.decrypt_only_until !== undefined) extra.decrypt_only_until = k.decrypt_only_until;
  if (k.holder_label !== undefined) extra.holder_label = k.holder_label;
  if (k.role !== undefined) extra.role = k.role;
  if (k.alg === ENCRYPTION_ALG_ML_KEM_1024) {
    return {
      id: k.id,
      alg: k.alg,
      ...extra,
      publicKeyJwk: canonicalPublicMlKem1024Jwk(k.publicKeyJwk),
    };
  }
  if (k.alg === ENCRYPTION_ALG_XWING) {
    return {
      id: k.id,
      alg: k.alg,
      ...extra,
      publicKeyJwk: canonicalPublicXWingJwk(k.publicKeyJwk),
    };
  }
  if (k.alg === ENCRYPTION_ALG_ECDH_P256) {
    return {
      id: k.id,
      alg: k.alg,
      ...extra,
      publicKeyJwk: canonicalPublicP256Jwk(k.publicKeyJwk),
    };
  }
  // Preserve unknown future algorithms intact so manifest signatures verify (forward compatibility).
  return {
    id: k.id,
    alg: k.alg,
    ...extra,
    publicKeyJwk: k.publicKeyJwk,
  };
}

export function extractCoseSign1Kid(coseBytes: Uint8Array): string | null {
  const decoded = decodeCborExact(coseBytes);
  if (decoded.tag !== COSE_SIGN1_TAG || !Array.isArray(decoded.value) || decoded.value.length !== 4) {
    throw new Error('Invalid COSE_Sign1 structure');
  }
  const [protectedBytes] = decoded.value;
  if (!(protectedBytes instanceof Uint8Array)) {
    throw new Error('Malformed COSE_Sign1 protected header');
  }
  const protectedMap = decodeCborExact(protectedBytes).value;
  if (!(protectedMap instanceof Map)) {
    throw new Error('Malformed COSE_Sign1 protected header');
  }
  const kid = protectedMap.get(4);
  if (kid instanceof Uint8Array) return new TextDecoder().decode(kid);
  return typeof kid === 'string' ? kid : null;
}

export function canonicalSuccessionPayloadBytes(
  oldDid: string,
  newDid: string,
  issuedAt: number,
): Uint8Array {
  return new TextEncoder().encode(JSON.stringify({
    schema: 'sorane.delivery.succession.v1',
    old_did: oldDid,
    new_did: newDid,
    issued_at: issuedAt,
  }));
}

export async function verifyKeySuccessionCert(
  cert: KeySuccessionCert,
  expectedOldDid?: string,
  expectedNewDid?: string,
  agilityPolicy?: AgilityPolicy,
): Promise<KeySuccessionCert> {
  if (!cert || typeof cert !== 'object') {
    throw new Error('Invalid KeySuccessionCert');
  }
  if (typeof cert.old_did !== 'string' || !cert.old_did.startsWith('did:jwk:')) {
    throw new Error('Invalid succession old_did');
  }
  if (typeof cert.new_did !== 'string' || !cert.new_did.startsWith('did:jwk:')) {
    throw new Error('Invalid succession new_did');
  }
  if (cert.old_did === cert.new_did) {
    throw new Error('Succession old_did and new_did must differ');
  }
  if (expectedOldDid && cert.old_did !== expectedOldDid) {
    throw new Error(`Succession old_did mismatch: expected ${expectedOldDid}, got ${cert.old_did}`);
  }
  if (expectedNewDid && cert.new_did !== expectedNewDid) {
    throw new Error(`Succession new_did mismatch: expected ${expectedNewDid}, got ${cert.new_did}`);
  }
  if (!Number.isInteger(cert.issued_at) || cert.issued_at < 0) {
    throw new Error('Invalid succession issued_at');
  }
  if (typeof cert.old_sig !== 'string' || !cert.old_sig || typeof cert.new_sig !== 'string' || !cert.new_sig) {
    throw new Error('Missing succession signatures');
  }
  const oldPublicJwk = publicJwkFromDidJwk(cert.old_did);
  const newPublicJwk = publicJwkFromDidJwk(cert.new_did);
  const expectedBytes = canonicalSuccessionPayloadBytes(cert.old_did, cert.new_did, cert.issued_at);

  const oldVerified = await verifyCoseSign1(
    base64UrlDecodeBytes(cert.old_sig),
    oldPublicJwk,
    new Uint8Array(0),
    agilityPolicy,
  );
  if (
    oldVerified.payload.length !== expectedBytes.length
    || oldVerified.payload.some((b, i) => b !== expectedBytes[i])
  ) {
    throw new Error('Succession old_sig payload mismatch');
  }
  const newVerified = await verifyCoseSign1(
    base64UrlDecodeBytes(cert.new_sig),
    newPublicJwk,
    new Uint8Array(0),
    agilityPolicy,
  );
  if (agilityPolicy) {
    const newAlgName = signingAlgNameFromCoseAlg(newVerified.alg);
    if (!newAlgName || !canMintState(effectiveAlgorithmState(agilityPolicy, newAlgName))) {
      throw new Error(`Succession new_sig algorithm ${newAlgName ?? String(newVerified.alg)} is not permitted for minting`);
    }
  }
  if (
    newVerified.payload.length !== expectedBytes.length
    || newVerified.payload.some((b, i) => b !== expectedBytes[i])
  ) {
    throw new Error('Succession new_sig payload mismatch');
  }
  return cert;
}

export function canonicalManifestPayloadBytes(manifest: Omit<EndpointManifest, 'proof'>): Uint8Array {
  const ordered: Record<string, unknown> = {
    schema: manifest.schema,
    subject_did: manifest.subject_did,
    seq: manifest.seq,
    updated_at: manifest.updated_at,
    expires_at: manifest.expires_at,
    encryption_keys: manifest.encryption_keys.map(canonicalManifestEncryptionKey),
    ...(manifest.signing_keys?.length
      ? {
          signing_keys: manifest.signing_keys.map((sk) => ({
            id: sk.id,
            alg: sk.alg,
            ...(sk.actor_type !== undefined ? { actor_type: sk.actor_type } : {}),
            ...(sk.actor_did !== undefined ? { actor_did: sk.actor_did } : {}),
            ...(sk.agent_label !== undefined ? { agent_label: sk.agent_label } : {}),
            ...(sk.scopes !== undefined ? { scopes: sk.scopes } : {}),
            ...(sk.expires_at !== undefined ? { expires_at: sk.expires_at } : {}),
            publicKeyJwk: canonicalPublicSigningJwk(sk.publicKeyJwk as Record<string, unknown>),
          })),
        }
      : {}),
    ...(manifest.successor !== undefined
      ? {
          successor: {
            old_did: manifest.successor.old_did,
            new_did: manifest.successor.new_did,
            issued_at: manifest.successor.issued_at,
            old_sig: manifest.successor.old_sig,
            new_sig: manifest.successor.new_sig,
          },
        }
      : {}),
    ...(manifest.submission_policy !== undefined
      ? {
          submission_policy: {
            ...(manifest.submission_policy.min_trust_level !== undefined
              ? { min_trust_level: manifest.submission_policy.min_trust_level }
              : {}),
            ...(manifest.submission_policy.pow_difficulty !== undefined
              ? { pow_difficulty: manifest.submission_policy.pow_difficulty }
              : {}),
            ...(manifest.submission_policy.quarantine_unknown_senders !== undefined
              ? { quarantine_unknown_senders: manifest.submission_policy.quarantine_unknown_senders }
              : {}),
            ...(manifest.submission_policy.require_oid4vp !== undefined
              ? { require_oid4vp: manifest.submission_policy.require_oid4vp }
              : {}),
            ...(manifest.submission_policy.accepted_vc_types !== undefined
              ? { accepted_vc_types: manifest.submission_policy.accepted_vc_types }
              : {}),
            ...(manifest.submission_policy.allow_delegated_agents !== undefined
              ? { allow_delegated_agents: manifest.submission_policy.allow_delegated_agents }
              : {}),
            ...(manifest.submission_policy.require_human_countersign_for_agents !== undefined
              ? { require_human_countersign_for_agents: manifest.submission_policy.require_human_countersign_for_agents }
              : {}),
            ...(manifest.submission_policy.blocked_agent_payload_kinds !== undefined
              ? { blocked_agent_payload_kinds: manifest.submission_policy.blocked_agent_payload_kinds }
              : {}),
            ...(typeof manifest.submission_policy.require_pqc_encryption === 'boolean'
              ? { require_pqc_encryption: manifest.submission_policy.require_pqc_encryption }
              : {}),
          },
        }
      : {}),
    ...(manifest.crypto_capabilities !== undefined
      ? {
          crypto_capabilities: {
            ...(manifest.crypto_capabilities.aead !== undefined ? { aead: manifest.crypto_capabilities.aead } : {}),
            ...(manifest.crypto_capabilities.hash !== undefined ? { hash: manifest.crypto_capabilities.hash } : {}),
            ...(manifest.crypto_capabilities.kdf !== undefined ? { kdf: manifest.crypto_capabilities.kdf } : {}),
          },
        }
      : {}),
    relays: manifest.relays.map((r) => ({
      priority: r.priority,
      url: r.url,
      provider: r.provider,
    })),
  };
  return new TextEncoder().encode(JSON.stringify(ordered));
}

export async function verifySignedManifest(
  manifest: EndpointManifest,
  now = Math.floor(Date.now() / 1000),
  agilityPolicy?: AgilityPolicy,
): Promise<EndpointManifest> {
  if (manifest.schema !== 'sorane.delivery.manifest.v2') {
    throw new Error('Invalid manifest schema');
  }
  if (!Number.isInteger(manifest.seq) || manifest.seq < 1) {
    throw new Error('Invalid manifest seq');
  }
  if (!Number.isSafeInteger(manifest.expires_at) || manifest.expires_at <= now) {
    throw new Error('Manifest has expired');
  }
  if (!Array.isArray(manifest.encryption_keys) || manifest.encryption_keys.length === 0) {
    throw new Error('Manifest has no encryption keys');
  }
  const rootPublicJwk = publicJwkFromDidJwk(manifest.subject_did);
  const { proof, ...body } = manifest;
  const verified = await verifyCoseSign1(base64UrlDecodeBytes(proof), rootPublicJwk, undefined, agilityPolicy);
  const expectedBytes = canonicalManifestPayloadBytes(body);
  if (
    verified.payload.length !== expectedBytes.length
    || verified.payload.some((b, i) => b !== expectedBytes[i])
  ) {
    throw new Error('Manifest payload mismatch');
  }
  if (manifest.successor !== undefined) {
    await verifyKeySuccessionCert(manifest.successor, undefined, undefined, agilityPolicy);
    if (
      manifest.successor.old_did !== manifest.subject_did
      && manifest.successor.new_did !== manifest.subject_did
    ) {
      throw new Error('Manifest successor does not reference subject_did');
    }
  }
  return manifest;
}
