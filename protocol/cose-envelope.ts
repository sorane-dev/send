// SPDX-License-Identifier: MIT OR Apache-2.0
// Minimal RFC 9052 COSE_Encrypt0 envelope using Web Crypto (ECDH-ES + HKDF-SHA256 + AES-256-GCM) or X-Wing.

import {
  AEAD_ALG_AES_256_GCM,
  KDF_ALG_HKDF_SHA256,
  canMintState,
  canVerifyState,
  effectiveAlgorithmState,
  type AgilityPolicy,
} from './crypto-agility.js';

export interface SpotRecipientJwk extends JsonWebKey {
  kty: 'EC';
  crv: 'P-256';
  kid?: string;
  x: string;
  y: string;
  d?: string;
}

export interface SpotRecipientXWingJwk {
  kty: 'AKP';
  alg: 'X-Wing';
  kid?: string;
  pub: string;
  priv?: string;
}

export type SpotRecipientKey = SpotRecipientJwk | SpotRecipientXWingJwk;

export interface SpotEnvelopeContext {
  tenantId: string;
  formId: string;
  version: string;
}

export interface SealedSpotEnvelope {
  envelope: string;
  envelopeId: string;
  bytes: Uint8Array;
}

export interface OpenedSpotEnvelope<T = unknown> {
  envelopeId: string;
  kid: string | null;
  payload: T;
}

import {
  COSE_ALG_XWING,
  XWING_CIPHERTEXT_BYTES,
  XWING_PUBLIC_KEY_BYTES,
  XWING_SECRET_KEY_BYTES,
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  concatBytes,
  decodeCborAt,
  decodeCborExact,
  encodeCbor,
  encodeHeader,
  toArrayBuffer,
  type CborValue,
} from './delivery-verify.js';
import { ml_kem768_x25519 } from './vendor/xwing.mjs';

const ENVELOPE_PREFIX = 'spot1:';
const COSE_ENCRYPT0_TAG = 16;
const ALG_ECDH_ES_HKDF_256 = -29;

export {
  concatBytes,
  decodeCborAt,
  decodeCborExact,
  encodeCbor,
  encodeHeader,
  toArrayBuffer,
  type CborValue,
};
export const base64UrlEncode = base64UrlEncodeBytes;
export const base64UrlDecode = base64UrlDecodeBytes;

export async function compressPayload(raw: Uint8Array): Promise<Uint8Array> {
  if (typeof CompressionStream === 'undefined') {
    return concatBytes(new Uint8Array([0x00]), raw);
  }
  const stream = new Blob([toArrayBuffer(raw)]).stream().pipeThrough(new CompressionStream('deflate-raw'));
  const compressed = new Uint8Array(await new Response(stream).arrayBuffer());
  if (compressed.length < raw.length) {
    return concatBytes(new Uint8Array([0x01]), compressed);
  }
  return concatBytes(new Uint8Array([0x00]), raw);
}

/** Largest payload a compressed envelope may expand to. */
export const MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024;
/** Largest expansion ratio allowed once the output passes {@link DECOMPRESSION_RATIO_FLOOR_BYTES}. */
export const MAX_DECOMPRESSION_RATIO = 200;
/** Output below this size is always allowed, whatever the ratio (small JSON compresses well). */
export const DECOMPRESSION_RATIO_FLOOR_BYTES = 1024 * 1024;

export interface InflateLimits {
  maxBytes?: number;
  maxRatio?: number;
}

/**
 * Inflate raw-deflate bytes, stopping as soon as the output passes the cap so a small "deflate bomb" cannot
 * make the reader allocate gigabytes. The cap is `min(maxBytes, max(1 MiB, input × maxRatio))`.
 */
export async function inflateRawCapped(compressed: Uint8Array, limits: InflateLimits = {}): Promise<Uint8Array> {
  if (typeof DecompressionStream === 'undefined') {
    throw new Error('DecompressionStream unavailable for deflate-raw payload');
  }
  const maxBytes = limits.maxBytes ?? MAX_DECOMPRESSED_BYTES;
  const maxRatio = limits.maxRatio ?? MAX_DECOMPRESSION_RATIO;
  const cap = Math.min(maxBytes, Math.max(DECOMPRESSION_RATIO_FLOOR_BYTES, compressed.length * maxRatio));
  const reader = new Blob([toArrayBuffer(compressed)]).stream().pipeThrough(new DecompressionStream('deflate-raw')).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      throw new Error(`Decompressed payload exceeds ${cap} bytes`);
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

export async function decompressPayload(encoded: Uint8Array, limits: InflateLimits = {}): Promise<Uint8Array> {
  if (encoded.length === 0) throw new Error('Empty payload');
  const flag = encoded[0];
  const body = encoded.slice(1);
  if (flag === 0x00) return body;
  if (flag !== 0x01) throw new Error(`Unknown compression flag: ${flag}`);
  return inflateRawCapped(body, limits);
}

export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes)));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

function buildExternalAad(ctx: SpotEnvelopeContext): Uint8Array {
  return encodeCbor(['sorane.spot.v1', ctx.tenantId, ctx.formId, ctx.version]);
}

function buildEncStructure(protectedBytes: Uint8Array, externalAad: Uint8Array): Uint8Array {
  return encodeCbor(['Encrypt0', protectedBytes, externalAad]);
}

export async function generateP256KeyPair(algorithm: 'ECDH' | 'ECDSA'): Promise<CryptoKeyPair> {
  const pair = await crypto.subtle.generateKey({ name: algorithm, namedCurve: 'P-256' }, true,
    algorithm === 'ECDH' ? ['deriveBits'] : ['sign', 'verify']);
  if (!('publicKey' in pair)) throw new Error('Web Crypto did not generate a P-256 key pair');
  return pair;
}

export async function exportP256Jwk(key: CryptoKey): Promise<JsonWebKey> {
  const exported = await crypto.subtle.exportKey('jwk', key);
  if (!('kty' in exported) || exported.kty !== 'EC') throw new Error('Web Crypto did not export an EC JWK');
  return exported;
}

export function deriveP256Bits(privateKey: CryptoKey, publicKey: CryptoKey): Promise<ArrayBuffer> {
  // The platform uses the Web Crypto `public` member even where generated workerd types spell it `$public`.
  const algorithm = { name: 'ECDH', public: publicKey };
  return crypto.subtle.deriveBits(algorithm, privateKey, 256);
}

async function deriveAesKeyFromSharedSecret(
  sharedSecret: ArrayBuffer | Uint8Array,
  protectedBytes: Uint8Array,
): Promise<CryptoKey> {
  const raw = sharedSecret instanceof Uint8Array ? toArrayBuffer(sharedSecret) : sharedSecret;
  const hkdfKey = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  const info = encodeCbor(['sorane.spot.hkdf.v1', protectedBytes]);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: toArrayBuffer(info) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

async function deriveAesKey(
  privateKey: CryptoKey,
  publicKey: CryptoKey,
  protectedBytes: Uint8Array,
): Promise<CryptoKey> {
  const sharedBits = await deriveP256Bits(privateKey, publicKey);
  return deriveAesKeyFromSharedSecret(sharedBits, protectedBytes);
}

export function coseKeyFromP256Jwk(jwk: JsonWebKey): Map<number | string, CborValue> {
  if (!jwk.x || !jwk.y) throw new Error('Invalid P-256 JWK');
  return new Map<number | string, CborValue>([
    [1, 2], // kty: EC2
    [-1, 1], // crv: P-256
    [-2, base64UrlDecode(jwk.x)],
    [-3, base64UrlDecode(jwk.y)],
  ]);
}

export function p256JwkFromCoseKey(coseKey: Map<number | string, unknown>): JsonWebKey {
  const x = coseKey.get(-2);
  const y = coseKey.get(-3);
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array)) {
    throw new Error('Invalid COSE EC2 key');
  }
  return { kty: 'EC', crv: 'P-256', x: base64UrlEncode(x), y: base64UrlEncode(y) };
}

export async function generateRecipientKeyPair(kid: string): Promise<{
  publicJwk: SpotRecipientJwk;
  privateJwk: SpotRecipientJwk;
}> {
  const pair = await generateP256KeyPair('ECDH');
  const publicJwk = (await exportP256Jwk(pair.publicKey)) as SpotRecipientJwk;
  const privateJwk = (await exportP256Jwk(pair.privateKey)) as SpotRecipientJwk;
  publicJwk.kid = kid;
  privateJwk.kid = kid;
  return { publicJwk, privateJwk };
}

export async function generateXWingRecipientKeyPair(kid: string): Promise<{
  publicJwk: SpotRecipientXWingJwk;
  privateJwk: SpotRecipientXWingJwk;
}> {
  const { publicKey, secretKey } = ml_kem768_x25519.keygen();
  const pub = base64UrlEncode(publicKey);
  const priv = base64UrlEncode(secretKey);
  return {
    publicJwk: { kty: 'AKP', alg: 'X-Wing', kid, pub },
    privateJwk: { kty: 'AKP', alg: 'X-Wing', kid, pub, priv },
  };
}

export async function sealSpotEnvelope(
  recipientPublicJwk: SpotRecipientKey,
  context: SpotEnvelopeContext,
  payload: unknown,
  options?: { agilityPolicy?: AgilityPolicy },
): Promise<SealedSpotEnvelope> {
  const isXWing = recipientPublicJwk.kty === 'AKP' && recipientPublicJwk.alg === 'X-Wing';
  const kemAlgName = isXWing ? 'X-Wing' : 'ECDH-ES+HKDF-256';
  if (options?.agilityPolicy) {
    for (const algName of [kemAlgName, KDF_ALG_HKDF_SHA256, AEAD_ALG_AES_256_GCM]) {
      if (!canMintState(effectiveAlgorithmState(options.agilityPolicy, algName))) {
        throw new Error(`Spot envelope algorithm ${algName} is denied for minting by active agility policy`);
      }
    }
  }
  const protectedMap = new Map<number | string, CborValue>([
    [1, isXWing ? COSE_ALG_XWING : ALG_ECDH_ES_HKDF_256],
  ]);
  if (recipientPublicJwk.kid) {
    protectedMap.set(4, new TextEncoder().encode(recipientPublicJwk.kid));
  }
  const protectedBytes = encodeCbor(protectedMap);
  const iv = crypto.getRandomValues(new Uint8Array(12));

  let aesKey: CryptoKey;
  let kemHeaderVal: CborValue;
  if (isXWing) {
    const pubBytes = base64UrlDecode(recipientPublicJwk.pub);
    if (pubBytes.length !== XWING_PUBLIC_KEY_BYTES) {
      throw new Error('Invalid X-Wing public key length');
    }
    const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pubBytes);
    aesKey = await deriveAesKeyFromSharedSecret(sharedSecret, protectedBytes);
    kemHeaderVal = cipherText;
  } else {
    const recipientKey = await crypto.subtle.importKey(
      'jwk',
      recipientPublicJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    const ephemeral = await generateP256KeyPair('ECDH');
    const ephemeralJwk = await exportP256Jwk(ephemeral.publicKey);
    aesKey = await deriveAesKey(ephemeral.privateKey, recipientKey, protectedBytes);
    kemHeaderVal = coseKeyFromP256Jwk(ephemeralJwk);
  }

  const rawJson = new TextEncoder().encode(JSON.stringify(payload));
  const plaintext = await compressPayload(rawJson);
  const aad = buildEncStructure(protectedBytes, buildExternalAad(context));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(plaintext),
    ),
  );

  const unprotectedMap = new Map<number | string, CborValue>([
    [-1, kemHeaderVal],
    [5, iv],
  ]);
  const bodyBytes = encodeCbor([protectedBytes, unprotectedMap, ciphertext]);
  const coseBytes = concatBytes(encodeHeader(6, COSE_ENCRYPT0_TAG), bodyBytes);
  const envelopeId = await sha256Hex(coseBytes);
  return {
    envelope: `${ENVELOPE_PREFIX}${base64UrlEncode(coseBytes)}`,
    envelopeId,
    bytes: coseBytes,
  };
}

export async function openSpotEnvelope<T = unknown>(
  envelopeStr: string,
  recipientPrivateJwk: SpotRecipientKey,
  context: SpotEnvelopeContext,
  options?: { agilityPolicy?: AgilityPolicy },
): Promise<OpenedSpotEnvelope<T>> {
  if (!envelopeStr.startsWith(ENVELOPE_PREFIX)) {
    throw new Error('Invalid Spot envelope prefix');
  }
  const coseBytes = base64UrlDecode(envelopeStr.slice(ENVELOPE_PREFIX.length));
  const envelopeId = await sha256Hex(coseBytes);
  const decoded = decodeCborExact(coseBytes);
  if (decoded.tag !== COSE_ENCRYPT0_TAG || !Array.isArray(decoded.value) || decoded.value.length !== 3) {
    throw new Error('Invalid COSE_Encrypt0 structure');
  }

  const [protectedBytes, unprotectedMap, ciphertext] = decoded.value;
  if (!(protectedBytes instanceof Uint8Array) || !(unprotectedMap instanceof Map) || !(ciphertext instanceof Uint8Array)) {
    throw new Error('Malformed COSE_Encrypt0 fields');
  }

  const protectedDecoded = decodeCborExact(protectedBytes).value;
  if (!(protectedDecoded instanceof Map)) {
    throw new Error('Unsupported COSE algorithm');
  }
  const alg = protectedDecoded.get(1);
  if (alg !== ALG_ECDH_ES_HKDF_256 && alg !== COSE_ALG_XWING) {
    throw new Error('Unsupported COSE algorithm');
  }
  if (options?.agilityPolicy) {
    const kemAlgName = alg === COSE_ALG_XWING ? 'X-Wing' : 'ECDH-ES+HKDF-256';
    for (const algName of [kemAlgName, KDF_ALG_HKDF_SHA256, AEAD_ALG_AES_256_GCM]) {
      if (!canVerifyState(effectiveAlgorithmState(options.agilityPolicy, algName))) {
        throw new Error(`Spot envelope algorithm ${algName} is denied by active agility policy`);
      }
    }
  }
  const rawKid = protectedDecoded.get(4);
  const kid = rawKid instanceof Uint8Array ? new TextDecoder().decode(rawKid) : null;

  const iv = unprotectedMap.get(5);
  if (!(iv instanceof Uint8Array) || iv.length !== 12) {
    throw new Error('Missing ephemeral key or IV');
  }

  let aesKey: CryptoKey;
  if (alg === COSE_ALG_XWING) {
    if (recipientPrivateJwk.kty !== 'AKP' || recipientPrivateJwk.alg !== 'X-Wing' || !recipientPrivateJwk.priv) {
      throw new Error('Private key is not an X-Wing AKP key');
    }
    const privBytes = base64UrlDecode(recipientPrivateJwk.priv);
    if (privBytes.length !== XWING_SECRET_KEY_BYTES) {
      throw new Error('Invalid X-Wing private key length');
    }
    const kemCt = unprotectedMap.get(-1);
    if (!(kemCt instanceof Uint8Array) || kemCt.length !== XWING_CIPHERTEXT_BYTES) {
      throw new Error('Missing or invalid X-Wing ciphertext');
    }
    const sharedSecret = ml_kem768_x25519.decapsulate(kemCt, privBytes);
    aesKey = await deriveAesKeyFromSharedSecret(sharedSecret, protectedBytes);
  } else {
    if (recipientPrivateJwk.kty !== 'EC') {
      throw new Error('Private key is not an EC P-256 key');
    }
    const epkCose = unprotectedMap.get(-1);
    if (!(epkCose instanceof Map)) {
      throw new Error('Missing ephemeral key or IV');
    }
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      recipientPrivateJwk,
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      ['deriveBits'],
    );
    const ephemeralPublicKey = await crypto.subtle.importKey(
      'jwk',
      p256JwkFromCoseKey(epkCose),
      { name: 'ECDH', namedCurve: 'P-256' },
      false,
      [],
    );
    aesKey = await deriveAesKey(privateKey, ephemeralPublicKey, protectedBytes);
  }

  const aad = buildEncStructure(protectedBytes, buildExternalAad(context));
  const decrypted = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      aesKey,
      toArrayBuffer(ciphertext),
    ),
  );

  const rawJson = await decompressPayload(decrypted);
  return {
    envelopeId,
    kid,
    payload: JSON.parse(new TextDecoder().decode(rawJson)) as T,
  };
}
