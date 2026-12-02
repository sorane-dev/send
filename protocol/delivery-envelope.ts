// SPDX-License-Identifier: MIT OR Apache-2.0
// Distributed Document Delivery v2: key-based DID (did:jwk), signed Endpoint Manifest,
// document-bound recipient extraction, crypto-agility KEM registry (X-Wing + P-256),
// and COSE Sign-then-Encrypt (COSE_Sign1 + COSE_Encrypt).

import {
  base64UrlDecode,
  base64UrlEncode,
  compressPayload,
  concatBytes,
  coseKeyFromP256Jwk,
  decodeCborExact,
  decompressPayload,
  encodeCbor,
  encodeHeader,
  p256JwkFromCoseKey,
  sha256Hex,
  toArrayBuffer,
} from './cose-envelope.js';
import {
  COSE_ALG_A256GCM,
  COSE_ALG_ECDH_ES_HKDF_256,
  COSE_ALG_ES256,
  COSE_ALG_FN_DSA_512,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_XWING,
  ENCRYPTION_ALG_ECDH_P256,
  ENCRYPTION_ALG_XWING,
  FN_DSA_512_SECRET_KEY_BYTES,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  SLH_DSA_SHA2_128F_SECRET_KEY_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_SECRET_KEY_BYTES,
  canonicalManifestPayloadBytes,
  canonicalPublicFnDsaJwk,
  canonicalPublicJwk,
  canonicalPublicP256Jwk,
  canonicalPublicSlhDsaJwk,
  canonicalPublicXWingJwk,
  canonicalPublicSigningJwk,
  canonicalSuccessionPayloadBytes,
  didJwkFromPublicJwk,
  extractCoseSign1Kid,
  keyHashFromDid,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
  type DeliveryPublicJwk,
  type EndpointManifest,
  type FnDsaPublicJwk,
  type KeySuccessionCert,
  type ManifestEncryptionKey,
  type ManifestSigningKey,
  type P256PublicJwk,
  type RelayEndpoint,
  type SlhDsaPublicJwk,
  type SubmissionPolicy,
  type XWingPublicJwk,
} from './delivery-verify.js';
import { ml_kem768_x25519 } from './vendor/xwing.mjs';

export {
  COSE_ALG_A256GCM,
  COSE_ALG_ECDH_ES_HKDF_256,
  COSE_ALG_ES256,
  COSE_ALG_FN_DSA_512,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_XWING,
  ENCRYPTION_ALG_ECDH_P256,
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  canonicalSuccessionPayloadBytes,
  didJwkFromPublicJwk,
  keyHashFromDid,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
};
export type {
  DeliveryPublicJwk,
  EndpointManifest,
  FnDsaPublicJwk,
  KeySuccessionCert,
  ManifestEncryptionKey,
  P256PublicJwk,
  RelayEndpoint,
  SlhDsaPublicJwk,
  SubmissionPolicy,
  XWingPublicJwk,
};

export interface P256Jwk extends JsonWebKey {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  d?: string;
  kid?: string;
}

export interface XWingJwk {
  kty: 'AKP';
  alg: 'X-Wing';
  pub: string;
  priv?: string;
  kid?: string;
}

export interface SlhDsaJwk {
  kty: 'AKP';
  alg: 'SLH-DSA-SHA2-128f';
  pub: string;
  priv?: string;
  kid?: string;
}

export interface FnDsaJwk {
  kty: 'AKP';
  alg: 'FN-DSA-512';
  pub: string;
  priv?: string;
  kid?: string;
}

export type DeliveryPrivateJwk = P256Jwk | XWingJwk;
export type DeliverySigningPublicJwk = P256PublicJwk | SlhDsaPublicJwk | FnDsaPublicJwk;
export type DeliverySigningPrivateJwk = P256Jwk | SlhDsaJwk | FnDsaJwk;
export type DeliveryEncryptionAlg = typeof ENCRYPTION_ALG_XWING | typeof ENCRYPTION_ALG_ECDH_P256;
export type DeliverySigningAlg =
  | typeof SIGNING_ALG_ES256
  | typeof SIGNING_ALG_SLH_DSA_SHA2_128F
  | typeof SIGNING_ALG_FN_DSA_512;

export interface DeliveryEnvelopeContext {
  senderDid: string;
  recipientDid: string;
  docId: string;
  contentType: string;
  docSha256?: string;
}

export interface SealedDeliveryEnvelope {
  envelope: string;
  envelopeId: string;
  bytes: Uint8Array;
}

export interface OpenedDeliveryEnvelope<T = unknown> {
  envelopeId: string;
  senderDid: string;
  recipientDid: string;
  docId: string;
  contentType: string;
  issuedAt: number;
  payload: T;
}

const SDD_PREFIX = 'sdd1:';
const COSE_SIGN1_TAG = 18;
const COSE_ENCRYPT_TAG = 96;

export async function generateSigningKeyPair(
  alg: DeliverySigningAlg = SIGNING_ALG_ES256,
): Promise<{
  did: string;
  alg: DeliverySigningAlg;
  publicJwk: DeliverySigningPublicJwk;
  privateJwk: DeliverySigningPrivateJwk;
}> {
  if (alg === SIGNING_ALG_ES256) {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify'],
    );
    const publicJwk = canonicalPublicP256Jwk(
      (await crypto.subtle.exportKey('jwk', pair.publicKey)) as P256Jwk,
    );
    const privateJwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as P256Jwk;
    return {
      did: didJwkFromPublicJwk(publicJwk),
      alg: SIGNING_ALG_ES256,
      publicJwk,
      privateJwk,
    };
  }
  if (alg === SIGNING_ALG_SLH_DSA_SHA2_128F) {
    const { slh_dsa_sha2_128f } = await import('./vendor/slh-dsa.mjs');
    const pair = slh_dsa_sha2_128f.keygen();
    const pub = base64UrlEncode(pair.publicKey);
    const priv = base64UrlEncode(pair.secretKey);
    const publicJwk: SlhDsaPublicJwk = canonicalPublicSlhDsaJwk({ kty: 'AKP', alg: SIGNING_ALG_SLH_DSA_SHA2_128F, pub });
    return {
      did: didJwkFromPublicJwk(publicJwk),
      alg: SIGNING_ALG_SLH_DSA_SHA2_128F,
      publicJwk,
      privateJwk: { ...publicJwk, priv },
    };
  }
  if (alg === SIGNING_ALG_FN_DSA_512) {
    const { falcon512 } = await import('./vendor/fn-dsa.mjs');
    const pair = falcon512.keygen();
    const pub = base64UrlEncode(pair.publicKey);
    const priv = base64UrlEncode(pair.secretKey);
    const publicJwk: FnDsaPublicJwk = canonicalPublicFnDsaJwk({ kty: 'AKP', alg: SIGNING_ALG_FN_DSA_512, pub });
    return {
      did: didJwkFromPublicJwk(publicJwk),
      alg: SIGNING_ALG_FN_DSA_512,
      publicJwk,
      privateJwk: { ...publicJwk, priv },
    };
  }
  throw new Error(`Unsupported signing key algorithm: ${String(alg)}`);
}

export async function generateEncryptionKeyPair(
  id = '#enc-1',
  alg: DeliveryEncryptionAlg = ENCRYPTION_ALG_XWING,
): Promise<{
  id: string;
  alg: DeliveryEncryptionAlg;
  publicJwk: DeliveryPublicJwk;
  privateJwk: DeliveryPrivateJwk;
}> {
  if (alg === ENCRYPTION_ALG_XWING) {
    const pair = ml_kem768_x25519.keygen();
    const pub = base64UrlEncode(pair.publicKey);
    const priv = base64UrlEncode(pair.secretKey);
    return {
      id,
      alg: ENCRYPTION_ALG_XWING,
      publicJwk: { kty: 'AKP', alg: ENCRYPTION_ALG_XWING, pub, kid: id },
      privateJwk: { kty: 'AKP', alg: ENCRYPTION_ALG_XWING, pub, priv, kid: id },
    };
  }
  if (alg === ENCRYPTION_ALG_ECDH_P256) {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDH', namedCurve: 'P-256' },
      true,
      ['deriveBits'],
    );
    const publicJwk = canonicalPublicP256Jwk(
      (await crypto.subtle.exportKey('jwk', pair.publicKey)) as P256Jwk,
    );
    publicJwk.kid = id;
    const privateJwk = (await crypto.subtle.exportKey('jwk', pair.privateKey)) as P256Jwk;
    privateJwk.kid = id;
    return { id, alg: ENCRYPTION_ALG_ECDH_P256, publicJwk, privateJwk };
  }
  throw new Error(`Unsupported encryption key algorithm: ${String(alg)}`);
}

function buildSigStructure(protectedBytes: Uint8Array, externalAad: Uint8Array, payloadBytes: Uint8Array): Uint8Array {
  return encodeCbor(['Signature1', protectedBytes, externalAad, payloadBytes]);
}

interface CoseSign1Signer {
  coseAlgId: number;
  matchesPrivateKey(jwk: DeliverySigningPrivateJwk): boolean;
  sign(signingPrivateJwk: DeliverySigningPrivateJwk, toBeSigned: Uint8Array): Promise<Uint8Array>;
}

const COSE_SIGN1_SIGNERS: CoseSign1Signer[] = [
  {
    coseAlgId: COSE_ALG_ES256,
    matchesPrivateKey(jwk): jwk is P256Jwk {
      return jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.d === 'string' && jwk.d.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const privateKey = await crypto.subtle.importKey(
        'jwk',
        signingPrivateJwk as P256Jwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign'],
      );
      return new Uint8Array(
        await crypto.subtle.sign(
          { name: 'ECDSA', hash: 'SHA-256' },
          privateKey,
          toArrayBuffer(toBeSigned),
        ),
      );
    },
  },
  {
    coseAlgId: COSE_ALG_SLH_DSA_SHA2_128F,
    matchesPrivateKey(jwk): jwk is SlhDsaJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_SLH_DSA_SHA2_128F && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const jwk = signingPrivateJwk as SlhDsaJwk;
      const privBytes = base64UrlDecode(jwk.priv ?? '');
      if (privBytes.length !== SLH_DSA_SHA2_128F_SECRET_KEY_BYTES) {
        throw new Error('Invalid SLH-DSA-SHA2-128f private key length');
      }
      const { slh_dsa_sha2_128f } = await import('./vendor/slh-dsa.mjs');
      return slh_dsa_sha2_128f.sign(toBeSigned, privBytes);
    },
  },
  {
    coseAlgId: COSE_ALG_FN_DSA_512,
    matchesPrivateKey(jwk): jwk is FnDsaJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_FN_DSA_512 && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const jwk = signingPrivateJwk as FnDsaJwk;
      const privBytes = base64UrlDecode(jwk.priv ?? '');
      if (privBytes.length !== FN_DSA_512_SECRET_KEY_BYTES) {
        throw new Error('Invalid FN-DSA-512 private key length');
      }
      const { falcon512 } = await import('./vendor/fn-dsa.mjs');
      return falcon512.sign(toBeSigned, privBytes);
    },
  },
];

export async function signCoseSign1(
  payloadBytes: Uint8Array,
  signingPrivateJwk: DeliverySigningPrivateJwk,
  options: { kid?: string; externalAad?: Uint8Array; unprotected?: Map<number | string, number | string | Uint8Array> } = {},
): Promise<Uint8Array> {
  const signer = COSE_SIGN1_SIGNERS.find((s) => s.matchesPrivateKey(signingPrivateJwk));
  if (!signer) {
    throw new Error(`Unsupported signing private key: kty=${String(signingPrivateJwk.kty)}`);
  }
  const protectedMap = new Map<number | string, number | string | Uint8Array>([[1, signer.coseAlgId]]);
  if (options.kid) {
    protectedMap.set(4, new TextEncoder().encode(options.kid));
  }
  const protectedBytes = encodeCbor(protectedMap);
  const externalAad = options.externalAad ?? new Uint8Array(0);
  const toBeSigned = buildSigStructure(protectedBytes, externalAad, payloadBytes);
  const signature = await signer.sign(signingPrivateJwk, toBeSigned);
  const unprotected = options.unprotected ?? new Map();
  const body = encodeCbor([protectedBytes, unprotected, payloadBytes, signature]);
  return concatBytes(encodeHeader(6, COSE_SIGN1_TAG), body);
}

export async function createKeySuccessionCert(input: {
  oldPrivateJwk: DeliverySigningPrivateJwk;
  oldPublicJwk?: DeliverySigningPublicJwk;
  newPrivateJwk: DeliverySigningPrivateJwk;
  newPublicJwk?: DeliverySigningPublicJwk;
  issuedAt?: number;
}): Promise<KeySuccessionCert> {
  const oldPub = input.oldPublicJwk ?? canonicalPublicJwk(input.oldPrivateJwk as unknown as Record<string, unknown>);
  const newPub = input.newPublicJwk ?? canonicalPublicJwk(input.newPrivateJwk as unknown as Record<string, unknown>);
  const oldDid = didJwkFromPublicJwk(oldPub);
  const newDid = didJwkFromPublicJwk(newPub);
  if (oldDid === newDid) {
    throw new Error('Cannot create key succession cert for identical DIDs');
  }
  const issuedAt = input.issuedAt ?? Math.floor(Date.now() / 1000);
  const payloadBytes = canonicalSuccessionPayloadBytes(oldDid, newDid, issuedAt);
  const oldSig = await signCoseSign1(payloadBytes, input.oldPrivateJwk, { kid: `${oldDid}#root` });
  const newSig = await signCoseSign1(payloadBytes, input.newPrivateJwk, { kid: `${newDid}#root` });
  return {
    old_did: oldDid,
    new_did: newDid,
    issued_at: issuedAt,
    old_sig: base64UrlEncode(oldSig),
    new_sig: base64UrlEncode(newSig),
  };
}

export async function createSignedManifest(input: {
  rootPrivateJwk: DeliverySigningPrivateJwk;
  rootPublicJwk?: DeliverySigningPublicJwk;
  seq: number;
  encryptionKeys: ManifestEncryptionKey[];
  signingKeys?: ManifestSigningKey[];
  successor?: KeySuccessionCert;
  submissionPolicy?: SubmissionPolicy;
  relays: RelayEndpoint[];
  now?: number;
  ttlSeconds?: number;
}): Promise<EndpointManifest> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  const ttl = input.ttlSeconds ?? 60 * 60 * 24 * 90;
  const publicJwk = input.rootPublicJwk ?? canonicalPublicJwk(input.rootPrivateJwk as unknown as Record<string, unknown>);
  const subjectDid = didJwkFromPublicJwk(publicJwk);
  const body: Omit<EndpointManifest, 'proof'> = {
    schema: 'sorane.delivery.manifest.v2',
    subject_did: subjectDid,
    seq: input.seq,
    updated_at: now,
    expires_at: now + ttl,
    encryption_keys: input.encryptionKeys.map((k) => ({
      id: k.id,
      alg: k.alg,
      ...(k.status !== undefined ? { status: k.status } : {}),
      ...(k.decrypt_only_until !== undefined ? { decrypt_only_until: k.decrypt_only_until } : {}),
      ...(k.holder_label !== undefined ? { holder_label: k.holder_label } : {}),
      ...(k.role !== undefined ? { role: k.role } : {}),
      publicKeyJwk: k.alg === ENCRYPTION_ALG_XWING
        ? canonicalPublicXWingJwk(k.publicKeyJwk)
        : k.alg === ENCRYPTION_ALG_ECDH_P256
          ? canonicalPublicP256Jwk(k.publicKeyJwk)
          : k.publicKeyJwk,
    })),
    ...(input.signingKeys !== undefined
      ? {
          signing_keys: input.signingKeys.map((sk) => ({
            id: sk.id,
            alg: sk.alg,
            ...(sk.expires_at !== undefined ? { expires_at: sk.expires_at } : {}),
            publicKeyJwk: canonicalPublicSigningJwk(sk.publicKeyJwk as Record<string, unknown>),
          })),
        }
      : {}),
    ...(input.successor !== undefined ? { successor: input.successor } : {}),
    ...(input.submissionPolicy !== undefined ? { submission_policy: input.submissionPolicy } : {}),
    relays: [...input.relays].sort((a, b) => a.priority - b.priority),
  };
  const coseSig = await signCoseSign1(canonicalManifestPayloadBytes(body), input.rootPrivateJwk, {
    kid: `${subjectDid}#root`,
  });
  return {
    ...body,
    proof: base64UrlEncode(coseSig),
  };
}

export function extractRecipientDidFromDocument(
  documentText: string,
  format: 'markdown' | 'json',
): string | null {
  if (format === 'json') {
    const parsed = JSON.parse(documentText) as Record<string, unknown>;
    if (typeof parsed.recipient_did === 'string' && parsed.recipient_did.trim()) {
      return parsed.recipient_did.trim();
    }
    const recipient = parsed.recipient;
    if (recipient && typeof recipient === 'object') {
      const did = (recipient as Record<string, unknown>).did;
      if (typeof did === 'string' && did.trim()) return did.trim();
    }
    return null;
  }

  const fmMatch = documentText.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!fmMatch) return null;
  const frontmatter = fmMatch[1];
  const direct = frontmatter.match(/^recipient_did\s*:\s*["']?([^\s"']+)["']?/m);
  if (direct?.[1]) return direct[1].trim();
  const nested = frontmatter.match(/^recipient\s*:\s*\r?\n(?:[ \t]+.*\r?\n)*?[ \t]+did\s*:\s*["']?([^\s"']+)["']?/m);
  return nested?.[1]?.trim() ?? null;
}

export function assertRecipientMatches(extractedDid: string | null, targetDid: string): void {
  if (!extractedDid) {
    throw new Error('Document does not specify a recipient_did field');
  }
  if (extractedDid !== targetDid) {
    throw new Error(`Recipient mismatch: document specifies ${extractedDid}, target is ${targetDid}`);
  }
}

function buildDeliveryExternalAad(ctx: DeliveryEnvelopeContext): Uint8Array {
  return encodeCbor([
    'sorane.delivery.v2',
    ctx.senderDid,
    ctx.recipientDid,
    ctx.docId,
    ctx.contentType,
    ctx.docSha256 ?? '',
  ]);
}

async function deriveKekFromSharedSecret(
  sharedSecret: Uint8Array | ArrayBuffer,
  recipProtectedBytes: Uint8Array,
): Promise<CryptoKey> {
  const hkdfKey = await crypto.subtle.importKey(
    'raw',
    sharedSecret instanceof Uint8Array ? toArrayBuffer(sharedSecret) : sharedSecret,
    'HKDF',
    false,
    ['deriveKey'],
  );
  const info = encodeCbor(['sorane.delivery.kek.v2', recipProtectedBytes]);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: toArrayBuffer(info) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

interface KemProvider {
  algName: DeliveryEncryptionAlg;
  coseAlgId: number;
  priority: number;
  matchesPrivateKey(jwk: DeliveryPrivateJwk): boolean;
  encapsulate(
    recipientPublicJwk: Record<string, unknown>,
    recipProtectedBytes: Uint8Array,
  ): Promise<{
    kek: CryptoKey;
    unprotectedKeyHeader: unknown;
  }>;
  decapsulate(
    recipientPrivateJwk: DeliveryPrivateJwk,
    recipUnprotected: Map<number | string, unknown>,
    recipProtectedBytes: Uint8Array,
  ): Promise<CryptoKey>;
}

const KEM_PROVIDERS: KemProvider[] = [
  {
    algName: ENCRYPTION_ALG_XWING,
    coseAlgId: COSE_ALG_XWING,
    priority: 100,
    matchesPrivateKey(jwk): jwk is XWingJwk {
      return jwk.kty === 'AKP' && jwk.alg === ENCRYPTION_ALG_XWING && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async encapsulate(recipientPublicJwk, recipProtectedBytes) {
      const canonical = canonicalPublicXWingJwk(recipientPublicJwk);
      const pubBytes = base64UrlDecode(canonical.pub);
      const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pubBytes);
      const kek = await deriveKekFromSharedSecret(sharedSecret, recipProtectedBytes);
      return {
        kek,
        unprotectedKeyHeader: cipherText,
      };
    },
    async decapsulate(recipientPrivateJwk, recipUnprotected, recipProtectedBytes) {
      if (recipientPrivateJwk.kty !== 'AKP' || recipientPrivateJwk.alg !== ENCRYPTION_ALG_XWING || !recipientPrivateJwk.priv) {
        throw new Error('Private key is not an X-Wing AKP key');
      }
      const privBytes = base64UrlDecode(recipientPrivateJwk.priv);
      if (privBytes.length !== XWING_SECRET_KEY_BYTES) {
        throw new Error('Invalid X-Wing private key length');
      }
      const cipherText = recipUnprotected.get(-1);
      if (!(cipherText instanceof Uint8Array) || cipherText.length !== XWING_CIPHERTEXT_BYTES) {
        throw new Error('Missing or invalid X-Wing ciphertext');
      }
      const sharedSecret = ml_kem768_x25519.decapsulate(cipherText, privBytes);
      return deriveKekFromSharedSecret(sharedSecret, recipProtectedBytes);
    },
  },
  {
    algName: ENCRYPTION_ALG_ECDH_P256,
    coseAlgId: COSE_ALG_ECDH_ES_HKDF_256,
    priority: 50,
    matchesPrivateKey(jwk): jwk is P256Jwk {
      return jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.d === 'string' && jwk.d.length > 0;
    },
    async encapsulate(recipientPublicJwk, recipProtectedBytes) {
      const canonical = canonicalPublicP256Jwk(recipientPublicJwk);
      const recipPub = await crypto.subtle.importKey(
        'jwk',
        canonical,
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        [],
      );
      const eph = await crypto.subtle.generateKey(
        { name: 'ECDH', namedCurve: 'P-256' },
        true,
        ['deriveBits'],
      );
      const ephPubJwk = await crypto.subtle.exportKey('jwk', eph.publicKey);
      const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: recipPub },
        eph.privateKey,
        256,
      );
      const kek = await deriveKekFromSharedSecret(sharedBits, recipProtectedBytes);
      return {
        kek,
        unprotectedKeyHeader: coseKeyFromP256Jwk(ephPubJwk),
      };
    },
    async decapsulate(recipientPrivateJwk, recipUnprotected, recipProtectedBytes) {
      if (recipientPrivateJwk.kty !== 'EC' || recipientPrivateJwk.crv !== 'P-256' || !recipientPrivateJwk.d) {
        throw new Error('Private key is not a P-256 ECDH key');
      }
      const epkCose = recipUnprotected.get(-1);
      if (!(epkCose instanceof Map)) {
        throw new Error('Missing ECDH ephemeral public key');
      }
      const recipientPrivKey = await crypto.subtle.importKey(
        'jwk',
        recipientPrivateJwk,
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        ['deriveBits'],
      );
      const ephPubKey = await crypto.subtle.importKey(
        'jwk',
        p256JwkFromCoseKey(epkCose),
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        [],
      );
      const sharedBits = await crypto.subtle.deriveBits(
        { name: 'ECDH', public: ephPubKey },
        recipientPrivKey,
        256,
      );
      return deriveKekFromSharedSecret(sharedBits, recipProtectedBytes);
    },
  },
];

const KEM_BY_ALG_NAME = new Map<string, KemProvider>(
  KEM_PROVIDERS.map((p) => [p.algName, p]),
);
const KEM_BY_COSE_ALG = new Map<number, KemProvider>(
  KEM_PROVIDERS.map((p) => [p.coseAlgId, p]),
);

export async function sealDeliveryEnvelope(input: {
  senderPrivateJwk: DeliverySigningPrivateJwk;
  senderPublicJwk?: DeliverySigningPublicJwk;
  senderDid?: string;
  senderSigningKeyId?: string;
  recipientManifest: EndpointManifest;
  docId: string;
  contentType: string;
  payload: unknown;
  docSha256?: string;
  now?: number;
}): Promise<SealedDeliveryEnvelope> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  await verifySignedManifest(input.recipientManifest, now);

  const senderPublic = input.senderPublicJwk ?? canonicalPublicJwk(input.senderPrivateJwk as unknown as Record<string, unknown>);
  const senderDid = input.senderDid ?? didJwkFromPublicJwk(senderPublic);
  const recipientDid = input.recipientManifest.subject_did;

  const ctx: DeliveryEnvelopeContext = {
    senderDid,
    recipientDid,
    docId: input.docId,
    contentType: input.contentType,
    docSha256: input.docSha256,
  };
  const externalAad = buildDeliveryExternalAad(ctx);

  const payloadBytes = new TextEncoder().encode(JSON.stringify(input.payload));
  const sign1Bytes = await signCoseSign1(payloadBytes, input.senderPrivateJwk, {
    kid: input.senderSigningKeyId ?? `${senderDid}#root`,
    externalAad,
    unprotected: new Map<number | string, number | string>([
      ['iat', now],
      ['sender_did', senderDid],
    ]),
  });

  const compressedSign1 = await compressPayload(sign1Bytes);
  const cekRaw = crypto.getRandomValues(new Uint8Array(32));
  const cekKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(cekRaw),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );

  const encProtectedBytes = encodeCbor(new Map<number | string, number>([[1, COSE_ALG_A256GCM]]));
  const encIv = crypto.getRandomValues(new Uint8Array(12));
  const encAad = encodeCbor(['Encrypt', encProtectedBytes, externalAad]);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(encIv), additionalData: toArrayBuffer(encAad) },
      cekKey,
      toArrayBuffer(compressedSign1),
    ),
  );

  const activeEncryptionKeys = input.recipientManifest.encryption_keys.filter(
    (keyEntry) => (keyEntry as ManifestEncryptionKey & { status?: string }).status !== 'retiring',
  );
  if (activeEncryptionKeys.length === 0) {
    throw new Error('Recipient manifest has no active encryption keys');
  }
  const supportedEntries = activeEncryptionKeys
    .map((keyEntry) => ({
      keyEntry,
      provider: KEM_BY_ALG_NAME.get(keyEntry.alg),
    }))
    .filter((item): item is { keyEntry: ManifestEncryptionKey; provider: KemProvider } => Boolean(item.provider))
    .sort((a, b) => b.provider.priority - a.provider.priority);

  if (supportedEntries.length === 0) {
    throw new Error('No supported encryption key algorithm found in recipient manifest');
  }

  // Wrap the CEK only to keys of the strongest supported algorithm (X-Wing before P-256). Each of the recipient's
  // devices keeps its own key of that algorithm, so all of them still open it, but a weaker classical key (P-256)
  // listed beside X-Wing must not get a copy: it would let a harvest-now-decrypt-later attacker in.
  // open() still accepts envelopes that carry recipient blocks of several algorithms.
  const strongestAlg = supportedEntries[0].provider.algName;
  const recipients: unknown[] = [];
  for (const { keyEntry, provider } of supportedEntries.filter((entry) => entry.provider.algName === strongestAlg)) {
    const recipProtected = encodeCbor(
      new Map<number | string, number | Uint8Array>([
        [1, provider.coseAlgId],
        [4, new TextEncoder().encode(keyEntry.id)],
      ]),
    );
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const { kek, unprotectedKeyHeader } = await provider.encapsulate(
      keyEntry.publicKeyJwk as Record<string, unknown>,
      recipProtected,
    );
    const wrappedCek = new Uint8Array(
      await crypto.subtle.encrypt(
        { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(recipProtected) },
        kek,
        toArrayBuffer(cekRaw),
      ),
    );
    const recipUnprotected = new Map<number | string, unknown>([
      [-1, unprotectedKeyHeader],
      [5, wrapIv],
    ]);
    recipients.push([recipProtected, recipUnprotected, wrappedCek]);
  }

  const encUnprotected = new Map<number | string, unknown>([
    [5, encIv],
    ['sender_did', senderDid],
    ['recipient_did', recipientDid],
    ['doc_id', input.docId],
    ['content_type', input.contentType],
  ]);

  const body = encodeCbor([
    encProtectedBytes,
    encUnprotected as never,
    ciphertext,
    recipients as never,
  ]);
  const coseBytes = concatBytes(encodeHeader(6, COSE_ENCRYPT_TAG), body);
  const envelopeId = await sha256Hex(coseBytes);
  return {
    envelope: `${SDD_PREFIX}${base64UrlEncode(coseBytes)}`,
    envelopeId,
    bytes: coseBytes,
  };
}

export async function openDeliveryEnvelope<T = unknown>(
  envelopeStr: string,
  input: {
    recipientPrivateJwk: DeliveryPrivateJwk | DeliveryPrivateJwk[];
    recipientDid: string;
    expectedSenderDid?: string;
    senderManifest?: EndpointManifest;
    now?: number;
    docSha256?: string;
  },
): Promise<OpenedDeliveryEnvelope<T>> {
  if (!envelopeStr.startsWith(SDD_PREFIX)) {
    throw new Error('Invalid delivery envelope prefix');
  }
  const coseBytes = base64UrlDecode(envelopeStr.slice(SDD_PREFIX.length));
  const envelopeId = await sha256Hex(coseBytes);
  const decoded = decodeCborExact(coseBytes);
  if (decoded.tag !== COSE_ENCRYPT_TAG || !Array.isArray(decoded.value) || decoded.value.length !== 4) {
    throw new Error('Invalid COSE_Encrypt structure');
  }
  const [encProtectedBytes, encUnprotected, ciphertext, recipients] = decoded.value;
  if (
    !(encProtectedBytes instanceof Uint8Array)
    || !(encUnprotected instanceof Map)
    || !(ciphertext instanceof Uint8Array)
    || !Array.isArray(recipients)
  ) {
    throw new Error('Malformed COSE_Encrypt fields');
  }
  const encProtectedMap = decodeCborExact(encProtectedBytes).value;
  if (!(encProtectedMap instanceof Map) || encProtectedMap.get(1) !== COSE_ALG_A256GCM) {
    throw new Error('Unsupported COSE_Encrypt content encryption algorithm');
  }

  const senderDid = encUnprotected.get('sender_did');
  const recipientDid = encUnprotected.get('recipient_did');
  const docId = encUnprotected.get('doc_id');
  const contentType = encUnprotected.get('content_type');
  const encIv = encUnprotected.get(5);
  if (
    typeof senderDid !== 'string'
    || typeof recipientDid !== 'string'
    || typeof docId !== 'string'
    || typeof contentType !== 'string'
    || !(encIv instanceof Uint8Array)
    || encIv.length !== 12
  ) {
    throw new Error('Missing delivery metadata in COSE_Encrypt header');
  }
  if (recipientDid !== input.recipientDid) {
    throw new Error(`Envelope recipient mismatch: expected ${input.recipientDid}, got ${recipientDid}`);
  }
  if (input.expectedSenderDid && senderDid !== input.expectedSenderDid) {
    throw new Error(`Unexpected sender DID: ${senderDid}`);
  }

  const candidatePrivateKeys = Array.isArray(input.recipientPrivateJwk)
    ? input.recipientPrivateJwk
    : [input.recipientPrivateJwk];

  let cekRaw: Uint8Array | null = null;
  for (const recip of recipients) {
    if (!Array.isArray(recip) || recip.length !== 3) continue;
    const [recipProtected, recipUnprotected, wrappedCek] = recip;
    if (
      !(recipProtected instanceof Uint8Array)
      || !(recipUnprotected instanceof Map)
      || !(wrappedCek instanceof Uint8Array)
    ) {
      continue;
    }
    const wrapIv = recipUnprotected.get(5);
    if (!(wrapIv instanceof Uint8Array) || wrapIv.length !== 12) {
      continue;
    }
    let recipProtectedMap: unknown;
    try {
      recipProtectedMap = decodeCborExact(recipProtected).value;
    } catch {
      continue;
    }
    if (!(recipProtectedMap instanceof Map)) continue;
    const recipAlg = recipProtectedMap.get(1);
    if (typeof recipAlg !== 'number') continue;
    const provider = KEM_BY_COSE_ALG.get(recipAlg);
    if (!provider) {
      // Unknown future KEM algorithm: skip for forward compatibility.
      continue;
    }
    const rawKid = recipProtectedMap.get(4);
    const recipKid = rawKid instanceof Uint8Array ? new TextDecoder().decode(rawKid) : null;

    for (const privKey of candidatePrivateKeys) {
      if (!provider.matchesPrivateKey(privKey)) continue;
      if (recipKid && privKey.kid && privKey.kid !== recipKid) continue;
      try {
        const kek = await provider.decapsulate(privKey, recipUnprotected, recipProtected);
        const unwrapped = await crypto.subtle.decrypt(
          { name: 'AES-GCM', iv: toArrayBuffer(wrapIv), additionalData: toArrayBuffer(recipProtected) },
          kek,
          toArrayBuffer(wrappedCek),
        );
        cekRaw = new Uint8Array(unwrapped);
        break;
      } catch {
        // Try next key or COSE_recipient entry
      }
    }
    if (cekRaw) break;
  }
  if (!cekRaw) {
    throw new Error('Unable to unwrap CEK with provided recipient private key');
  }

  const externalAad = buildDeliveryExternalAad({
    senderDid,
    recipientDid,
    docId,
    contentType,
    docSha256: input.docSha256,
  });
  const encAad = encodeCbor(['Encrypt', encProtectedBytes, externalAad]);
  const cekKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(cekRaw),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const decryptedCompressed = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(encIv), additionalData: toArrayBuffer(encAad) },
      cekKey,
      toArrayBuffer(ciphertext),
    ),
  );
  const sign1Bytes = await decompressPayload(decryptedCompressed);

  const nowSec = input.now ?? Math.floor(Date.now() / 1000);
  const sign1Kid = extractCoseSign1Kid(sign1Bytes);
  let senderPublicJwk: DeliveryPublicJwk | Record<string, unknown>;
  if (!sign1Kid || sign1Kid === `${senderDid}#root`) {
    senderPublicJwk = publicJwkFromDidJwk(senderDid);
  } else {
    if (!input.senderManifest) {
      throw new Error(`Sender manifest required to verify operational subkey ${sign1Kid}`);
    }
    await verifySignedManifest(input.senderManifest, nowSec);
    if (input.senderManifest.subject_did !== senderDid) {
      throw new Error(`Sender manifest subject_did mismatch: expected ${senderDid}, got ${input.senderManifest.subject_did}`);
    }
    const subkey = (input.senderManifest.signing_keys ?? []).find(
      (sk) => sk.id === sign1Kid || `${senderDid}${sk.id}` === sign1Kid,
    );
    if (!subkey) {
      throw new Error(`Revoked or unknown sender signing subkey: ${sign1Kid}`);
    }
    if (subkey.expires_at !== undefined && subkey.expires_at <= nowSec) {
      throw new Error(`Expired sender signing subkey: ${sign1Kid}`);
    }
    senderPublicJwk = subkey.publicKeyJwk;
  }
  const verified = await verifyCoseSign1(sign1Bytes, senderPublicJwk, externalAad);
  const innerSenderDid = verified.unprotected.get('sender_did');
  const issuedAt = verified.unprotected.get('iat');
  if (innerSenderDid !== senderDid || typeof issuedAt !== 'number') {
    throw new Error('Inner COSE_Sign1 sender metadata mismatch');
  }

  return {
    envelopeId,
    senderDid,
    recipientDid,
    docId,
    contentType,
    issuedAt,
    payload: JSON.parse(new TextDecoder().decode(verified.payload)) as T,
  };
}

export interface DeliveryBlobRef {
  blob_id: string;
  plain_sha256: string;
  blob_key: string;
  blob_iv: string;
  filename: string;
  mime_type: string;
  size: number;
}

export async function encryptBlobBytes(
  plainBytes: Uint8Array,
  meta: { filename: string; mimeType: string },
): Promise<{ encryptedBytes: Uint8Array; ref: DeliveryBlobRef }> {
  const plainSha256 = await sha256Hex(plainBytes);
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const encryptedBytes = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv) },
      key,
      toArrayBuffer(plainBytes),
    ),
  );
  const blobId = await sha256Hex(encryptedBytes);
  return {
    encryptedBytes,
    ref: {
      blob_id: blobId,
      plain_sha256: plainSha256,
      blob_key: base64UrlEncode(rawKey),
      blob_iv: base64UrlEncode(iv),
      filename: meta.filename,
      mime_type: meta.mimeType,
      size: plainBytes.byteLength,
    },
  };
}

export async function decryptBlobBytes(
  encryptedBytes: Uint8Array,
  ref: DeliveryBlobRef,
): Promise<Uint8Array> {
  const actualBlobId = await sha256Hex(encryptedBytes);
  if (actualBlobId !== ref.blob_id) {
    throw new Error(`Encrypted blob hash mismatch: expected ${ref.blob_id}, got ${actualBlobId}`);
  }
  const rawKey = base64UrlDecode(ref.blob_key);
  const iv = base64UrlDecode(ref.blob_iv);
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(rawKey),
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const plainBytes = new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv) },
      key,
      toArrayBuffer(encryptedBytes),
    ),
  );
  const actualPlainSha256 = await sha256Hex(plainBytes);
  if (actualPlainSha256 !== ref.plain_sha256) {
    throw new Error(`Decrypted blob SHA-256 mismatch: expected ${ref.plain_sha256}, got ${actualPlainSha256}`);
  }
  return plainBytes;
}

export interface EmbeddedVerifiableCredential {
  format: 'sd-jwt' | 'mdoc' | 'jwt_vc';
  credential: string;
  issuer_did?: string;
}

export interface DeliveryDocumentPayload {
  markdown?: string;
  blob_ref?: DeliveryBlobRef;
  verifiable_credentials?: EmbeddedVerifiableCredential[];
}

export async function verifyEmbeddedSdJwtHolderBinding(
  sdJwtCompact: string,
  expectedSenderDid: string,
  issuerPublicJwk?: P256Jwk,
): Promise<{
  claims: Record<string, unknown>;
  holderDid: string | null;
  issuerVerified: boolean;
}> {
  const issuerJwt = sdJwtCompact.split('~')[0];
  const parts = issuerJwt.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed SD-JWT compact string');
  }
  const [headerPart, payloadPart, sigPart] = parts;
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(headerPart))) as { alg?: string };
  const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadPart))) as Record<string, unknown>;

  let issuerVerified = false;
  if (issuerPublicJwk) {
    if (header.alg !== 'ES256') {
      throw new Error(`Unsupported SD-JWT alg: ${String(header.alg)}`);
    }
    const key = await crypto.subtle.importKey(
      'jwk',
      canonicalPublicP256Jwk(issuerPublicJwk),
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    const ok = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      toArrayBuffer(base64UrlDecode(sigPart)),
      toArrayBuffer(new TextEncoder().encode(`${headerPart}.${payloadPart}`)),
    );
    if (!ok) {
      throw new Error('SD-JWT issuer signature verification failed');
    }
    issuerVerified = true;
  }

  let holderDid: string | null = null;
  const cnf = claims.cnf as { jwk?: P256Jwk } | undefined;
  if (cnf?.jwk) {
    holderDid = didJwkFromPublicJwk(cnf.jwk);
    if (holderDid !== expectedSenderDid) {
      throw new Error(`VC holder-binding mismatch: credential bound to ${holderDid}, COSE sender is ${expectedSenderDid}`);
    }
  }

  return { claims, holderDid, issuerVerified };
}

export interface OrgOpenAuditEntry {
  schema: 'sorane.delivery.audit.v1';
  envelope_id: string;
  doc_id: string;
  recipient_did: string;
  opened_by_did: string;
  opened_by_kid: string;
  opened_at: number;
  proof: string;
}

export async function createOrgOpenAuditEntry(input: {
  envelopeId: string;
  docId: string;
  recipientDid: string;
  openedByPrivateJwk: DeliverySigningPrivateJwk;
  openedByPublicJwk: DeliverySigningPublicJwk;
  openedByKid: string;
  openedAt?: number;
}): Promise<OrgOpenAuditEntry> {
  const openedByDid = didJwkFromPublicJwk(input.openedByPublicJwk);
  const openedAt = input.openedAt ?? Math.floor(Date.now() / 1000);
  const body = {
    schema: 'sorane.delivery.audit.v1' as const,
    envelope_id: input.envelopeId,
    doc_id: input.docId,
    recipient_did: input.recipientDid,
    opened_by_did: openedByDid,
    opened_by_kid: input.openedByKid,
    opened_at: openedAt,
  };
  const sigBytes = await signCoseSign1(
    new TextEncoder().encode(JSON.stringify(body)),
    input.openedByPrivateJwk,
    { kid: input.openedByKid },
  );
  return {
    ...body,
    proof: base64UrlEncode(sigBytes),
  };
}

export async function verifyOrgOpenAuditEntry(entry: OrgOpenAuditEntry): Promise<boolean> {
  if (entry.schema !== 'sorane.delivery.audit.v1') return false;
  const pubJwk = publicJwkFromDidJwk(entry.opened_by_did);
  const verified = await verifyCoseSign1(base64UrlDecode(entry.proof), pubJwk);
  const decoded = JSON.parse(new TextDecoder().decode(verified.payload)) as Record<string, unknown>;
  return (
    decoded.schema === entry.schema
    && decoded.envelope_id === entry.envelope_id
    && decoded.doc_id === entry.doc_id
    && decoded.recipient_did === entry.recipient_did
    && decoded.opened_by_did === entry.opened_by_did
    && decoded.opened_by_kid === entry.opened_by_kid
    && decoded.opened_at === entry.opened_at
  );
}
