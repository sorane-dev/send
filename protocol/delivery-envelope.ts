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
  deriveP256Bits,
  exportP256Jwk,
  generateP256KeyPair,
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
  COSE_ALG_ML_KEM_1024,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_SLH_DSA_SHA2_256F,
  COSE_ALG_SLH_DSA_SHAKE_128F,
  COSE_ALG_SLH_DSA_SHAKE_256F,
  COSE_ALG_XWING,
  ENCRYPTION_ALG_ECDH_P256,
  ENCRYPTION_ALG_ML_KEM_1024,
  ENCRYPTION_ALG_XWING,
  FN_DSA_512_SECRET_KEY_BYTES,
  ML_KEM_1024_CIPHERTEXT_BYTES,
  ML_KEM_1024_SECRET_KEY_BYTES,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  SIGNING_ALG_SLH_DSA_SHA2_256F,
  SIGNING_ALG_SLH_DSA_SHAKE_128F,
  SIGNING_ALG_SLH_DSA_SHAKE_256F,
  SLH_DSA_256F_SECRET_KEY_BYTES,
  SLH_DSA_SHA2_128F_SECRET_KEY_BYTES,
  XWING_CIPHERTEXT_BYTES,
  XWING_SECRET_KEY_BYTES,
  canonicalManifestPayloadBytes,
  canonicalPublicFnDsaJwk,
  canonicalPublicJwk,
  canonicalPublicMlKem1024Jwk,
  canonicalPublicP256Jwk,
  canonicalPublicSlhDsaJwk,
  canonicalPublicXWingJwk,
  canonicalPublicSigningJwk,
  canonicalSuccessionPayloadBytes,
  didJwkFromPublicJwk,
  extractCoseSign1Kid,
  isSlhDsaSigningAlg,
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
  type MlKem1024PublicJwk,
  type P256PublicJwk,
  type RelayEndpoint,
  type SlhDsaPublicJwk,
  type SlhDsaSigningAlg,
  type SubmissionPolicy,
  type XWingPublicJwk,
} from './delivery-verify.js';
import {
  verifyDelegatedActorForEnvelope,
  type DelegationScope,
  type VerifiedActor,
} from './agent-delegation.js';
import {
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  generateMlDsaKey,
  signMlDsa65,
  signMlDsa87,
  type MlDsaPublicJwk,
  type MlDsaPrivateJwk,
} from './ml-dsa.js';
export { COSE_ALG_ML_DSA_65, COSE_ALG_ML_DSA_87, SIGNING_ALG_ML_DSA_65, SIGNING_ALG_ML_DSA_87 };
export type { MlDsaPublicJwk, MlDsaPrivateJwk };
import { ml_kem768_x25519, ml_kem1024 } from './vendor/xwing.mjs';
import {
  AEAD_ALG_AES_256_GCM,
  AEAD_BY_ALG_NAME,
  AEAD_BY_COSE_ALG,
  COSE_ALG_AES_CAMELLIA_CASCADE,
  COSE_ALG_CAMELLIA_256_GCM,
  COSE_ALG_CHACHA20_POLY1305,
  COSE_HEADER_KDF_ALG,
  DEFAULT_AGILITY_POLICY,
  HASH_ALG_SHA256,
  HASH_BY_ALG_NAME,
  KDF_ALG_HKDF_SHA256,
  KDF_BY_ALG_NAME,
  KDF_BY_COSE_ID,
  aeadAlgFamilies,
  algorithmQuantumSecurityLevel,
  canMintState,
  canVerifyState,
  computeTaggedDigest,
  effectiveAlgorithmState,
  hashAlgFamilies,
  kdfAlgFamilies,
  selectBestAlgorithmByPolicy,
  verifyTaggedDigest,
  type AeadAlgName,
  type AgilityPolicy,
  type CryptoCapabilities,
  type HashAlgName,
  type KdfAlgName,
  type TaggedDigest,
} from './crypto-agility.js';

export {
  COSE_ALG_A256GCM,
  COSE_ALG_AES_CAMELLIA_CASCADE,
  COSE_ALG_CAMELLIA_256_GCM,
  COSE_ALG_CHACHA20_POLY1305,
  COSE_ALG_ECDH_ES_HKDF_256,
  COSE_ALG_ES256,
  COSE_ALG_FN_DSA_512,
  COSE_ALG_ML_KEM_1024,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_SLH_DSA_SHA2_256F,
  COSE_ALG_SLH_DSA_SHAKE_128F,
  COSE_ALG_SLH_DSA_SHAKE_256F,
  COSE_ALG_XWING,
  ENCRYPTION_ALG_ECDH_P256,
  ENCRYPTION_ALG_ML_KEM_1024,
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  SIGNING_ALG_SLH_DSA_SHA2_256F,
  SIGNING_ALG_SLH_DSA_SHAKE_128F,
  SIGNING_ALG_SLH_DSA_SHAKE_256F,
  canonicalSuccessionPayloadBytes,
  didJwkFromPublicJwk,
  keyHashFromDid,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
};
export type {
  DelegationScope,
  DeliveryPublicJwk,
  EndpointManifest,
  FnDsaPublicJwk,
  KeySuccessionCert,
  ManifestEncryptionKey,
  ManifestSigningKey,
  MlKem1024PublicJwk,
  P256PublicJwk,
  RelayEndpoint,
  SlhDsaPublicJwk,
  SlhDsaSigningAlg,
  SubmissionPolicy,
  VerifiedActor,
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

export interface MlKem1024Jwk {
  kty: 'AKP';
  alg: 'ML-KEM-1024';
  pub: string;
  priv?: string;
  kid?: string;
}

export interface SlhDsaJwk {
  kty: 'AKP';
  alg: SlhDsaSigningAlg;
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

export type DeliveryPrivateJwk = P256Jwk | XWingJwk | MlKem1024Jwk;
export type DeliverySigningPublicJwk = P256PublicJwk | SlhDsaPublicJwk | FnDsaPublicJwk | MlDsaPublicJwk;
export type DeliverySigningPrivateJwk = P256Jwk | SlhDsaJwk | FnDsaJwk | MlDsaPrivateJwk;
export type DeliveryEncryptionAlg =
  | typeof ENCRYPTION_ALG_ML_KEM_1024
  | typeof ENCRYPTION_ALG_XWING
  | typeof ENCRYPTION_ALG_ECDH_P256;
export type DeliverySigningAlg =
  | typeof SIGNING_ALG_ES256
  | SlhDsaSigningAlg
  | typeof SIGNING_ALG_FN_DSA_512
  | typeof SIGNING_ALG_ML_DSA_65
  | typeof SIGNING_ALG_ML_DSA_87;

export interface DeliveryEnvelopeContext {
  senderDid: string;
  recipientDid: string;
  docId: string;
  contentType: string;
  docSha256?: string;
  callId?: string;
}

export interface SelectedCryptoSuite {
  kem: string;
  signing: string;
  aead: AeadAlgName;
  kdf: KdfAlgName;
  hash: HashAlgName;
}

export interface SealedDeliveryEnvelope {
  envelope: string;
  envelopeId: string;
  bytes: Uint8Array;
  selectedSuite?: SelectedCryptoSuite;
  envelopeDigest?: TaggedDigest;
}

export interface OpenedDeliveryEnvelope<T = unknown> {
  envelopeId: string;
  senderDid: string;
  recipientDid: string;
  docId: string;
  contentType: string;
  issuedAt: number;
  payload: T;
  verifiedActor?: VerifiedActor;
  aeadAlg?: AeadAlgName;
  kdfAlg?: KdfAlgName;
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
    const pair = await generateP256KeyPair('ECDSA');
    const publicJwk = canonicalPublicP256Jwk(
      (await exportP256Jwk(pair.publicKey)) as P256Jwk,
    );
    const privateJwk = (await exportP256Jwk(pair.privateKey)) as P256Jwk;
    return {
      did: didJwkFromPublicJwk(publicJwk),
      alg: SIGNING_ALG_ES256,
      publicJwk,
      privateJwk,
    };
  }
  if (isSlhDsaSigningAlg(alg)) {
    const slh = await import('./vendor/slh-dsa.mjs');
    const impl =
      alg === SIGNING_ALG_SLH_DSA_SHA2_128F ? slh.slh_dsa_sha2_128f :
      alg === SIGNING_ALG_SLH_DSA_SHAKE_128F ? slh.slh_dsa_shake_128f :
      alg === SIGNING_ALG_SLH_DSA_SHA2_256F ? slh.slh_dsa_sha2_256f :
      slh.slh_dsa_shake_256f;
    const pair = impl.keygen();
    const pub = base64UrlEncode(pair.publicKey);
    const priv = base64UrlEncode(pair.secretKey);
    const publicJwk: SlhDsaPublicJwk = canonicalPublicSlhDsaJwk({ kty: 'AKP', alg, pub });
    return {
      did: didJwkFromPublicJwk(publicJwk),
      alg,
      publicJwk,
      privateJwk: { ...publicJwk, priv },
    };
  }
  if (alg === SIGNING_ALG_ML_DSA_65 || alg === SIGNING_ALG_ML_DSA_87) {
    const pair = await generateMlDsaKey(alg);
    return { ...pair, alg, did: didJwkFromPublicJwk(pair.publicJwk) };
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
  if (alg === ENCRYPTION_ALG_ML_KEM_1024) {
    const seed = crypto.getRandomValues(new Uint8Array(ML_KEM_1024_SECRET_KEY_BYTES));
    const pair = ml_kem1024.keygen(seed);
    try {
      const pub = base64UrlEncode(pair.publicKey);
      const priv = base64UrlEncode(seed);
      return {
        id,
        alg: ENCRYPTION_ALG_ML_KEM_1024,
        publicJwk: { kty: 'AKP', alg: ENCRYPTION_ALG_ML_KEM_1024, pub, kid: id },
        privateJwk: { kty: 'AKP', alg: ENCRYPTION_ALG_ML_KEM_1024, pub, priv, kid: id },
      };
    } finally {
      seed.fill(0);
      pair.secretKey.fill(0);
    }
  }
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
    const pair = await generateP256KeyPair('ECDH');
    const publicJwk = canonicalPublicP256Jwk(
      (await exportP256Jwk(pair.publicKey)) as P256Jwk,
    );
    publicJwk.kid = id;
    const privateJwk = (await exportP256Jwk(pair.privateKey)) as P256Jwk;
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
    coseAlgId: COSE_ALG_SLH_DSA_SHAKE_128F,
    matchesPrivateKey(jwk): jwk is SlhDsaJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_SLH_DSA_SHAKE_128F && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const jwk = signingPrivateJwk as SlhDsaJwk;
      const privBytes = base64UrlDecode(jwk.priv ?? '');
      if (privBytes.length !== SLH_DSA_SHA2_128F_SECRET_KEY_BYTES) {
        throw new Error('Invalid SLH-DSA-SHAKE-128f private key length');
      }
      const { slh_dsa_shake_128f } = await import('./vendor/slh-dsa.mjs');
      return slh_dsa_shake_128f.sign(toBeSigned, privBytes);
    },
  },
  {
    coseAlgId: COSE_ALG_SLH_DSA_SHA2_256F,
    matchesPrivateKey(jwk): jwk is SlhDsaJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_SLH_DSA_SHA2_256F && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const jwk = signingPrivateJwk as SlhDsaJwk;
      const privBytes = base64UrlDecode(jwk.priv ?? '');
      if (privBytes.length !== SLH_DSA_256F_SECRET_KEY_BYTES) {
        throw new Error('Invalid SLH-DSA-SHA2-256f private key length');
      }
      const { slh_dsa_sha2_256f } = await import('./vendor/slh-dsa.mjs');
      return slh_dsa_sha2_256f.sign(toBeSigned, privBytes);
    },
  },
  {
    coseAlgId: COSE_ALG_SLH_DSA_SHAKE_256F,
    matchesPrivateKey(jwk): jwk is SlhDsaJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_SLH_DSA_SHAKE_256F && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async sign(signingPrivateJwk, toBeSigned) {
      const jwk = signingPrivateJwk as SlhDsaJwk;
      const privBytes = base64UrlDecode(jwk.priv ?? '');
      if (privBytes.length !== SLH_DSA_256F_SECRET_KEY_BYTES) {
        throw new Error('Invalid SLH-DSA-SHAKE-256f private key length');
      }
      const { slh_dsa_shake_256f } = await import('./vendor/slh-dsa.mjs');
      return slh_dsa_shake_256f.sign(toBeSigned, privBytes);
    },
  },
  {
    coseAlgId: COSE_ALG_ML_DSA_65,
    matchesPrivateKey(jwk): jwk is MlDsaPrivateJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_ML_DSA_65 && typeof jwk.priv === 'string';
    },
    sign: (key, message) => signMlDsa65(message, key as MlDsaPrivateJwk),
  },
  {
    coseAlgId: COSE_ALG_ML_DSA_87,
    matchesPrivateKey(jwk): jwk is MlDsaPrivateJwk {
      return jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_ML_DSA_87 && typeof jwk.priv === 'string';
    },
    sign: (key, message) => signMlDsa87(message, key as MlDsaPrivateJwk),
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
  cryptoCapabilities?: CryptoCapabilities;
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
      publicKeyJwk: k.alg === ENCRYPTION_ALG_ML_KEM_1024
        ? canonicalPublicMlKem1024Jwk(k.publicKeyJwk)
        : k.alg === ENCRYPTION_ALG_XWING
          ? canonicalPublicXWingJwk(k.publicKeyJwk)
          : k.alg === ENCRYPTION_ALG_ECDH_P256
            ? canonicalPublicP256Jwk(k.publicKeyJwk)
            : k.publicKeyJwk,
    })),
    ...(input.signingKeys?.length
      ? {
          signing_keys: input.signingKeys.map((sk) => ({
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
    ...(input.successor !== undefined ? { successor: input.successor } : {}),
    ...(input.submissionPolicy !== undefined ? { submission_policy: input.submissionPolicy } : {}),
    ...(input.cryptoCapabilities !== undefined ? { crypto_capabilities: input.cryptoCapabilities } : {}),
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
  const fields: Array<string> = [
    'sorane.delivery.v2',
    ctx.senderDid,
    ctx.recipientDid,
    ctx.docId,
    ctx.contentType,
    ctx.docSha256 ?? '',
  ];
  if (ctx.callId !== undefined) {
    fields.push(ctx.callId);
  }
  return encodeCbor(fields);
}

async function deriveRawKekFromSharedSecret(
  sharedSecret: Uint8Array | ArrayBuffer,
  recipProtectedBytes: Uint8Array,
  kdfAlg: KdfAlgName = KDF_ALG_HKDF_SHA256,
): Promise<Uint8Array> {
  const provider = KDF_BY_ALG_NAME.get(kdfAlg);
  if (!provider) {
    throw new Error(`Unsupported KDF algorithm: ${kdfAlg}`);
  }
  const ikm = sharedSecret instanceof Uint8Array ? sharedSecret : new Uint8Array(sharedSecret);
  const info = encodeCbor(['sorane.delivery.kek.v2', recipProtectedBytes]);
  return provider.deriveBytes(ikm, new Uint8Array(32), info, 32);
}

interface KemProvider {
  algName: DeliveryEncryptionAlg;
  coseAlgId: number;
  priority: number;
  matchesPrivateKey(jwk: DeliveryPrivateJwk): boolean;
  encapsulate(
    recipientPublicJwk: Record<string, unknown>,
    recipProtectedBytes: Uint8Array,
    kdfAlg?: KdfAlgName,
  ): Promise<{
    kekRaw: Uint8Array;
    unprotectedKeyHeader: unknown;
  }>;
  decapsulate(
    recipientPrivateJwk: DeliveryPrivateJwk,
    recipUnprotected: Map<number | string, unknown>,
    recipProtectedBytes: Uint8Array,
    kdfAlg?: KdfAlgName,
  ): Promise<Uint8Array>;
}

const KEM_PROVIDERS: KemProvider[] = [
  {
    algName: ENCRYPTION_ALG_ML_KEM_1024,
    coseAlgId: COSE_ALG_ML_KEM_1024,
    priority: 110,
    matchesPrivateKey(jwk): jwk is MlKem1024Jwk {
      return jwk.kty === 'AKP' && jwk.alg === ENCRYPTION_ALG_ML_KEM_1024 && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async encapsulate(recipientPublicJwk, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
      const canonical = canonicalPublicMlKem1024Jwk(recipientPublicJwk);
      const pubBytes = base64UrlDecode(canonical.pub);
      const { cipherText, sharedSecret } = ml_kem1024.encapsulate(pubBytes);
      const kekRaw = await deriveRawKekFromSharedSecret(sharedSecret, recipProtectedBytes, kdfAlg);
      return {
        kekRaw,
        unprotectedKeyHeader: cipherText,
      };
    },
    async decapsulate(recipientPrivateJwk, recipUnprotected, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
      if (recipientPrivateJwk.kty !== 'AKP' || recipientPrivateJwk.alg !== ENCRYPTION_ALG_ML_KEM_1024 || !recipientPrivateJwk.priv) {
        throw new Error('Private key is not an ML-KEM-1024 AKP key');
      }
      const seedBytes = base64UrlDecode(recipientPrivateJwk.priv);
      if (seedBytes.length !== ML_KEM_1024_SECRET_KEY_BYTES) {
        seedBytes.fill(0);
        throw new Error('Invalid ML-KEM-1024 private key seed length');
      }
      const cipherText = recipUnprotected.get(-1);
      if (!(cipherText instanceof Uint8Array) || cipherText.length !== ML_KEM_1024_CIPHERTEXT_BYTES) {
        seedBytes.fill(0);
        throw new Error('Missing or invalid ML-KEM-1024 ciphertext');
      }
      const pair = ml_kem1024.keygen(seedBytes);
      try {
        const sharedSecret = ml_kem1024.decapsulate(cipherText, pair.secretKey);
        return deriveRawKekFromSharedSecret(sharedSecret, recipProtectedBytes, kdfAlg);
      } finally {
        seedBytes.fill(0);
        pair.secretKey.fill(0);
      }
    },
  },
  {
    algName: ENCRYPTION_ALG_XWING,
    coseAlgId: COSE_ALG_XWING,
    priority: 100,
    matchesPrivateKey(jwk): jwk is XWingJwk {
      return jwk.kty === 'AKP' && jwk.alg === ENCRYPTION_ALG_XWING && typeof jwk.priv === 'string' && jwk.priv.length > 0;
    },
    async encapsulate(recipientPublicJwk, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
      const canonical = canonicalPublicXWingJwk(recipientPublicJwk);
      const pubBytes = base64UrlDecode(canonical.pub);
      const { cipherText, sharedSecret } = ml_kem768_x25519.encapsulate(pubBytes);
      const kekRaw = await deriveRawKekFromSharedSecret(sharedSecret, recipProtectedBytes, kdfAlg);
      return {
        kekRaw,
        unprotectedKeyHeader: cipherText,
      };
    },
    async decapsulate(recipientPrivateJwk, recipUnprotected, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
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
      return deriveRawKekFromSharedSecret(sharedSecret, recipProtectedBytes, kdfAlg);
    },
  },
  {
    algName: ENCRYPTION_ALG_ECDH_P256,
    coseAlgId: COSE_ALG_ECDH_ES_HKDF_256,
    priority: 50,
    matchesPrivateKey(jwk): jwk is P256Jwk {
      return jwk.kty === 'EC' && jwk.crv === 'P-256' && typeof jwk.d === 'string' && jwk.d.length > 0;
    },
    async encapsulate(recipientPublicJwk, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
      const canonical = canonicalPublicP256Jwk(recipientPublicJwk);
      const recipPub = await crypto.subtle.importKey(
        'jwk',
        canonical,
        { name: 'ECDH', namedCurve: 'P-256' },
        false,
        [],
      );
      const eph = await generateP256KeyPair('ECDH');
      const ephPubJwk = await exportP256Jwk(eph.publicKey);
      const sharedBits = await deriveP256Bits(eph.privateKey, recipPub);
      const kekRaw = await deriveRawKekFromSharedSecret(sharedBits, recipProtectedBytes, kdfAlg);
      return {
        kekRaw,
        unprotectedKeyHeader: coseKeyFromP256Jwk(ephPubJwk),
      };
    },
    async decapsulate(recipientPrivateJwk, recipUnprotected, recipProtectedBytes, kdfAlg = KDF_ALG_HKDF_SHA256) {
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
      const sharedBits = await deriveP256Bits(recipientPrivKey, ephPubKey);
      return deriveRawKekFromSharedSecret(sharedBits, recipProtectedBytes, kdfAlg);
    },
  },
];

const KEM_BY_ALG_NAME = new Map<string, KemProvider>(
  KEM_PROVIDERS.map((p) => [p.algName, p]),
);
const KEM_BY_COSE_ALG = new Map<number, KemProvider>(
  KEM_PROVIDERS.map((p) => [p.coseAlgId, p]),
);

function isPqcCoseKemAlg(coseAlgId: unknown): boolean {
  return coseAlgId === COSE_ALG_XWING || coseAlgId === COSE_ALG_ML_KEM_1024;
}

function signingAlgOfPrivateJwk(jwk: DeliverySigningPrivateJwk): DeliverySigningAlg {
  if (jwk.kty === 'EC' && jwk.crv === 'P-256') return SIGNING_ALG_ES256;
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_SLH_DSA_SHA2_128F) return SIGNING_ALG_SLH_DSA_SHA2_128F;
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_ML_DSA_65) return SIGNING_ALG_ML_DSA_65;
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_ML_DSA_87) return SIGNING_ALG_ML_DSA_87;
  if (jwk.kty === 'AKP' && jwk.alg === SIGNING_ALG_FN_DSA_512) return SIGNING_ALG_FN_DSA_512;
  throw new Error('Unsupported signing private key JWK');
}

export class RecipientEncryptionPolicyError extends Error {
  constructor(readonly code: 'pqc_encryption_required' | 'no_supported_recipient_key') {
    super(code);
  }
}

function selectRecipientKem(
  manifest: EndpointManifest,
  agilityPolicy?: AgilityPolicy,
  requirePqc = false,
  allowedRoles?: readonly string[],
) {
  const pqcRequired = requirePqc || manifest.submission_policy?.require_pqc_encryption === true;
  const eligible = manifest.encryption_keys.flatMap((keyEntry) => {
    const provider = KEM_BY_ALG_NAME.get(keyEntry.alg);
    if (!provider || keyEntry.status === 'retiring'
      || (allowedRoles !== undefined && (typeof keyEntry.role !== 'string' || !allowedRoles.includes(keyEntry.role)))
      || (pqcRequired && !isPqcCoseKemAlg(provider.coseAlgId))) {
      return [];
    }
    let policyRank = 1;
    if (agilityPolicy) {
      const state = effectiveAlgorithmState(agilityPolicy, provider.algName);
      if (!canMintState(state)) return [];
      policyRank = state === 'preferred' ? 2 : 1;
    }
    return [{ keyEntry, provider, policyRank }];
  }).sort((a, b) => (b.policyRank - a.policyRank) || (b.provider.priority - a.provider.priority));
  const provider = eligible[0]?.provider;
  if (!provider) {
    throw new RecipientEncryptionPolicyError(pqcRequired ? 'pqc_encryption_required' : 'no_supported_recipient_key');
  }
  return eligible.filter((entry) => entry.provider === provider);
}

/** Inspect the key selection for a manifest already verified by the caller. */
export function selectRecipientEncryptionAlgorithm(
  manifest: EndpointManifest,
  requirePqc = false,
  agilityPolicy?: AgilityPolicy,
) {
  return selectRecipientKem(manifest, agilityPolicy, requirePqc)[0].provider.algName;
}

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
  callId?: string;
  now?: number;
  agilityPolicy?: AgilityPolicy;
  requirePqcEncryption?: boolean;
  allowedRoles?: readonly string[];
}): Promise<SealedDeliveryEnvelope> {
  const now = input.now ?? Math.floor(Date.now() / 1000);
  await verifySignedManifest(input.recipientManifest, now, input.agilityPolicy);
  const selectedRecipients = selectRecipientKem(
    input.recipientManifest,
    input.agilityPolicy,
    input.requirePqcEncryption,
    input.allowedRoles,
  );

  const policy = input.agilityPolicy ?? DEFAULT_AGILITY_POLICY;
  const signingAlg = signingAlgOfPrivateJwk(input.senderPrivateJwk);
  if (
    input.agilityPolicy
    && !canMintState(effectiveAlgorithmState(policy, signingAlg))
  ) {
    throw new Error(`Signing algorithm ${signingAlg} is not permitted for minting under active agility policy`);
  }

  const candidateAeads: readonly AeadAlgName[] = input.recipientManifest.crypto_capabilities?.aead?.length
    ? input.recipientManifest.crypto_capabilities.aead
    : [AEAD_ALG_AES_256_GCM];
  const chosenAeadAlg = selectBestAlgorithmByPolicy(
    policy,
    candidateAeads,
    aeadAlgFamilies,
    algorithmQuantumSecurityLevel,
  );
  if (!chosenAeadAlg) {
    throw new Error('No permitted AEAD algorithm found in recipient manifest capabilities');
  }
  const aeadProvider = AEAD_BY_ALG_NAME.get(chosenAeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported AEAD algorithm: ${chosenAeadAlg}`);
  }

  const candidateKdfs: readonly KdfAlgName[] = input.recipientManifest.crypto_capabilities?.kdf?.length
    ? input.recipientManifest.crypto_capabilities.kdf
    : [KDF_ALG_HKDF_SHA256];
  const chosenKdfAlg = selectBestAlgorithmByPolicy(
    policy,
    candidateKdfs,
    kdfAlgFamilies,
    algorithmQuantumSecurityLevel,
  );
  if (!chosenKdfAlg) {
    throw new Error('No permitted KDF algorithm found in recipient manifest capabilities');
  }
  const kdfProvider = KDF_BY_ALG_NAME.get(chosenKdfAlg);
  if (!kdfProvider) {
    throw new Error(`Unsupported KDF algorithm: ${chosenKdfAlg}`);
  }

  const candidateHashes: readonly HashAlgName[] = input.recipientManifest.crypto_capabilities?.hash?.length
    ? input.recipientManifest.crypto_capabilities.hash
    : [HASH_ALG_SHA256];
  const chosenHashAlg = selectBestAlgorithmByPolicy(
    policy,
    candidateHashes,
    hashAlgFamilies,
    algorithmQuantumSecurityLevel,
  );
  if (!chosenHashAlg) {
    throw new Error('No permitted hash algorithm found in recipient manifest capabilities');
  }

  const senderPublic = input.senderPublicJwk ?? canonicalPublicJwk(input.senderPrivateJwk as unknown as Record<string, unknown>);
  const senderDid = input.senderDid ?? didJwkFromPublicJwk(senderPublic);
  const recipientDid = input.recipientManifest.subject_did;

  const ctx: DeliveryEnvelopeContext = {
    senderDid,
    recipientDid,
    docId: input.docId,
    contentType: input.contentType,
    docSha256: input.docSha256,
    callId: input.callId,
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

  const encProtectedBytes = encodeCbor(new Map<number | string, number>([[1, aeadProvider.coseAlgId]]));
  const encIv = crypto.getRandomValues(new Uint8Array(12));
  const encAad = encodeCbor(['Encrypt', encProtectedBytes, externalAad]);
  const ciphertext = await aeadProvider.encrypt(cekRaw, encIv, compressedSign1, encAad);

  // Wrap the CEK only to keys of the strongest supported algorithm (X-Wing before P-256). Each of the recipient's
  // devices keeps its own key of that algorithm, so all of them still open it, but a weaker classical key (P-256)
  // listed beside X-Wing must not get a copy: it would let a harvest-now-decrypt-later attacker in.
  // open() still accepts envelopes that carry recipient blocks of several algorithms.
  const strongestAlg = selectedRecipients[0].provider.algName;
  const recipients: unknown[] = [];
  for (const { keyEntry, provider } of selectedRecipients) {
    const recipProtectedMap = new Map<number | string, number | Uint8Array>([
      [1, provider.coseAlgId],
      [4, new TextEncoder().encode(keyEntry.id)],
    ]);
    if (chosenKdfAlg !== KDF_ALG_HKDF_SHA256) {
      recipProtectedMap.set(COSE_HEADER_KDF_ALG, kdfProvider.coseKdfId);
    }
    const recipProtected = encodeCbor(recipProtectedMap);
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const { kekRaw, unprotectedKeyHeader } = await provider.encapsulate(
      keyEntry.publicKeyJwk as Record<string, unknown>,
      recipProtected,
      chosenKdfAlg,
    );
    const wrappedCek = await aeadProvider.encrypt(kekRaw, wrapIv, cekRaw, recipProtected);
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
  const envelopeDigest = await computeTaggedDigest(coseBytes, chosenHashAlg, input.agilityPolicy);
  const sha2Permitted = canVerifyState(effectiveAlgorithmState(policy, HASH_ALG_SHA256));
  const envelopeId = (chosenHashAlg === HASH_ALG_SHA256 || !sha2Permitted)
    ? envelopeDigest.value
    : await sha256Hex(coseBytes);
  return {
    envelope: `${SDD_PREFIX}${base64UrlEncode(coseBytes)}`,
    envelopeId,
    bytes: coseBytes,
    selectedSuite: {
      kem: strongestAlg,
      signing: signingAlg,
      aead: chosenAeadAlg,
      kdf: chosenKdfAlg,
      hash: chosenHashAlg,
    },
    envelopeDigest,
  };
}

function usesOnlyPqcWraps(recipients: unknown[]): boolean {
  return recipients.length > 0 && recipients.every((entry) => {
    if (!Array.isArray(entry) || entry.length !== 3 || !(entry[0] instanceof Uint8Array)) return false;
    const header = decodeCborExact(entry[0]).value;
    return header instanceof Map && isPqcCoseKemAlg(header.get(1));
  });
}

/** Inspect the outer recipient headers. The recipient still verifies and decrypts the envelope. */
export function hasOnlyPqcRecipientWraps(bytes: Uint8Array): boolean {
  try {
    const { tag, value } = decodeCborExact(bytes);
    return tag === COSE_ENCRYPT_TAG && Array.isArray(value) && value.length === 4
      && Array.isArray(value[3]) && usesOnlyPqcWraps(value[3]);
  } catch {
    return false;
  }
}

export async function openDeliveryEnvelope<T = unknown>(
  envelopeInput: string | Uint8Array,
  input: {
    recipientPrivateJwk: DeliveryPrivateJwk | DeliveryPrivateJwk[];
    recipientDid: string;
    recipientAliases?: string[];
    recipientSubmissionPolicy?: SubmissionPolicy;
    requirePqcEncryption?: boolean;
    requiredAgentAction?: DelegationScope;
    expectedSenderDid?: string;
    senderManifest?: EndpointManifest;
    now?: number;
    nowMs?: number;
    docSha256?: string;
    callId?: string;
    agilityPolicy?: AgilityPolicy;
  },
): Promise<OpenedDeliveryEnvelope<T>> {
  let coseBytes: Uint8Array;
  if (envelopeInput instanceof Uint8Array) {
    coseBytes = envelopeInput;
  } else {
    if (!envelopeInput.startsWith(SDD_PREFIX)) {
      throw new Error('Invalid delivery envelope prefix');
    }
    coseBytes = base64UrlDecode(envelopeInput.slice(SDD_PREFIX.length));
  }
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
  if ((input.requirePqcEncryption || input.recipientSubmissionPolicy?.require_pqc_encryption)
    && !usesOnlyPqcWraps(recipients)) {
    throw new RecipientEncryptionPolicyError('pqc_encryption_required');
  }
  const encProtectedMap = decodeCborExact(encProtectedBytes).value;
  const encAlgId = encProtectedMap instanceof Map ? encProtectedMap.get(1) : undefined;
  const aeadProvider = typeof encAlgId === 'number' ? AEAD_BY_COSE_ALG.get(encAlgId) : undefined;
  if (!aeadProvider) {
    throw new Error('Unsupported COSE_Encrypt content encryption algorithm');
  }
  if (
    input.agilityPolicy
    && !canVerifyState(effectiveAlgorithmState(input.agilityPolicy, aeadProvider.algName))
  ) {
    throw new Error(`COSE_Encrypt AEAD algorithm ${aeadProvider.algName} is denied by active agility policy`);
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
  let usedKdfAlg: KdfAlgName = KDF_ALG_HKDF_SHA256;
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
    const rawKdfId = recipProtectedMap.get(COSE_HEADER_KDF_ALG);
    const kdfProvider = typeof rawKdfId === 'number'
      ? KDF_BY_COSE_ID.get(rawKdfId)
      : KDF_BY_ALG_NAME.get(KDF_ALG_HKDF_SHA256);
    if (!kdfProvider) continue;
    if (input.agilityPolicy) {
      if (!canVerifyState(effectiveAlgorithmState(input.agilityPolicy, provider.algName))) {
        continue;
      }
      if (!canVerifyState(effectiveAlgorithmState(input.agilityPolicy, kdfProvider.algName))) {
        continue;
      }
    }
    const rawKid = recipProtectedMap.get(4);
    const recipKid = rawKid instanceof Uint8Array ? new TextDecoder().decode(rawKid) : null;

    for (const privKey of candidatePrivateKeys) {
      if (!provider.matchesPrivateKey(privKey)) continue;
      if (recipKid && privKey.kid && privKey.kid !== recipKid) continue;
      try {
        const kekRaw = await provider.decapsulate(privKey, recipUnprotected, recipProtected, kdfProvider.algName);
        cekRaw = await aeadProvider.decrypt(kekRaw, wrapIv, wrappedCek, recipProtected);
        usedKdfAlg = kdfProvider.algName;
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
    callId: input.callId,
  });
  const encAad = encodeCbor(['Encrypt', encProtectedBytes, externalAad]);
  const decryptedCompressed = await aeadProvider.decrypt(cekRaw, encIv, ciphertext, encAad);
  const sign1Bytes = await decompressPayload(decryptedCompressed);

  const effectiveNowMs = input.nowMs ?? (input.now !== undefined ? input.now * 1000 : Date.now());
  const nowSec = input.now ?? Math.floor(effectiveNowMs / 1000);
  const sign1Kid = extractCoseSign1Kid(sign1Bytes);
  let senderPublicJwk: DeliveryPublicJwk | Record<string, unknown>;
  let matchedSubkey: ManifestSigningKey | undefined;
  if (!sign1Kid || sign1Kid === `${senderDid}#root`) {
    senderPublicJwk = publicJwkFromDidJwk(senderDid);
  } else {
    if (!input.senderManifest) {
      throw new Error(`Sender manifest required to verify operational subkey ${sign1Kid}`);
    }
    await verifySignedManifest(input.senderManifest, nowSec, input.agilityPolicy);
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
    matchedSubkey = subkey;
  }
  const verified = await verifyCoseSign1(sign1Bytes, senderPublicJwk, externalAad, input.agilityPolicy);
  const innerSenderDid = verified.unprotected.get('sender_did');
  const issuedAt = verified.unprotected.get('iat');
  if (innerSenderDid !== senderDid || typeof issuedAt !== 'number') {
    throw new Error('Inner COSE_Sign1 sender metadata mismatch');
  }

  const parsedPayload = JSON.parse(new TextDecoder().decode(verified.payload)) as Record<string, unknown>;
  if (typeof parsedPayload?.expires_at === 'number' && parsedPayload.expires_at < nowSec) {
    throw new Error(`Delivery payload expired at ${parsedPayload.expires_at} (now=${nowSec})`);
  }

  let verifiedActor: VerifiedActor;
  if (matchedSubkey && input.senderManifest) {
    const blobRefObj = (parsedPayload?.blob_ref ?? (parsedPayload?.body as Record<string, unknown> | undefined)?.blob_ref) as
      | { plain_sha256?: unknown; size?: unknown }
      | undefined;
    let computedDocSha256: string;
    if (typeof blobRefObj?.plain_sha256 === 'string') {
      computedDocSha256 = blobRefObj.plain_sha256;
    } else {
      const { act: _ignoredAct, doc_sha256: _ignoredDocSha256, ...docBody } = parsedPayload;
      computedDocSha256 = await sha256Hex(
        new TextEncoder().encode(JSON.stringify(docBody)),
      );
    }
    const effectiveDocSha256 = input.docSha256 ?? computedDocSha256;
    if (
      typeof parsedPayload?.doc_sha256 === 'string'
      && parsedPayload.doc_sha256 !== effectiveDocSha256
    ) {
      throw new Error('Payload doc_sha256 does not match computed document hash');
    }
    verifiedActor = await verifyDelegatedActorForEnvelope({
      senderDid,
      recipientDid,
      recipientAliases: input.recipientAliases,
      sign1Kid: sign1Kid ?? matchedSubkey.id,
      subkey: matchedSubkey,
      payload: parsedPayload,
      docSha256: effectiveDocSha256,
      envelopeBytesLen: coseBytes.byteLength,
      blobSizeBytes: typeof blobRefObj?.size === 'number' ? blobRefObj.size : undefined,
      senderManifest: input.senderManifest,
      recipientSubmissionPolicy: input.recipientSubmissionPolicy,
      requiredAction: input.requiredAgentAction,
      nowSec,
      nowMs: effectiveNowMs,
    });
  } else {
    verifiedActor = {
      kind: 'principal',
      principalDid: senderDid,
      signingKeyId: sign1Kid ?? `${senderDid}#root`,
    };
  }

  let normalizedPayload: Record<string, unknown> = parsedPayload;
  if (
    parsedPayload
    && typeof parsedPayload === 'object'
    && parsedPayload.body
    && typeof parsedPayload.body === 'object'
    && !Array.isArray(parsedPayload.body)
  ) {
    const legacyBody = parsedPayload.body as Record<string, unknown>;
    if (legacyBody.type === 'text' && typeof legacyBody.text === 'string' && parsedPayload.text === undefined) {
      normalizedPayload = { ...parsedPayload, text: legacyBody.text };
    } else if (legacyBody.type === 'inline' && typeof legacyBody.bytes_b64 === 'string' && parsedPayload.body_bytes === undefined) {
      normalizedPayload = { ...parsedPayload, body_bytes: legacyBody.bytes_b64 };
    } else if (legacyBody.type === 'blob' && legacyBody.blob_ref && typeof legacyBody.blob_ref === 'object' && parsedPayload.blob_ref === undefined) {
      normalizedPayload = { ...parsedPayload, blob_ref: legacyBody.blob_ref };
    }
  }

  return {
    envelopeId,
    senderDid,
    recipientDid,
    docId,
    contentType,
    issuedAt,
    payload: normalizedPayload as T,
    verifiedActor,
    aeadAlg: aeadProvider.algName,
    kdfAlg: usedKdfAlg,
  };
}

export interface DeliveryBlobRef {
  blob_id: string;
  /** Ciphertext SHA-256 when blob_id is a preallocated multipart storage identifier. */
  cipher_sha256?: string;
  /** Optional HTTPS direct download URL or sender-hosted presigned GET URL for pull-based distribution. */
  blob_url?: string;
  hosting_mode?: 'recipient_relay' | 'sender_hosted';
  plain_sha256: string;
  blob_key: string;
  /** 96-bit IV (base64url) for single-shot blob encryption, or 64-bit nonce_prefix (base64url) when chunked. */
  blob_iv: string;
  filename: string;
  mime_type: string;
  size: number;
  /** Present when encrypted as fixed-size AEAD chunks (e.g. for S3 Multipart / large files). */
  chunk_size?: number;
  chunk_count?: number;
  /** AEAD algorithm used for blob encryption (defaults to AES-256-GCM when omitted). */
  aead_alg?: AeadAlgName;
  /** Algorithm-tagged plaintext digest (complements legacy plain_sha256). */
  plain_digest?: TaggedDigest;
  /** Algorithm-tagged ciphertext digest (complements legacy cipher_sha256 / blob_id). */
  cipher_digest?: TaggedDigest;
}

export const DEFAULT_BLOB_CHUNK_SIZE = 5 * 1024 * 1024; // 5 MiB (matches S3 Multipart minimum part size)

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

export class IncrementalSha256 {
  private h = new Uint32Array([
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
  ]);
  private buffer = new Uint8Array(64);
  private bufferLen = 0;
  private totalBytes = 0;
  private w = new Uint32Array(64);

  update(chunk: Uint8Array): this {
    this.totalBytes += chunk.byteLength;
    let offset = 0;
    if (this.bufferLen > 0) {
      const take = Math.min(64 - this.bufferLen, chunk.byteLength);
      this.buffer.set(chunk.subarray(0, take), this.bufferLen);
      this.bufferLen += take;
      offset += take;
      if (this.bufferLen === 64) {
        this.compress(this.buffer, 0);
        this.bufferLen = 0;
      }
    }
    while (offset + 64 <= chunk.byteLength) {
      this.compress(chunk, offset);
      offset += 64;
    }
    if (offset < chunk.byteLength) {
      this.buffer.set(chunk.subarray(offset), 0);
      this.bufferLen = chunk.byteLength - offset;
    }
    return this;
  }

  digestBytes(): Uint8Array {
    const bitLen = BigInt(this.totalBytes) * 8n;
    const padLen = ((56 - ((this.bufferLen + 1) % 64)) + 64) % 64;
    const finalBuf = new Uint8Array(this.bufferLen + 1 + padLen + 8);
    finalBuf.set(this.buffer.subarray(0, this.bufferLen), 0);
    finalBuf[this.bufferLen] = 0x80;
    const dv = new DataView(finalBuf.buffer);
    dv.setBigUint64(finalBuf.byteLength - 8, bitLen, false);
    for (let i = 0; i < finalBuf.byteLength; i += 64) {
      this.compress(finalBuf, i);
    }
    const out = new Uint8Array(32);
    const outView = new DataView(out.buffer);
    for (let i = 0; i < 8; i++) outView.setUint32(i * 4, this.h[i], false);
    return out;
  }

  digestHex(): string {
    return Array.from(this.digestBytes(), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  private compress(block: Uint8Array, offset: number): void {
    const w = this.w;
    for (let i = 0; i < 16; i++) {
      const j = offset + i * 4;
      w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
    }
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = this.h;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }
    this.h[0] = (this.h[0] + a) >>> 0;
    this.h[1] = (this.h[1] + b) >>> 0;
    this.h[2] = (this.h[2] + c) >>> 0;
    this.h[3] = (this.h[3] + d) >>> 0;
    this.h[4] = (this.h[4] + e) >>> 0;
    this.h[5] = (this.h[5] + f) >>> 0;
    this.h[6] = (this.h[6] + g) >>> 0;
    this.h[7] = (this.h[7] + h) >>> 0;
  }
}

export function deriveChunkIv(noncePrefix: Uint8Array, chunkIndex: number): Uint8Array {
  if (noncePrefix.byteLength !== 8) {
    throw new Error(`Expected 8-byte noncePrefix, got ${noncePrefix.byteLength}`);
  }
  if (!Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex > 0xffffffff) {
    throw new Error(`Invalid chunkIndex: ${chunkIndex}`);
  }
  const iv = new Uint8Array(12);
  iv.set(noncePrefix, 0);
  new DataView(iv.buffer).setUint32(8, chunkIndex, false);
  return iv;
}

export function buildChunkAad(docId: string, chunkIndex: number, isLastChunk: boolean): Uint8Array {
  return encodeCbor(['sorane.blob.chunk.v1', docId, chunkIndex, isLastChunk ? 1 : 0]);
}

/** Reframe transport fragments with at most one pending chunk and one input fragment. */
export async function* rechunkBlobStream(
  source: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  chunkSize: number,
): AsyncGenerator<{ chunk: Uint8Array<ArrayBuffer>; isLast: boolean }> {
  if (!Number.isSafeInteger(chunkSize) || chunkSize < 1) throw new Error('Invalid blob chunk size');
  let pending = new Uint8Array(0);
  let filled = 0;
  for await (const piece of source) {
    let offset = 0;
    while (offset < piece.byteLength) {
      if (filled === chunkSize) {
        yield { chunk: pending, isLast: false };
        pending = new Uint8Array(0);
        filled = 0;
      }
      if (filled === 0 && piece.byteLength - offset >= chunkSize) {
        pending = new Uint8Array(piece.subarray(offset, offset + chunkSize));
        offset += chunkSize;
        filled = chunkSize;
        continue;
      }
      if (pending.byteLength === 0) pending = new Uint8Array(chunkSize);
      const take = Math.min(chunkSize - filled, piece.byteLength - offset);
      pending.set(piece.subarray(offset, offset + take), filled);
      filled += take;
      offset += take;
    }
  }
  yield { chunk: pending.subarray(0, filled), isLast: true };
}

export interface EncryptedBlobChunk {
  chunkIndex: number;
  isLast: boolean;
  encryptedChunk: Uint8Array<ArrayBuffer>;
  sha256Base64: string;
  sha256Hex: string;
}

export async function* encryptBlobChunks(
  plainStream: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  meta: {
    docId: string;
    filename: string;
    mimeType: string;
    chunkSize?: number;
    rawKey?: Uint8Array;
    noncePrefix?: Uint8Array;
    aeadAlg?: AeadAlgName;
    hashAlg?: HashAlgName;
    agilityPolicy?: AgilityPolicy;
  },
): AsyncGenerator<EncryptedBlobChunk, DeliveryBlobRef> {
  const chunkSize = meta.chunkSize ?? DEFAULT_BLOB_CHUNK_SIZE;
  if (!Number.isInteger(chunkSize) || chunkSize <= 0) {
    throw new Error(`Invalid chunkSize: ${chunkSize}`);
  }
  const aeadAlg: AeadAlgName = meta.aeadAlg ?? AEAD_ALG_AES_256_GCM;
  const aeadProvider = AEAD_BY_ALG_NAME.get(aeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported blob AEAD algorithm: ${aeadAlg}`);
  }
  if (meta.agilityPolicy && !canMintState(effectiveAlgorithmState(meta.agilityPolicy, aeadAlg))) {
    throw new Error(`Blob AEAD algorithm ${aeadAlg} is not permitted for minting under active agility policy`);
  }
  const hashAlg: HashAlgName | undefined = meta.hashAlg;
  if (hashAlg && meta.agilityPolicy && !canMintState(effectiveAlgorithmState(meta.agilityPolicy, hashAlg))) {
    throw new Error(`Blob hash algorithm ${hashAlg} is not permitted for minting under active agility policy`);
  }
  const rawKey = meta.rawKey ?? crypto.getRandomValues(new Uint8Array(aeadProvider.keyBytes));
  const noncePrefix = meta.noncePrefix ?? crypto.getRandomValues(new Uint8Array(8));
  if (rawKey.byteLength !== aeadProvider.keyBytes) {
    throw new Error(`Expected ${aeadProvider.keyBytes}-byte rawKey, got ${rawKey.byteLength}`);
  }
  if (noncePrefix.byteLength !== 8) {
    throw new Error(`Expected 8-byte noncePrefix, got ${noncePrefix.byteLength}`);
  }

  const plainHasher = new IncrementalSha256();
  const cipherHasher = new IncrementalSha256();
  const plainBufs: Uint8Array[] = [];
  const cipherBufs: Uint8Array[] = [];
  let totalPlainBytes = 0;
  let chunkIndex = 0;

  for await (const { chunk, isLast } of rechunkBlobStream(plainStream, chunkSize)) {
    plainHasher.update(chunk);
    if (hashAlg) plainBufs.push(chunk);
    totalPlainBytes += chunk.byteLength;
    const iv = deriveChunkIv(noncePrefix, chunkIndex);
    const aad = buildChunkAad(meta.docId, chunkIndex, isLast);
    const encryptedChunk = new Uint8Array(await aeadProvider.encrypt(rawKey, iv, chunk, aad));
    cipherHasher.update(encryptedChunk);
    if (hashAlg) cipherBufs.push(encryptedChunk);
    const chunkDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encryptedChunk)));
    const sha256Base64 = btoa(String.fromCharCode(...chunkDigest));
    const sha256HexStr = Array.from(chunkDigest, (b) => b.toString(16).padStart(2, '0')).join('');
    yield {
      chunkIndex,
      isLast,
      encryptedChunk,
      sha256Base64,
      sha256Hex: sha256HexStr,
    };
    chunkIndex += 1;
  }

  const extra: Partial<DeliveryBlobRef> = {};
  if (aeadAlg !== AEAD_ALG_AES_256_GCM) {
    extra.aead_alg = aeadAlg;
  }
  if (hashAlg) {
    extra.plain_digest = await computeTaggedDigest(concatBytes(...plainBufs), hashAlg, meta.agilityPolicy);
    extra.cipher_digest = await computeTaggedDigest(concatBytes(...cipherBufs), hashAlg, meta.agilityPolicy);
  }

  return {
    blob_id: cipherHasher.digestHex(),
    plain_sha256: plainHasher.digestHex(),
    blob_key: base64UrlEncode(rawKey),
    blob_iv: base64UrlEncode(noncePrefix),
    filename: meta.filename,
    mime_type: meta.mimeType,
    size: totalPlainBytes,
    chunk_size: chunkSize,
    chunk_count: chunkIndex,
    ...extra,
  };
}

export function blobChunkLayout(ref: DeliveryBlobRef): { chunkSize: number; chunkCount: number; tagBytes: number } {
  const chunkSize = ref.chunk_size;
  const chunkCount = ref.chunk_count;
  const aeadAlg = ref.aead_alg ?? AEAD_ALG_AES_256_GCM;
  const aeadProvider = AEAD_BY_ALG_NAME.get(aeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported blob AEAD algorithm: ${aeadAlg}`);
  }
  const tagBytes = aeadProvider.tagBytes;
  if (typeof chunkSize !== 'number' || !Number.isSafeInteger(chunkSize) || chunkSize <= 0 ||
      typeof chunkCount !== 'number' || !Number.isSafeInteger(chunkCount) || chunkCount <= 0 ||
      chunkCount > 0x100000000 || !Number.isSafeInteger(ref.size) || ref.size < 0 ||
      chunkCount !== Math.max(1, Math.ceil(ref.size / chunkSize)) ||
      !Number.isSafeInteger(chunkSize + tagBytes) || !Number.isSafeInteger(ref.size + tagBytes * chunkCount)) {
    throw new Error('Invalid DeliveryBlobRef chunk layout');
  }
  return { chunkSize, chunkCount, tagBytes };
}

export async function* decryptBlobChunks(
  encryptedChunks: AsyncIterable<Uint8Array> | Iterable<Uint8Array>,
  ref: DeliveryBlobRef,
  docId: string,
  agilityPolicy?: AgilityPolicy,
): AsyncGenerator<Uint8Array> {
  const aeadAlg = ref.aead_alg ?? AEAD_ALG_AES_256_GCM;
  const aeadProvider = AEAD_BY_ALG_NAME.get(aeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported blob AEAD algorithm: ${aeadAlg}`);
  }
  if (agilityPolicy && !canVerifyState(effectiveAlgorithmState(agilityPolicy, aeadAlg))) {
    throw new Error(`Blob AEAD algorithm ${aeadAlg} is denied by active agility policy`);
  }
  const { chunkSize, chunkCount, tagBytes } = blobChunkLayout(ref);
  const rawKey = base64UrlDecode(ref.blob_key);
  const noncePrefix = base64UrlDecode(ref.blob_iv);
  const plainHasher = new IncrementalSha256();
  const cipherHasher = new IncrementalSha256();
  const plainBufs: Uint8Array[] = [];
  const cipherBufs: Uint8Array[] = [];
  let chunkIndex = 0;

  for await (const encChunk of encryptedChunks) {
    if (chunkIndex >= chunkCount) {
      throw new Error(`Unexpected extra chunk at index ${chunkIndex} (expected ${ref.chunk_count})`);
    }
    const isLast = chunkIndex === chunkCount - 1;
    const expectedBytes = isLast ? ref.size - chunkIndex * chunkSize : chunkSize;
    if (encChunk.byteLength !== expectedBytes + tagBytes) {
      throw new Error(`Invalid ciphertext size at chunk ${chunkIndex}`);
    }
    const iv = deriveChunkIv(noncePrefix, chunkIndex);
    const aad = buildChunkAad(docId, chunkIndex, isLast);
    cipherHasher.update(encChunk);
    if (ref.cipher_digest) cipherBufs.push(encChunk);
    const plainChunk = await aeadProvider.decrypt(rawKey, iv, encChunk, aad);
    plainHasher.update(plainChunk);
    if (ref.plain_digest) plainBufs.push(plainChunk);
    yield plainChunk;
    chunkIndex += 1;
  }

  if (chunkIndex !== chunkCount) {
    throw new Error(`Truncated blob stream: expected ${ref.chunk_count} chunks, got ${chunkIndex}`);
  }
  if (ref.cipher_digest) {
    const provider = HASH_BY_ALG_NAME.get(ref.cipher_digest.alg);
    if (!provider) throw new Error(`Unsupported blob cipher_digest alg: ${ref.cipher_digest.alg}`);
    const actual: TaggedDigest = { alg: ref.cipher_digest.alg, value: await provider.digestHex(concatBytes(...cipherBufs)) };
    if (!verifyTaggedDigest(agilityPolicy ?? DEFAULT_AGILITY_POLICY, ref.cipher_digest, actual)) {
      throw new Error('Encrypted blob cipher_digest mismatch or denied by agility policy');
    }
  } else {
    const actualBlobId = cipherHasher.digestHex();
    const expectedDigest = ref.cipher_sha256 ?? ref.blob_id;
    if (actualBlobId !== expectedDigest) {
      throw new Error(`Encrypted blob hash mismatch: expected ${expectedDigest}, got ${actualBlobId}`);
    }
  }
  if (ref.plain_digest) {
    const provider = HASH_BY_ALG_NAME.get(ref.plain_digest.alg);
    if (!provider) throw new Error(`Unsupported blob plain_digest alg: ${ref.plain_digest.alg}`);
    const actual: TaggedDigest = { alg: ref.plain_digest.alg, value: await provider.digestHex(concatBytes(...plainBufs)) };
    if (!verifyTaggedDigest(agilityPolicy ?? DEFAULT_AGILITY_POLICY, ref.plain_digest, actual)) {
      throw new Error('Decrypted blob plain_digest mismatch or denied by agility policy');
    }
  } else {
    const actualPlainSha256 = plainHasher.digestHex();
    if (actualPlainSha256 !== ref.plain_sha256) {
      throw new Error(`Decrypted blob SHA-256 mismatch: expected ${ref.plain_sha256}, got ${actualPlainSha256}`);
    }
  }
}

export async function encryptBlobBytes(
  plainBytes: Uint8Array,
  meta: {
    filename: string;
    mimeType: string;
    aeadAlg?: AeadAlgName;
    hashAlg?: HashAlgName;
    agilityPolicy?: AgilityPolicy;
  },
): Promise<{ encryptedBytes: Uint8Array; ref: DeliveryBlobRef }> {
  const aeadAlg: AeadAlgName = meta.aeadAlg ?? AEAD_ALG_AES_256_GCM;
  const aeadProvider = AEAD_BY_ALG_NAME.get(aeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported blob AEAD algorithm: ${aeadAlg}`);
  }
  if (meta.agilityPolicy && !canMintState(effectiveAlgorithmState(meta.agilityPolicy, aeadAlg))) {
    throw new Error(`Blob AEAD algorithm ${aeadAlg} is not permitted for minting under active agility policy`);
  }
  const plainSha256 = await sha256Hex(plainBytes);
  const rawKey = crypto.getRandomValues(new Uint8Array(aeadProvider.keyBytes));
  const iv = crypto.getRandomValues(new Uint8Array(aeadProvider.ivBytes));
  const encryptedBytes = await aeadProvider.encrypt(rawKey, iv, plainBytes, new Uint8Array(0));
  const blobId = await sha256Hex(encryptedBytes);
  const extra: Partial<DeliveryBlobRef> = {};
  if (aeadAlg !== AEAD_ALG_AES_256_GCM) {
    extra.aead_alg = aeadAlg;
  }
  if (meta.hashAlg) {
    extra.plain_digest = await computeTaggedDigest(plainBytes, meta.hashAlg, meta.agilityPolicy);
    extra.cipher_digest = await computeTaggedDigest(encryptedBytes, meta.hashAlg, meta.agilityPolicy);
  }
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
      ...extra,
    },
  };
}

export async function decryptBlobBytes(
  encryptedBytes: Uint8Array,
  ref: DeliveryBlobRef,
  docId?: string,
  agilityPolicy?: AgilityPolicy,
): Promise<Uint8Array> {
  if (ref.chunk_size !== undefined || ref.chunk_count !== undefined) {
    if (!docId) {
      throw new Error('docId is required to decrypt chunked blob');
    }
    const { chunkSize, tagBytes } = blobChunkLayout(ref);
    const encChunkStride = chunkSize + tagBytes;
    const chunks: Uint8Array[] = [];
    for (let offset = 0; offset < encryptedBytes.byteLength; offset += encChunkStride) {
      chunks.push(encryptedBytes.subarray(offset, Math.min(offset + encChunkStride, encryptedBytes.byteLength)));
    }
    if (chunks.length === 0 && ref.chunk_count === 1) {
      chunks.push(encryptedBytes);
    }
    const plainChunks: Uint8Array[] = [];
    for await (const plain of decryptBlobChunks(chunks, ref, docId, agilityPolicy)) {
      plainChunks.push(plain);
    }
    return concatBytes(...plainChunks);
  }

  if (ref.cipher_sha256 !== undefined) throw new Error('cipher_sha256 requires chunked AEAD');
  const aeadAlg = ref.aead_alg ?? AEAD_ALG_AES_256_GCM;
  const aeadProvider = AEAD_BY_ALG_NAME.get(aeadAlg);
  if (!aeadProvider) {
    throw new Error(`Unsupported blob AEAD algorithm: ${aeadAlg}`);
  }
  if (agilityPolicy && !canVerifyState(effectiveAlgorithmState(agilityPolicy, aeadAlg))) {
    throw new Error(`Blob AEAD algorithm ${aeadAlg} is denied by active agility policy`);
  }
  if (ref.cipher_digest) {
    const provider = HASH_BY_ALG_NAME.get(ref.cipher_digest.alg);
    if (!provider) throw new Error(`Unsupported blob cipher_digest alg: ${ref.cipher_digest.alg}`);
    const actual: TaggedDigest = { alg: ref.cipher_digest.alg, value: await provider.digestHex(encryptedBytes) };
    if (!verifyTaggedDigest(agilityPolicy ?? DEFAULT_AGILITY_POLICY, ref.cipher_digest, actual)) {
      throw new Error('Encrypted blob cipher_digest mismatch or denied by agility policy');
    }
  } else {
    const actualBlobId = await sha256Hex(encryptedBytes);
    if (actualBlobId !== ref.blob_id) {
      throw new Error(`Encrypted blob hash mismatch: expected ${ref.blob_id}, got ${actualBlobId}`);
    }
  }
  const rawKey = base64UrlDecode(ref.blob_key);
  const iv = base64UrlDecode(ref.blob_iv);
  const plainBytes = await aeadProvider.decrypt(rawKey, iv, encryptedBytes, new Uint8Array(0));
  if (ref.plain_digest) {
    const provider = HASH_BY_ALG_NAME.get(ref.plain_digest.alg);
    if (!provider) throw new Error(`Unsupported blob plain_digest alg: ${ref.plain_digest.alg}`);
    const actual: TaggedDigest = { alg: ref.plain_digest.alg, value: await provider.digestHex(plainBytes) };
    if (!verifyTaggedDigest(agilityPolicy ?? DEFAULT_AGILITY_POLICY, ref.plain_digest, actual)) {
      throw new Error('Decrypted blob plain_digest mismatch or denied by agility policy');
    }
  } else {
    const actualPlainSha256 = await sha256Hex(plainBytes);
    if (actualPlainSha256 !== ref.plain_sha256) {
      throw new Error(`Decrypted blob SHA-256 mismatch: expected ${ref.plain_sha256}, got ${actualPlainSha256}`);
    }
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
  options?: { nowSec?: number; requireIssuerVerification?: boolean },
): Promise<{
  claims: Record<string, unknown>;
  holderDid: string;
  issuerVerified: boolean;
}> {
  const segments = sdJwtCompact.split('~');
  const issuerJwt = segments[0];
  const parts = issuerJwt.split('.');
  if (parts.length !== 3) {
    throw new Error('Malformed SD-JWT compact string');
  }
  const [headerPart, payloadPart, sigPart] = parts;
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(headerPart))) as { alg?: string };
  const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(payloadPart))) as Record<string, unknown>;

  if (header.alg !== 'ES256') {
    throw new Error(`Unsupported SD-JWT alg: ${String(header.alg)}`);
  }

  const nowSec = options?.nowSec ?? Math.floor(Date.now() / 1000);
  if (claims.exp !== undefined) {
    if (typeof claims.exp !== 'number' || !Number.isFinite(claims.exp) || claims.exp <= nowSec) {
      throw new Error('SD-JWT credential has expired');
    }
  }
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== 'number' || !Number.isFinite(claims.nbf) || claims.nbf > nowSec + 60) {
      throw new Error('SD-JWT credential is not yet valid');
    }
  }

  let issuerVerified = false;
  if (issuerPublicJwk) {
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
  } else if (options?.requireIssuerVerification) {
    throw new Error('SD-JWT issuer public key is required for verification');
  }

  const cnf = claims.cnf as { jwk?: P256Jwk } | undefined;
  if (!cnf?.jwk) {
    throw new Error('SD-JWT missing cnf.jwk holder binding');
  }
  const holderDid = didJwkFromPublicJwk(cnf.jwk);
  if (holderDid !== expectedSenderDid) {
    throw new Error(`VC holder-binding mismatch: credential bound to ${holderDid}, COSE sender is ${expectedSenderDid}`);
  }

  // If a Key Binding JWT is present after the final '~', verify its signature and sd_hash.
  if (segments.length > 1) {
    const kbJwt = segments[segments.length - 1];
    if (kbJwt.length > 0) {
      const kbParts = kbJwt.split('.');
      if (kbParts.length !== 3) {
        throw new Error('Malformed SD-JWT Key Binding JWT');
      }
      const [kbHeaderPart, kbPayloadPart, kbSigPart] = kbParts;
      const kbHeader = JSON.parse(new TextDecoder().decode(base64UrlDecode(kbHeaderPart))) as {
        alg?: string;
        typ?: string;
      };
      const kbClaims = JSON.parse(new TextDecoder().decode(base64UrlDecode(kbPayloadPart))) as Record<string, unknown>;
      if (kbHeader.alg !== 'ES256' || kbHeader.typ !== 'kb+jwt') {
        throw new Error('Invalid SD-JWT Key Binding JWT header');
      }
      const holderKey = await crypto.subtle.importKey(
        'jwk',
        canonicalPublicP256Jwk(cnf.jwk),
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify'],
      );
      const kbOk = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        holderKey,
        toArrayBuffer(base64UrlDecode(kbSigPart)),
        toArrayBuffer(new TextEncoder().encode(`${kbHeaderPart}.${kbPayloadPart}`)),
      );
      if (!kbOk) {
        throw new Error('SD-JWT Key Binding JWT signature verification failed');
      }
      const sdPrefix = `${segments.slice(0, -1).join('~')}~`;
      const expectedSdHash = base64UrlEncode(
        new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sdPrefix))),
      );
      if (kbClaims.sd_hash !== expectedSdHash) {
        throw new Error('SD-JWT Key Binding JWT sd_hash mismatch');
      }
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
