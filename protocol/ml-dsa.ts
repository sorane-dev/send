// SPDX-License-Identifier: MIT OR Apache-2.0
// RFC 9964 uses the 32-byte FIPS 204 seed in the private AKP JWK.
import { base64UrlDecodeBytes as base64UrlDecode, base64UrlEncodeBytes as base64UrlEncode } from './base64url.js';

export const SIGNING_ALG_ML_DSA_65 = 'ML-DSA-65';
export const SIGNING_ALG_ML_DSA_87 = 'ML-DSA-87';
export const COSE_ALG_ML_DSA_65 = -49;
export const COSE_ALG_ML_DSA_87 = -50;
export type MlDsaAlg = typeof SIGNING_ALG_ML_DSA_65 | typeof SIGNING_ALG_ML_DSA_87;

const SEED_BYTES = 32;
const ML_DSA_PARAMS: Record<MlDsaAlg, { publicKeyBytes: number; signatureBytes: number }> = {
  [SIGNING_ALG_ML_DSA_65]: { publicKeyBytes: 1952, signatureBytes: 3309 },
  [SIGNING_ALG_ML_DSA_87]: { publicKeyBytes: 2592, signatureBytes: 4627 },
};

export interface MlDsaPublicJwk {
  kty: 'AKP';
  alg: MlDsaAlg;
  pub: string;
  kid?: string;
}

export interface MlDsaPrivateJwk extends MlDsaPublicJwk {
  priv?: string;
}

function isMlDsaAlg(alg: unknown): alg is MlDsaAlg {
  return alg === SIGNING_ALG_ML_DSA_65 || alg === SIGNING_ALG_ML_DSA_87;
}

export function canonicalPublicMlDsaJwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): MlDsaPublicJwk {
  if (jwk.kty !== 'AKP' || !isMlDsaAlg(jwk.alg) || typeof jwk.pub !== 'string') {
    throw new Error('Invalid ML-DSA public JWK');
  }
  const expectedBytes = ML_DSA_PARAMS[jwk.alg].publicKeyBytes;
  const bytes = base64UrlDecode(jwk.pub);
  if (bytes.length !== expectedBytes || jwk.pub !== base64UrlEncode(bytes)) {
    throw new Error(`Invalid ${jwk.alg} public key encoding`);
  }
  return { alg: jwk.alg, kty: 'AKP', pub: jwk.pub };
}

async function loadMlDsaImpl(alg: MlDsaAlg) {
  const mod = await import('./vendor/ml-dsa.mjs');
  return alg === SIGNING_ALG_ML_DSA_87 ? mod.ml_dsa87 : mod.ml_dsa65;
}

export async function generateMlDsaKey(
  alg: MlDsaAlg = SIGNING_ALG_ML_DSA_65,
): Promise<{ publicJwk: MlDsaPublicJwk; privateJwk: MlDsaPrivateJwk }> {
  const impl = await loadMlDsaImpl(alg);
  const seed = crypto.getRandomValues(new Uint8Array(SEED_BYTES));
  const pair = impl.keygen(seed);
  try {
    const publicJwk = canonicalPublicMlDsaJwk({ kty: 'AKP', alg, pub: base64UrlEncode(pair.publicKey) });
    return { publicJwk, privateJwk: { ...publicJwk, priv: base64UrlEncode(seed) } };
  } finally {
    seed.fill(0);
    pair.secretKey.fill(0);
  }
}

export async function signMlDsa(message: Uint8Array, jwk: MlDsaPrivateJwk): Promise<Uint8Array> {
  const publicJwk = canonicalPublicMlDsaJwk(jwk);
  const seed = base64UrlDecode(jwk.priv ?? '');
  if (seed.length !== SEED_BYTES || jwk.priv !== base64UrlEncode(seed)) {
    seed.fill(0);
    throw new Error(`Invalid ${publicJwk.alg} seed encoding`);
  }
  try {
    const impl = await loadMlDsaImpl(publicJwk.alg);
    const pair = impl.keygen(seed);
    try {
      if (base64UrlEncode(pair.publicKey) !== publicJwk.pub) {
        throw new Error(`${publicJwk.alg} key parts do not match`);
      }
      return impl.sign(message, pair.secretKey);
    } finally {
      pair.secretKey.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

export async function verifyMlDsa(
  message: Uint8Array,
  signature: Uint8Array,
  jwk: { kty?: unknown; alg?: unknown; pub?: unknown },
): Promise<boolean> {
  const publicJwk = canonicalPublicMlDsaJwk(jwk);
  if (signature.length !== ML_DSA_PARAMS[publicJwk.alg].signatureBytes) return false;
  const impl = await loadMlDsaImpl(publicJwk.alg);
  return impl.verify(signature, message, base64UrlDecode(publicJwk.pub));
}

export async function signMlDsa65(message: Uint8Array, jwk: MlDsaPrivateJwk): Promise<Uint8Array> {
  if (jwk.alg !== SIGNING_ALG_ML_DSA_65) throw new Error('Invalid ML-DSA-65 private JWK');
  return signMlDsa(message, jwk);
}

export async function verifyMlDsa65(
  message: Uint8Array,
  signature: Uint8Array,
  jwk: { kty?: unknown; alg?: unknown; pub?: unknown },
): Promise<boolean> {
  if (jwk.alg !== SIGNING_ALG_ML_DSA_65) throw new Error('Invalid ML-DSA-65 public JWK');
  return verifyMlDsa(message, signature, jwk);
}

export async function signMlDsa87(message: Uint8Array, jwk: MlDsaPrivateJwk): Promise<Uint8Array> {
  if (jwk.alg !== SIGNING_ALG_ML_DSA_87) throw new Error('Invalid ML-DSA-87 private JWK');
  return signMlDsa(message, jwk);
}

export async function verifyMlDsa87(
  message: Uint8Array,
  signature: Uint8Array,
  jwk: { kty?: unknown; alg?: unknown; pub?: unknown },
): Promise<boolean> {
  if (jwk.alg !== SIGNING_ALG_ML_DSA_87) throw new Error('Invalid ML-DSA-87 public JWK');
  return verifyMlDsa(message, signature, jwk);
}
