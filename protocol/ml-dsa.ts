// SPDX-License-Identifier: MIT OR Apache-2.0
// RFC 9964 uses the 32-byte FIPS 204 seed in the private AKP JWK.
import { base64UrlDecodeBytes as base64UrlDecode, base64UrlEncodeBytes as base64UrlEncode } from './base64url.js';

export const SIGNING_ALG_ML_DSA_65 = 'ML-DSA-65';
export const COSE_ALG_ML_DSA_65 = -49;
const SEED_BYTES = 32;
const PUBLIC_KEY_BYTES = 1952;
const SIGNATURE_BYTES = 3309;

export interface MlDsaPublicJwk {
  kty: 'AKP';
  alg: typeof SIGNING_ALG_ML_DSA_65;
  pub: string;
  kid?: string;
}

export interface MlDsaPrivateJwk extends MlDsaPublicJwk {
  priv?: string;
}

export function canonicalPublicMlDsaJwk(jwk: { kty?: unknown; alg?: unknown; pub?: unknown }): MlDsaPublicJwk {
  if (jwk.kty !== 'AKP' || jwk.alg !== SIGNING_ALG_ML_DSA_65 || typeof jwk.pub !== 'string') {
    throw new Error('Invalid ML-DSA-65 public JWK');
  }
  const bytes = base64UrlDecode(jwk.pub);
  if (bytes.length !== PUBLIC_KEY_BYTES || jwk.pub !== base64UrlEncode(bytes)) {
    throw new Error('Invalid ML-DSA-65 public key encoding');
  }
  return { alg: SIGNING_ALG_ML_DSA_65, kty: 'AKP', pub: jwk.pub };
}

export async function generateMlDsaKey(): Promise<{ publicJwk: MlDsaPublicJwk; privateJwk: MlDsaPrivateJwk }> {
  const { ml_dsa65 } = await import('./vendor/ml-dsa.mjs');
  const seed = crypto.getRandomValues(new Uint8Array(SEED_BYTES));
  const pair = ml_dsa65.keygen(seed);
  try {
    const publicJwk = canonicalPublicMlDsaJwk({ kty: 'AKP', alg: SIGNING_ALG_ML_DSA_65, pub: base64UrlEncode(pair.publicKey) });
    return { publicJwk, privateJwk: { ...publicJwk, priv: base64UrlEncode(seed) } };
  } finally {
    seed.fill(0);
    pair.secretKey.fill(0);
  }
}

export async function signMlDsa65(message: Uint8Array, jwk: MlDsaPrivateJwk): Promise<Uint8Array> {
  const publicJwk = canonicalPublicMlDsaJwk(jwk);
  const seed = base64UrlDecode(jwk.priv ?? '');
  if (seed.length !== SEED_BYTES || jwk.priv !== base64UrlEncode(seed)) {
    seed.fill(0);
    throw new Error('Invalid ML-DSA-65 seed encoding');
  }
  try {
    const { ml_dsa65 } = await import('./vendor/ml-dsa.mjs');
    const pair = ml_dsa65.keygen(seed);
    try {
      if (base64UrlEncode(pair.publicKey) !== publicJwk.pub) throw new Error('ML-DSA-65 key parts do not match');
      return ml_dsa65.sign(message, pair.secretKey);
    } finally {
      pair.secretKey.fill(0);
    }
  } finally {
    seed.fill(0);
  }
}

export async function verifyMlDsa65(
  message: Uint8Array,
  signature: Uint8Array,
  jwk: { kty?: unknown; alg?: unknown; pub?: unknown },
): Promise<boolean> {
  const publicJwk = canonicalPublicMlDsaJwk(jwk);
  if (signature.length !== SIGNATURE_BYTES) return false;
  const { ml_dsa65 } = await import('./vendor/ml-dsa.mjs');
  return ml_dsa65.verify(signature, message, base64UrlDecode(publicJwk.pub));
}
