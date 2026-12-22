// SPDX-License-Identifier: MIT OR Apache-2.0
// DS-5x1 external crypto profile & 4-state registry loader bridged to AgilityPolicy.

import {
  DEFAULT_AGILITY_POLICY,
  type AgilityPolicy,
  type CryptoFamily,
  type LifecycleState,
} from './crypto-agility.js';

export type RegistryState = 'experimental' | 'production' | 'verify-only' | 'deprecated';

export interface Ds5x1ExternalIdpVerifyConfig {
  allow_verify_only_jws: boolean;
  allowed_algs: string[];
}

export interface Ds5x1CryptoProfile {
  schema: 'sorane.delivery.crypto-profile.v1';
  profile: string;
  version: string;
  owner: string;
  fallback: 'deny' | 'allow';
  default_signing: string;
  default_kem: string;
  signing_algorithms: string[];
  kem_algorithms: string[];
  aead_algorithms?: string[];
  algorithm_states: Record<string, RegistryState>;
  sunset?: Record<string, string>;
  external_idp_verify?: Ds5x1ExternalIdpVerifyConfig;
}

const VALID_STATES = new Set<RegistryState>(['experimental', 'production', 'verify-only', 'deprecated']);

export const GOV_PQC_2027_PROFILE: Ds5x1CryptoProfile = {
  schema: 'sorane.delivery.crypto-profile.v1',
  profile: 'gov-pqc-2027',
  version: '2027.1',
  owner: '情報システム統括部門 暗号プロファイル管理者',
  fallback: 'deny',
  default_signing: 'ML-DSA-65',
  default_kem: 'X-Wing',
  signing_algorithms: ['ML-DSA-65', 'ML-DSA-87'],
  kem_algorithms: ['X-Wing', 'ML-KEM-1024'],
  aead_algorithms: ['AES-256-GCM', 'ChaCha20-Poly1305'],
  algorithm_states: {
    'X-Wing': 'production',
    'ML-KEM-1024': 'production',
    'ML-DSA-65': 'production',
    'ML-DSA-87': 'production',
    'AES-256-GCM': 'production',
    'ChaCha20-Poly1305': 'production',
    'Camellia-256-GCM': 'verify-only',
    ES256: 'verify-only',
    'ECDH-ES+HKDF-256': 'verify-only',
    RS256: 'verify-only',
    'SLH-DSA-SHA2-128f': 'experimental',
    'FN-DSA-512': 'experimental',
  },
  sunset: {
    ES256: '2031-12-31',
    'ECDH-ES+HKDF-256': '2030-12-31',
    RS256: '2031-12-31',
  },
  external_idp_verify: {
    allow_verify_only_jws: true,
    allowed_algs: ['ES256', 'RS256'],
  },
};

export const COMPAT_DEFAULT_PROFILE: Ds5x1CryptoProfile = {
  schema: 'sorane.delivery.crypto-profile.v1',
  profile: 'compat-default',
  version: '2026.1',
  owner: 'Sorane Send Default Compatibility Profile',
  fallback: 'allow',
  default_signing: 'ML-DSA-65',
  default_kem: 'X-Wing',
  signing_algorithms: ['ML-DSA-65', 'ML-DSA-87', 'ES256'],
  kem_algorithms: ['X-Wing', 'ML-KEM-1024', 'ECDH-ES+HKDF-256'],
  aead_algorithms: ['AES-256-GCM', 'ChaCha20-Poly1305'],
  algorithm_states: {
    'X-Wing': 'production',
    'ML-KEM-1024': 'production',
    'ML-DSA-65': 'production',
    'ML-DSA-87': 'production',
    'AES-256-GCM': 'production',
    'ChaCha20-Poly1305': 'production',
    'Camellia-256-GCM': 'experimental',
    ES256: 'production',
    'ECDH-ES+HKDF-256': 'production',
    RS256: 'verify-only',
    'SLH-DSA-SHA2-128f': 'experimental',
    'FN-DSA-512': 'experimental',
  },
  external_idp_verify: {
    allow_verify_only_jws: true,
    allowed_algs: ['ES256', 'RS256'],
  },
};

function isValidIsoDate(value: unknown): boolean {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
  const ms = Date.parse(`${value}T00:00:00Z`);
  return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value;
}

export function validateDs5x1CryptoProfile(profile: Ds5x1CryptoProfile): Ds5x1CryptoProfile {
  if (!profile || profile.schema !== 'sorane.delivery.crypto-profile.v1') {
    throw new Error('Invalid crypto profile schema (expected sorane.delivery.crypto-profile.v1)');
  }
  if (typeof profile.profile !== 'string' || !profile.profile.trim()) {
    throw new Error('Crypto profile name must be non-empty');
  }
  if (typeof profile.version !== 'string' || !profile.version.trim()) {
    throw new Error('Crypto profile version must be non-empty');
  }
  if (typeof profile.owner !== 'string' || !profile.owner.trim()) {
    throw new Error('Crypto profile owner must be non-empty');
  }
  if (profile.fallback !== 'deny' && profile.fallback !== 'allow') {
    throw new Error(`Invalid fallback policy: ${String(profile.fallback)}`);
  }
  if (!profile.algorithm_states || typeof profile.algorithm_states !== 'object' || Array.isArray(profile.algorithm_states)) {
    throw new Error('Crypto profile algorithm_states must be an object');
  }
  for (const [alg, st] of Object.entries(profile.algorithm_states)) {
    if (!VALID_STATES.has(st)) {
      throw new Error(`Invalid registry state "${st}" for algorithm "${alg}"`);
    }
  }
  if (profile.sunset !== undefined) {
    if (!profile.sunset || typeof profile.sunset !== 'object' || Array.isArray(profile.sunset)) {
      throw new Error('Crypto profile sunset must be an object');
    }
    for (const [alg, date] of Object.entries(profile.sunset)) {
      if (!isValidIsoDate(date)) {
        throw new Error(`Invalid sunset date "${String(date)}" for algorithm "${alg}" (expected YYYY-MM-DD)`);
      }
    }
  }
  if (!Array.isArray(profile.signing_algorithms) || !Array.isArray(profile.kem_algorithms)) {
    throw new Error('signing_algorithms and kem_algorithms must be arrays');
  }
  const checkDefault = (role: string, alg: string) => {
    const st = profile.algorithm_states[alg];
    if (!st) {
      throw new Error(`Default ${role} algorithm "${alg}" missing from algorithm_states`);
    }
    if (st !== 'production') {
      throw new Error(`CA-ALG-03 violation: default ${role} "${alg}" has state "${st}" (must be production)`);
    }
  };
  checkDefault('signing', profile.default_signing);
  checkDefault('kem', profile.default_kem);
  if (!profile.signing_algorithms.includes(profile.default_signing)) {
    throw new Error(`default_signing "${profile.default_signing}" must appear in signing_algorithms`);
  }
  if (!profile.kem_algorithms.includes(profile.default_kem)) {
    throw new Error(`default_kem "${profile.default_kem}" must appear in kem_algorithms`);
  }
  for (const alg of [...profile.signing_algorithms, ...profile.kem_algorithms, ...(profile.aead_algorithms || [])]) {
    const st = profile.algorithm_states[alg];
    if (st !== 'production') {
      throw new Error(`CA-ALG-03 violation: active allowlist algorithm "${alg}" has state "${st}"`);
    }
  }
  if (profile.external_idp_verify !== undefined) {
    const cfg = profile.external_idp_verify;
    if (!cfg || typeof cfg !== 'object' || typeof cfg.allow_verify_only_jws !== 'boolean' || !Array.isArray(cfg.allowed_algs) || cfg.allowed_algs.length === 0) {
      throw new Error('Invalid external_idp_verify configuration');
    }
    for (const alg of cfg.allowed_algs) {
      if (typeof alg !== 'string' || !alg.trim()) {
        throw new Error('external_idp_verify.allowed_algs entries must be non-empty strings');
      }
      const st = profile.algorithm_states[alg];
      if (!st) {
        throw new Error(`external_idp_verify algorithm "${alg}" missing from algorithm_states`);
      }
      if (st !== 'production' && !(cfg.allow_verify_only_jws && st === 'verify-only')) {
        throw new Error(`external_idp_verify algorithm "${alg}" has disallowed registry state "${st}"`);
      }
    }
  }
  return profile;
}

export function isExternalIdpAlgAllowed(profile: Ds5x1CryptoProfile, alg: string): boolean {
  if (profile.external_idp_verify) {
    if (!profile.external_idp_verify.allowed_algs.includes(alg)) return false;
    const st = profile.algorithm_states[alg];
    return st === 'production' || (profile.external_idp_verify.allow_verify_only_jws && st === 'verify-only');
  }
  return profile.algorithm_states[alg] === 'production';
}

export function parseDs5x1CryptoProfileJson(jsonText: string): Ds5x1CryptoProfile {
  const parsed = JSON.parse(jsonText) as Ds5x1CryptoProfile;
  return validateDs5x1CryptoProfile(parsed);
}

export function resolveBuiltinDs5x1Profile(spec?: string): Ds5x1CryptoProfile {
  if (!spec || spec.trim() === '' || spec.trim() === 'compat-default') {
    return COMPAT_DEFAULT_PROFILE;
  }
  if (spec.trim() === 'gov-pqc-2027') {
    return GOV_PQC_2027_PROFILE;
  }
  throw new Error(`Unknown built-in DS-5x1 crypto profile: ${spec}`);
}

const ALG_TO_FAMILY: Record<string, CryptoFamily> = {
  ES256: 'ecdsaP256',
  'ECDH-ES+HKDF-256': 'ecdhP256',
  'X-Wing': 'mlKem',
  'ML-KEM-1024': 'mlKem',
  'ML-DSA-65': 'mlDsa',
  'ML-DSA-87': 'mlDsa',
  'SLH-DSA-SHA2-128f': 'slhDsa',
  'FN-DSA-512': 'fnDsa',
  'AES-256-GCM': 'aes',
  'ChaCha20-Poly1305': 'chacha20',
  'Camellia-256-GCM': 'camellia',
};

function mapRegistryState(st: RegistryState, isDefault: boolean, denyFallback: boolean): LifecycleState {
  switch (st) {
    case 'production':
      return isDefault ? 'preferred' : 'allowed';
    case 'verify-only':
      return 'verify-only';
    case 'experimental':
    case 'deprecated':
      return denyFallback ? 'denied' : 'verify-only';
  }
}

/**
 * Bridges a DS-5x1 profile onto origin/main's runtime `AgilityPolicy`.
 */
export function toAgilityPolicy(profile: Ds5x1CryptoProfile): AgilityPolicy {
  validateDs5x1CryptoProfile(profile);
  const denyFallback = profile.fallback === 'deny';
  const families: Record<CryptoFamily, LifecycleState> = {
    ...DEFAULT_AGILITY_POLICY.families,
  };
  if (denyFallback) {
    families.ecdsaP256 = 'verify-only';
    families.ecdhP256 = 'verify-only';
    families.slhDsa = 'denied';
    families.fnDsa = 'denied';
    families.camellia = 'denied';
  }
  // A family-wide runtime cannot represent conflicting permissions.
  const assigned = new Set<CryptoFamily>();
  for (const [alg, st] of Object.entries(profile.algorithm_states)) {
    const fam = ALG_TO_FAMILY[alg];
    if (!fam) continue;
    const isDefault = alg === profile.default_signing || alg === profile.default_kem;
    const nextState = mapRegistryState(st, isDefault, denyFallback);
    if (assigned.has(fam) && nextState !== families[fam]
        && !([nextState, families[fam]].every(state => state === 'preferred' || state === 'allowed'))) {
      throw new Error(`Family ${fam} has incompatible states`);
    }
    if (!assigned.has(fam) || nextState === 'preferred') {
      families[fam] = nextState;
      assigned.add(fam);
    }
  }
  // X-Wing relies on both ML-KEM-768 and X25519
  if (profile.kem_algorithms.includes('X-Wing')) {
    families.x25519 = 'preferred';
  }
  return {
    families,
    minQuantumSecurityLevel: 0,
  };
}
