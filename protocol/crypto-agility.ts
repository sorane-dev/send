// SPDX-License-Identifier: MIT OR Apache-2.0
// Full-Stack Cryptographic Agility & Crypto-Break Fire Drill module.
// Runtime-neutral pure TypeScript (Browser DOM, Cloudflare Workers, Node.js 26).
// Matches:
//   - docs/design/crypto-agility-and-fire-drill.md
//   - docs/formal/delivery/DeliverySpec/CryptoAgility.lean

import {
  camellia256EncryptBlock,
  camellia256GcmDecrypt,
  camellia256GcmEncrypt,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  cshake256,
  hkdfSha3_256,
  hmacSha3_256,
  kmac256,
  sha3_256,
  shake256,
} from './crypto-primitives-pure.js';

export {
  camellia256EncryptBlock,
  camellia256GcmDecrypt,
  camellia256GcmEncrypt,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  cshake256,
  hkdfSha3_256,
  hmacSha3_256,
  kmac256,
  sha3_256,
  shake256,
};

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

// ============================================================================
// 1. Algorithm & COSE Constants
// ============================================================================

export const AEAD_ALG_AES_256_GCM = 'AES-256-GCM';
export const AEAD_ALG_CHACHA20_POLY1305 = 'ChaCha20-Poly1305';
export const AEAD_ALG_CAMELLIA_256_GCM = 'Camellia-256-GCM';
export const AEAD_ALG_AES_CAMELLIA_CASCADE = 'AES256GCM+Camellia256GCM';

export type AeadAlgName =
  | typeof AEAD_ALG_AES_256_GCM
  | typeof AEAD_ALG_CHACHA20_POLY1305
  | typeof AEAD_ALG_CAMELLIA_256_GCM
  | typeof AEAD_ALG_AES_CAMELLIA_CASCADE;

export const COSE_ALG_A256GCM_ID = 3;
export const COSE_ALG_CHACHA20_POLY1305 = 24;
export const COSE_ALG_CAMELLIA_256_GCM = -65540;
export const COSE_ALG_AES_CAMELLIA_CASCADE = -65541;

export const HASH_ALG_SHA256 = 'sha-256';
export const HASH_ALG_SHA384 = 'sha-384';
export const HASH_ALG_SHA512 = 'sha-512';
export const HASH_ALG_SHA3_256 = 'sha3-256';
export type HashAlgName =
  | typeof HASH_ALG_SHA256
  | typeof HASH_ALG_SHA384
  | typeof HASH_ALG_SHA512
  | typeof HASH_ALG_SHA3_256;

export const KDF_ALG_HKDF_SHA256 = 'hkdf-sha256';
export const KDF_ALG_HKDF_SHA384 = 'hkdf-sha384';
export const KDF_ALG_HKDF_SHA512 = 'hkdf-sha512';
export const KDF_ALG_HKDF_SHA3_256 = 'hkdf-sha3-256';
export const KDF_ALG_KMAC256 = 'kmac256';
export type KdfAlgName =
  | typeof KDF_ALG_HKDF_SHA256
  | typeof KDF_ALG_HKDF_SHA384
  | typeof KDF_ALG_HKDF_SHA512
  | typeof KDF_ALG_HKDF_SHA3_256
  | typeof KDF_ALG_KMAC256;

// Private-use COSE recipient protected header key for non-default KDF agility
export const COSE_HEADER_KDF_ALG = -65500;
export const COSE_KDF_ID_HKDF_SHA256 = 1;
export const COSE_KDF_ID_HKDF_SHA3_256 = 2;
export const COSE_KDF_ID_KMAC256 = 3;
export const COSE_KDF_ID_HKDF_SHA384 = 4;
export const COSE_KDF_ID_HKDF_SHA512 = 5;

// ============================================================================
// 2. 4-Stage Lifecycle Policy & Transitive Family Meet
// ============================================================================

export type CryptoFamily =
  | 'sha2'
  | 'sha3'
  | 'blake3'
  | 'aes'
  | 'camellia'
  | 'chacha20'
  | 'ecdsaP256'
  | 'ecdhP256'
  | 'mlKem'
  | 'x25519'
  | 'mlDsa'
  | 'fnDsa'
  | 'slhDsa';

export const ALL_CRYPTO_FAMILIES: readonly CryptoFamily[] = [
  'sha2',
  'sha3',
  'blake3',
  'aes',
  'camellia',
  'chacha20',
  'ecdsaP256',
  'ecdhP256',
  'mlKem',
  'x25519',
  'mlDsa',
  'fnDsa',
  'slhDsa',
];

export type LifecycleState = 'preferred' | 'allowed' | 'verify-only' | 'denied';

const VALID_LIFECYCLE_STATES = new Set<string>(['preferred', 'allowed', 'verify-only', 'denied']);
const VALID_CRYPTO_FAMILIES = new Set<string>(ALL_CRYPTO_FAMILIES);

export interface AgilityPolicy {
  families: Record<CryptoFamily, LifecycleState>;
  /** Minimum NIST post-quantum security category required (0 = no floor, 5 = CNSA 2.0). */
  minQuantumSecurityLevel?: number;
}

export interface CryptoCapabilities {
  aead?: AeadAlgName[];
  hash?: HashAlgName[];
  kdf?: KdfAlgName[];
}

/**
 * Production-safe default agility policy:
 * - Finalized, cross-SDK-interoperable algorithms are enabled (`preferred` / `allowed`).
 * - Draft standards (`fnDsa`: FIPS 206 draft, divergent TS vs Rust encodings) and
 *   PoC table-driven software ciphers (`camellia`: cache-timing risk without bitslicing)
 *   default to `denied` and must be explicitly opted into via Fire Drill or custom policies.
 * - Unimplemented reserved families (`blake3`) default to `denied`.
 */
export const DEFAULT_AGILITY_POLICY: AgilityPolicy = {
  families: {
    sha2: 'preferred',
    sha3: 'allowed',
    blake3: 'denied',
    aes: 'preferred',
    camellia: 'denied',
    chacha20: 'allowed',
    ecdsaP256: 'allowed',
    ecdhP256: 'allowed',
    mlKem: 'preferred',
    x25519: 'preferred',
    mlDsa: 'preferred',
    fnDsa: 'denied',
    slhDsa: 'allowed',
  },
  minQuantumSecurityLevel: 0,
};

export function createAgilityPolicy(
  overrides: Partial<Record<CryptoFamily, LifecycleState>>,
  options?: { minQuantumSecurityLevel?: number },
): AgilityPolicy {
  return {
    families: {
      ...DEFAULT_AGILITY_POLICY.families,
      ...overrides,
    },
    minQuantumSecurityLevel: options?.minQuantumSecurityLevel ?? 0,
  };
}

/** Fire Drill 1: ES256 verify-only phase-out (blocks new ES256, keeps KeySuccessionCert verification). */
export function createEs256VerifyOnlyFireDrillPolicy(): AgilityPolicy {
  return createAgilityPolicy({
    ecdsaP256: 'verify-only',
    fnDsa: 'preferred',
    mlDsa: 'preferred',
    sha3: 'preferred',
  });
}

/** Fire Drill 2: SHA-2 kill switch (transitively blocks SHA-256, HKDF-SHA256, ES256, ECDH-ES+HKDF-256, SLH-DSA-SHA2-128f). */
export function createSha2KillSwitchFireDrillPolicy(
  mode: 'verify-only' | 'denied' = 'denied',
): AgilityPolicy {
  return createAgilityPolicy({
    sha2: mode,
    sha3: 'preferred',
    fnDsa: 'preferred',
    mlDsa: 'preferred',
  });
}

/** Fire Drill 3: AES kill switch (automatically fails over to Camellia-256-GCM or ChaCha20-Poly1305). */
export function createAesKillSwitchFireDrillPolicy(): AgilityPolicy {
  return createAgilityPolicy({
    aes: 'denied',
    camellia: 'preferred',
    chacha20: 'allowed',
  });
}

/**
 * NSA CNSA 2.0 strict profile: AES-256-GCM, SHA-384/SHA-512, HKDF-SHA384/512, ML-KEM-1024, ML-DSA-87.
 * Enforces NIST Security Category 5 (`minQuantumSecurityLevel = 5`) and denies classical/Cat. 1–3 suites.
 */
export function createCnsa2Policy(): AgilityPolicy {
  return createAgilityPolicy(
    {
      sha2: 'preferred',
      sha3: 'allowed', // Required internally by ML-DSA-87 / ML-KEM-1024 (SHAKE256); SHA3-256 & KMAC256 blocked by Cat. 5 floor
      blake3: 'denied',
      aes: 'preferred',
      camellia: 'denied',
      chacha20: 'denied',
      ecdsaP256: 'denied',
      ecdhP256: 'denied',
      mlKem: 'preferred',
      x25519: 'denied',
      mlDsa: 'preferred',
      fnDsa: 'denied',
      slhDsa: 'denied',
    },
    { minQuantumSecurityLevel: 5 },
  );
}

/**
 * Parses an external agility policy from a named profile or JSON configuration string
 * (NIST CSWP 39 Policy/Mechanism separation). Fails closed on unknown families or states.
 */
export function parseAgilityPolicy(input: string | AgilityPolicy): AgilityPolicy {
  if (typeof input === 'object' && input !== null) {
    return validateAgilityPolicyObject(input);
  }
  const trimmed = input.trim();
  if (!trimmed) {
    throw new Error('Empty agility policy specification');
  }
  switch (trimmed.toLowerCase()) {
    case 'default':
      return createAgilityPolicy({});
    case 'cnsa-2.0':
    case 'cnsa2':
      return createCnsa2Policy();
    case 'es256-verify-only':
      return createEs256VerifyOnlyFireDrillPolicy();
    case 'sha2-kill-switch':
      return createSha2KillSwitchFireDrillPolicy('denied');
    case 'sha2-verify-only':
      return createSha2KillSwitchFireDrillPolicy('verify-only');
    case 'aes-kill-switch':
      return createAesKillSwitchFireDrillPolicy();
    default:
      break;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch (err) {
    throw new Error(`Invalid agility policy profile or JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  return validateAgilityPolicyObject(parsed);
}

function validateAgilityPolicyObject(raw: unknown): AgilityPolicy {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    throw new Error('Agility policy must be a JSON object');
  }
  const obj = raw as Record<string, unknown>;
  const overrides: Partial<Record<CryptoFamily, LifecycleState>> = {};
  if (obj.families !== undefined) {
    if (!obj.families || typeof obj.families !== 'object' || Array.isArray(obj.families)) {
      throw new Error('Agility policy "families" must be an object');
    }
    for (const [k, v] of Object.entries(obj.families as Record<string, unknown>)) {
      if (!VALID_CRYPTO_FAMILIES.has(k)) {
        throw new Error(`Unknown crypto family in agility policy: ${k}`);
      }
      if (typeof v !== 'string' || !VALID_LIFECYCLE_STATES.has(v)) {
        throw new Error(`Invalid lifecycle state for family "${k}": ${String(v)}`);
      }
      overrides[k as CryptoFamily] = v as LifecycleState;
    }
  }
  let minQuantumSecurityLevel = 0;
  if (obj.minQuantumSecurityLevel !== undefined) {
    if (
      typeof obj.minQuantumSecurityLevel !== 'number'
      || !Number.isInteger(obj.minQuantumSecurityLevel)
      || obj.minQuantumSecurityLevel < 0
      || obj.minQuantumSecurityLevel > 5
    ) {
      throw new Error(`Invalid minQuantumSecurityLevel: ${String(obj.minQuantumSecurityLevel)}`);
    }
    minQuantumSecurityLevel = obj.minQuantumSecurityLevel;
  }
  return createAgilityPolicy(overrides, { minQuantumSecurityLevel });
}

export function canMintState(state: LifecycleState): boolean {
  return state === 'preferred' || state === 'allowed';
}

export function canVerifyState(state: LifecycleState): boolean {
  return state === 'preferred' || state === 'allowed' || state === 'verify-only';
}

export function minLifecycleState(a: LifecycleState, b: LifecycleState): LifecycleState {
  if (a === 'denied' || b === 'denied') return 'denied';
  if (a === 'verify-only' || b === 'verify-only') return 'verify-only';
  if (a === 'allowed' || b === 'allowed') return 'allowed';
  return 'preferred';
}

export function effectiveLifecycleState(
  policy: AgilityPolicy,
  families: readonly CryptoFamily[],
  quantumSecurityLevel?: number,
): LifecycleState {
  if (families.length === 0) return 'denied';
  let acc: LifecycleState = 'preferred';
  for (const f of families) {
    acc = minLifecycleState(acc, policy.families[f] ?? 'denied');
  }
  const minLevel = policy.minQuantumSecurityLevel ?? 0;
  if (minLevel > 0 && quantumSecurityLevel !== undefined && quantumSecurityLevel < minLevel) {
    return 'denied';
  }
  return acc;
}

export function algorithmQuantumSecurityLevel(alg: string): number {
  switch (alg) {
    case 'AES-256-GCM':
    case 'Camellia-256-GCM':
    case 'ChaCha20-Poly1305':
    case 'AES256GCM+Camellia256GCM':
    case 'ML-KEM-1024':
    case 'ML-DSA-87':
    case 'SLH-DSA-SHA2-256f':
    case 'SLH-DSA-SHAKE-256f':
    case 'sha-384':
    case 'sha-512':
    case 'hkdf-sha384':
    case 'hkdf-sha512':
      return 5;
    case 'X-Wing':
    case 'ML-KEM-768':
    case 'ML-DSA-65':
    case 'kmac256': // 32-byte KDF/MAC output; non-CNSA-2.0 (excluded by Cat. 5 floor)
      return 3;
    case 'sha-256':
    case 'sha3-256':
    case 'hkdf-sha256':
    case 'hkdf-sha3-256':
      return 2;
    case 'FN-DSA-512':
    case 'SLH-DSA-SHA2-128f':
    case 'SLH-DSA-SHAKE-128f':
      return 1;
    default:
      return 0;
  }
}

export function signingAlgFamilies(alg: string): readonly CryptoFamily[] {
  switch (alg) {
    case 'ES256':
      return ['ecdsaP256', 'sha2'];
    case 'SLH-DSA-SHA2-128f':
    case 'SLH-DSA-SHA2-256f':
      return ['slhDsa', 'sha2'];
    case 'SLH-DSA-SHAKE-128f':
    case 'SLH-DSA-SHAKE-256f':
      return ['slhDsa', 'sha3'];
    case 'FN-DSA-512':
      return ['fnDsa', 'sha3'];
    case 'ML-DSA-65':
    case 'ML-DSA-87':
      return ['mlDsa', 'sha3'];
    default:
      return [];
  }
}

export function kemAlgFamilies(alg: string): readonly CryptoFamily[] {
  switch (alg) {
    case 'ML-KEM-1024':
      return ['mlKem', 'sha3'];
    case 'X-Wing':
      return ['mlKem', 'x25519', 'sha3'];
    case 'ECDH-ES+HKDF-256':
      return ['ecdhP256', 'sha2'];
    default:
      return [];
  }
}

export function hashAlgFamilies(alg: HashAlgName): readonly CryptoFamily[] {
  switch (alg) {
    case HASH_ALG_SHA256:
    case HASH_ALG_SHA384:
    case HASH_ALG_SHA512:
      return ['sha2'];
    case HASH_ALG_SHA3_256:
      return ['sha3'];
  }
}

export function kdfAlgFamilies(alg: KdfAlgName): readonly CryptoFamily[] {
  switch (alg) {
    case KDF_ALG_HKDF_SHA256:
    case KDF_ALG_HKDF_SHA384:
    case KDF_ALG_HKDF_SHA512:
      return ['sha2'];
    case KDF_ALG_HKDF_SHA3_256:
    case KDF_ALG_KMAC256:
      return ['sha3'];
  }
}

export function aeadAlgFamilies(alg: AeadAlgName): readonly CryptoFamily[] {
  switch (alg) {
    case AEAD_ALG_AES_256_GCM:
      return ['aes'];
    case AEAD_ALG_CAMELLIA_256_GCM:
      return ['camellia'];
    case AEAD_ALG_CHACHA20_POLY1305:
      return ['chacha20'];
    case AEAD_ALG_AES_CAMELLIA_CASCADE:
      return ['aes', 'camellia', 'sha3']; // Subkeys derived via KMAC256
  }
}

/** Resolves all transitive crypto families for any known protocol algorithm name. */
export function algorithmFamilies(alg: string): readonly CryptoFamily[] {
  const sig = signingAlgFamilies(alg);
  if (sig.length > 0) return sig;
  const kem = kemAlgFamilies(alg);
  if (kem.length > 0) return kem;
  if (alg === HASH_ALG_SHA256 || alg === HASH_ALG_SHA384 || alg === HASH_ALG_SHA512 || alg === HASH_ALG_SHA3_256) {
    return hashAlgFamilies(alg);
  }
  if (
    alg === KDF_ALG_HKDF_SHA256
    || alg === KDF_ALG_HKDF_SHA384
    || alg === KDF_ALG_HKDF_SHA512
    || alg === KDF_ALG_HKDF_SHA3_256
    || alg === KDF_ALG_KMAC256
  ) {
    return kdfAlgFamilies(alg);
  }
  if (
    alg === AEAD_ALG_AES_256_GCM
    || alg === AEAD_ALG_CAMELLIA_256_GCM
    || alg === AEAD_ALG_CHACHA20_POLY1305
    || alg === AEAD_ALG_AES_CAMELLIA_CASCADE
  ) {
    return aeadAlgFamilies(alg);
  }
  return [];
}

/**
 * Evaluates the effective lifecycle state of a named algorithm, always enforcing
 * both transitive family meet and `minQuantumSecurityLevel`.
 */
export function effectiveAlgorithmState(policy: AgilityPolicy, alg: string): LifecycleState {
  return effectiveLifecycleState(policy, algorithmFamilies(alg), algorithmQuantumSecurityLevel(alg));
}

export function selectBestAlgorithmByPolicy<T>(
  policy: AgilityPolicy,
  candidates: readonly T[],
  familiesOf: (item: T) => readonly CryptoFamily[],
  quantumLevelOf?: (item: T) => number,
): T | null {
  for (const item of candidates) {
    if (effectiveLifecycleState(policy, familiesOf(item), quantumLevelOf?.(item)) === 'preferred') {
      return item;
    }
  }
  for (const item of candidates) {
    if (effectiveLifecycleState(policy, familiesOf(item), quantumLevelOf?.(item)) === 'allowed') {
      return item;
    }
  }
  return null;
}

// ============================================================================
// 3. Algorithm Usage Telemetry & Sunsetting Readiness (RFC 7696 / NIST CSWP 39)
// ============================================================================

export type CryptoTelemetryCategory = 'kem' | 'signing' | 'aead' | 'kdf' | 'hash';

export interface CryptoTelemetrySnapshot {
  total_observations: number;
  by_category: Record<CryptoTelemetryCategory, Record<string, number>>;
  verify_only_observations: number;
  denied_observations: number;
  quantum_vulnerable_observations: number;
  sunset_ready_families: CryptoFamily[];
}

export interface ExternalStandardDependency {
  id: string;
  component: string;
  algorithm: string;
  status: 'external-standard-fixed';
  mitigation: string;
}

/**
 * External-standard-fixed cryptographic dependencies tracked for NSA / OMB M-26-15
 * PQC readiness reporting (cannot be unilaterally swapped until upstream standards update).
 */
export const DEFAULT_EXTERNAL_STANDARD_DEPENDENCIES: readonly ExternalStandardDependency[] = [
  {
    id: 'webauthn-passkey-p256',
    component: 'WebAuthn / FIDO2 Passkey Assertion & PRF',
    algorithm: 'ES256 (ECDSA P-256)',
    status: 'external-standard-fixed',
    mitigation:
      'Client-side Vault wrapping uses 256-bit symmetric AES-256-GCM/Camellia-256-GCM with optional PQC recovery key; track FIDO2/WebAuthn PQC authenticator rollout.',
  },
  {
    id: 'tls-server-certificate-chain',
    component: 'Edge / Transport PKI Certificates',
    algorithm: 'TLS 1.3 + X25519MLKEM768 hybrid KEX (classical leaf/CA certs until WebPKI PQC)',
    status: 'external-standard-fixed',
    mitigation:
      'End-to-end COSE envelopes use ML-KEM-1024 / X-Wing + ML-DSA-87 / SLH-DSA-256f independently of transport PKI.',
  },
];

/**
 * Lightweight in-memory observer tracking cryptographic algorithm usage so operators
 * can measure migration progress and determine when a `verify-only` family is safe to sunset.
 */
export class CryptoAlgorithmTelemetry {
  private readonly counts: Record<CryptoTelemetryCategory, Map<string, number>> = {
    kem: new Map(),
    signing: new Map(),
    aead: new Map(),
    kdf: new Map(),
    hash: new Map(),
  };

  record(category: CryptoTelemetryCategory, alg: string): void {
    const map = this.counts[category];
    map.set(alg, (map.get(alg) ?? 0) + 1);
  }

  reset(): void {
    for (const map of Object.values(this.counts)) {
      map.clear();
    }
  }

  canSunsetFamily(family: CryptoFamily, policy: AgilityPolicy): boolean {
    if (policy.families[family] !== 'verify-only') return false;
    for (const map of Object.values(this.counts)) {
      for (const [alg, count] of map.entries()) {
        if (count > 0 && algorithmFamilies(alg).includes(family)) {
          return false;
        }
      }
    }
    return true;
  }

  snapshot(policy: AgilityPolicy = DEFAULT_AGILITY_POLICY): CryptoTelemetrySnapshot {
    let total = 0;
    let verifyOnly = 0;
    let denied = 0;
    let quantumVulnerable = 0;
    const byCategory: Record<CryptoTelemetryCategory, Record<string, number>> = {
      kem: {},
      signing: {},
      aead: {},
      kdf: {},
      hash: {},
    };
    for (const cat of Object.keys(this.counts) as CryptoTelemetryCategory[]) {
      for (const [alg, count] of this.counts[cat].entries()) {
        byCategory[cat][alg] = count;
        total += count;
        const st = effectiveAlgorithmState(policy, alg);
        if (st === 'verify-only') verifyOnly += count;
        else if (st === 'denied') denied += count;
        if (algorithmQuantumSecurityLevel(alg) === 0) {
          quantumVulnerable += count;
        }
      }
    }
    const sunsetReady = ALL_CRYPTO_FAMILIES.filter((f) => this.canSunsetFamily(f, policy));
    return {
      total_observations: total,
      by_category: byCategory,
      verify_only_observations: verifyOnly,
      denied_observations: denied,
      quantum_vulnerable_observations: quantumVulnerable,
      sunset_ready_families: sunsetReady,
    };
  }
}

// ============================================================================
// 4. HASH_PROVIDERS, TaggedDigest & Audit Chain Epoch Transitions
// ============================================================================

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export interface HashProvider {
  algName: HashAlgName;
  families: readonly CryptoFamily[];
  hexLength: number;
  digest(bytes: Uint8Array): Promise<Uint8Array>;
  digestHex(bytes: Uint8Array): Promise<string>;
}

export const HASH_PROVIDERS: readonly HashProvider[] = [
  {
    algName: HASH_ALG_SHA256,
    families: ['sha2'],
    hexLength: 64,
    async digest(bytes: Uint8Array): Promise<Uint8Array> {
      return new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes)));
    },
    async digestHex(bytes: Uint8Array): Promise<string> {
      return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes))));
    },
  },
  {
    algName: HASH_ALG_SHA384,
    families: ['sha2'],
    hexLength: 96,
    async digest(bytes: Uint8Array): Promise<Uint8Array> {
      return new Uint8Array(await crypto.subtle.digest('SHA-384', toArrayBuffer(bytes)));
    },
    async digestHex(bytes: Uint8Array): Promise<string> {
      return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-384', toArrayBuffer(bytes))));
    },
  },
  {
    algName: HASH_ALG_SHA512,
    families: ['sha2'],
    hexLength: 128,
    async digest(bytes: Uint8Array): Promise<Uint8Array> {
      return new Uint8Array(await crypto.subtle.digest('SHA-512', toArrayBuffer(bytes)));
    },
    async digestHex(bytes: Uint8Array): Promise<string> {
      return bytesToHex(new Uint8Array(await crypto.subtle.digest('SHA-512', toArrayBuffer(bytes))));
    },
  },
  {
    algName: HASH_ALG_SHA3_256,
    families: ['sha3'],
    hexLength: 64,
    async digest(bytes: Uint8Array): Promise<Uint8Array> {
      return sha3_256(bytes);
    },
    async digestHex(bytes: Uint8Array): Promise<string> {
      return bytesToHex(sha3_256(bytes));
    },
  },
];

export const HASH_BY_ALG_NAME = new Map<HashAlgName, HashProvider>(
  HASH_PROVIDERS.map((p) => [p.algName, p]),
);

export interface TaggedDigest {
  alg: HashAlgName;
  value: string;
}

const HEX_64_RE = /^[a-f0-9]{64}$/;
const LOWER_HEX_RE = /^[a-f0-9]+$/;

function isValidHexForAlg(alg: HashAlgName, value: string): boolean {
  const provider = HASH_BY_ALG_NAME.get(alg);
  if (!provider) return false;
  return value.length === provider.hexLength && LOWER_HEX_RE.test(value);
}

export function formatTaggedDigest(digest: TaggedDigest): string {
  return `${digest.alg}:${digest.value}`;
}

export function parseTaggedDigest(input: string | TaggedDigest): TaggedDigest {
  if (typeof input === 'object' && input !== null) {
    if (!isValidHexForAlg(input.alg, input.value)) {
      throw new Error(`Invalid TaggedDigest: ${JSON.stringify(input)}`);
    }
    return { alg: input.alg, value: input.value };
  }
  if (HEX_64_RE.test(input)) {
    // Backward compatibility: bare 64-hex defaults to sha-256
    return { alg: HASH_ALG_SHA256, value: input };
  }
  const idx = input.indexOf(':');
  if (idx <= 0) {
    throw new Error(`Malformed TaggedDigest string: ${input}`);
  }
  const alg = input.slice(0, idx) as HashAlgName;
  const value = input.slice(idx + 1);
  if (!isValidHexForAlg(alg, value)) {
    throw new Error(`Unsupported or malformed TaggedDigest: ${input}`);
  }
  return { alg, value };
}

export async function computeTaggedDigest(
  bytes: Uint8Array,
  alg: HashAlgName,
  policy?: AgilityPolicy,
): Promise<TaggedDigest> {
  const provider = HASH_BY_ALG_NAME.get(alg);
  if (!provider) throw new Error(`Unsupported hash algorithm: ${alg}`);
  if (policy && !canMintState(effectiveAlgorithmState(policy, alg))) {
    throw new Error(`Hash algorithm ${alg} is not permitted for minting under active agility policy`);
  }
  return { alg, value: await provider.digestHex(bytes) };
}

export function verifyTaggedDigest(
  policy: AgilityPolicy,
  claimed: TaggedDigest,
  expected: TaggedDigest,
): boolean {
  const provider = HASH_BY_ALG_NAME.get(claimed.alg);
  if (!provider) return false;
  if (!canVerifyState(effectiveAlgorithmState(policy, claimed.alg))) {
    return false;
  }
  if (claimed.alg !== expected.alg) return false;
  return claimed.value === expected.value;
}

export interface AgileAuditEntry {
  seq: number;
  hash_alg: HashAlgName;
  prev_digest: TaggedDigest;
  payload: Record<string, unknown>;
  entry_digest: TaggedDigest;
}

export async function createAgileAuditEntry(input: {
  seq: number;
  hashAlg: HashAlgName;
  prevDigest: TaggedDigest;
  payload: Record<string, unknown>;
  policy?: AgilityPolicy;
}): Promise<AgileAuditEntry> {
  const canonical = new TextEncoder().encode(
    JSON.stringify({
      seq: input.seq,
      hash_alg: input.hashAlg,
      prev_digest: formatTaggedDigest(input.prevDigest),
      payload: input.payload,
    }),
  );
  const entry_digest = await computeTaggedDigest(canonical, input.hashAlg, input.policy);
  return {
    seq: input.seq,
    hash_alg: input.hashAlg,
    prev_digest: input.prevDigest,
    payload: input.payload,
    entry_digest,
  };
}

export async function verifyAgileAuditTransitionLink(
  policy: AgilityPolicy,
  prevEntry: AgileAuditEntry,
  nextEntry: AgileAuditEntry,
): Promise<boolean> {
  if (nextEntry.seq !== prevEntry.seq + 1) return false;
  const nextProvider = HASH_BY_ALG_NAME.get(nextEntry.hash_alg);
  if (!nextProvider) return false;
  if (!canVerifyState(effectiveAlgorithmState(policy, nextEntry.hash_alg))) return false;
  if (!verifyTaggedDigest(policy, nextEntry.prev_digest, prevEntry.entry_digest)) return false;

  const recomputedCanonical = new TextEncoder().encode(
    JSON.stringify({
      seq: nextEntry.seq,
      hash_alg: nextEntry.hash_alg,
      prev_digest: formatTaggedDigest(nextEntry.prev_digest),
      payload: nextEntry.payload,
    }),
  );
  const recomputed: TaggedDigest = {
    alg: nextEntry.hash_alg,
    value: await nextProvider.digestHex(recomputedCanonical),
  };
  return verifyTaggedDigest(policy, nextEntry.entry_digest, recomputed);
}

// ============================================================================
// 5. KDF_PROVIDERS (HKDF-SHA256/384/512, HKDF-SHA3-256, KMAC256)
// ============================================================================

export interface KdfProvider {
  algName: KdfAlgName;
  coseKdfId: number;
  families: readonly CryptoFamily[];
  deriveBytes(ikm: Uint8Array, salt: Uint8Array, info: Uint8Array, length: number): Promise<Uint8Array>;
}

export const KDF_PROVIDERS: readonly KdfProvider[] = [
  {
    algName: KDF_ALG_HKDF_SHA256,
    coseKdfId: COSE_KDF_ID_HKDF_SHA256,
    families: ['sha2'],
    async deriveBytes(ikm, salt, info, length): Promise<Uint8Array> {
      const actualSalt = salt.length > 0 ? salt : new Uint8Array(32);
      const baseKey = await crypto.subtle.importKey('raw', toArrayBuffer(ikm), 'HKDF', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-256',
          salt: toArrayBuffer(actualSalt),
          info: toArrayBuffer(info),
        },
        baseKey,
        length * 8,
      );
      return new Uint8Array(bits);
    },
  },
  {
    algName: KDF_ALG_HKDF_SHA384,
    coseKdfId: COSE_KDF_ID_HKDF_SHA384,
    families: ['sha2'],
    async deriveBytes(ikm, salt, info, length): Promise<Uint8Array> {
      const actualSalt = salt.length > 0 ? salt : new Uint8Array(48);
      const baseKey = await crypto.subtle.importKey('raw', toArrayBuffer(ikm), 'HKDF', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-384',
          salt: toArrayBuffer(actualSalt),
          info: toArrayBuffer(info),
        },
        baseKey,
        length * 8,
      );
      return new Uint8Array(bits);
    },
  },
  {
    algName: KDF_ALG_HKDF_SHA512,
    coseKdfId: COSE_KDF_ID_HKDF_SHA512,
    families: ['sha2'],
    async deriveBytes(ikm, salt, info, length): Promise<Uint8Array> {
      const actualSalt = salt.length > 0 ? salt : new Uint8Array(64);
      const baseKey = await crypto.subtle.importKey('raw', toArrayBuffer(ikm), 'HKDF', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        {
          name: 'HKDF',
          hash: 'SHA-512',
          salt: toArrayBuffer(actualSalt),
          info: toArrayBuffer(info),
        },
        baseKey,
        length * 8,
      );
      return new Uint8Array(bits);
    },
  },
  {
    algName: KDF_ALG_HKDF_SHA3_256,
    coseKdfId: COSE_KDF_ID_HKDF_SHA3_256,
    families: ['sha3'],
    async deriveBytes(ikm, salt, info, length): Promise<Uint8Array> {
      return hkdfSha3_256(ikm, salt, info, length);
    },
  },
  {
    algName: KDF_ALG_KMAC256,
    coseKdfId: COSE_KDF_ID_KMAC256,
    families: ['sha3'],
    async deriveBytes(ikm, salt, info, length): Promise<Uint8Array> {
      const data = new Uint8Array(salt.length + info.length);
      data.set(salt, 0);
      data.set(info, salt.length);
      return kmac256(ikm, data, length, new TextEncoder().encode('sorane.delivery.kdf.v3'));
    },
  },
];

export const KDF_BY_ALG_NAME = new Map<KdfAlgName, KdfProvider>(
  KDF_PROVIDERS.map((p) => [p.algName, p]),
);
export const KDF_BY_COSE_ID = new Map<number, KdfProvider>(
  KDF_PROVIDERS.map((p) => [p.coseKdfId, p]),
);

// ============================================================================
// 6. AEAD_PROVIDERS Registry (AES-256-GCM, Camellia-256-GCM, ChaCha20-Poly1305, Cascade)
// ============================================================================

export interface AeadProvider {
  algName: AeadAlgName;
  coseAlgId: number;
  families: readonly CryptoFamily[];
  keyBytes: number;
  ivBytes: number;
  tagBytes: number;
  encrypt(key: Uint8Array, iv: Uint8Array, plaintext: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
  decrypt(key: Uint8Array, iv: Uint8Array, ciphertext: Uint8Array, aad: Uint8Array): Promise<Uint8Array>;
}

async function aes256GcmEncrypt(
  key: Uint8Array,
  iv: Uint8Array,
  plaintext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', toArrayBuffer(key), { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
  return new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      cryptoKey,
      toArrayBuffer(plaintext),
    ),
  );
}

async function aes256GcmDecrypt(
  key: Uint8Array,
  iv: Uint8Array,
  ciphertext: Uint8Array,
  aad: Uint8Array,
): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey('raw', toArrayBuffer(key), { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(aad) },
      cryptoKey,
      toArrayBuffer(ciphertext),
    ),
  );
}

function deriveCascadeSubkeys(masterKey: Uint8Array): { aesKey: Uint8Array; camelliaKey: Uint8Array } {
  const expanded = kmac256(
    masterKey,
    new TextEncoder().encode('sorane.cascade.aes-camellia.v1'),
    64,
    new TextEncoder().encode('sorane.aead.cascade'),
  );
  return {
    aesKey: expanded.subarray(0, 32),
    camelliaKey: expanded.subarray(32, 64),
  };
}

export const AEAD_PROVIDERS: readonly AeadProvider[] = [
  {
    algName: AEAD_ALG_AES_256_GCM,
    coseAlgId: COSE_ALG_A256GCM_ID,
    families: ['aes'],
    keyBytes: 32,
    ivBytes: 12,
    tagBytes: 16,
    encrypt: aes256GcmEncrypt,
    decrypt: aes256GcmDecrypt,
  },
  {
    algName: AEAD_ALG_CAMELLIA_256_GCM,
    coseAlgId: COSE_ALG_CAMELLIA_256_GCM,
    families: ['camellia'],
    keyBytes: 32,
    ivBytes: 12,
    tagBytes: 16,
    async encrypt(key, iv, plaintext, aad): Promise<Uint8Array> {
      return camellia256GcmEncrypt(key, iv, plaintext, aad);
    },
    async decrypt(key, iv, ciphertext, aad): Promise<Uint8Array> {
      return camellia256GcmDecrypt(key, iv, ciphertext, aad);
    },
  },
  {
    algName: AEAD_ALG_CHACHA20_POLY1305,
    coseAlgId: COSE_ALG_CHACHA20_POLY1305,
    families: ['chacha20'],
    keyBytes: 32,
    ivBytes: 12,
    tagBytes: 16,
    async encrypt(key, iv, plaintext, aad): Promise<Uint8Array> {
      return chacha20Poly1305Encrypt(key, iv, plaintext, aad);
    },
    async decrypt(key, iv, ciphertext, aad): Promise<Uint8Array> {
      return chacha20Poly1305Decrypt(key, iv, ciphertext, aad);
    },
  },
  {
    algName: AEAD_ALG_AES_CAMELLIA_CASCADE,
    coseAlgId: COSE_ALG_AES_CAMELLIA_CASCADE,
    families: ['aes', 'camellia', 'sha3'],
    keyBytes: 32,
    ivBytes: 12,
    tagBytes: 32,
    async encrypt(key, iv, plaintext, aad): Promise<Uint8Array> {
      const { aesKey, camelliaKey } = deriveCascadeSubkeys(key);
      const inner = await aes256GcmEncrypt(aesKey, iv, plaintext, aad);
      return camellia256GcmEncrypt(camelliaKey, iv, inner, aad);
    },
    async decrypt(key, iv, ciphertext, aad): Promise<Uint8Array> {
      const { aesKey, camelliaKey } = deriveCascadeSubkeys(key);
      const inner = camellia256GcmDecrypt(camelliaKey, iv, ciphertext, aad);
      return aes256GcmDecrypt(aesKey, iv, inner, aad);
    },
  },
];

export const AEAD_BY_ALG_NAME = new Map<AeadAlgName, AeadProvider>(
  AEAD_PROVIDERS.map((p) => [p.algName, p]),
);
export const AEAD_BY_COSE_ALG = new Map<number, AeadProvider>(
  AEAD_PROVIDERS.map((p) => [p.coseAlgId, p]),
);
