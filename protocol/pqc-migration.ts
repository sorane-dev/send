// SPDX-License-Identifier: MIT OR Apache-2.0
// One-click PQC identity migration (KeySuccessionCert + ML-DSA-65 / X-Wing manifest)
// and organization-wide Post-Quantum Cryptography (PQC) readiness audit helpers.

import {
  AEAD_ALG_AES_256_GCM,
  HASH_ALG_SHA384,
  HASH_ALG_SHA512,
  KDF_ALG_HKDF_SHA384,
  KDF_ALG_HKDF_SHA512,
  type CryptoCapabilities,
} from './crypto-agility.js';
import {
  createKeySuccessionCert,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  type DeliverySigningAlg,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
} from './delivery-envelope.js';
import {
  ENCRYPTION_ALG_ML_KEM_1024,
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  publicJwkFromDidJwk,
  type EndpointManifest,
  type KeySuccessionCert,
  type ManifestEncryptionKey,
} from './delivery-verify.js';

export type PqcSigningAlg = Exclude<DeliverySigningAlg, typeof SIGNING_ALG_ES256>;
export type PqcEncryptionAlg = typeof ENCRYPTION_ALG_XWING | typeof ENCRYPTION_ALG_ML_KEM_1024;
export type PqcMigrationProfile = 'standard-pqc' | 'cnsa-2.0';
export type GeneratedSigningKeyPair = Awaited<ReturnType<typeof generateSigningKeyPair>>;
export type GeneratedEncryptionKeyPair = Awaited<ReturnType<typeof generateEncryptionKeyPair>>;

const PQC_SIGNING_ALGS = new Set<string>([
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  'FN-DSA-512',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHAKE-128f',
  'SLH-DSA-SHA2-256f',
  'SLH-DSA-SHAKE-256f',
]);

const PQC_ENCRYPTION_ALGS = new Set<string>([
  ENCRYPTION_ALG_XWING,
  ENCRYPTION_ALG_ML_KEM_1024,
]);

export interface MigrateIdentityToPqcInput {
  oldPrivateJwk: DeliverySigningPrivateJwk;
  oldPublicJwk?: DeliverySigningPublicJwk;
  currentManifest: EndpointManifest;
  /** Target PQC profile: `'standard-pqc'` (ML-DSA-65 + X-Wing) or `'cnsa-2.0'` (ML-DSA-87 + ML-KEM-1024 + SHA-384/512). */
  profile?: PqcMigrationProfile;
  targetSigningAlg?: PqcSigningAlg;
  targetEncryptionAlg?: PqcEncryptionAlg;
  encryptionKeyId?: string;
  requirePqcEncryption?: boolean;
  keepClassicalFallbackEncKey?: boolean;
  nowMs?: number;
}

export interface MigrateIdentityToPqcResult {
  oldDid: string;
  newDid: string;
  oldKeyHash: string;
  newKeyHash: string;
  newSigning: GeneratedSigningKeyPair;
  newEncryption: GeneratedEncryptionKeyPair;
  successionCert: KeySuccessionCert;
  newManifest: EndpointManifest;
}

/**
 * Generates a fresh PQC identity (ML-DSA-65 + X-Wing by default, or ML-DSA-87 + ML-KEM-1024
 * when `profile: 'cnsa-2.0'`), signs a bidirectional `KeySuccessionCert` from the old root key
 * to the new PQC root key, and produces a signed `EndpointManifest` with `require_pqc_encryption: true`
 * ready for `POST /manifests/{old_kh}/succeed`.
 */
export async function migrateIdentityToPqc(
  input: MigrateIdentityToPqcInput,
): Promise<MigrateIdentityToPqcResult> {
  const isCnsa2 = input.profile === 'cnsa-2.0';
  const targetAlg: PqcSigningAlg = input.targetSigningAlg
    ?? (isCnsa2 ? SIGNING_ALG_ML_DSA_87 : SIGNING_ALG_ML_DSA_65);
  if (!PQC_SIGNING_ALGS.has(targetAlg)) {
    throw new Error(`Unsupported PQC target signing algorithm: ${String(targetAlg)}`);
  }
  const targetEncAlg: PqcEncryptionAlg = input.targetEncryptionAlg
    ?? (isCnsa2 ? ENCRYPTION_ALG_ML_KEM_1024 : ENCRYPTION_ALG_XWING);
  if (!PQC_ENCRYPTION_ALGS.has(targetEncAlg)) {
    throw new Error(`Unsupported PQC target encryption algorithm: ${String(targetEncAlg)}`);
  }
  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const newSigning = await generateSigningKeyPair(targetAlg);
  const defaultEncId = targetEncAlg === ENCRYPTION_ALG_ML_KEM_1024 ? '#enc-mlkem1024-1' : '#enc-xwing-1';
  const newEncryption = await generateEncryptionKeyPair(
    input.encryptionKeyId ?? defaultEncId,
    targetEncAlg,
  );

  const successionCert = await createKeySuccessionCert({
    oldPrivateJwk: input.oldPrivateJwk,
    oldPublicJwk: input.oldPublicJwk,
    newPrivateJwk: newSigning.privateJwk,
    newPublicJwk: newSigning.publicJwk,
    issuedAt: nowSec,
  });

  const encryptionKeys: ManifestEncryptionKey[] = [
    {
      id: newEncryption.id,
      alg: newEncryption.alg,
      publicKeyJwk: newEncryption.publicJwk,
      status: 'active',
    },
  ];
  if (input.keepClassicalFallbackEncKey && !isCnsa2) {
    for (const k of input.currentManifest.encryption_keys ?? []) {
      if (!PQC_ENCRYPTION_ALGS.has(k.alg) && k.status !== 'retiring') {
        encryptionKeys.push({ ...k, status: 'active' });
      }
    }
  }

  const cryptoCapabilities: CryptoCapabilities | undefined = isCnsa2
    ? {
        aead: [AEAD_ALG_AES_256_GCM],
        hash: [HASH_ALG_SHA384, HASH_ALG_SHA512],
        kdf: [KDF_ALG_HKDF_SHA384, KDF_ALG_HKDF_SHA512],
      }
    : input.currentManifest.crypto_capabilities;

  const requirePqcEncryption = input.requirePqcEncryption ?? true;
  const newManifest = await createSignedManifest({
    rootPrivateJwk: newSigning.privateJwk,
    rootPublicJwk: newSigning.publicJwk,
    seq: 1,
    encryptionKeys,
    relays: input.currentManifest.relays,
    submissionPolicy: {
      ...(input.currentManifest.submission_policy ?? {}),
      require_pqc_encryption: requirePqcEncryption,
    },
    ...(cryptoCapabilities ? { cryptoCapabilities } : {}),
    now: nowSec,
  });

  const [oldKeyHash, newKeyHash] = await Promise.all([
    keyHashFromDid(successionCert.old_did),
    keyHashFromDid(successionCert.new_did),
  ]);

  return {
    oldDid: successionCert.old_did,
    newDid: successionCert.new_did,
    oldKeyHash,
    newKeyHash,
    newSigning,
    newEncryption,
    successionCert,
    newManifest,
  };
}

export type PqcReadinessGrade = 'A' | 'B' | 'C' | 'D' | 'F';

export interface ManifestPqcAssessment {
  subject_did: string;
  root_signing_alg: string;
  root_signing_pqc: boolean;
  has_pqc_encryption: boolean;
  has_classical_encryption: boolean;
  require_pqc_encryption: boolean;
  delegated_agents_total: number;
  delegated_agents_pqc: number;
  cnsa2_compliant: boolean;
  cnsa2_gaps: string[];
  score: number;
  grade: PqcReadinessGrade;
  risks: string[];
  recommendations: string[];
}

export interface PqcReadinessReport {
  total_manifests: number;
  average_score: number;
  overall_grade: PqcReadinessGrade;
  pqc_encryption_coverage_pct: number;
  pqc_root_signing_coverage_pct: number;
  pqc_policy_enforced_pct: number;
  hndl_vulnerable_count: number;
  cnsa2_compliant_count: number;
  manifests: ManifestPqcAssessment[];
  recommendations: string[];
}

function gradeFromScore(score: number): PqcReadinessGrade {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 55) return 'C';
  if (score >= 35) return 'D';
  return 'F';
}

function detectRootSigningAlg(did: string): string {
  try {
    const jwk = publicJwkFromDidJwk(did) as { kty?: string; crv?: string; alg?: string };
    if (jwk.kty === 'AKP' && typeof jwk.alg === 'string') return jwk.alg;
    if (jwk.kty === 'EC' && jwk.crv === 'P-256') return SIGNING_ALG_ES256;
    return 'unknown';
  } catch {
    return 'unknown';
  }
}

/**
 * Evaluates a single `EndpointManifest` for Post-Quantum readiness (HNDL protection,
 * downgrade resistance via `require_pqc_encryption`, PQC root DID, delegated agent keys,
 * and NSA CNSA 2.0 compliance).
 */
export function assessManifestPqcReadiness(
  manifest: EndpointManifest,
  nowUnixSec: number = Math.floor(Date.now() / 1000),
): ManifestPqcAssessment {
  const rootAlg = detectRootSigningAlg(manifest.subject_did);
  const rootSigningPqc = PQC_SIGNING_ALGS.has(rootAlg);

  const activeEncKeys = (manifest.encryption_keys ?? []).filter((k) => k.status !== 'retiring');
  const hasPqcEncryption = activeEncKeys.some((k) => PQC_ENCRYPTION_ALGS.has(k.alg));
  const hasMlKem1024 = activeEncKeys.some((k) => k.alg === ENCRYPTION_ALG_ML_KEM_1024);
  const hasClassicalEncryption = activeEncKeys.some((k) => !PQC_ENCRYPTION_ALGS.has(k.alg));
  const requirePqcEncryption = manifest.submission_policy?.require_pqc_encryption === true;

  const activeSigningKeys = (manifest.signing_keys ?? []).filter(
    (k) => k.expires_at === undefined || k.expires_at > nowUnixSec,
  );
  const delegatedAgentsTotal = activeSigningKeys.length;
  const delegatedAgentsPqc = activeSigningKeys.filter((k) => PQC_SIGNING_ALGS.has(k.alg)).length;

  let score = 0;
  const risks: string[] = [];
  const recommendations: string[] = [];

  if (hasPqcEncryption) {
    score += 35;
  } else {
    risks.push('HNDL_VULNERABLE: No active PQC encryption key (ML-KEM-1024 or X-Wing) in manifest');
    recommendations.push('Add an active X-Wing (ML-KEM-768 + X25519) or ML-KEM-1024 encryption key to protect against Harvest-Now-Decrypt-Later attacks');
  }

  if (requirePqcEncryption) {
    score += 20;
  } else {
    risks.push('PQC_DOWNGRADE_POSSIBLE: submission_policy.require_pqc_encryption is not enabled');
    recommendations.push('Set submission_policy.require_pqc_encryption = true to block classical-only encryption downgrades');
  }

  if (rootSigningPqc) {
    score += 30;
  } else {
    risks.push(`CLASSICAL_ROOT_DID: Root DID uses ${rootAlg} instead of a PQC signature algorithm`);
    recommendations.push('Use migrateIdentityToPqc() to rotate the root DID to ML-DSA-65 or ML-DSA-87 via KeySuccessionCert');
  }

  if (delegatedAgentsTotal === 0 || delegatedAgentsPqc === delegatedAgentsTotal) {
    score += 15;
  } else {
    const ratio = delegatedAgentsPqc / delegatedAgentsTotal;
    score += Math.round(15 * ratio);
    risks.push(`CLASSICAL_DELEGATED_AGENTS: ${delegatedAgentsTotal - delegatedAgentsPqc} of ${delegatedAgentsTotal} active agent keys are non-PQC`);
    recommendations.push('Rotate delegated AI agent DIDs to ML-DSA-65 or ML-DSA-87');
  }

  if (hasPqcEncryption && hasClassicalEncryption && !requirePqcEncryption) {
    recommendations.push('Retire classical P-256 fallback encryption keys once all senders support PQC KEMs');
  }

  // NSA CNSA 2.0 compliance evaluation (Category 5: ML-DSA-87, ML-KEM-1024, AES-256-GCM, SHA-384/512)
  const cnsa2Gaps: string[] = [];
  if (rootAlg !== SIGNING_ALG_ML_DSA_87) {
    cnsa2Gaps.push(`CNSA2_ROOT_SIGNING: Root DID uses ${rootAlg} (requires ML-DSA-87)`);
  }
  if (!hasMlKem1024) {
    cnsa2Gaps.push('CNSA2_KEM: No active ML-KEM-1024 encryption key in manifest');
  }
  if (hasClassicalEncryption) {
    cnsa2Gaps.push('CNSA2_CLASSICAL_ENC_KEY: Active non-PQC encryption key present');
  }
  const nonMlKem1024PqcKeys = activeEncKeys.filter(
    (k) => PQC_ENCRYPTION_ALGS.has(k.alg) && k.alg !== ENCRYPTION_ALG_ML_KEM_1024,
  );
  if (nonMlKem1024PqcKeys.length > 0) {
    cnsa2Gaps.push(`CNSA2_NON_CAT5_ENC_KEY: Active non-CNSA-2.0 PQC encryption key present (${nonMlKem1024PqcKeys.map((k) => k.alg).join(', ')})`);
  }
  if (!requirePqcEncryption) {
    cnsa2Gaps.push('CNSA2_POLICY: submission_policy.require_pqc_encryption must be true');
  }
  if (activeSigningKeys.some((k) => k.alg !== SIGNING_ALG_ML_DSA_87)) {
    cnsa2Gaps.push('CNSA2_DELEGATED_AGENTS: All active delegated agent keys must use ML-DSA-87');
  }
  const caps = manifest.crypto_capabilities;
  const cnsa2AllowedHashes = new Set<string>([HASH_ALG_SHA384, HASH_ALG_SHA512]);
  const cnsa2AllowedKdfs = new Set<string>([KDF_ALG_HKDF_SHA384, KDF_ALG_HKDF_SHA512]);
  const hasCnsa2Hash = Boolean(caps?.hash?.length && caps.hash.every((h) => cnsa2AllowedHashes.has(h)));
  const hasCnsa2Kdf = Boolean(caps?.kdf?.length && caps.kdf.every((k) => cnsa2AllowedKdfs.has(k)));
  const hasOnlyAes256 = !caps?.aead?.length
    ? true
    : caps.aead.every((a) => a === AEAD_ALG_AES_256_GCM);
  if (!hasCnsa2Hash) {
    cnsa2Gaps.push('CNSA2_HASH: crypto_capabilities.hash must contain only sha-384 and/or sha-512');
  }
  if (!hasCnsa2Kdf) {
    cnsa2Gaps.push('CNSA2_KDF: crypto_capabilities.kdf must contain only hkdf-sha384 and/or hkdf-sha512');
  }
  if (!hasOnlyAes256) {
    cnsa2Gaps.push('CNSA2_AEAD: crypto_capabilities.aead must contain only AES-256-GCM');
  }
  const cnsa2Compliant = cnsa2Gaps.length === 0;

  return {
    subject_did: manifest.subject_did,
    root_signing_alg: rootAlg,
    root_signing_pqc: rootSigningPqc,
    has_pqc_encryption: hasPqcEncryption,
    has_classical_encryption: hasClassicalEncryption,
    require_pqc_encryption: requirePqcEncryption,
    delegated_agents_total: delegatedAgentsTotal,
    delegated_agents_pqc: delegatedAgentsPqc,
    cnsa2_compliant: cnsa2Compliant,
    cnsa2_gaps: cnsa2Gaps,
    score,
    grade: gradeFromScore(score),
    risks,
    recommendations,
  };
}

/**
 * Evaluates an organization's collection of `EndpointManifest`s and returns an aggregate
 * PQC readiness score, grade, coverage metrics, CNSA 2.0 compliance count, and deduplicated recommendations.
 */
export function assessPqcReadiness(manifests: readonly EndpointManifest[]): PqcReadinessReport {
  const assessments = manifests.map(assessManifestPqcReadiness);
  const total = assessments.length;
  if (total === 0) {
    return {
      total_manifests: 0,
      average_score: 0,
      overall_grade: 'F',
      pqc_encryption_coverage_pct: 0,
      pqc_root_signing_coverage_pct: 0,
      pqc_policy_enforced_pct: 0,
      hndl_vulnerable_count: 0,
      cnsa2_compliant_count: 0,
      manifests: [],
      recommendations: ['Publish at least one PQC-enabled EndpointManifest'],
    };
  }
  const avgScore = Math.round(assessments.reduce((sum, a) => sum + a.score, 0) / total);
  const encCount = assessments.filter((a) => a.has_pqc_encryption).length;
  const rootCount = assessments.filter((a) => a.root_signing_pqc).length;
  const policyCount = assessments.filter((a) => a.require_pqc_encryption).length;
  const cnsa2Count = assessments.filter((a) => a.cnsa2_compliant).length;
  const recSet = new Set<string>();
  for (const a of assessments) {
    for (const r of a.recommendations) recSet.add(r);
  }
  return {
    total_manifests: total,
    average_score: avgScore,
    overall_grade: gradeFromScore(avgScore),
    pqc_encryption_coverage_pct: Math.round((encCount / total) * 100),
    pqc_root_signing_coverage_pct: Math.round((rootCount / total) * 100),
    pqc_policy_enforced_pct: Math.round((policyCount / total) * 100),
    hndl_vulnerable_count: total - encCount,
    cnsa2_compliant_count: cnsa2Count,
    manifests: assessments,
    recommendations: Array.from(recSet),
  };
}
