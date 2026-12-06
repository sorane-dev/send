// SPDX-License-Identifier: MIT OR Apache-2.0
// One-click PQC identity migration (KeySuccessionCert + ML-DSA-65 / X-Wing manifest)
// and organization-wide Post-Quantum Cryptography (PQC) readiness audit helpers.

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
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  publicJwkFromDidJwk,
  type EndpointManifest,
  type KeySuccessionCert,
  type ManifestEncryptionKey,
} from './delivery-verify.js';

export type PqcSigningAlg = Exclude<DeliverySigningAlg, typeof SIGNING_ALG_ES256>;
export type GeneratedSigningKeyPair = Awaited<ReturnType<typeof generateSigningKeyPair>>;
export type GeneratedEncryptionKeyPair = Awaited<ReturnType<typeof generateEncryptionKeyPair>>;

const PQC_SIGNING_ALGS = new Set<string>([
  'ML-DSA-65',
  'FN-DSA-512',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHAKE-128f',
]);

export interface MigrateIdentityToPqcInput {
  oldPrivateJwk: DeliverySigningPrivateJwk;
  oldPublicJwk?: DeliverySigningPublicJwk;
  currentManifest: EndpointManifest;
  targetSigningAlg?: PqcSigningAlg;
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
 * Generates a fresh PQC identity (ML-DSA-65 + X-Wing by default), signs a bidirectional
 * `KeySuccessionCert` from the old root key to the new PQC root key, and produces a signed
 * `EndpointManifest` with `require_pqc_encryption: true` ready for `POST /manifests/{old_kh}/succeed`.
 */
export async function migrateIdentityToPqc(
  input: MigrateIdentityToPqcInput,
): Promise<MigrateIdentityToPqcResult> {
  const targetAlg: PqcSigningAlg = input.targetSigningAlg ?? 'ML-DSA-65';
  if (!PQC_SIGNING_ALGS.has(targetAlg)) {
    throw new Error(`Unsupported PQC target signing algorithm: ${String(targetAlg)}`);
  }
  const nowMs = input.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const newSigning = await generateSigningKeyPair(targetAlg);
  const newEncryption = await generateEncryptionKeyPair(
    input.encryptionKeyId ?? '#enc-xwing-1',
    ENCRYPTION_ALG_XWING,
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
  if (input.keepClassicalFallbackEncKey) {
    for (const k of input.currentManifest.encryption_keys ?? []) {
      if (k.alg !== ENCRYPTION_ALG_XWING && k.status !== 'retiring') {
        encryptionKeys.push({ ...k, status: 'active' });
      }
    }
  }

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
 * downgrade resistance via `require_pqc_encryption`, PQC root DID, and delegated agent keys).
 */
export function assessManifestPqcReadiness(
  manifest: EndpointManifest,
  nowUnixSec: number = Math.floor(Date.now() / 1000),
): ManifestPqcAssessment {
  const rootAlg = detectRootSigningAlg(manifest.subject_did);
  const rootSigningPqc = PQC_SIGNING_ALGS.has(rootAlg);

  const activeEncKeys = (manifest.encryption_keys ?? []).filter((k) => k.status !== 'retiring');
  const hasPqcEncryption = activeEncKeys.some((k) => k.alg === ENCRYPTION_ALG_XWING);
  const hasClassicalEncryption = activeEncKeys.some((k) => k.alg !== ENCRYPTION_ALG_XWING);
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
    risks.push('HNDL_VULNERABLE: No active X-Wing hybrid PQC encryption key in manifest');
    recommendations.push('Add an active X-Wing (ML-KEM-768 + X25519) encryption key to protect against Harvest-Now-Decrypt-Later attacks');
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
    recommendations.push('Use migrateIdentityToPqc() to rotate the root DID to ML-DSA-65 via KeySuccessionCert');
  }

  if (delegatedAgentsTotal === 0 || delegatedAgentsPqc === delegatedAgentsTotal) {
    score += 15;
  } else {
    const ratio = delegatedAgentsPqc / delegatedAgentsTotal;
    score += Math.round(15 * ratio);
    risks.push(`CLASSICAL_DELEGATED_AGENTS: ${delegatedAgentsTotal - delegatedAgentsPqc} of ${delegatedAgentsTotal} active agent keys are non-PQC`);
    recommendations.push('Rotate delegated AI agent DIDs to ML-DSA-65 or SLH-DSA-SHA2-128f');
  }

  if (hasPqcEncryption && hasClassicalEncryption && !requirePqcEncryption) {
    recommendations.push('Retire classical P-256 fallback encryption keys once all senders support X-Wing');
  }

  return {
    subject_did: manifest.subject_did,
    root_signing_alg: rootAlg,
    root_signing_pqc: rootSigningPqc,
    has_pqc_encryption: hasPqcEncryption,
    has_classical_encryption: hasClassicalEncryption,
    require_pqc_encryption: requirePqcEncryption,
    delegated_agents_total: delegatedAgentsTotal,
    delegated_agents_pqc: delegatedAgentsPqc,
    score,
    grade: gradeFromScore(score),
    risks,
    recommendations,
  };
}

/**
 * Evaluates an organization's collection of `EndpointManifest`s and returns an aggregate
 * PQC readiness score, grade, coverage metrics, and deduplicated upgrade recommendations.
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
      manifests: [],
      recommendations: ['Publish at least one PQC-enabled EndpointManifest'],
    };
  }
  const avgScore = Math.round(assessments.reduce((sum, a) => sum + a.score, 0) / total);
  const encCount = assessments.filter((a) => a.has_pqc_encryption).length;
  const rootCount = assessments.filter((a) => a.root_signing_pqc).length;
  const policyCount = assessments.filter((a) => a.require_pqc_encryption).length;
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
    manifests: assessments,
    recommendations: Array.from(recSet),
  };
}
