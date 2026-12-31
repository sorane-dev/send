// SPDX-License-Identifier: MIT OR Apache-2.0
// Phase 4: Cross-Domain Electronic Application Suite Unification (Domains 1-3):
//   - Canonical catalog covering Municipal BCP, Enterprise HR / My Number, and B2B Vendor Screening
//   - Public encryption JWK & multi-role external key map parser (private-key rejection)
//   - Domain-agnostic pairwise role key-isolation validator
//   - Procedure readiness & restricted-field-to-VC leak inspector
//   - Unified cross-domain COSE_Sign1 audit chain verifier & NDJSON formatter

import {
  B2B_AUDIT_BUNDLE_SCHEMA,
  formatB2bAuditNdjson,
  verifyB2bAuditChain,
  type B2bAuditChainBundle,
} from './b2b-vendor-screening.js';
import type { EndpointManifest } from './delivery-envelope.js';
import {
  MUNICIPAL_AUDIT_BUNDLE_SCHEMA,
  formatMunicipalAuditNdjson,
  verifyMunicipalAuditChain,
  type MunicipalAuditChainBundle,
} from './municipal-audit.js';
import {
  MY_NUMBER_AUDIT_BUNDLE_SCHEMA,
  formatMyNumberAuditNdjson,
  verifyMyNumberAuditChain,
  type MyNumberAuditChainBundle,
} from './mynumber-compliance.js';
import type { ParsedProcedureTemplate } from './procedure-template.js';
import { HQ_ESCROW_ROLE, type RosterEncryptionKeyEntry } from './roster.js';
import { SPOT_V2_MAX_FIELDS } from './spot-intake.js';

export type EappDomainId = 'municipal_bcp' | 'municipal_welfare' | 'enterprise_hr' | 'b2b_procurement';

export interface EappCatalogEntry {
  template_file: string;
  template_id: string;
  domain: EappDomainId;
  title_ja: string;
  required_roles: readonly string[];
  vc_template_id: string;
  legal_basis: string;
  audit_schema: string;
}

export const EAPP_DOMAIN_CATALOG: readonly EappCatalogEntry[] = Object.freeze([
  Object.freeze({
    template_file: 'shelter-evacuee-bcp.procedure.md',
    template_id: 'shelter-evacuee-bcp-v1',
    domain: 'municipal_bcp' as const,
    title_ja: '避難所入所・要配慮・安否登録（BCP実務版）',
    required_roles: Object.freeze(['medical_officer']),
    vc_template_id: 'shelter-evacuee-pass-v1',
    legal_basis: '災害対策基本法・個人情報保護法（避難所運営・要配慮者支援）',
    audit_schema: MUNICIPAL_AUDIT_BUNDLE_SCHEMA,
  }),
  Object.freeze({
    template_file: 'risai-shomei-field.procedure.md',
    template_id: 'risai-shomei-field-v2',
    domain: 'municipal_bcp' as const,
    title_ja: '罹災証明書交付申請（写真・世帯構成・再調査対応）',
    required_roles: Object.freeze(['damage_inspector']),
    vc_template_id: 'risai-certificate-v1',
    legal_basis: '災害対策基本法 第90条の2',
    audit_schema: MUNICIPAL_AUDIT_BUNDLE_SCHEMA,
  }),
  Object.freeze({
    template_file: 'child-allowance.procedure.md',
    template_id: 'child-allowance-claim-v1',
    domain: 'municipal_welfare' as const,
    title_ja: '児童手当 認定請求・額改定・現況届（dCBOR/CDDL・XML互換版）',
    required_roles: Object.freeze(['my_number_officer', 'welfare_finance_officer']),
    vc_template_id: 'child-allowance-notice-v1',
    legal_basis: '児童手当法 第7条・番号法第16条',
    audit_schema: MUNICIPAL_AUDIT_BUNDLE_SCHEMA,
  }),
  Object.freeze({
    template_file: 'hr-mynumber-onboarding.procedure.md',
    template_id: 'hr-mynumber-onboarding-v1',
    domain: 'enterprise_hr' as const,
    title_ja: '入社手続き・マイナンバー収集（特定個人情報分離版）',
    required_roles: Object.freeze(['my_number_officer', 'payroll_officer']),
    vc_template_id: 'hr-employee-id-v1',
    legal_basis: '番号法第9条・第14条・第16条（源泉徴収票・社会保険・雇用保険届出事務）',
    audit_schema: MY_NUMBER_AUDIT_BUNDLE_SCHEMA,
  }),
  Object.freeze({
    template_file: 'b2b-vendor-screening.procedure.md',
    template_id: 'b2b-vendor-screening-v1',
    domain: 'b2b_procurement' as const,
    title_ja: '取引先審査・反社/コンプラ申告（B2B高機密版）',
    required_roles: Object.freeze(['compliance_officer', 'finance_officer']),
    vc_template_id: 'b2b-qualified-vendor-v1',
    legal_basis: '犯罪収益移転防止法・暴排条例・消費税法（適格請求書）・下請法',
    audit_schema: B2B_AUDIT_BUNDLE_SCHEMA,
  }),
]);

export interface ParsedExternalRoleKey {
  id: string;
  alg: RosterEncryptionKeyEntry['alg'];
  publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'];
}

export interface ProcedureReadinessReport {
  template_id: string;
  required_roles: string[];
  configured_roles: string[];
  missing_roles: string[];
  vc_restricted_leak_fields: string[];
  identity_verification_required: boolean;
  intake_field_count: number;
  fits_spot_v2: boolean;
  ready_for_intake: boolean;
}

export type AnyEappAuditBundle =
  | MunicipalAuditChainBundle
  | MyNumberAuditChainBundle
  | B2bAuditChainBundle;

const ROLE_NAME_RE = /^[a-z][a-z0-9_]{1,47}$/;
const PRIVATE_JWK_FIELDS = ['d', 'seed', 'priv', 'k'] as const;
const SUPPORTED_KEM_ALGS = new Set<string>(['X-Wing', 'ML-KEM-1024', 'ECDH-ES+HKDF-256']);

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJsonValue);
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) out[key] = sortJsonValue(v);
    }
    return out;
  }
  return value;
}

function jwkThumbprint(jwk: unknown): string {
  return JSON.stringify(sortJsonValue(jwk));
}

// ============================================================================
// 1. Public Encryption JWK & Multi-Role External Key Map Parser
// ============================================================================

/**
 * Parses and validates a public encryption JWK (object or JSON string) for role-restricted
 * envelope encryption. Strictly rejects private key fields (`d`, `seed`, `priv`, `k`).
 */
export function parsePublicEncryptionJwk(
  raw: unknown,
  label = '公開鍵',
): { alg: RosterEncryptionKeyEntry['alg']; publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'] } {
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    const trimmed = raw.trim();
    if (!trimmed) {
      throw new Error(`${label} が空です`);
    }
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error(`${label} の JSON 形式が正しくありません`);
    }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${label} は JWK オブジェクトを指定してください`);
  }
  const obj = parsed as Record<string, unknown>;
  for (const field of PRIVATE_JWK_FIELDS) {
    if (field in obj) {
      throw new Error(`${label} には秘密鍵ではなく公開鍵 JWK のみを指定してください`);
    }
  }
  let alg: RosterEncryptionKeyEntry['alg'] | null = null;
  if (obj.kty === 'AKP' && (obj.alg === 'X-Wing' || obj.alg === 'ML-KEM-1024')) {
    alg = obj.alg;
  } else if (obj.kty === 'OKP' && obj.crv === 'X-Wing') {
    alg = 'X-Wing';
  } else if (obj.kty === 'EC' && obj.crv === 'P-256') {
    alg = 'ECDH-ES+HKDF-256';
  } else if (typeof obj.alg === 'string' && SUPPORTED_KEM_ALGS.has(obj.alg)) {
    alg = obj.alg as RosterEncryptionKeyEntry['alg'];
  }
  if (!alg) {
    throw new Error(`${label} は X-Wing / ML-KEM-1024 / P-256 の公開鍵 JWK を指定してください`);
  }
  return {
    alg,
    publicKeyJwk: obj as RosterEncryptionKeyEntry['publicKeyJwk'],
  };
}

/**
 * Parses a JSON map `{ "<role>": <PublicJwk | { id?, alg?, publicKeyJwk }> }` into normalized
 * external role keys. Rejects reserved roles (`general`, `hq_escrow`) and invalid role names.
 */
export function parseExternalRoleKeysJson(rawText: string): Record<string, ParsedExternalRoleKey> {
  const trimmed = (rawText ?? '').trim();
  if (!trimmed) return {};
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    throw new Error('外部担当ロール公開鍵マップ JSON の形式が正しくありません');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('外部担当ロール公開鍵マップは JSON オブジェクトで指定してください');
  }
  const out: Record<string, ParsedExternalRoleKey> = {};
  for (const [rawRole, value] of Object.entries(parsed as Record<string, unknown>)) {
    const role = rawRole.trim();
    if (!ROLE_NAME_RE.test(role)) {
      throw new Error(`Invalid external role name: ${rawRole}`);
    }
    if (role === 'general' || role === HQ_ESCROW_ROLE) {
      throw new Error(`Reserved role "${role}" cannot be set in external role keys map`);
    }
    let keyId = `#role_${role}`;
    let jwkCandidate: unknown = value;
    if (value && typeof value === 'object' && !Array.isArray(value) && 'publicKeyJwk' in value) {
      const wrapped = value as Record<string, unknown>;
      if (typeof wrapped.id === 'string' && wrapped.id.trim()) {
        keyId = wrapped.id.trim();
      }
      jwkCandidate = wrapped.publicKeyJwk;
    }
    const spec = parsePublicEncryptionJwk(jwkCandidate, `ロール "${role}" の公開鍵`);
    out[role] = { id: keyId, alg: spec.alg, publicKeyJwk: spec.publicKeyJwk };
  }
  return out;
}

// ============================================================================
// 2. Domain-Agnostic Pairwise Key-Isolation Validator
// ============================================================================

/**
 * Verifies that `general`, every role key in `roleKeys`, and optional `hq_escrow`
 * have pairwise-distinct key IDs and pairwise-distinct public JWK material.
 */
export function validateRoleKeyIsolation(params: {
  generalKey: { id: string; publicKeyJwk: unknown };
  roleKeys: Record<string, { id: string; publicKeyJwk: unknown }>;
  hqEscrowKey?: { id: string; publicKeyJwk: unknown } | null;
}): void {
  const entries: Array<[string, { id: string; publicKeyJwk: unknown }]> = [
    ['general', params.generalKey],
  ];
  for (const role of Object.keys(params.roleKeys).sort()) {
    entries.push([role, params.roleKeys[role]]);
  }
  if (params.hqEscrowKey) {
    entries.push([HQ_ESCROW_ROLE, params.hqEscrowKey]);
  }
  for (let i = 0; i < entries.length; i++) {
    const [roleA, keyA] = entries[i];
    const thumbA = jwkThumbprint(keyA.publicKeyJwk);
    for (let j = i + 1; j < entries.length; j++) {
      const [roleB, keyB] = entries[j];
      if (keyA.id === keyB.id) {
        throw new Error(`Role key id collision between ${roleA} and ${roleB}`);
      }
      if (thumbA === jwkThumbprint(keyB.publicKeyJwk)) {
        throw new Error(`Role key material must be isolated between ${roleA} and ${roleB}`);
      }
    }
  }
}

// ============================================================================
// 3. Procedure Readiness & Restricted-Field VC Leak Inspector
// ============================================================================

/**
 * Inspects a parsed `.procedure.md` template for intake readiness across:
 *   - Required `allowed_roles` vs configured roles / active manifest keys
 *   - Restricted fields leaking into VC claims (`vc_restricted_leak_fields`)
 *   - Identity verification requirement
 *   - Spot v2 field count limit (`SPOT_V2_MAX_FIELDS`)
 */
export function inspectProcedureReadiness(
  template: ParsedProcedureTemplate,
  options: {
    configuredRoles?: readonly string[];
    manifest?: EndpointManifest;
  } = {},
): ProcedureReadinessReport {
  const requiredSet = new Set<string>();
  const restrictedFieldIds = new Set<string>();

  for (const field of template.intake_fields) {
    if (field.sensitivity === 'restricted') {
      restrictedFieldIds.add(field.id);
      for (const role of field.allowed_roles ?? []) {
        if (role.trim()) requiredSet.add(role.trim());
      }
    }
  }
  for (const field of template.review_fields) {
    if (field.sensitivity === 'restricted') {
      restrictedFieldIds.add(field.id);
    }
  }

  const configuredSet = new Set<string>();
  for (const role of options.configuredRoles ?? []) {
    if (role.trim()) configuredSet.add(role.trim());
  }
  for (const key of options.manifest?.encryption_keys ?? []) {
    if (key.status !== 'retiring' && typeof key.role === 'string' && key.role.trim()) {
      configuredSet.add(key.role.trim());
    }
  }

  const requiredRoles = [...requiredSet].sort();
  const configuredRoles = [...configuredSet].sort();
  const missingRoles = requiredRoles.filter((role) => !configuredSet.has(role));

  const leakFields = new Set<string>();
  for (const claim of template.credential?.claims ?? []) {
    if (restrictedFieldIds.has(claim.source_field)) {
      leakFields.add(claim.source_field);
    }
  }
  const vcRestrictedLeakFields = [...leakFields].sort();

  const idVer = template.identity_verification;
  const identityVerificationRequired = Boolean(
    idVer?.required
    || idVer?.require_identity_match
    || idVer?.claims?.some((c) => c.required)
    || template.intake_fields.some((f) => f.from_id_claim),
  );

  const intakeFieldCount = template.intake_fields.length;
  const fitsSpotV2 = intakeFieldCount <= SPOT_V2_MAX_FIELDS;

  return {
    template_id: template.id,
    required_roles: requiredRoles,
    configured_roles: configuredRoles,
    missing_roles: missingRoles,
    vc_restricted_leak_fields: vcRestrictedLeakFields,
    identity_verification_required: identityVerificationRequired,
    intake_field_count: intakeFieldCount,
    fits_spot_v2: fitsSpotV2,
    ready_for_intake: missingRoles.length === 0 && vcRestrictedLeakFields.length === 0 && fitsSpotV2,
  };
}

// ============================================================================
// 4. Unified Cross-Domain Audit Chain Verifier & NDJSON Formatter
// ============================================================================

/** Verifies a COSE_Sign1 hash-chained audit bundle from any of Domains 1, 2, or 3. */
export async function verifyAnyEappAuditChain(
  bundle: unknown,
  expectedSignerDid: string,
): Promise<{
  valid: true;
  domain: EappDomainId;
  schema: string;
  rosterId: string;
  recordCount: number;
  chainHeadHash: string;
}> {
  if (!bundle || typeof bundle !== 'object' || Array.isArray(bundle)) {
    throw new Error('Audit bundle must be a JSON object');
  }
  const schema = (bundle as Record<string, unknown>).schema;
  if (schema === MUNICIPAL_AUDIT_BUNDLE_SCHEMA) {
    const b = bundle as MunicipalAuditChainBundle;
    const res = await verifyMunicipalAuditChain(b, expectedSignerDid);
    return {
      valid: true,
      domain: 'municipal_bcp',
      schema,
      rosterId: b.roster_id,
      recordCount: res.recordCount,
      chainHeadHash: res.chainHeadHash,
    };
  }
  if (schema === MY_NUMBER_AUDIT_BUNDLE_SCHEMA) {
    const b = bundle as MyNumberAuditChainBundle;
    const res = await verifyMyNumberAuditChain(b, expectedSignerDid);
    return {
      valid: true,
      domain: 'enterprise_hr',
      schema,
      rosterId: b.roster_id,
      recordCount: res.recordCount,
      chainHeadHash: res.chainHeadHash,
    };
  }
  if (schema === B2B_AUDIT_BUNDLE_SCHEMA) {
    const b = bundle as B2bAuditChainBundle;
    const res = await verifyB2bAuditChain(b, expectedSignerDid);
    return {
      valid: true,
      domain: 'b2b_procurement',
      schema,
      rosterId: b.roster_id,
      recordCount: res.recordCount,
      chainHeadHash: res.chainHeadHash,
    };
  }
  throw new Error(`Unsupported e-application audit chain schema: ${String(schema)}`);
}

/** Formats a verified Domain 1, 2, or 3 audit chain bundle as SIEM-ready NDJSON. */
export function formatAnyEappAuditNdjson(bundle: AnyEappAuditBundle): string {
  if (bundle?.schema === MUNICIPAL_AUDIT_BUNDLE_SCHEMA) {
    return formatMunicipalAuditNdjson(bundle);
  }
  if (bundle?.schema === MY_NUMBER_AUDIT_BUNDLE_SCHEMA) {
    return formatMyNumberAuditNdjson(bundle);
  }
  if (bundle?.schema === B2B_AUDIT_BUNDLE_SCHEMA) {
    return formatB2bAuditNdjson(bundle);
  }
  throw new Error(`Unsupported e-application audit chain schema: ${String((bundle as { schema?: unknown })?.schema)}`);
}
