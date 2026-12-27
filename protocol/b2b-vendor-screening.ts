// SPDX-License-Identifier: MIT OR Apache-2.0
// B2B High-Confidentiality Electronic Application Suite (Domain 3):
//   - 4-tier role-isolated recipient manifest (`general` / `compliance_officer` / `finance_officer` + `hq_escrow`)
//   - Japanese Corporate Number (`法人番号`, 13 digits) & Qualified Invoice Registration Number (`T` + 13 digits) validation
//   - Beneficial owner (UBO / 実質的支配者) declaration validator
//   - Air-gapped anti-social forces / sanctions / debarment watchlist screening with fail-closed HITL gate
//   - 2-person dual-approval (Four-Eyes / Separation of Duties) COSE_Sign1 attestations
//   - Annual re-screening lifecycle evaluation & Vendor VC revocation event generation
//   - Tamper-evident, confidential-data-free SHA-256 hash-chained COSE_Sign1 B2B audit log
//   - Formula-safe ERP Vendor Master CSV export (strictly excluding restricted envelopes)

import {
  formatCorporateAliasKey,
  isValidCorporateNumber,
  normalizeJapaneseCorporateNumber,
  normalizeJapaneseOrgName,
  normalizePersonName,
} from './alias-normalization.js';
import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import {
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import { escapeCsvCell } from './mynumber-compliance.js';
import {
  HQ_ESCROW_ROLE,
  buildShelterRecipientManifest,
  createSignedRosterEvent,
  verifySignedRosterEvent,
  type Roster,
  type RosterEncryptionKeyEntry,
  type RosterEntry,
  type RosterEntryStatus,
  type RosterTrustLevel,
  type SignedRosterEvent,
} from './roster.js';

export const COMPLIANCE_OFFICER_ROLE = 'compliance_officer';
export const FINANCE_OFFICER_ROLE = 'finance_officer';
export const B2B_APPROVAL_SCHEMA = 'sorane.b2b.approval.v1';
export const B2B_AUDIT_BUNDLE_SCHEMA = 'sorane.b2b.audit-chain.v1';
export const B2B_AUDIT_GENESIS_HASH = '0'.repeat(64);

export const B2B_APPROVAL_ROLES = [
  'compliance_officer',
  'finance_officer',
  'procurement_manager',
] as const;

export type B2bApprovalRole = (typeof B2B_APPROVAL_ROLES)[number];
export type WatchlistCategory = 'anti_social' | 'sanctions' | 'debarment' | 'adverse_media';

const APPROVAL_ROLE_SET = new Set<string>(B2B_APPROVAL_ROLES);
const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export interface B2bRoleKeyInput {
  id: string;
  alg: RosterEncryptionKeyEntry['alg'];
  publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'];
}

export interface WatchlistEntry {
  watchlist_id: string;
  category: WatchlistCategory;
  corporate_number?: string;
  org_name?: string;
  person_name?: string;
}

export interface B2bScreeningMatch {
  match_kind: 'corporate_number_exact' | 'org_name_normalized' | 'person_name_normalized';
  target_role: 'company' | 'representative' | 'ubo';
  watchlist_id: string;
  category: WatchlistCategory;
  confidence: 'exact' | 'normalized';
}

export interface UboValidationSummary {
  count: number;
  total_ownership_pct: number;
  has_over_25_pct_owner: boolean;
  valid: boolean;
  issues: string[];
}

export interface B2bScreeningResult {
  entry_id: string;
  corporate_number?: string;
  corporate_alias?: string;
  outcome: 'clear' | 'hitl_review_required' | 'blocked';
  ubo_summary: UboValidationSummary;
  matches: B2bScreeningMatch[];
}

export interface B2bApprovalAttestation {
  schema: typeof B2B_APPROVAL_SCHEMA;
  roster_id: string;
  entry_id: string;
  corporate_number: string;
  review_sha256: string;
  role: B2bApprovalRole;
  decision: 'approved' | 'rejected';
  approver_did: string;
  note?: string;
  signed_at: number;
  proof: string; // base64url(COSE_Sign1 over canonical payload)
}

export type B2bHandlingAction =
  | 'b2b.watchlist_screened'
  | 'b2b.compliance_approved'
  | 'b2b.finance_approved'
  | 'b2b.dual_approval_verified'
  | 'b2b.vendor_vc_issued'
  | 'b2b.vendor_vc_revoked'
  | 'b2b.export_completed';

export interface B2bHandlingRecordInput {
  action: B2bHandlingAction;
  entry_id: string;
  operator_did: string;
  corporate_number?: string;
  screening_outcome?: 'clear' | 'hitl_review_required' | 'blocked';
  approver_dids?: string[];
  approval_roles?: B2bApprovalRole[];
  reason: string;
  exported_count?: number;
  export_sha256?: string;
  revoked_entry_ids?: string[];
  occurred_at?: number;
}

export interface B2bAuditRecord {
  seq: number;
  hlc: number;
  event_id: string;
  entry_id: string;
  action: SignedRosterEvent['body']['kind'] | B2bHandlingAction;
  actor_did: string;
  changed_field_ids?: string[];
  status_to?: RosterEntryStatus;
  trust_level?: RosterTrustLevel;
  credential_id?: string;
  credential_format?: 'mso_mdoc' | 'dc+sd-jwt';
  revocation_reason?: string;
  event_proof_sha256?: string;
  corporate_number?: string;
  screening_outcome?: 'clear' | 'hitl_review_required' | 'blocked';
  approver_dids?: string[];
  approval_roles?: B2bApprovalRole[];
  reason?: string;
  exported_count?: number;
  export_sha256?: string;
  revoked_entry_ids?: string[];
  prev_hash: string;
  entry_hash: string;
}

export interface B2bAuditChainBundle {
  schema: typeof B2B_AUDIT_BUNDLE_SCHEMA;
  roster_id: string;
  roster_title: string;
  generated_at: number;
  signer_did: string;
  genesis_hash: string;
  chain_head_hash: string;
  record_count: number;
  records: B2bAuditRecord[];
  proof: string; // base64url(COSE_Sign1 over canonical summary JSON)
}

export type VendorReviewStatus = 'valid' | 'renewal_due' | 'expired' | 'revoked';

export interface VendorReviewExpiryItem {
  entry_id: string;
  status: RosterEntryStatus;
  review_status: VendorReviewStatus;
  next_review_date?: string;
  days_remaining?: number;
}

export interface VendorReviewExpiryResult {
  as_of_date: string;
  warning_days: number;
  summary: {
    total: number;
    valid: number;
    renewal_due: number;
    expired: number;
    revoked: number;
  };
  items: VendorReviewExpiryItem[];
}

// ============================================================================
// 1. Canonical JSON & Key-Isolation Helpers
// ============================================================================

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

function canonicalJsonBytes(value: unknown): Uint8Array {
  return textEncoder.encode(JSON.stringify(sortJsonValue(value)));
}

function jwkThumbprintKey(jwk: RosterEncryptionKeyEntry['publicKeyJwk']): string {
  return JSON.stringify(sortJsonValue(jwk));
}

function assertDisjointKey(
  roleA: string,
  keyA: B2bRoleKeyInput,
  roleB: string,
  keyB: B2bRoleKeyInput,
): void {
  if (keyA.id === keyB.id) {
    throw new Error(`Role key id collision between ${roleA} and ${roleB}`);
  }
  if (jwkThumbprintKey(keyA.publicKeyJwk) === jwkThumbprintKey(keyB.publicKeyJwk)) {
    throw new Error(`Role key material must be isolated between ${roleA} and ${roleB}`);
  }
}

function parseStrictIsoDate(raw: string, label: string): { year: number; month: number; day: number; utcMs: number } {
  if (typeof raw !== 'string' || !ISO_DATE_RE.test(raw)) {
    throw new Error(`Invalid ${label}: expected YYYY-MM-DD`);
  }
  const [yStr, mStr, dStr] = raw.split('-');
  const year = Number(yStr);
  const month = Number(mStr);
  const day = Number(dStr);
  const utcMs = Date.UTC(year, month - 1, day);
  const dt = new Date(utcMs);
  if (dt.getUTCFullYear() !== year || dt.getUTCMonth() + 1 !== month || dt.getUTCDate() !== day) {
    throw new Error(`Invalid calendar date for ${label}`);
  }
  return { year, month, day, utcMs };
}

function isValidIsoDateQuiet(raw: unknown): boolean {
  if (typeof raw !== 'string') return false;
  try {
    parseStrictIsoDate(raw, 'date');
    return true;
  } catch {
    return false;
  }
}

// ============================================================================
// 2. 4-Tier Organizational Role-Isolated Recipient Manifest
// ============================================================================

/**
 * Builds a signed manifest strictly isolating:
 *   - `general` (`procurement_staff`)
 *   - `compliance_officer` (anti-social pledge, registry docs, UBO declarations)
 *   - `finance_officer` (bank account & financial statements)
 *   - optional `hq_escrow` (executive disaster recovery)
 * Rejects any key-ID collision or reused public JWK across roles.
 */
export async function buildB2bRecipientManifest(input: {
  rootSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  procurementGeneralKey: B2bRoleKeyInput;
  complianceOfficerKey: B2bRoleKeyInput;
  financeOfficerKey: B2bRoleKeyInput;
  hqEscrowKey?: { id?: string; alg: RosterEncryptionKeyEntry['alg']; publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'] };
  relays: EndpointManifest['relays'];
  seq?: number;
}): Promise<EndpointManifest> {
  const entries: Array<[string, B2bRoleKeyInput]> = [
    ['general', input.procurementGeneralKey],
    [COMPLIANCE_OFFICER_ROLE, input.complianceOfficerKey],
    [FINANCE_OFFICER_ROLE, input.financeOfficerKey],
  ];
  if (input.hqEscrowKey) {
    entries.push([
      HQ_ESCROW_ROLE,
      {
        id: input.hqEscrowKey.id?.trim() || `#${HQ_ESCROW_ROLE}`,
        alg: input.hqEscrowKey.alg,
        publicKeyJwk: input.hqEscrowKey.publicKeyJwk,
      },
    ]);
  }
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      assertDisjointKey(entries[i][0], entries[i][1], entries[j][0], entries[j][1]);
    }
  }
  return buildShelterRecipientManifest({
    rootSigning: input.rootSigning,
    generalKey: input.procurementGeneralKey,
    roleKeys: [
      { ...input.complianceOfficerKey, role: COMPLIANCE_OFFICER_ROLE },
      { ...input.financeOfficerKey, role: FINANCE_OFFICER_ROLE },
    ],
    hqEscrowKey: input.hqEscrowKey,
    relays: input.relays,
    seq: input.seq,
  });
}

// ============================================================================
// 3. Statutory Identifiers & UBO Declaration Validators
// ============================================================================

export function validateCorporateNumberField(
  raw: unknown,
): { valid: true; corporate_number: string; corporate_alias: string } | { valid: false; reason: 'empty' | 'invalid_corporate_number' } {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { valid: false, reason: 'empty' };
  }
  if (!isValidCorporateNumber(raw)) {
    return { valid: false, reason: 'invalid_corporate_number' };
  }
  const normalized = normalizeJapaneseCorporateNumber(raw);
  return {
    valid: true,
    corporate_number: normalized,
    corporate_alias: formatCorporateAliasKey(normalized),
  };
}

export function validateInvoiceRegistrationNumber(
  raw: unknown,
  options: { expectedCorporateNumber?: string } = {},
):
  | { valid: true; normalized: string; digits: string; matches_corporate_number?: boolean }
  | { valid: false; reason: 'empty' | 'invalid_format' | 'corporate_number_mismatch' } {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { valid: false, reason: 'empty' };
  }
  const normalized = raw.normalize('NFKC').replace(/[\s\-−ー―‐]/g, '').toUpperCase();
  if (!/^T\d{13}$/.test(normalized)) {
    return { valid: false, reason: 'invalid_format' };
  }
  const digits = normalized.slice(1);
  if (options.expectedCorporateNumber !== undefined) {
    const expected = normalizeJapaneseCorporateNumber(options.expectedCorporateNumber);
    if (digits !== expected) {
      return { valid: false, reason: 'corporate_number_mismatch' };
    }
    return { valid: true, normalized, digits, matches_corporate_number: true };
  }
  return { valid: true, normalized, digits };
}

export function validateBeneficialOwners(owners: unknown): UboValidationSummary {
  const issues: string[] = [];
  if (!Array.isArray(owners) || owners.length === 0) {
    return {
      count: 0,
      total_ownership_pct: 0,
      has_over_25_pct_owner: false,
      valid: false,
      issues: ['beneficial_owners must be a non-empty array'],
    };
  }
  let total = 0;
  let hasOver25 = false;
  for (let i = 0; i < owners.length; i++) {
    const row = owners[i];
    if (!row || typeof row !== 'object' || Array.isArray(row)) {
      issues.push(`UBO[${i}] must be an object`);
      continue;
    }
    const obj = row as Record<string, unknown>;
    if (typeof obj.ubo_name !== 'string' || !obj.ubo_name.trim()) {
      issues.push(`UBO[${i}] missing ubo_name`);
    }
    if (!isValidIsoDateQuiet(obj.ubo_birth_date)) {
      issues.push(`UBO[${i}] invalid ubo_birth_date`);
    }
    const pct = obj.ubo_ownership_pct;
    if (typeof pct !== 'number' || !Number.isFinite(pct) || pct < 0 || pct > 100) {
      issues.push(`UBO[${i}] invalid ubo_ownership_pct`);
    } else {
      total += pct;
      if (pct > 25) hasOver25 = true;
    }
  }
  const roundedTotal = Math.round(total * 100) / 100;
  if (roundedTotal > 100) {
    issues.push(`total ownership percentage exceeds 100 (${roundedTotal})`);
  }
  return {
    count: owners.length,
    total_ownership_pct: roundedTotal,
    has_over_25_pct_owner: hasOver25,
    valid: issues.length === 0,
    issues,
  };
}

// ============================================================================
// 4. Air-Gapped Watchlist & Anti-Social Forces Screening (Fail-Closed HITL)
// ============================================================================

/**
 * Screens a vendor application offline against a local watchlist (anti-social forces,
 * sanctions, debarment, adverse media) using variant-kanji and corporate-form normalization.
 * Returns strictly confidential-data-free match metadata (no names in output).
 */
export function screenVendorAgainstWatchlist(input: {
  entryId: string;
  companyName: string;
  corporateNumber?: string;
  representativeName?: string;
  beneficialOwners?: readonly Record<string, unknown>[];
  watchlist: readonly WatchlistEntry[];
}): B2bScreeningResult {
  const corpCheck = input.corporateNumber !== undefined
    ? validateCorporateNumberField(input.corporateNumber)
    : undefined;
  const corpNo = corpCheck?.valid ? corpCheck.corporate_number : undefined;
  const corpAlias = corpCheck?.valid ? corpCheck.corporate_alias : undefined;

  const normCompany = normalizeJapaneseOrgName(input.companyName || '');
  const normRep = input.representativeName ? normalizePersonName(input.representativeName) : '';
  const uboSummary = input.beneficialOwners !== undefined
    ? validateBeneficialOwners(input.beneficialOwners)
    : { count: 0, total_ownership_pct: 0, has_over_25_pct_owner: false, valid: true, issues: [] };

  const uboNames = (input.beneficialOwners ?? [])
    .map((row) => (typeof row?.ubo_name === 'string' ? normalizePersonName(row.ubo_name) : ''))
    .filter(Boolean);

  const matches: B2bScreeningMatch[] = [];
  for (const item of input.watchlist) {
    if (corpNo && item.corporate_number) {
      const wCorp = item.corporate_number.normalize('NFKC').replace(/[\s\-−ー―‐]/g, '');
      if (wCorp === corpNo) {
        matches.push({
          match_kind: 'corporate_number_exact',
          target_role: 'company',
          watchlist_id: item.watchlist_id,
          category: item.category,
          confidence: 'exact',
        });
        continue;
      }
    }
    if (normCompany && item.org_name && normalizeJapaneseOrgName(item.org_name) === normCompany) {
      matches.push({
        match_kind: 'org_name_normalized',
        target_role: 'company',
        watchlist_id: item.watchlist_id,
        category: item.category,
        confidence: 'normalized',
      });
    }
    if (item.person_name) {
      const normWatchPerson = normalizePersonName(item.person_name);
      if (normRep && normRep === normWatchPerson) {
        matches.push({
          match_kind: 'person_name_normalized',
          target_role: 'representative',
          watchlist_id: item.watchlist_id,
          category: item.category,
          confidence: 'normalized',
        });
      }
      if (uboNames.includes(normWatchPerson)) {
        matches.push({
          match_kind: 'person_name_normalized',
          target_role: 'ubo',
          watchlist_id: item.watchlist_id,
          category: item.category,
          confidence: 'normalized',
        });
      }
    }
  }

  const hasExactSevereBlock = matches.some(
    (m) => m.confidence === 'exact' && (m.category === 'anti_social' || m.category === 'sanctions'),
  );
  const outcome: B2bScreeningResult['outcome'] = hasExactSevereBlock
    ? 'blocked'
    : (matches.length > 0 || !uboSummary.valid || (corpCheck !== undefined && !corpCheck.valid))
      ? 'hitl_review_required'
      : 'clear';

  return {
    entry_id: input.entryId,
    ...(corpNo ? { corporate_number: corpNo, corporate_alias: corpAlias } : {}),
    outcome,
    ubo_summary: uboSummary,
    matches,
  };
}

// ============================================================================
// 5. 2-Person Dual-Approval (Four-Eyes / Separation of Duties Gate)
// ============================================================================

export async function computeVendorReviewDigest(input: {
  rosterId: string;
  entryId: string;
  corporateNumber: string;
  screeningOutcome: string;
  riskTier?: string;
  watchlistMatchesCount: number;
}): Promise<string> {
  const normalizedCorp = normalizeJapaneseCorporateNumber(input.corporateNumber);
  return sha256Hex(canonicalJsonBytes({
    roster_id: input.rosterId,
    entry_id: input.entryId,
    corporate_number: normalizedCorp,
    screening_outcome: input.screeningOutcome,
    ...(input.riskTier ? { risk_tier: input.riskTier } : {}),
    watchlist_matches_count: input.watchlistMatchesCount,
  }));
}

function canonicalApprovalPayload(att: Omit<B2bApprovalAttestation, 'proof'>) {
  return {
    schema: att.schema,
    roster_id: att.roster_id,
    entry_id: att.entry_id,
    corporate_number: att.corporate_number,
    review_sha256: att.review_sha256,
    role: att.role,
    decision: att.decision,
    approver_did: att.approver_did,
    ...(att.note !== undefined ? { note: att.note } : {}),
    signed_at: att.signed_at,
  };
}

export async function createVendorApprovalAttestation(params: {
  rosterId: string;
  entryId: string;
  corporateNumber: string;
  reviewSha256: string;
  role: B2bApprovalRole;
  decision: 'approved' | 'rejected';
  approverSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  note?: string;
  signedAt?: number;
}): Promise<B2bApprovalAttestation> {
  if (!APPROVAL_ROLE_SET.has(params.role)) {
    throw new Error(`Unsupported B2B approval role: ${String(params.role)}`);
  }
  if (!HEX_SHA256_RE.test(params.reviewSha256)) {
    throw new Error('reviewSha256 must be a 64-character lowercase hex SHA-256 digest');
  }
  const corporateNumber = normalizeJapaneseCorporateNumber(params.corporateNumber);
  const approverDid = didJwkFromPublicJwk(params.approverSigning.publicJwk);
  const trimmedNote = params.note?.trim();
  const unsigned: Omit<B2bApprovalAttestation, 'proof'> = {
    schema: B2B_APPROVAL_SCHEMA,
    roster_id: params.rosterId,
    entry_id: params.entryId,
    corporate_number: corporateNumber,
    review_sha256: params.reviewSha256,
    role: params.role,
    decision: params.decision,
    approver_did: approverDid,
    ...(trimmedNote ? { note: trimmedNote } : {}),
    signed_at: params.signedAt ?? Date.now(),
  };
  const proofBytes = await signCoseSign1(
    canonicalJsonBytes(canonicalApprovalPayload(unsigned)),
    params.approverSigning.privateJwk,
    { kid: `${approverDid}#root` },
  );
  return { ...unsigned, proof: base64UrlEncode(proofBytes) };
}

export async function verifyVendorApprovalAttestation(
  attestation: B2bApprovalAttestation,
): Promise<{ valid: true; approverDid: string; role: B2bApprovalRole; decision: 'approved' | 'rejected' }> {
  if (!attestation || attestation.schema !== B2B_APPROVAL_SCHEMA) {
    throw new Error('Unsupported B2B approval attestation schema');
  }
  if (!APPROVAL_ROLE_SET.has(attestation.role)) {
    throw new Error('Invalid B2B approval role');
  }
  if (attestation.decision !== 'approved' && attestation.decision !== 'rejected') {
    throw new Error('Invalid B2B approval decision');
  }
  if (!HEX_SHA256_RE.test(attestation.review_sha256)) {
    throw new Error('Invalid review_sha256 format');
  }
  const verified = await verifyCoseSign1(
    base64UrlDecode(attestation.proof),
    publicJwkFromDidJwk(attestation.approver_did),
  );
  if (verified.kid !== `${attestation.approver_did}#root`) {
    throw new Error('B2B approval proof kid mismatch');
  }
  const expected = canonicalJsonBytes(canonicalApprovalPayload(attestation));
  if (textDecoder.decode(verified.payload) !== textDecoder.decode(expected)) {
    throw new Error('B2B approval proof payload mismatch');
  }
  return {
    valid: true,
    approverDid: attestation.approver_did,
    role: attestation.role,
    decision: attestation.decision,
  };
}

/**
 * Verifies 2-person dual approval (Four-Eyes / Separation of Duties):
 *   - Every attestation must pass COSE_Sign1 verification and match roster, entry, corporate number, and review digest.
 *   - Any `rejected` attestation fails closed.
 *   - All `requiredRoles` (default: `compliance_officer` and `finance_officer`) must be approved.
 *   - The same `approver_did` MUST NOT satisfy more than one required role.
 */
export async function verifyDualVendorApproval(params: {
  attestations: readonly B2bApprovalAttestation[];
  expectedRosterId: string;
  expectedEntryId: string;
  expectedCorporateNumber: string;
  expectedReviewSha256: string;
  requiredRoles?: readonly B2bApprovalRole[];
}): Promise<{ approved: true; approverDids: string[]; roles: B2bApprovalRole[] }> {
  const expectedCorp = normalizeJapaneseCorporateNumber(params.expectedCorporateNumber);
  const requiredRoles = params.requiredRoles?.length
    ? params.requiredRoles
    : ([COMPLIANCE_OFFICER_ROLE, FINANCE_OFFICER_ROLE] as const);

  const approvedByRole = new Map<B2bApprovalRole, string>();
  const usedApproverDids = new Set<string>();

  for (const att of params.attestations) {
    const res = await verifyVendorApprovalAttestation(att);
    if (att.roster_id !== params.expectedRosterId
      || att.entry_id !== params.expectedEntryId
      || att.corporate_number !== expectedCorp
      || att.review_sha256 !== params.expectedReviewSha256) {
      throw new Error('B2B approval attestation binding mismatch');
    }
    if (res.decision === 'rejected') {
      throw new Error(`Vendor approval rejected by role ${res.role}`);
    }
    if (!requiredRoles.includes(res.role)) continue;
    if (usedApproverDids.has(res.approverDid)) {
      throw new Error('Separation-of-Duties violation: same approver DID cannot approve multiple roles');
    }
    approvedByRole.set(res.role, res.approverDid);
    usedApproverDids.add(res.approverDid);
  }

  for (const role of requiredRoles) {
    if (!approvedByRole.has(role)) {
      throw new Error(`Missing required B2B approval for role ${role}`);
    }
  }

  return {
    approved: true,
    approverDids: requiredRoles.map((r) => approvedByRole.get(r)!),
    roles: [...requiredRoles],
  };
}

// ============================================================================
// 6. Annual Re-Screening Lifecycle & Vendor VC Revocation
// ============================================================================

export function evaluateVendorReviewExpiry(
  entries: readonly RosterEntry[],
  options: {
    asOfDate: string;
    warningDays?: number;
    nextReviewFieldId?: string;
  },
): VendorReviewExpiryResult {
  const asOf = parseStrictIsoDate(options.asOfDate, 'asOfDate');
  const warningDays = options.warningDays ?? 30;
  const fieldId = options.nextReviewFieldId ?? 'next_review_date';

  const summary = { total: entries.length, valid: 0, renewal_due: 0, expired: 0, revoked: 0 };
  const items: VendorReviewExpiryItem[] = [];

  for (const entry of entries) {
    if (entry.status === 'removed' || entry.status === 'checked_out') {
      summary.revoked++;
      items.push({ entry_id: entry.entry_id, status: entry.status, review_status: 'revoked' });
      continue;
    }
    const rawNext = entry.general_values[fieldId];
    if (typeof rawNext !== 'string' || !ISO_DATE_RE.test(rawNext)) {
      summary.expired++;
      items.push({ entry_id: entry.entry_id, status: entry.status, review_status: 'expired' });
      continue;
    }
    const nextMs = parseStrictIsoDate(rawNext, fieldId).utcMs;
    const daysRemaining = Math.ceil((nextMs - asOf.utcMs) / 86_400_000);
    const reviewStatus: VendorReviewStatus = daysRemaining <= 0
      ? 'expired'
      : daysRemaining <= warningDays
        ? 'renewal_due'
        : 'valid';
    summary[reviewStatus]++;
    items.push({
      entry_id: entry.entry_id,
      status: entry.status,
      review_status: reviewStatus,
      next_review_date: rawNext,
      days_remaining: Math.max(0, daysRemaining),
    });
  }

  return { as_of_date: options.asOfDate, warning_days: warningDays, summary, items };
}

export async function createVendorRevocationEvents(params: {
  roster: Pick<Roster, 'roster_id'>;
  entries: readonly RosterEntry[];
  entryIdsToRevoke: readonly string[];
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  reason?: string;
  terminalRemove?: boolean;
  hlcStart?: number;
}): Promise<{
  events: SignedRosterEvent[];
  revokedCredentialCount: number;
  revokedEntryIds: string[];
  revocationAuditRecord: B2bHandlingRecordInput;
}> {
  const targetIds = [...new Set(params.entryIdsToRevoke.map((id) => id.trim()).filter(Boolean))];
  if (targetIds.length === 0) {
    throw new Error('No entry IDs specified for vendor revocation');
  }
  const byId = new Map(params.entries.map((e) => [e.entry_id, e]));
  const reason = params.reason?.trim() || 'annual_review_expired_or_terminated';
  const actorDid = didJwkFromPublicJwk(params.actorSigning.publicJwk);
  let hlc = params.hlcStart ?? Date.now();
  const events: SignedRosterEvent[] = [];
  let revokedCredentialCount = 0;

  for (const entryId of targetIds) {
    const entry = byId.get(entryId);
    if (!entry) {
      throw new Error(`Vendor entry not found for revocation: ${entryId}`);
    }
    for (const cred of entry.issued_credentials) {
      if (cred.status !== 'active') continue;
      events.push(await createSignedRosterEvent({
        rosterId: params.roster.roster_id,
        entryId,
        actorSigning: params.actorSigning,
        hlc: hlc++,
        body: { kind: 'entry.credential_revoked', credential_id: cred.credential_id, reason },
      }));
      revokedCredentialCount++;
    }
    events.push(await createSignedRosterEvent({
      rosterId: params.roster.roster_id,
      entryId,
      actorSigning: params.actorSigning,
      hlc: hlc++,
      body: params.terminalRemove
        ? { kind: 'entry.removed', reason }
        : { kind: 'entry.status_changed', status: 'checked_out', reason },
    }));
  }

  const sortedIds = [...targetIds].sort();
  return {
    events,
    revokedCredentialCount,
    revokedEntryIds: sortedIds,
    revocationAuditRecord: {
      action: 'b2b.vendor_vc_revoked',
      entry_id: sortedIds.length === 1 ? sortedIds[0] : '*',
      operator_did: actorDid,
      reason,
      revoked_entry_ids: sortedIds,
      occurred_at: hlc,
    },
  };
}

// ============================================================================
// 7. Tamper-Evident Confidential-Data-Free B2B Audit Chain
// ============================================================================

function canonicalSummaryPayload(bundle: Omit<B2bAuditChainBundle, 'records' | 'proof'>) {
  return {
    schema: bundle.schema,
    roster_id: bundle.roster_id,
    roster_title: bundle.roster_title,
    generated_at: bundle.generated_at,
    signer_did: bundle.signer_did,
    genesis_hash: bundle.genesis_hash,
    chain_head_hash: bundle.chain_head_hash,
    record_count: bundle.record_count,
  };
}

function collectChangedFieldIds(body: SignedRosterEvent['body']): string[] | undefined {
  const keys = new Set<string>();
  if (body.kind === 'entry.created' || body.kind === 'entry.updated') {
    for (const k of Object.keys(body.general_values ?? {})) keys.add(k);
    for (const k of Object.keys(body.restricted_envelopes ?? {})) keys.add(`restricted:${k}`);
  }
  if (keys.size === 0) return undefined;
  return [...keys].sort();
}

async function computeEntryHash(recordWithoutHash: Omit<B2bAuditRecord, 'entry_hash'>): Promise<string> {
  return sha256Hex(canonicalJsonBytes(recordWithoutHash));
}

function compareEvents(a: SignedRosterEvent, b: SignedRosterEvent): number {
  if (a.hlc !== b.hlc) return a.hlc - b.hlc;
  return a.event_id.localeCompare(b.event_id);
}

export async function buildB2bAuditChain(params: {
  roster: Pick<Roster, 'roster_id' | 'title'>;
  events?: readonly SignedRosterEvent[];
  handlingRecords?: readonly B2bHandlingRecordInput[];
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  previousHeadHash?: string;
  generatedAt?: number;
}): Promise<B2bAuditChainBundle> {
  const genesisHash = params.previousHeadHash ?? B2B_AUDIT_GENESIS_HASH;
  if (!HEX_SHA256_RE.test(genesisHash)) {
    throw new Error('previousHeadHash must be a 64-character lowercase hex SHA-256 digest');
  }

  const relevant = (params.events ?? [])
    .filter((ev) => ev.roster_id === params.roster.roster_id)
    .sort(compareEvents);

  for (const ev of relevant) {
    const ok = await verifySignedRosterEvent(ev);
    if (!ok) {
      throw new Error(`Invalid signature on roster event ${ev.event_id}`);
    }
  }

  const signerDid = didJwkFromPublicJwk(params.actorSigning.publicJwk);
  const generatedAt = params.generatedAt ?? Date.now();
  const records: B2bAuditRecord[] = [];
  let prevHash = genesisHash;
  let seq = 1;

  for (const ev of relevant) {
    const b = ev.body;
    const changedFieldIds = collectChangedFieldIds(b);
    const eventProofSha256 = await sha256Hex(textEncoder.encode(ev.proof));
    const base: Omit<B2bAuditRecord, 'entry_hash'> = {
      seq: seq++,
      hlc: ev.hlc,
      event_id: ev.event_id,
      entry_id: ev.entry_id,
      action: b.kind,
      actor_did: ev.actor_did,
      ...(changedFieldIds ? { changed_field_ids: changedFieldIds } : {}),
      ...(b.kind === 'entry.created' ? { status_to: b.status ?? 'pending', trust_level: b.trust_level } : {}),
      ...(b.kind === 'entry.updated' && b.trust_level ? { trust_level: b.trust_level } : {}),
      ...(b.kind === 'entry.status_changed' ? { status_to: b.status } : {}),
      ...(b.kind === 'entry.credential_issued'
        ? { credential_id: b.credential.credential_id, credential_format: b.credential.format }
        : {}),
      ...(b.kind === 'entry.credential_revoked'
        ? { credential_id: b.credential_id, ...(b.reason ? { revocation_reason: b.reason } : {}) }
        : {}),
      event_proof_sha256: eventProofSha256,
      prev_hash: prevHash,
    };
    const entryHash = await computeEntryHash(base);
    records.push({ ...base, entry_hash: entryHash });
    prevHash = entryHash;
  }

  for (const hr of params.handlingRecords ?? []) {
    const seqNum = seq++;
    const base: Omit<B2bAuditRecord, 'entry_hash'> = {
      seq: seqNum,
      hlc: hr.occurred_at ?? generatedAt,
      event_id: `b2b_audit_${seqNum}`,
      entry_id: hr.entry_id,
      action: hr.action,
      actor_did: hr.operator_did,
      ...(hr.corporate_number ? { corporate_number: hr.corporate_number } : {}),
      ...(hr.screening_outcome ? { screening_outcome: hr.screening_outcome } : {}),
      ...(hr.approver_dids?.length ? { approver_dids: [...hr.approver_dids] } : {}),
      ...(hr.approval_roles?.length ? { approval_roles: [...hr.approval_roles] } : {}),
      reason: hr.reason.trim(),
      ...(hr.exported_count !== undefined ? { exported_count: hr.exported_count } : {}),
      ...(hr.export_sha256 ? { export_sha256: hr.export_sha256 } : {}),
      ...(hr.revoked_entry_ids?.length ? { revoked_entry_ids: [...hr.revoked_entry_ids].sort() } : {}),
      prev_hash: prevHash,
    };
    const entryHash = await computeEntryHash(base);
    records.push({ ...base, entry_hash: entryHash });
    prevHash = entryHash;
  }

  const summary = {
    schema: B2B_AUDIT_BUNDLE_SCHEMA as typeof B2B_AUDIT_BUNDLE_SCHEMA,
    roster_id: params.roster.roster_id,
    roster_title: params.roster.title,
    generated_at: generatedAt,
    signer_did: signerDid,
    genesis_hash: genesisHash,
    chain_head_hash: prevHash,
    record_count: records.length,
  };
  const proofBytes = await signCoseSign1(
    canonicalJsonBytes(summary),
    params.actorSigning.privateJwk,
    { kid: `${signerDid}#root` },
  );

  return {
    ...summary,
    records,
    proof: base64UrlEncode(proofBytes),
  };
}

export async function verifyB2bAuditChain(
  bundle: B2bAuditChainBundle,
  expectedSignerDid: string,
): Promise<{ valid: true; recordCount: number; chainHeadHash: string }> {
  if (!bundle || bundle.schema !== B2B_AUDIT_BUNDLE_SCHEMA) {
    throw new Error('Unsupported B2B audit chain schema');
  }
  if (bundle.signer_did !== expectedSignerDid) {
    throw new Error('B2B audit signer_did mismatch');
  }
  if (!Array.isArray(bundle.records) || bundle.record_count !== bundle.records.length) {
    throw new Error('B2B audit record_count mismatch');
  }
  if (!HEX_SHA256_RE.test(bundle.genesis_hash) || !HEX_SHA256_RE.test(bundle.chain_head_hash)) {
    throw new Error('Invalid hash format in B2B audit bundle');
  }

  const verified = await verifyCoseSign1(
    base64UrlDecode(bundle.proof),
    publicJwkFromDidJwk(expectedSignerDid),
  );
  if (verified.kid !== `${expectedSignerDid}#root`) {
    throw new Error('B2B audit proof kid mismatch');
  }
  const expectedSummaryBytes = canonicalJsonBytes(canonicalSummaryPayload(bundle));
  if (textDecoder.decode(verified.payload) !== textDecoder.decode(expectedSummaryBytes)) {
    throw new Error('B2B audit proof payload does not match bundle summary');
  }

  let prevHash = bundle.genesis_hash;
  for (let i = 0; i < bundle.records.length; i++) {
    const rec = bundle.records[i];
    if (rec.seq !== i + 1) {
      throw new Error(`Audit chain sequence mismatch at index ${i}`);
    }
    if (rec.prev_hash !== prevHash) {
      throw new Error(`Audit chain broken prev_hash link at seq ${rec.seq}`);
    }
    const { entry_hash: declaredHash, ...withoutHash } = rec;
    const actualHash = await computeEntryHash(withoutHash);
    if (actualHash !== declaredHash) {
      throw new Error(`Audit chain entry_hash mismatch at seq ${rec.seq}`);
    }
    prevHash = actualHash;
  }

  if (prevHash !== bundle.chain_head_hash) {
    throw new Error('Audit chain head hash mismatch');
  }

  return {
    valid: true,
    recordCount: bundle.records.length,
    chainHeadHash: prevHash,
  };
}

export function formatB2bAuditNdjson(bundle: B2bAuditChainBundle): string {
  const lines = bundle.records.map((rec) => JSON.stringify({ record_type: 'event', ...rec }));
  lines.push(JSON.stringify({
    record_type: 'chain_head',
    schema: bundle.schema,
    roster_id: bundle.roster_id,
    generated_at: bundle.generated_at,
    signer_did: bundle.signer_did,
    genesis_hash: bundle.genesis_hash,
    chain_head_hash: bundle.chain_head_hash,
    record_count: bundle.record_count,
    proof: bundle.proof,
  }));
  return `${lines.join('\n')}\n`;
}

// ============================================================================
// 8. Formula-Safe ERP Vendor Master CSV Export (No Restricted Fields)
// ============================================================================

export async function exportB2bVendorMasterCsv(params: {
  entries: readonly RosterEntry[];
  operatorDid: string;
  reason: string;
  includeInactive?: boolean;
  occurredAt?: number;
}): Promise<{
  csv: string;
  exportedCount: number;
  skippedCount: number;
  exportSha256: string;
  auditRecord: B2bHandlingRecordInput;
}> {
  const trimmedReason = typeof params.reason === 'string' ? params.reason.trim() : '';
  if (!trimmedReason) {
    throw new Error('Non-empty reason is required for vendor master export');
  }

  const header = [
    'entry_id',
    'vendor_code',
    'corporate_number',
    'corporate_alias',
    'company_name',
    'invoice_registration_number',
    'screening_outcome',
    'risk_tier',
    'next_review_date',
    'status',
  ].join(',');
  const lines = [header];
  let exportedCount = 0;
  let skippedCount = 0;

  for (const entry of params.entries) {
    if (!params.includeInactive && (entry.status === 'removed' || entry.status === 'checked_out')) {
      skippedCount++;
      continue;
    }
    const gv = entry.general_values;
    const corp = validateCorporateNumberField(gv.corporate_number);
    lines.push([
      entry.entry_id,
      gv.vendor_code ?? '',
      corp.valid ? corp.corporate_number : (gv.corporate_number ?? ''),
      corp.valid ? corp.corporate_alias : '',
      gv.company_name ?? '',
      gv.invoice_registration_number ?? '',
      gv.screening_outcome ?? '',
      gv.risk_tier ?? '',
      gv.next_review_date ?? '',
      entry.status,
    ].map(escapeCsvCell).join(','));
    exportedCount++;
  }

  const csv = `${lines.join('\n')}\n`;
  const exportSha256 = await sha256Hex(textEncoder.encode(csv));
  return {
    csv,
    exportedCount,
    skippedCount,
    exportSha256,
    auditRecord: {
      action: 'b2b.export_completed',
      entry_id: '*',
      operator_did: params.operatorDid,
      reason: trimmedReason,
      exported_count: exportedCount,
      export_sha256: exportSha256,
      occurred_at: params.occurredAt,
    },
  };
}
