// SPDX-License-Identifier: MIT OR Apache-2.0
// Enterprise HR & Japanese My Number (個人番号 / 特定個人情報) statutory compliance layer:
//   - 番号法施行令 第8条 check-digit validation & strict PII masking / leak guard
//   - 3-tier role-isolated recipient manifest (`general` / `payroll_officer` / `my_number_officer` + `hq_escrow`)
//   - Purpose-bound restricted envelope opening with validation metadata
//   - Statutory retention deadline calculation (tax 7y / employment insurance 4y / social insurance 2y)
//   - Crypto-shredding event generation & historical ciphertext purge helper
//   - Tamper-evident, strictly PII-free SHA-256 hash-chained COSE_Sign1 handling register (特定個人情報取扱記録簿)
//   - Formula-safe authorized payroll / tax CSV export

import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import {
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import {
  HQ_ESCROW_ROLE,
  buildShelterRecipientManifest,
  createSignedRosterEvent,
  openRestrictedRosterFields,
  verifySignedRosterEvent,
  type Roster,
  type RosterEncryptionKeyEntry,
  type RosterEntry,
  type RosterEntryStatus,
  type RosterFieldValue,
  type RosterTrustLevel,
  type SignedRosterEvent,
} from './roster.js';

export const MY_NUMBER_OFFICER_ROLE = 'my_number_officer';
export const PAYROLL_OFFICER_ROLE = 'payroll_officer';
export const MY_NUMBER_AUDIT_BUNDLE_SCHEMA = 'sorane.mynumber.audit-chain.v1';
export const MY_NUMBER_AUDIT_GENESIS_HASH = '0'.repeat(64);

export const MY_NUMBER_STATUTORY_PURPOSES = [
  'withholding_tax',
  'dependent_deduction',
  'resident_tax',
  'employment_insurance',
  'health_pension_insurance',
] as const;

export type MyNumberStatutoryPurpose = (typeof MY_NUMBER_STATUTORY_PURPOSES)[number];

export const STATUTORY_RETENTION_YEARS: Record<MyNumberStatutoryPurpose, number> = {
  withholding_tax: 7,
  dependent_deduction: 7,
  resident_tax: 7,
  employment_insurance: 4,
  health_pension_insurance: 2,
};

export const STATUTORY_PURPOSE_LABELS_JA: Record<MyNumberStatutoryPurpose, string> = {
  withholding_tax: '源泉徴収票作成',
  dependent_deduction: '扶養控除等申告書',
  resident_tax: '住民税特別徴収',
  employment_insurance: '雇用保険届出',
  health_pension_insurance: '健康保険・厚生年金届出',
};

const PURPOSE_SET = new Set<string>(MY_NUMBER_STATUTORY_PURPOSES);
const PURPOSE_BY_JA_LABEL = new Map<string, MyNumberStatutoryPurpose>(
  Object.entries(STATUTORY_PURPOSE_LABELS_JA).map(([k, v]) => [v, k as MyNumberStatutoryPurpose]),
);
const TAX_PURPOSES = new Set<MyNumberStatutoryPurpose>([
  'withholding_tax',
  'dependent_deduction',
  'resident_tax',
]);

const ISO_DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const STANDALONE_TWELVE_DIGITS_RE = /(?<![0-9a-fA-F])\d{12}(?![0-9a-fA-F])/g;
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export type MyNumberValidationResult =
  | { valid: true; normalized: string; masked: string }
  | { valid: false; reason: 'empty' | 'invalid_format' | 'invalid_check_digit' };

export type MyNumberHandlingAction =
  | 'mynumber.collected'
  | 'mynumber.accessed'
  | 'mynumber.verified'
  | 'mynumber.exported'
  | 'mynumber.crypto_shredded';

export interface MyNumberHandlingRecordInput {
  action: MyNumberHandlingAction;
  entry_id: string;
  operator_did: string;
  statutory_purpose?: MyNumberStatutoryPurpose;
  reason: string;
  accessed_field_ids?: string[];
  envelope_id?: string;
  exported_count?: number;
  export_sha256?: string;
  shredded_entry_ids?: string[];
  destroyed_key_id?: string;
  occurred_at?: number;
}

export interface MyNumberAuditRecord {
  seq: number;
  hlc: number;
  event_id: string;
  entry_id: string;
  action: SignedRosterEvent['body']['kind'] | MyNumberHandlingAction;
  actor_did: string;
  changed_field_ids?: string[];
  status_to?: RosterEntryStatus;
  trust_level?: RosterTrustLevel;
  credential_id?: string;
  credential_format?: 'mso_mdoc' | 'dc+sd-jwt';
  revocation_reason?: string;
  event_proof_sha256?: string;
  statutory_purpose?: MyNumberStatutoryPurpose;
  reason?: string;
  accessed_field_ids?: string[];
  envelope_id?: string;
  exported_count?: number;
  export_sha256?: string;
  shredded_entry_ids?: string[];
  destroyed_key_id?: string;
  prev_hash: string;
  entry_hash: string;
}

export interface MyNumberAuditChainBundle {
  schema: typeof MY_NUMBER_AUDIT_BUNDLE_SCHEMA;
  roster_id: string;
  roster_title: string;
  generated_at: number;
  signer_did: string;
  genesis_hash: string;
  chain_head_hash: string;
  record_count: number;
  records: MyNumberAuditRecord[];
  proof: string; // base64url(COSE_Sign1 over canonical summary JSON)
}

export interface HrRoleKeyInput {
  id: string;
  alg: RosterEncryptionKeyEntry['alg'];
  publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'];
}

export type RetentionStatus = 'active' | 'retained' | 'due_for_shredding' | 'shredded';

export interface EntryRetentionEvaluationItem {
  entry_id: string;
  status: RosterEntryStatus;
  retention_status: RetentionStatus;
  termination_date?: string;
  retention_until?: string;
  governing_purpose?: MyNumberStatutoryPurpose;
  days_remaining?: number;
}

export interface EntryRetentionEvaluationResult {
  as_of_date: string;
  summary: {
    total: number;
    active: number;
    retained: number;
    due_for_shredding: number;
    shredded: number;
  };
  items: EntryRetentionEvaluationItem[];
}

// ============================================================================
// 1. Check-Digit Validation, Masking & Plaintext Leak Guard
// ============================================================================

export function isStatutoryPurpose(value: unknown): value is MyNumberStatutoryPurpose {
  return typeof value === 'string' && PURPOSE_SET.has(value);
}

/** Converts full-width digits (０-９) to ASCII and removes whitespace and hyphens. */
export function normalizeMyNumberDigits(raw: string): string {
  return raw
    .replace(/[\uFF10-\uFF19]/g, (ch) => String.fromCharCode(ch.charCodeAt(0) - 0xfee0))
    .replace(/[\s\-ー－―‐]/g, '');
}

/**
 * Computes the check digit for the first 11 digits of a Japanese Individual Number
 * per 番号法施行令 第8条 (Act on the Use of Numbers Enforcement Order Art. 8).
 */
export function computeMyNumberCheckDigit(elevenDigits: string): number {
  if (!/^\d{11}$/.test(elevenDigits)) {
    throw new Error('Expected exactly 11 numeric digits to compute check digit');
  }
  let sum = 0;
  for (let n = 1; n <= 11; n++) {
    const p = Number(elevenDigits[11 - n]);
    const q = n <= 6 ? n + 1 : n - 5;
    sum += p * q;
  }
  const rem = sum % 11;
  return rem <= 1 ? 0 : 11 - rem;
}

/** Returns a masked representation keeping at most the last 4 digits. */
export function maskMyNumber(raw: string): string {
  const digits = normalizeMyNumberDigits(raw);
  if (digits.length >= 4 && /^\d+$/.test(digits)) {
    return `********${digits.slice(-4)}`;
  }
  return '************';
}

/** Validates a 12-digit Japanese My Number including its statutory check digit. */
export function validateMyNumberCheckDigit(raw: unknown): MyNumberValidationResult {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { valid: false, reason: 'empty' };
  }
  const normalized = normalizeMyNumberDigits(raw);
  if (!/^\d{12}$/.test(normalized)) {
    return { valid: false, reason: 'invalid_format' };
  }
  const expected = computeMyNumberCheckDigit(normalized.slice(0, 11));
  const actual = Number(normalized[11]);
  if (actual !== expected) {
    return { valid: false, reason: 'invalid_check_digit' };
  }
  return { valid: true, normalized, masked: maskMyNumber(normalized) };
}

/**
 * Fail-closed guard that rejects any output containing either an explicitly forbidden
 * My Number or any standalone 12-digit token passing the statutory check digit.
 * Hex digests (64-char SHA-256) and 13-digit epoch ms timestamps are excluded by boundary checks.
 */
export function assertNoPlaintextMyNumber(text: string, forbiddenNumbers?: readonly string[]): void {
  if (forbiddenNumbers) {
    for (const num of forbiddenNumbers) {
      const normalized = normalizeMyNumberDigits(num);
      if (normalized.length === 12 && text.includes(normalized)) {
        throw new Error('Plaintext My Number detected in PII-free output');
      }
    }
  }
  const matches = text.match(STANDALONE_TWELVE_DIGITS_RE);
  if (!matches) return;
  for (const token of matches) {
    if (validateMyNumberCheckDigit(token).valid) {
      throw new Error('Plaintext My Number detected in PII-free output');
    }
  }
}

// ============================================================================
// 2. Canonical JSON & Key-Isolation Helpers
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
  keyA: HrRoleKeyInput,
  roleB: string,
  keyB: HrRoleKeyInput,
): void {
  if (keyA.id === keyB.id) {
    throw new Error(`Role key id collision between ${roleA} and ${roleB}`);
  }
  if (jwkThumbprintKey(keyA.publicKeyJwk) === jwkThumbprintKey(keyB.publicKeyJwk)) {
    throw new Error(`Role key material must be isolated between ${roleA} and ${roleB}`);
  }
}

// ============================================================================
// 3. 3-Tier Enterprise HR Recipient Manifest Builder
// ============================================================================

/**
 * Builds a signed manifest strictly isolating general HR keys, optional payroll keys,
 * and `my_number_officer` keys (plus optional `hq_escrow` disaster-recovery key).
 * Rejects key-id collisions or reused public JWKs across roles.
 */
export async function buildHrRecipientManifest(input: {
  rootSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  hrGeneralKey: HrRoleKeyInput;
  myNumberOfficerKey: HrRoleKeyInput;
  payrollOfficerKey?: HrRoleKeyInput;
  hqEscrowKey?: { id?: string; alg: RosterEncryptionKeyEntry['alg']; publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'] };
  relays: EndpointManifest['relays'];
  seq?: number;
}): Promise<EndpointManifest> {
  assertDisjointKey('general', input.hrGeneralKey, MY_NUMBER_OFFICER_ROLE, input.myNumberOfficerKey);
  const roleKeys = [
    { ...input.myNumberOfficerKey, role: MY_NUMBER_OFFICER_ROLE },
  ];
  if (input.payrollOfficerKey) {
    assertDisjointKey('general', input.hrGeneralKey, PAYROLL_OFFICER_ROLE, input.payrollOfficerKey);
    assertDisjointKey(PAYROLL_OFFICER_ROLE, input.payrollOfficerKey, MY_NUMBER_OFFICER_ROLE, input.myNumberOfficerKey);
    roleKeys.push({ ...input.payrollOfficerKey, role: PAYROLL_OFFICER_ROLE });
  }
  if (input.hqEscrowKey) {
    const escrow: HrRoleKeyInput = {
      id: input.hqEscrowKey.id?.trim() || `#${HQ_ESCROW_ROLE}`,
      alg: input.hqEscrowKey.alg,
      publicKeyJwk: input.hqEscrowKey.publicKeyJwk,
    };
    assertDisjointKey(HQ_ESCROW_ROLE, escrow, 'general', input.hrGeneralKey);
    assertDisjointKey(HQ_ESCROW_ROLE, escrow, MY_NUMBER_OFFICER_ROLE, input.myNumberOfficerKey);
    if (input.payrollOfficerKey) {
      assertDisjointKey(HQ_ESCROW_ROLE, escrow, PAYROLL_OFFICER_ROLE, input.payrollOfficerKey);
    }
  }
  return buildShelterRecipientManifest({
    rootSigning: input.rootSigning,
    generalKey: input.hrGeneralKey,
    roleKeys,
    hqEscrowKey: input.hqEscrowKey,
    relays: input.relays,
    seq: input.seq,
  });
}

// ============================================================================
// 4. Purpose-Bound My Number Decryption
// ============================================================================

/**
 * Opens a `my_number_officer` restricted envelope strictly bound to a declared statutory
 * purpose and non-empty reason, validates employee & dependent My Number check digits,
 * and returns a strictly PII-free `mynumber.accessed` audit record input.
 */
export async function openMyNumberRestrictedEnvelope(input: {
  envelope: string;
  recipientPrivateJwk: DeliveryPrivateJwk;
  recipientDid: string;
  expectedRosterId: string;
  expectedEntryId: string;
  statutoryPurpose: MyNumberStatutoryPurpose;
  reason: string;
  occurredAt?: number;
}): Promise<{
  values: Record<string, RosterFieldValue>;
  allowedRoles: string[];
  validation: {
    employee?: MyNumberValidationResult;
    dependents: Array<{ index: number; result: MyNumberValidationResult }>;
  };
  auditRecord: MyNumberHandlingRecordInput;
}> {
  if (!isStatutoryPurpose(input.statutoryPurpose)) {
    throw new Error('Invalid statutory_purpose for My Number access');
  }
  const trimmedReason = typeof input.reason === 'string' ? input.reason.trim() : '';
  if (!trimmedReason) {
    throw new Error('Non-empty access reason is required for My Number access');
  }

  const opened = await openRestrictedRosterFields({
    envelope: input.envelope,
    recipientPrivateJwk: input.recipientPrivateJwk,
    recipientDid: input.recipientDid,
    expectedRosterId: input.expectedRosterId,
    expectedEntryId: input.expectedEntryId,
  });

  const employee = Object.hasOwn(opened.values, 'individual_number')
    ? validateMyNumberCheckDigit(opened.values.individual_number)
    : undefined;

  const dependents: Array<{ index: number; result: MyNumberValidationResult }> = [];
  const rawDeps = opened.values.dependents_my_numbers;
  if (Array.isArray(rawDeps)) {
    for (let i = 0; i < rawDeps.length; i++) {
      const row = rawDeps[i];
      if (row && typeof row === 'object' && !Array.isArray(row) && Object.hasOwn(row, 'dep_individual_number')) {
        dependents.push({
          index: i,
          result: validateMyNumberCheckDigit((row as Record<string, unknown>).dep_individual_number),
        });
      }
    }
  }

  const auditRecord: MyNumberHandlingRecordInput = {
    action: 'mynumber.accessed',
    entry_id: input.expectedEntryId,
    operator_did: input.recipientDid,
    statutory_purpose: input.statutoryPurpose,
    reason: trimmedReason,
    accessed_field_ids: Object.keys(opened.values).sort(),
    envelope_id: opened.audit.envelope_id,
    occurred_at: input.occurredAt ?? opened.audit.opened_at,
  };

  return {
    values: opened.values,
    allowedRoles: opened.allowedRoles,
    validation: {
      ...(employee ? { employee } : {}),
      dependents,
    },
    auditRecord,
  };
}

// ============================================================================
// 5. Statutory Retention Calculation & Crypto-Shredding Lifecycle
// ============================================================================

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

function formatUtcDate(year: number, month: number, day: number): string {
  const isLeap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
  const clampedDay = month === 2 && day === 29 && !isLeap ? 28 : day;
  return `${String(year).padStart(4, '0')}-${String(month).padStart(2, '0')}-${String(clampedDay).padStart(2, '0')}`;
}

/**
 * Computes the statutory retention deadline (`YYYY-MM-DD`):
 *   - Tax purposes (`withholding_tax`, `dependent_deduction`, `resident_tax`, 7y):
 *     7 years after the day following the Jan 10 filing deadline of the next year -> `(year + 8)-01-11`.
 *   - Social / employment insurance (2y / 4y): exact anniversary date (`year + years`, Feb 29 -> Feb 28).
 */
export function computeRetentionDeadline(params: {
  baseDate: string;
  purposes: readonly MyNumberStatutoryPurpose[];
}): { retention_until: string; max_years: number; governing_purpose: MyNumberStatutoryPurpose } {
  const parsed = parseStrictIsoDate(params.baseDate, 'baseDate');
  if (!Array.isArray(params.purposes) || params.purposes.length === 0) {
    throw new Error('At least one statutory purpose is required to compute retention deadline');
  }
  let governing: MyNumberStatutoryPurpose | undefined;
  let maxYears = -1;
  for (const purpose of params.purposes) {
    if (!isStatutoryPurpose(purpose)) {
      throw new Error(`Unknown statutory purpose: ${String(purpose)}`);
    }
    const years = STATUTORY_RETENTION_YEARS[purpose];
    if (years > maxYears) {
      maxYears = years;
      governing = purpose;
    }
  }
  const chosen = governing!;
  const retentionUntil = TAX_PURPOSES.has(chosen)
    ? `${String(parsed.year + maxYears + 1).padStart(4, '0')}-01-11`
    : formatUtcDate(parsed.year + maxYears, parsed.month, parsed.day);
  return {
    retention_until: retentionUntil,
    max_years: maxYears,
    governing_purpose: chosen,
  };
}

function resolvePurposesFromFieldValue(
  raw: unknown,
  fallback: readonly MyNumberStatutoryPurpose[],
): MyNumberStatutoryPurpose[] {
  const resolved: MyNumberStatutoryPurpose[] = [];
  const items = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
  for (const item of items) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (isStatutoryPurpose(trimmed)) {
      resolved.push(trimmed);
    } else {
      const mapped = PURPOSE_BY_JA_LABEL.get(trimmed);
      if (mapped) resolved.push(mapped);
    }
  }
  return resolved.length > 0 ? resolved : [...fallback];
}

/**
 * Evaluates statutory retention status across roster entries without exposing any PII.
 */
export function evaluateEntryRetention(
  entries: readonly RosterEntry[],
  options: {
    asOfDate: string;
    defaultPurposes?: readonly MyNumberStatutoryPurpose[];
    terminationFieldId?: string;
    purposeFieldId?: string;
  },
): EntryRetentionEvaluationResult {
  const asOf = parseStrictIsoDate(options.asOfDate, 'asOfDate');
  const defaultPurposes = options.defaultPurposes?.length
    ? options.defaultPurposes
    : (['withholding_tax'] as const);
  const terminationFieldId = options.terminationFieldId ?? 'termination_date';
  const purposeFieldId = options.purposeFieldId ?? 'statutory_purposes';

  const summary = {
    total: entries.length,
    active: 0,
    retained: 0,
    due_for_shredding: 0,
    shredded: 0,
  };
  const items: EntryRetentionEvaluationItem[] = [];

  for (const entry of entries) {
    if (entry.status === 'removed') {
      const hasCiphertext = Object.keys(entry.restricted_envelopes).length > 0;
      const retentionStatus: RetentionStatus = hasCiphertext ? 'due_for_shredding' : 'shredded';
      summary[retentionStatus]++;
      items.push({
        entry_id: entry.entry_id,
        status: entry.status,
        retention_status: retentionStatus,
      });
      continue;
    }

    const rawTerm = entry.general_values[terminationFieldId];
    const hasTermDate = typeof rawTerm === 'string' && ISO_DATE_RE.test(rawTerm);
    if (entry.status === 'checked_out' || hasTermDate) {
      const baseDate = hasTermDate
        ? rawTerm
        : new Date(entry.updated_at).toISOString().slice(0, 10);
      const purposes = resolvePurposesFromFieldValue(entry.general_values[purposeFieldId], defaultPurposes);
      const deadline = computeRetentionDeadline({ baseDate, purposes });
      const untilMs = parseStrictIsoDate(deadline.retention_until, 'retention_until').utcMs;
      const daysRemaining = Math.ceil((untilMs - asOf.utcMs) / 86_400_000);
      const retentionStatus: RetentionStatus = options.asOfDate >= deadline.retention_until
        ? 'due_for_shredding'
        : 'retained';
      summary[retentionStatus]++;
      items.push({
        entry_id: entry.entry_id,
        status: entry.status,
        retention_status: retentionStatus,
        termination_date: baseDate,
        retention_until: deadline.retention_until,
        governing_purpose: deadline.governing_purpose,
        days_remaining: Math.max(0, daysRemaining),
      });
      continue;
    }

    summary.active++;
    items.push({
      entry_id: entry.entry_id,
      status: entry.status,
      retention_status: 'active',
    });
  }

  return { as_of_date: options.asOfDate, summary, items };
}

/**
 * Generates signed `entry.credential_revoked` (for all active credentials) and `entry.removed`
 * events plus a PII-free `mynumber.crypto_shredded` destruction proof audit record.
 */
export async function createCryptoShreddingEvents(params: {
  roster: Pick<Roster, 'roster_id' | 'retention_policy'>;
  entries: readonly RosterEntry[];
  entryIdsToShred: readonly string[];
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  reason?: string;
  hlcStart?: number;
}): Promise<{
  events: SignedRosterEvent[];
  revokedCredentialCount: number;
  shreddedEntryIds: string[];
  destructionAuditRecord: MyNumberHandlingRecordInput;
}> {
  const targetIds = [...new Set(params.entryIdsToShred.map((id) => id.trim()).filter(Boolean))];
  if (targetIds.length === 0) {
    throw new Error('No entry IDs specified for crypto-shredding');
  }
  const byId = new Map(params.entries.map((e) => [e.entry_id, e]));
  const reason = params.reason?.trim() || 'statutory_retention_expired_crypto_shredded';
  const actorDid = didJwkFromPublicJwk(params.actorSigning.publicJwk);
  let hlc = params.hlcStart ?? Date.now();
  const events: SignedRosterEvent[] = [];
  let revokedCredentialCount = 0;

  for (const entryId of targetIds) {
    const entry = byId.get(entryId);
    if (!entry) {
      throw new Error(`Roster entry not found for crypto-shredding: ${entryId}`);
    }
    for (const cred of entry.issued_credentials) {
      if (cred.status !== 'active') continue;
      events.push(await createSignedRosterEvent({
        rosterId: params.roster.roster_id,
        entryId,
        actorSigning: params.actorSigning,
        hlc: hlc++,
        body: {
          kind: 'entry.credential_revoked',
          credential_id: cred.credential_id,
          reason,
        },
      }));
      revokedCredentialCount++;
    }
    events.push(await createSignedRosterEvent({
      rosterId: params.roster.roster_id,
      entryId,
      actorSigning: params.actorSigning,
      hlc: hlc++,
      body: {
        kind: 'entry.removed',
        reason,
      },
    }));
  }

  const destructionAuditRecord: MyNumberHandlingRecordInput = {
    action: 'mynumber.crypto_shredded',
    entry_id: targetIds.length === 1 ? targetIds[0] : '*',
    operator_did: actorDid,
    reason,
    shredded_entry_ids: targetIds.sort(),
    destroyed_key_id: params.roster.retention_policy.crypto_shred_key_id,
    occurred_at: hlc,
  };

  return {
    events,
    revokedCredentialCount,
    shreddedEntryIds: targetIds.sort(),
    destructionAuditRecord,
  };
}

/**
 * Strips `restricted_envelopes` ciphertext from historical `entry.created` / `entry.updated`
 * events belonging to shredded entries for physical archive disposal.
 *
 * NOTE: Because removing ciphertext changes the serialized event body, always verify the
 * original pre-purge `SignedRosterEvent` chain BEFORE purging, and retain the signed
 * `mynumber.crypto_shredded` Destruction Certificate audit chain alongside the purged archive.
 */
export function purgeShreddedRestrictedEnvelopes(
  events: readonly SignedRosterEvent[],
  shreddedEntryIds: readonly string[],
): SignedRosterEvent[] {
  const targetSet = new Set(shreddedEntryIds);
  return events.map((ev) => {
    if (!targetSet.has(ev.entry_id)) return ev;
    if (ev.body.kind !== 'entry.created' && ev.body.kind !== 'entry.updated') return ev;
    if (!ev.body.restricted_envelopes) return ev;
    const { restricted_envelopes: _omitted, ...cleanBody } = ev.body;
    return { ...ev, body: cleanBody };
  });
}

// ============================================================================
// 6. Tamper-Evident PII-Free Handling Register (特定個人情報取扱記録簿)
// ============================================================================

function canonicalSummaryPayload(bundle: Omit<MyNumberAuditChainBundle, 'records' | 'proof'>) {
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

async function computeEntryHash(recordWithoutHash: Omit<MyNumberAuditRecord, 'entry_hash'>): Promise<string> {
  return sha256Hex(canonicalJsonBytes(recordWithoutHash));
}

function compareEvents(a: SignedRosterEvent, b: SignedRosterEvent): number {
  if (a.hlc !== b.hlc) return a.hlc - b.hlc;
  return a.event_id.localeCompare(b.event_id);
}

/**
 * Builds a tamper-evident, strictly PII-free SHA-256 hash chain combining verified
 * RosterCore events and My Number handling records (`特定個人情報取扱記録簿`),
 * anchored with a COSE_Sign1 signature. Fails closed if any plaintext My Number is detected.
 */
export async function buildMyNumberAuditChain(params: {
  roster: Pick<Roster, 'roster_id' | 'title'>;
  events?: readonly SignedRosterEvent[];
  handlingRecords?: readonly MyNumberHandlingRecordInput[];
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  previousHeadHash?: string;
  generatedAt?: number;
}): Promise<MyNumberAuditChainBundle> {
  const genesisHash = params.previousHeadHash ?? MY_NUMBER_AUDIT_GENESIS_HASH;
  if (!/^[0-9a-f]{64}$/.test(genesisHash)) {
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
  const records: MyNumberAuditRecord[] = [];
  let prevHash = genesisHash;
  let seq = 1;

  for (const ev of relevant) {
    const b = ev.body;
    const changedFieldIds = collectChangedFieldIds(b);
    const eventProofSha256 = await sha256Hex(textEncoder.encode(ev.proof));
    const base: Omit<MyNumberAuditRecord, 'entry_hash'> = {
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
        ? {
            credential_id: b.credential.credential_id,
            credential_format: b.credential.format,
          }
        : {}),
      ...(b.kind === 'entry.credential_revoked'
        ? {
            credential_id: b.credential_id,
            ...(b.reason ? { revocation_reason: b.reason } : {}),
          }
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
    const base: Omit<MyNumberAuditRecord, 'entry_hash'> = {
      seq: seqNum,
      hlc: hr.occurred_at ?? generatedAt,
      event_id: `mn_audit_${seqNum}`,
      entry_id: hr.entry_id,
      action: hr.action,
      actor_did: hr.operator_did,
      ...(hr.statutory_purpose ? { statutory_purpose: hr.statutory_purpose } : {}),
      reason: hr.reason.trim(),
      ...(hr.accessed_field_ids?.length ? { accessed_field_ids: [...hr.accessed_field_ids].sort() } : {}),
      ...(hr.envelope_id ? { envelope_id: hr.envelope_id } : {}),
      ...(hr.exported_count !== undefined ? { exported_count: hr.exported_count } : {}),
      ...(hr.export_sha256 ? { export_sha256: hr.export_sha256 } : {}),
      ...(hr.shredded_entry_ids?.length ? { shredded_entry_ids: [...hr.shredded_entry_ids].sort() } : {}),
      ...(hr.destroyed_key_id ? { destroyed_key_id: hr.destroyed_key_id } : {}),
      prev_hash: prevHash,
    };
    const entryHash = await computeEntryHash(base);
    records.push({ ...base, entry_hash: entryHash });
    prevHash = entryHash;
  }

  assertNoPlaintextMyNumber(JSON.stringify(records));

  const summary = {
    schema: MY_NUMBER_AUDIT_BUNDLE_SCHEMA as typeof MY_NUMBER_AUDIT_BUNDLE_SCHEMA,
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

/** Verifies the COSE_Sign1 anchor and every SHA-256 link in a My Number audit chain bundle. */
export async function verifyMyNumberAuditChain(
  bundle: MyNumberAuditChainBundle,
  expectedSignerDid: string,
): Promise<{ valid: true; recordCount: number; chainHeadHash: string }> {
  if (!bundle || bundle.schema !== MY_NUMBER_AUDIT_BUNDLE_SCHEMA) {
    throw new Error('Unsupported My Number audit chain schema');
  }
  if (bundle.signer_did !== expectedSignerDid) {
    throw new Error('My Number audit signer_did mismatch');
  }
  if (!Array.isArray(bundle.records) || bundle.record_count !== bundle.records.length) {
    throw new Error('My Number audit record_count mismatch');
  }
  if (!/^[0-9a-f]{64}$/.test(bundle.genesis_hash) || !/^[0-9a-f]{64}$/.test(bundle.chain_head_hash)) {
    throw new Error('Invalid hash format in My Number audit bundle');
  }

  const verified = await verifyCoseSign1(
    base64UrlDecode(bundle.proof),
    publicJwkFromDidJwk(expectedSignerDid),
  );
  if (verified.kid !== `${expectedSignerDid}#root`) {
    throw new Error('My Number audit proof kid mismatch');
  }
  const expectedSummaryBytes = canonicalJsonBytes(canonicalSummaryPayload(bundle));
  if (textDecoder.decode(verified.payload) !== textDecoder.decode(expectedSummaryBytes)) {
    throw new Error('My Number audit proof payload does not match bundle summary');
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

/** Formats a My Number audit chain bundle as SIEM-ready NDJSON with a trailing chain-head attestation. */
export function formatMyNumberAuditNdjson(bundle: MyNumberAuditChainBundle): string {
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
// 7. Formula-Safe Authorized Payroll / Tax CSV Export
// ============================================================================

/** Escapes a CSV cell and neutralizes spreadsheet formula injection (`=`, `+`, `-`, `@`, `\t`, `\r`). */
export function escapeCsvCell(raw: unknown): string {
  const str = raw === null || raw === undefined ? '' : String(raw);
  const safe = FORMULA_PREFIX_RE.test(str) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replaceAll('"', '""')}"`;
  }
  return safe;
}

function findMyNumberEnvelope(entry: RosterEntry): string | undefined {
  if (Object.hasOwn(entry.restricted_envelopes, MY_NUMBER_OFFICER_ROLE)) {
    return entry.restricted_envelopes[MY_NUMBER_OFFICER_ROLE];
  }
  for (const [roleKey, envelope] of Object.entries(entry.restricted_envelopes)) {
    if (roleKey.split(',').includes(MY_NUMBER_OFFICER_ROLE)) {
      return envelope;
    }
  }
  return undefined;
}

/**
 * Exports authorized payroll/tax CSV rows by opening each non-removed entry's
 * `my_number_officer` restricted envelope with explicit statutory purpose and reason.
 * Emits per-entry `mynumber.accessed` audit records plus a summary `mynumber.exported` record.
 */
export async function exportAuthorizedMyNumberCsv(params: {
  roster: Pick<Roster, 'roster_id'>;
  entries: readonly RosterEntry[];
  recipientPrivateJwk: DeliveryPrivateJwk;
  recipientDid: string;
  statutoryPurpose: MyNumberStatutoryPurpose;
  reason: string;
  mask?: boolean;
  requireValidCheckDigit?: boolean;
  occurredAt?: number;
}): Promise<{
  csv: string;
  exportedCount: number;
  skippedRemovedCount: number;
  exportSha256: string;
  auditRecords: MyNumberHandlingRecordInput[];
}> {
  if (!isStatutoryPurpose(params.statutoryPurpose)) {
    throw new Error('Invalid statutory_purpose for CSV export');
  }
  const trimmedReason = typeof params.reason === 'string' ? params.reason.trim() : '';
  if (!trimmedReason) {
    throw new Error('Non-empty reason is required for authorized CSV export');
  }

  const requireValid = params.requireValidCheckDigit !== false;
  const header = [
    'entry_id',
    'employee_no',
    'full_name',
    'birth_date',
    'individual_number',
    'dependent_count',
    'dependents_summary',
    'statutory_purpose',
  ].join(',');
  const lines: string[] = [header];
  const auditRecords: MyNumberHandlingRecordInput[] = [];
  let exportedCount = 0;
  let skippedRemovedCount = 0;

  for (const entry of params.entries) {
    if (entry.status === 'removed') {
      skippedRemovedCount++;
      continue;
    }
    const envelope = findMyNumberEnvelope(entry);
    if (!envelope) continue;

    const opened = await openMyNumberRestrictedEnvelope({
      envelope,
      recipientPrivateJwk: params.recipientPrivateJwk,
      recipientDid: params.recipientDid,
      expectedRosterId: params.roster.roster_id,
      expectedEntryId: entry.entry_id,
      statutoryPurpose: params.statutoryPurpose,
      reason: trimmedReason,
      occurredAt: params.occurredAt,
    });
    auditRecords.push(opened.auditRecord);

    const empRes = opened.validation.employee;
    if (requireValid && (!empRes || !empRes.valid)) {
      throw new Error(`Invalid employee My Number check digit for entry ${entry.entry_id}`);
    }
    const empNumberOut = empRes && empRes.valid
      ? (params.mask ? empRes.masked : empRes.normalized)
      : (params.mask ? maskMyNumber(String(opened.values.individual_number ?? '')) : String(opened.values.individual_number ?? ''));

    const depResults = new Map(opened.validation.dependents.map((d) => [d.index, d.result]));
    const rawDeps = Array.isArray(opened.values.dependents_my_numbers)
      ? opened.values.dependents_my_numbers
      : [];
    const depParts: string[] = [];
    for (let i = 0; i < rawDeps.length; i++) {
      const row = rawDeps[i];
      if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
      const obj = row as Record<string, unknown>;
      const res = depResults.get(i);
      if (requireValid && (!res || !res.valid)) {
        throw new Error(`Invalid dependent My Number check digit for entry ${entry.entry_id} index ${i}`);
      }
      const depNum = res && res.valid
        ? (params.mask ? res.masked : res.normalized)
        : (params.mask ? maskMyNumber(String(obj.dep_individual_number ?? '')) : String(obj.dep_individual_number ?? ''));
      const depName = String(obj.dep_name ?? '');
      const depRel = String(obj.dep_relationship ?? '');
      depParts.push(`${depName}(${depRel}):${depNum}`);
    }

    lines.push([
      entry.entry_id,
      entry.general_values.employee_no ?? '',
      entry.general_values.full_name ?? '',
      entry.general_values.birth_date ?? '',
      empNumberOut,
      rawDeps.length,
      depParts.join('; '),
      params.statutoryPurpose,
    ].map(escapeCsvCell).join(','));
    exportedCount++;
  }

  const csv = `${lines.join('\n')}\n`;
  const exportSha256 = await sha256Hex(textEncoder.encode(csv));
  auditRecords.push({
    action: 'mynumber.exported',
    entry_id: '*',
    operator_did: params.recipientDid,
    statutory_purpose: params.statutoryPurpose,
    reason: trimmedReason,
    exported_count: exportedCount,
    export_sha256: exportSha256,
    occurred_at: params.occurredAt,
  });

  return {
    csv,
    exportedCount,
    skippedRemovedCount,
    exportSha256,
    auditRecords,
  };
}
