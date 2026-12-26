// SPDX-License-Identifier: MIT OR Apache-2.0
// Air-gapped / LGWAN resident-registry reconciliation & disaster-victim certificate (罹災証明書)
// reinspection supersede workflow.

import type { DeliverySigningPrivateJwk, DeliverySigningPublicJwk } from './delivery-envelope.js';
import {
  computeDedupDigests,
  createSignedRosterEvent,
  validateRosterValues,
  type IssuedCredentialRef,
  type Roster,
  type RosterEntry,
  type RosterFieldValue,
  type SignedRosterEvent,
} from './roster.js';
import {
  collectReviewReasons,
  type IdentityComparison,
  type IdentityMatchRecord,
  type ReviewReason,
  type RosterIdentityMatcher,
} from './roster-identity-match.js';

export const LGWAN_RECONCILIATION_SCHEMA = 'sorane.lgwan.reconciliation.v1';

export interface ResidentRegistryRow {
  resident_id: string;
  full_name: string;
  former_name?: string;
  kana?: string;
  birth_date?: string;
  address?: string;
  household_id?: string;
}

export type LgwanReconciliationDecision = 'auto_matched' | 'hitl_review_required' | 'unmatched';

export interface LgwanReconciliationCandidate {
  resident_id: string;
  household_id?: string;
  has_exact_core: boolean;
  review_reasons: ReviewReason[];
  comparison: IdentityComparison;
}

export interface LgwanReconciliationItem {
  entry_id: string;
  decision: LgwanReconciliationDecision;
  matched_resident_id?: string;
  matched_household_id?: string;
  review_reasons: ReviewReason[];
  candidates: LgwanReconciliationCandidate[];
  error?: string;
}

export interface LgwanReconciliationSummary {
  total_entries: number;
  auto_matched: number;
  hitl_review_required: number;
  unmatched: number;
  review_reason_counts: Record<string, number>;
}

export interface LgwanReconciliationReport {
  schema: typeof LGWAN_RECONCILIATION_SCHEMA;
  roster_id?: string;
  generated_at: number;
  variant_data_revision: string;
  summary: LgwanReconciliationSummary;
  results: LgwanReconciliationItem[];
}

function parseCsvRows(text: string): string[][] {
  const cleaned = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < cleaned.length; i++) {
    const ch = cleaned[i];
    if (inQuotes) {
      if (ch === '"') {
        if (cleaned[i + 1] === '"') {
          field += '"';
          i++;
        } else {
          inQuotes = false;
        }
      } else {
        field += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      row.push(field);
      field = '';
    } else if (ch === '\r') {
      if (cleaned[i + 1] === '\n') i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else if (ch === '\n') {
      row.push(field);
      rows.push(row);
      row = [];
      field = '';
    } else {
      field += ch;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((cell) => cell.trim().length > 0));
}

const HEADER_ALIASES: Record<string, keyof ResidentRegistryRow> = {
  resident_id: 'resident_id',
  '住民コード': 'resident_id',
  '宛名番号': 'resident_id',
  id: 'resident_id',
  full_name: 'full_name',
  name: 'full_name',
  '氏名': 'full_name',
  former_name: 'former_name',
  '旧姓': 'former_name',
  kana: 'kana',
  full_name_kana: 'kana',
  'フリガナ': 'kana',
  'カナ': 'kana',
  birth_date: 'birth_date',
  '生年月日': 'birth_date',
  address: 'address',
  '住所': 'address',
  household_id: 'household_id',
  '世帯番号': 'household_id',
  '世帯id': 'household_id',
};

/** Parses a UTF-8 CSV export from a municipal resident registry (住民基本台帳) offline. */
export function parseResidentRegistryCsv(csvText: string): ResidentRegistryRow[] {
  const rows = parseCsvRows(csvText);
  if (rows.length < 2) return [];
  const headers = rows[0].map((h) => HEADER_ALIASES[h.trim().toLowerCase()] ?? HEADER_ALIASES[h.trim()]);
  if (!headers.includes('resident_id') || !headers.includes('full_name')) {
    throw new Error('Resident registry CSV requires resident_id (宛名番号/住民コード) and full_name (氏名) columns');
  }
  const out: ResidentRegistryRow[] = [];
  for (let i = 1; i < rows.length; i++) {
    const rawRow = rows[i];
    const record: Partial<ResidentRegistryRow> = {};
    for (let c = 0; c < headers.length; c++) {
      const key = headers[c];
      if (!key) continue;
      const val = (rawRow[c] ?? '').trim();
      if (val) record[key] = val;
    }
    if (!record.resident_id || !record.full_name) continue;
    out.push({
      resident_id: record.resident_id,
      full_name: record.full_name,
      ...(record.former_name ? { former_name: record.former_name } : {}),
      ...(record.kana ? { kana: record.kana } : {}),
      ...(record.birth_date ? { birth_date: record.birth_date } : {}),
      ...(record.address ? { address: record.address } : {}),
      ...(record.household_id ? { household_id: record.household_id } : {}),
    });
  }
  return out;
}

function asOptionalString(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const trimmed = v.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Extracts an IdentityMatchRecord from a RosterEntry including 罹災証明書-specific field names. */
export function extractApplicantIdentityRecord(entry: RosterEntry): IdentityMatchRecord {
  const g = entry.general_values;
  return {
    name: asOptionalString(g.full_name ?? g.applicant_name ?? g.name),
    former_name: asOptionalString(g.former_name),
    kana: asOptionalString(g.kana ?? g.full_name_kana ?? g.applicant_kana),
    birth_date: asOptionalString(g.birth_date),
    address: asOptionalString(g.damaged_address ?? g.address ?? g.pre_disaster_address),
  };
}

function residentRowToMatchRecord(row: ResidentRegistryRow): IdentityMatchRecord {
  return {
    name: row.full_name,
    ...(row.former_name ? { former_name: row.former_name } : {}),
    ...(row.kana ? { kana: row.kana } : {}),
    ...(row.birth_date ? { birth_date: row.birth_date } : {}),
    ...(row.address ? { address: row.address } : {}),
  };
}

/**
 * Reconciles RosterCore entries against an offline municipal resident registry (住民基本台帳)
 * using `send-identity-match` (or any pluggable `RosterIdentityMatcher`).
 *
 * Fail-closed HITL policy:
 * - Only classifies as `auto_matched` when there is a UNIQUE candidate with `has_exact_core === true`,
 *   ZERO review reasons across all compared fields, and address is not `different`.
 * - Any GJS variant character (e.g. 髙橋↔高橋), substitute character, former name, era/partial date,
 *   address spelling difference, or multiple candidates routes strictly to `hitl_review_required`.
 */
export async function reconcileRosterWithResidentRegistry(
  entries: readonly RosterEntry[],
  registryRows: readonly ResidentRegistryRow[],
  matcher: RosterIdentityMatcher,
  options: { rosterId?: string } = {},
): Promise<LgwanReconciliationReport> {
  const activeEntries = entries.filter((e) => e.status !== 'removed');
  const registryRecords = registryRows.map(residentRowToMatchRecord);
  const results: LgwanReconciliationItem[] = [];
  const reasonCounts: Record<string, number> = Object.create(null);
  let variantDataRevision = '';
  let autoMatched = 0;
  let hitlRequired = 0;
  let unmatched = 0;

  for (const entry of activeEntries) {
    const subject = extractApplicantIdentityRecord(entry);
    const out = await matcher.findCandidates(subject, registryRecords);
    if (!variantDataRevision && out.variant_data_revision) {
      variantDataRevision = out.variant_data_revision;
    }
    const candidates: LgwanReconciliationCandidate[] = [];
    for (const c of out.candidates) {
      const row = registryRows[c.row_index];
      if (!row) continue;
      candidates.push({
        resident_id: row.resident_id,
        ...(row.household_id ? { household_id: row.household_id } : {}),
        has_exact_core: c.has_exact_core,
        review_reasons: collectReviewReasons(c.comparison),
        comparison: c.comparison,
      });
    }

    let decision: LgwanReconciliationDecision;
    let matchedResidentId: string | undefined;
    let matchedHouseholdId: string | undefined;
    const itemReasons: ReviewReason[] = [];

    if (candidates.length === 0) {
      decision = 'unmatched';
      unmatched++;
    } else if (
      candidates.length === 1
      && candidates[0].has_exact_core
      && candidates[0].review_reasons.length === 0
      && candidates[0].comparison.address.status !== 'different'
    ) {
      decision = 'auto_matched';
      matchedResidentId = candidates[0].resident_id;
      matchedHouseholdId = candidates[0].household_id;
      autoMatched++;
    } else {
      decision = 'hitl_review_required';
      hitlRequired++;
      for (const c of candidates) {
        for (const r of c.review_reasons) {
          if (!itemReasons.includes(r)) itemReasons.push(r);
          reasonCounts[r] = (reasonCounts[r] ?? 0) + 1;
        }
      }
    }

    results.push({
      entry_id: entry.entry_id,
      decision,
      ...(matchedResidentId ? { matched_resident_id: matchedResidentId } : {}),
      ...(matchedHouseholdId ? { matched_household_id: matchedHouseholdId } : {}),
      review_reasons: itemReasons,
      candidates,
      ...(out.error ? { error: out.error } : {}),
    });
  }

  return {
    schema: LGWAN_RECONCILIATION_SCHEMA,
    ...(options.rosterId ? { roster_id: options.rosterId } : {}),
    generated_at: Date.now(),
    variant_data_revision: variantDataRevision,
    summary: {
      total_entries: activeEntries.length,
      auto_matched: autoMatched,
      hitl_review_required: hitlRequired,
      unmatched,
      review_reason_counts: reasonCounts,
    },
    results,
  };
}

function neutralizeCsvCell(value: string): string {
  const safe = /^[=+\-@\t\r]/.test(value) ? `'${value}` : value;
  return `"${safe.replaceAll('"', '""')}"`;
}

/** Formats an offline LGWAN reconciliation worksheet as a safe UTF-8 BOM CSV for staff HITL review. */
export function formatReconciliationWorksheetCsv(report: LgwanReconciliationReport): string {
  const header = [
    'entry_id',
    'decision',
    'matched_resident_id',
    'matched_household_id',
    'candidate_ids',
    'review_reasons',
    'error',
  ];
  const lines = [header.map(neutralizeCsvCell).join(',')];
  for (const item of report.results) {
    lines.push([
      item.entry_id,
      item.decision,
      item.matched_resident_id ?? '',
      item.matched_household_id ?? '',
      item.candidates.map((c) => c.resident_id).join('; '),
      item.review_reasons.join('; '),
      item.error ?? '',
    ].map(neutralizeCsvCell).join(','));
  }
  return `\ufeff${lines.join('\r\n')}\r\n`;
}

/**
 * Generates an atomic, strictly ordered sequence of signed RosterCore CRDT events for
 * disaster-victim certificate reinspection (再調査による判定変更・旧VC失効・新VC再発行):
 *   1. `entry.updated` with updated review/assessment fields (e.g. damage_level: 半壊 → 大規模半壊)
 *   2. `entry.credential_revoked` for every active existing credential matching `templateId` (or all active)
 *   3. `entry.credential_issued` for the newly reissued credential
 */
export async function createReinspectionSupersedeEvents(params: {
  roster: Roster;
  entry: RosterEntry;
  updatedGeneralValues: Record<string, RosterFieldValue>;
  newCredential: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'>;
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  revocationReason?: string;
  templateId?: string;
  baseHlc?: number;
}): Promise<{
  events: SignedRosterEvent[];
  revokedCredentialIds: string[];
  issuedCredentialId: string;
}> {
  const { roster, entry, updatedGeneralValues, newCredential, actorSigning } = params;
  if (entry.status === 'removed') {
    throw new Error(`Cannot reinspect removed roster entry: ${entry.entry_id}`);
  }
  const mergedGeneral: Record<string, unknown> = {
    ...entry.general_values,
    ...updatedGeneralValues,
  };
  const generalFields = roster.fields.filter((f) => f.sensitivity === 'general');
  const validated = validateRosterValues(generalFields, mergedGeneral);
  const updatedSubset: Record<string, RosterFieldValue> = {};
  for (const key of Object.keys(updatedGeneralValues)) {
    if (Object.hasOwn(validated.general, key)) {
      updatedSubset[key] = validated.general[key];
    }
  }
  const dedupDigests = await computeDedupDigests(roster.dedup_salt, roster.fields, validated.general);

  let hlc = Math.max(params.baseHlc ?? Date.now(), entry.updated_at + 1);
  const events: SignedRosterEvent[] = [];

  // 1. Update assessment/review fields
  events.push(await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: entry.entry_id,
    actorSigning,
    hlc: hlc++,
    body: {
      kind: 'entry.updated',
      general_values: updatedSubset,
      dedup_digests: dedupDigests,
    },
  }));

  // 2. Revoke all active previous credentials (supersede for Status List publication)
  const targetTemplate = params.templateId ?? newCredential.template_id;
  const revokedCredentialIds: string[] = [];
  for (const cred of entry.issued_credentials) {
    if (cred.status !== 'active') continue;
    if (targetTemplate && cred.template_id !== targetTemplate) continue;
    if (cred.credential_id === newCredential.credential_id) continue;
    events.push(await createSignedRosterEvent({
      rosterId: roster.roster_id,
      entryId: entry.entry_id,
      actorSigning,
      hlc: hlc++,
      body: {
        kind: 'entry.credential_revoked',
        credential_id: cred.credential_id,
        reason: params.revocationReason ?? 'superseded_by_reinspection',
      },
    }));
    revokedCredentialIds.push(cred.credential_id);
  }

  // 3. Record newly reissued credential
  events.push(await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: entry.entry_id,
    actorSigning,
    hlc: hlc++,
    body: {
      kind: 'entry.credential_issued',
      credential: newCredential,
    },
  }));

  return {
    events,
    revokedCredentialIds,
    issuedCredentialId: newCredential.credential_id,
  };
}
