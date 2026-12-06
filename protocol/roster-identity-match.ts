// SPDX-License-Identifier: MIT OR Apache-2.0
// Pluggable offline identity attribute matching bridge between RosterCore and
// `crates/send-identity-match` (GJS variant characters, Japanese eras, kana, addresses).

import type { RosterEntry } from './roster.js';

export type ReviewReason =
  | 'VariantCharacter'
  | 'SubstituteCharacter'
  | 'FormerName'
  | 'LongVowel'
  | 'PartialDate'
  | 'AddressSpelling';

export type UnavailableReason =
  | 'Missing'
  | 'UnsupportedValue'
  | 'IncomparableScripts'
  | 'InsufficientText';

export type FieldMatchResult =
  | { status: 'exact' }
  | { status: 'different' }
  | { status: 'review'; reason: ReviewReason }
  | { status: 'unavailable'; reason: UnavailableReason };

export interface IdentityMatchRecord {
  name?: string;
  former_name?: string;
  kana?: string;
  birth_date?: string;
  address?: string;
}

/** PII-free attribute comparison result mirroring `send_identity_match::Comparison`. */
export interface IdentityComparison {
  name: FieldMatchResult;
  kana: FieldMatchResult;
  birth_date: FieldMatchResult;
  address: FieldMatchResult;
}

export interface RosterMatchCandidate {
  row_index: number;
  has_exact_core: boolean;
  comparison: IdentityComparison;
}

export interface IdentityCompareOutput {
  variant_data_revision: string;
  has_exact_core: boolean;
  comparison: IdentityComparison;
}

export interface IdentityCandidatesOutput {
  variant_data_revision: string;
  candidates: RosterMatchCandidate[];
  error?: string;
}

/** Pluggable identity matcher interface (backed by Rust CLI, WASM, or UniFFI). */
export interface RosterIdentityMatcher {
  compare(left: IdentityMatchRecord, right: IdentityMatchRecord): Promise<IdentityCompareOutput>;
  findCandidates(
    subject: IdentityMatchRecord,
    roster: readonly IdentityMatchRecord[],
  ): Promise<IdentityCandidatesOutput>;
}

export interface ReconciledRosterCandidate {
  entry_id: string;
  decision: 'exact' | 'hitl_review_required';
  has_exact_core: boolean;
  review_reasons: ReviewReason[];
  comparison: IdentityComparison;
}

export interface PreIssuanceMatchVerdict {
  entry_id: string;
  decision: 'exact' | 'hitl_review_required' | 'mismatch';
  has_exact_core: boolean;
  review_reasons: ReviewReason[];
  comparison: IdentityComparison;
  variant_data_revision: string;
}

function asOptionalString(v: unknown): string | undefined {
  if (typeof v !== 'string') return undefined;
  const trimmed = v.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/** Maps standard RosterEntry general fields to `send-identity-match` IdentityRecord fields. */
export function extractIdentityRecordFromRosterEntry(entry: RosterEntry): IdentityMatchRecord {
  const g = entry.general_values;
  return {
    name: asOptionalString(g.full_name ?? g.name),
    former_name: asOptionalString(g.former_name),
    kana: asOptionalString(g.kana ?? g.full_name_kana),
    birth_date: asOptionalString(g.birth_date),
    address: asOptionalString(g.address ?? g.pre_disaster_address),
  };
}

export function collectReviewReasons(comparison: IdentityComparison): ReviewReason[] {
  const reasons: ReviewReason[] = [];
  for (const field of [comparison.name, comparison.kana, comparison.birth_date, comparison.address]) {
    if (field.status === 'review' && !reasons.includes(field.reason)) {
      reasons.push(field.reason);
    }
  }
  return reasons;
}

function isCompatibleCore(field: FieldMatchResult): boolean {
  return field.status === 'exact' || field.status === 'review';
}

/**
 * VC issuance / roster-binding pre-gate: compares an incoming verified document record
 * (e.g. OID4VP mDL / My Number Card) against a target roster row.
 * Never auto-approves variant-character, former-name, partial-date, or address differences.
 */
export async function evaluatePreIssuanceMatch(
  documentRecord: IdentityMatchRecord,
  entry: RosterEntry,
  matcher: RosterIdentityMatcher,
): Promise<PreIssuanceMatchVerdict> {
  const rowRecord = extractIdentityRecordFromRosterEntry(entry);
  const res = await matcher.compare(documentRecord, rowRecord);
  const reviewReasons = collectReviewReasons(res.comparison);

  let decision: 'exact' | 'hitl_review_required' | 'mismatch';
  if (res.has_exact_core) {
    decision = 'exact';
  } else if (isCompatibleCore(res.comparison.name) && isCompatibleCore(res.comparison.birth_date)) {
    decision = 'hitl_review_required';
  } else {
    decision = 'mismatch';
  }

  return {
    entry_id: entry.entry_id,
    decision,
    has_exact_core: res.has_exact_core,
    review_reasons: reviewReasons,
    comparison: res.comparison,
    variant_data_revision: res.variant_data_revision,
  };
}

/** Reconciles a subject IdentityMatchRecord against all non-removed entries in a roster. */
export async function reconcileSubjectAgainstRoster(
  subject: IdentityMatchRecord,
  entries: readonly RosterEntry[],
  matcher: RosterIdentityMatcher,
): Promise<{
  variant_data_revision: string;
  candidates: ReconciledRosterCandidate[];
  error?: string;
}> {
  const active = entries.filter((e) => e.status !== 'removed');
  const records = active.map(extractIdentityRecordFromRosterEntry);
  const res = await matcher.findCandidates(subject, records);

  const candidates: ReconciledRosterCandidate[] = [];
  for (const c of res.candidates) {
    const entry = active[c.row_index];
    if (!entry) continue;
    const reviewReasons = collectReviewReasons(c.comparison);
    candidates.push({
      entry_id: entry.entry_id,
      decision: c.has_exact_core ? 'exact' : 'hitl_review_required',
      has_exact_core: c.has_exact_core,
      review_reasons: reviewReasons,
      comparison: c.comparison,
    });
  }
  return {
    variant_data_revision: res.variant_data_revision,
    candidates,
    ...(res.error ? { error: res.error } : {}),
  };
}

/**
 * Finds duplicate / variant-spelling pairs across active roster entries (e.g. 髙橋花子 vs 高橋花子,
 * 昭和60年4月15日 vs 1985-04-15) that strict blind HMAC digests cannot detect.
 * Returns strictly PII-free entry IDs and comparison metadata.
 */
export async function detectRosterIdentityDuplicates(
  entries: readonly RosterEntry[],
  matcher: RosterIdentityMatcher,
): Promise<Array<{
  entry_id: string;
  matched_entry_id: string;
  decision: 'exact' | 'hitl_review_required';
  review_reasons: ReviewReason[];
  comparison: IdentityComparison;
}>> {
  const active = entries.filter((e) => e.status !== 'removed');
  const records = active.map(extractIdentityRecordFromRosterEntry);
  const pairs: Array<{
    entry_id: string;
    matched_entry_id: string;
    decision: 'exact' | 'hitl_review_required';
    review_reasons: ReviewReason[];
    comparison: IdentityComparison;
  }> = [];

  for (let i = 0; i < active.length; i++) {
    const subject = records[i];
    if (!subject.name || !subject.birth_date) continue;
    const res = await matcher.findCandidates(subject, records);
    for (const cand of res.candidates) {
      if (cand.row_index <= i) continue; // Deduplicate symmetric pairs (i, j)
      pairs.push({
        entry_id: active[i].entry_id,
        matched_entry_id: active[cand.row_index].entry_id,
        decision: cand.has_exact_core ? 'exact' : 'hitl_review_required',
        review_reasons: collectReviewReasons(cand.comparison),
        comparison: cand.comparison,
      });
    }
  }
  return pairs;
}
