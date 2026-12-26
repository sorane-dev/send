// SPDX-License-Identifier: MIT OR Apache-2.0
// Tamper-evident, strictly PII-free municipal audit log chain (COSE_Sign1 anchored)
// for RosterCore CRDT events and offline LGWAN reconciliation summaries.

import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import {
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
} from './delivery-envelope.js';
import type { LgwanReconciliationSummary } from './lgwan-reconcile.js';
import {
  verifySignedRosterEvent,
  type Roster,
  type RosterEntryStatus,
  type RosterTrustLevel,
  type SignedRosterEvent,
} from './roster.js';

export const MUNICIPAL_AUDIT_BUNDLE_SCHEMA = 'sorane.municipal.audit-chain.v1';
export const MUNICIPAL_AUDIT_GENESIS_HASH = '0'.repeat(64);

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });

export interface MunicipalAuditRecord {
  seq: number;
  hlc: number;
  event_id: string;
  entry_id: string;
  action: SignedRosterEvent['body']['kind'] | 'lgwan.reconciliation_completed';
  actor_did: string;
  changed_field_ids?: string[];
  status_to?: RosterEntryStatus;
  trust_level?: RosterTrustLevel;
  checkin_kind?: string;
  credential_id?: string;
  credential_format?: 'mso_mdoc' | 'dc+sd-jwt';
  status_list_index?: number;
  revocation_reason?: string;
  event_proof_sha256?: string;
  reconciliation_summary?: LgwanReconciliationSummary & { variant_data_revision?: string };
  prev_hash: string;
  entry_hash: string;
}

export interface MunicipalAuditChainBundle {
  schema: typeof MUNICIPAL_AUDIT_BUNDLE_SCHEMA;
  roster_id: string;
  roster_title: string;
  generated_at: number;
  signer_did: string;
  genesis_hash: string;
  chain_head_hash: string;
  record_count: number;
  records: MunicipalAuditRecord[];
  proof: string; // base64url(COSE_Sign1 over canonical summary JSON)
}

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

function canonicalSummaryPayload(bundle: Omit<MunicipalAuditChainBundle, 'records' | 'proof'>) {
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

async function computeEntryHash(recordWithoutHash: Omit<MunicipalAuditRecord, 'entry_hash'>): Promise<string> {
  return sha256Hex(canonicalJsonBytes(recordWithoutHash));
}

function compareEvents(a: SignedRosterEvent, b: SignedRosterEvent): number {
  if (a.hlc !== b.hlc) return a.hlc - b.hlc;
  return a.event_id.localeCompare(b.event_id);
}

/**
 * Builds a tamper-evident, strictly PII-free SHA-256 hash chain over verified RosterCore events
 * (field names and action metadata only — NEVER applicant field values) and signs the chain head
 * with COSE_Sign1 for independent municipal auditor verification.
 */
export async function buildMunicipalAuditChain(params: {
  roster: Pick<Roster, 'roster_id' | 'title'>;
  events: readonly SignedRosterEvent[];
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  reconciliationSummary?: LgwanReconciliationSummary & { variant_data_revision?: string };
  previousHeadHash?: string;
  generatedAt?: number;
}): Promise<MunicipalAuditChainBundle> {
  const genesisHash = params.previousHeadHash ?? MUNICIPAL_AUDIT_GENESIS_HASH;
  if (!/^[0-9a-f]{64}$/.test(genesisHash)) {
    throw new Error('previousHeadHash must be a 64-character lowercase hex SHA-256 digest');
  }

  const relevant = params.events
    .filter((ev) => ev.roster_id === params.roster.roster_id)
    .sort(compareEvents);

  for (const ev of relevant) {
    const ok = await verifySignedRosterEvent(ev);
    if (!ok) {
      throw new Error(`Invalid signature on roster event ${ev.event_id}`);
    }
  }

  const signerDid = didJwkFromPublicJwk(params.actorSigning.publicJwk);
  const records: MunicipalAuditRecord[] = [];
  let prevHash = genesisHash;
  let seq = 1;

  for (const ev of relevant) {
    const b = ev.body;
    const changedFieldIds = collectChangedFieldIds(b);
    const eventProofSha256 = await sha256Hex(textEncoder.encode(ev.proof));

    const base: Omit<MunicipalAuditRecord, 'entry_hash'> = {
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
      ...(b.kind === 'entry.checkin' ? { checkin_kind: b.checkin.kind } : {}),
      ...(b.kind === 'entry.credential_issued'
        ? {
            credential_id: b.credential.credential_id,
            credential_format: b.credential.format,
            ...(b.credential.status_list_index !== undefined ? { status_list_index: b.credential.status_list_index } : {}),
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

  if (params.reconciliationSummary) {
    const recBase: Omit<MunicipalAuditRecord, 'entry_hash'> = {
      seq: seq++,
      hlc: params.generatedAt ?? Date.now(),
      event_id: `audit_reconcile_${seq - 1}`,
      entry_id: '*',
      action: 'lgwan.reconciliation_completed',
      actor_did: signerDid,
      reconciliation_summary: {
        total_entries: params.reconciliationSummary.total_entries,
        auto_matched: params.reconciliationSummary.auto_matched,
        hitl_review_required: params.reconciliationSummary.hitl_review_required,
        unmatched: params.reconciliationSummary.unmatched,
        review_reason_counts: { ...params.reconciliationSummary.review_reason_counts },
        ...(params.reconciliationSummary.variant_data_revision
          ? { variant_data_revision: params.reconciliationSummary.variant_data_revision }
          : {}),
      },
      prev_hash: prevHash,
    };
    const entryHash = await computeEntryHash(recBase);
    records.push({ ...recBase, entry_hash: entryHash });
    prevHash = entryHash;
  }

  const summary = {
    schema: MUNICIPAL_AUDIT_BUNDLE_SCHEMA as typeof MUNICIPAL_AUDIT_BUNDLE_SCHEMA,
    roster_id: params.roster.roster_id,
    roster_title: params.roster.title,
    generated_at: params.generatedAt ?? Date.now(),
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

/** Verifies the COSE_Sign1 anchor and every SHA-256 hash-chain link in a municipal audit bundle. */
export async function verifyMunicipalAuditChain(
  bundle: MunicipalAuditChainBundle,
  expectedSignerDid: string,
): Promise<{ valid: true; recordCount: number; chainHeadHash: string }> {
  if (!bundle || bundle.schema !== MUNICIPAL_AUDIT_BUNDLE_SCHEMA) {
    throw new Error('Unsupported municipal audit chain schema');
  }
  if (bundle.signer_did !== expectedSignerDid) {
    throw new Error('Municipal audit signer_did mismatch');
  }
  if (!Array.isArray(bundle.records) || bundle.record_count !== bundle.records.length) {
    throw new Error('Municipal audit record_count mismatch');
  }
  if (!/^[0-9a-f]{64}$/.test(bundle.genesis_hash) || !/^[0-9a-f]{64}$/.test(bundle.chain_head_hash)) {
    throw new Error('Invalid hash format in municipal audit bundle');
  }

  const verified = await verifyCoseSign1(
    base64UrlDecode(bundle.proof),
    publicJwkFromDidJwk(expectedSignerDid),
  );
  if (verified.kid !== `${expectedSignerDid}#root`) {
    throw new Error('Municipal audit proof kid mismatch');
  }
  const expectedSummaryBytes = canonicalJsonBytes(canonicalSummaryPayload(bundle));
  if (textDecoder.decode(verified.payload) !== textDecoder.decode(expectedSummaryBytes)) {
    throw new Error('Municipal audit proof payload does not match bundle summary');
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

/** Formats a municipal audit chain bundle as SIEM-ready NDJSON with a trailing chain-head attestation. */
export function formatMunicipalAuditNdjson(bundle: MunicipalAuditChainBundle): string {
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
