// SPDX-License-Identifier: MIT OR Apache-2.0
// JPKI / My Number Card (OID4VP + ISO 18013-5 mdoc) verification & RosterCore binding bridge.
// Strictly enforces statutory-basis checks for Individual Number claims, minimal DCQL queries,
// and fail-closed HITL review whenever `send-identity-match` reports non-exact attributes.

import { base64UrlEncode } from './cose-envelope.js';
import type { DeliverySigningPrivateJwk, DeliverySigningPublicJwk } from './delivery-envelope.js';
import {
  buildStrictDcqlQuery,
  createOid4vpVerifierSession,
  isIndividualNumberClaim,
  validateStatutoryBasis,
  type DcqlClaimSpec,
  type Oid4vpRequestPayload,
  type Oid4vpVerifierSession,
  type StatutoryBasis,
} from './oid4vp-mdoc.js';
import type { CompiledProcedureArtifacts } from './procedure-template.js';
import {
  createSignedRosterEvent,
  type RosterEntry,
  type SignedRosterEvent,
} from './roster.js';
import {
  evaluatePreIssuanceMatch,
  type IdentityMatchRecord,
  type PreIssuanceMatchVerdict,
  type RosterIdentityMatcher,
} from './roster-identity-match.js';

function randomHex(bytes: number): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomSessionId(): string {
  return `vp_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;
}

/**
 * Generates a strict, minimal OID4VP request and one-time verifier session derived directly
 * from a compiled `.procedure.md` template's `identity_verification` block.
 * Enforces My Number Act statutory-basis validation whenever an Individual Number claim is requested.
 */
export async function createProcedureOid4vpRequest(params: {
  compiled: CompiledProcedureArtifacts;
  verifierDid: string;
  expectedHolderDid: string;
  expectedOrigin: string;
  clientId: string;
  authorizedVerifierId: string;
  ttlSec?: number;
  nowSec?: number;
}): Promise<{ session: Oid4vpVerifierSession; request: Oid4vpRequestPayload }> {
  const spec = params.compiled.oid4vpSpec;
  if (!spec.dcql_claims || spec.dcql_claims.length === 0) {
    throw new Error(`Procedure ${params.compiled.template.id} defines no OID4VP dcql_claims`);
  }

  const primaryDoctype = spec.dcql_claims[0].doctype;
  const allowedClaims: DcqlClaimSpec[] = spec.dcql_claims
    .filter((c) => c.doctype === primaryDoctype)
    .map((c) => ({ namespace: c.namespace, claim_name: c.element }));

  if (allowedClaims.length === 0) {
    throw new Error('No DCQL claims available for primary doctype');
  }

  let statutoryBasis: StatutoryBasis | undefined;
  if (spec.statutory_basis) {
    statutoryBasis = {
      law_name: spec.statutory_basis.law,
      provision: spec.statutory_basis.law,
      purpose: spec.statutory_basis.purpose,
      authorized_verifier_id: params.authorizedVerifierId,
    };
    validateStatutoryBasis(statutoryBasis);
  } else if (allowedClaims.some((c) => isIndividualNumberClaim(c.claim_name))) {
    throw new Error('statutory_basis is required when requesting an Individual Number (My Number) claim');
  }

  const queryId = params.compiled.template.id.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'jpki';
  const dcqlQueryJson = buildStrictDcqlQuery(queryId, primaryDoctype, allowedClaims, statutoryBasis);

  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlSec = params.ttlSec ?? 300;
  const session = await createOid4vpVerifierSession({
    sessionId: randomSessionId(),
    verifierDid: params.verifierDid,
    expectedHolderDid: params.expectedHolderDid,
    expectedOrigin: params.expectedOrigin,
    clientId: params.clientId,
    saltHex: randomHex(16),
    allowedClaims,
    statutoryBasis,
    expiresAtSec: nowSec + ttlSec,
  });

  const request: Oid4vpRequestPayload = {
    protocol: 'openid4vp',
    nonce: session.bound_nonce,
    client_id: params.clientId,
    dcql_query_json: dcqlQueryJson,
    ephemeral_public_jwk_json: JSON.stringify(session.ephemeral_jwe_key.publicJwk),
    ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
  };

  return { session, request };
}

function asTrimmedString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Projects verified OID4VP mdoc claims (`namespace -> claim_name -> value`) into an
 * `IdentityMatchRecord` and lists the corresponding `intake_fields` IDs from the procedure.
 */
export function mapVerifiedClaimsToIdentityRecord(
  compiled: CompiledProcedureArtifacts,
  verifiedClaims: Record<string, Record<string, unknown>>,
): { documentRecord: IdentityMatchRecord; matchedFieldIds: string[] } {
  const claimValueById = new Map<string, string>();
  for (const specClaim of compiled.oid4vpSpec.dcql_claims) {
    const nsObj = verifiedClaims[specClaim.namespace];
    if (!nsObj || !Object.hasOwn(nsObj, specClaim.element)) continue;
    const strVal = asTrimmedString(nsObj[specClaim.element]);
    if (strVal) claimValueById.set(specClaim.id, strVal);
  }

  const documentRecord: IdentityMatchRecord = {};
  const matchedFieldIds: string[] = [];

  for (const field of compiled.template.intake_fields) {
    if (!field.from_id_claim) continue;
    const val = claimValueById.get(field.from_id_claim);
    if (!val) continue;
    matchedFieldIds.push(field.id);
    if (field.id === 'full_name' || field.id === 'name' || field.from_id_claim === 'full_name') {
      documentRecord.name ??= val;
    } else if (field.id === 'birth_date' || field.from_id_claim === 'birth_date') {
      documentRecord.birth_date ??= val;
    } else if (
      field.id === 'address'
      || field.id === 'pre_disaster_address'
      || field.id === 'damaged_address'
      || field.from_id_claim === 'pre_disaster_address'
      || field.from_id_claim === 'address'
    ) {
      documentRecord.address ??= val;
    } else if (field.id === 'kana' || field.id === 'full_name_kana' || field.from_id_claim === 'kana') {
      documentRecord.kana ??= val;
    } else if (field.id === 'former_name' || field.from_id_claim === 'former_name') {
      documentRecord.former_name ??= val;
    }
  }

  return { documentRecord, matchedFieldIds };
}

/**
 * Compares verified JPKI / mDL claims against a RosterEntry using `send-identity-match`
 * and conditionally emits a signed `entry.updated` event elevating `trust_level` to `vc_attested`.
 *
 * Fail-closed HITL policy:
 * - `mismatch`: never emits an event.
 * - `hitl_review_required` (e.g. GJS variant `髙橋↔高橋`, era date, address variation):
 *   returns `requiresStaffApproval: true` and NO event unless `staffOverrideReason` is supplied.
 * - `exact` (or HITL with explicit `staffOverrideReason`): emits signed `entry.updated` event.
 */
export async function bindVerifiedIdentityToRosterEntry(params: {
  compiled: CompiledProcedureArtifacts;
  entry: RosterEntry;
  verifiedClaims: Record<string, Record<string, unknown>>;
  matcher: RosterIdentityMatcher;
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  staffOverrideReason?: string;
  hlc?: number;
}): Promise<{
  decision: 'exact' | 'hitl_review_required' | 'mismatch';
  verdict: PreIssuanceMatchVerdict;
  attestedFields: string[];
  requiresStaffApproval: boolean;
  event?: SignedRosterEvent;
}> {
  if (params.entry.status === 'removed') {
    throw new Error(`Cannot bind identity to removed roster entry: ${params.entry.entry_id}`);
  }
  const { documentRecord, matchedFieldIds } = mapVerifiedClaimsToIdentityRecord(
    params.compiled,
    params.verifiedClaims,
  );
  const verdict = await evaluatePreIssuanceMatch(documentRecord, params.entry, params.matcher);

  if (verdict.decision === 'mismatch') {
    return {
      decision: 'mismatch',
      verdict,
      attestedFields: [],
      requiresStaffApproval: false,
    };
  }

  const overrideReason = params.staffOverrideReason?.trim();
  if (verdict.decision === 'hitl_review_required' && !overrideReason) {
    return {
      decision: 'hitl_review_required',
      verdict,
      attestedFields: [],
      requiresStaffApproval: true,
    };
  }

  const attestedFields = [...new Set([...params.entry.vc_attested_fields, ...matchedFieldIds])];
  const event = await createSignedRosterEvent({
    rosterId: params.compiled.roster.roster_id,
    entryId: params.entry.entry_id,
    actorSigning: params.actorSigning,
    hlc: Math.max(params.hlc ?? Date.now(), params.entry.updated_at + 1),
    body: {
      kind: 'entry.updated',
      trust_level: 'vc_attested',
      vc_attested_fields: attestedFields,
    },
  });

  return {
    decision: verdict.decision,
    verdict,
    attestedFields,
    requiresStaffApproval: false,
    event,
  };
}
