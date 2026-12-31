// SPDX-License-Identifier: MIT OR Apache-2.0
// RosterCore: Shared foundation for QR-prepared rosters (evacuee/attendee)
// and organizational rosters (employee), with CRDT event sync, role_restricted
// column encryption, blind deduplication, mdoc-first VC templates, and safe CSV/AI summaries.

import { base64UrlDecode, base64UrlEncode, sha256Hex, toArrayBuffer } from './cose-envelope.js';
import {
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  downloadBlobToWritable,
  sealAndDeliverDocumentAuto,
  type FetchLike,
} from './delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  openDeliveryEnvelope,
  publicJwkFromDidJwk,
  sealDeliveryEnvelope,
  signCoseSign1,
  verifyCoseSign1,
  type DeliveryBlobRef,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import { assessAttachmentSafety } from './file-safety.js';

export const ROSTER_SCHEMA = 'sorane.roster.v1';
export const ROSTER_EVENT_SCHEMA = 'sorane.roster.event.v1';
export const ROSTER_EVENT_BUNDLE_SCHEMA = 'sorane.roster.event-bundle.v1';
export const ROSTER_EVENT_CONTENT_TYPE = 'application/vnd.sorane.roster-event-v1+json';
export const ROSTER_RESTRICTED_CONTENT_TYPE = 'application/vnd.sorane.roster-restricted-v1+json';
export const HQ_ESCROW_ROLE = 'hq_escrow';
export const EVACUEE_PASS_PREFIX = 'EVAC1:';
export const EVACUEE_PASS_SCHEMA = 'sorane.evacuee.pass.v1';
export const EVACUEE_PASS_AAD_CONTEXT = 'sorane.evacuee.pass.v1';

export const MAX_ROSTER_FILE_BYTES = 262_144; // 256 KiB per inline schema-bound file
export const MAX_ROSTER_BLOB_FILE_BYTES = 20 * 1024 * 1024; // 20 MiB per E2EE blob attachment (e.g. damage photos)
export const MAX_ROSTER_MULTI_FILES = 10;
export const MAX_ROSTER_REPEATABLE_ITEMS = 32;
export const MAX_ROSTER_SUBFIELDS = 8;
export const SAFE_ROSTER_FILE_MIMES = [
  'application/pdf',
  'image/jpeg',
  'image/png',
  'image/webp',
  'text/plain',
  'text/csv',
  'application/json',
  'application/xml',
  'text/xml',
  'application/cbor',
] as const;
const SAFE_ROSTER_FILE_MIME_SET = new Set<string>(SAFE_ROSTER_FILE_MIMES);
const HEX_SHA256_RE = /^[0-9a-f]{64}$/;
const B64U_RE = /^[A-Za-z0-9_-]+$/;

export interface RosterFileValue {
  name: string;
  mime_type: string;
  size: number;
  sha256: string;
  data_b64u: string;
}

export interface RosterBlobFileValue {
  name: string;
  mime_type: string;
  size: number;
  sha256: string;
  blob_ref: DeliveryBlobRef;
  doc_id: string;
  captured_at?: string;
}

export interface AcceptedCredentialSpec {
  label: string;
  formats: Array<'dc+sd-jwt' | 'mso_mdoc'>;
  vct?: string;
  doctype?: string;
  required_claims: string[];
  optional_claims?: string[];
}

export interface RosterCredentialAttachmentValue {
  kind: 'credential_presentation';
  format: 'dc+sd-jwt' | 'mso_mdoc';
  label?: string;
  vct?: string;
  doctype?: string;
  disclosed_claims: Record<string, string | number | boolean>;
  presentation_token?: string;
  device_response_b64u?: string;
  presented_at: number;
  sha256: string;
}

export type RosterAnyFileValue = RosterFileValue | RosterBlobFileValue | RosterCredentialAttachmentValue;
export type RosterScalarValue = string | number | boolean | string[];
export type RosterGroupRow = Record<string, RosterScalarValue | RosterAnyFileValue | RosterAnyFileValue[]>;

const VALID_CREDENTIAL_FORMATS = new Set<string>(['dc+sd-jwt', 'mso_mdoc']);
const MAX_CREDENTIAL_TOKEN_CHARS = 65_536;
const MAX_ACCEPTED_CREDENTIALS = 8;
const MAX_CREDENTIAL_CLAIMS = 16;

export function isRosterCredentialAttachmentValue(value: unknown): value is RosterCredentialAttachmentValue {
  const v = value as Partial<RosterCredentialAttachmentValue> | null;
  return Boolean(
    v
    && typeof v === 'object'
    && !Array.isArray(v)
    && v.kind === 'credential_presentation'
    && (v.format === 'dc+sd-jwt' || v.format === 'mso_mdoc')
    && typeof v.sha256 === 'string'
    && typeof v.presented_at === 'number'
    && v.disclosed_claims
    && typeof v.disclosed_claims === 'object'
    && !Array.isArray(v.disclosed_claims),
  );
}

export function isRosterFileValue(value: unknown): value is RosterFileValue {
  return Boolean(
    value
    && typeof value === 'object'
    && !Array.isArray(value)
    && typeof (value as RosterFileValue).name === 'string'
    && typeof (value as RosterFileValue).mime_type === 'string'
    && typeof (value as RosterFileValue).size === 'number'
    && typeof (value as RosterFileValue).sha256 === 'string'
    && typeof (value as RosterFileValue).data_b64u === 'string',
  );
}

export function isRosterBlobFileValue(value: unknown): value is RosterBlobFileValue {
  const v = value as Partial<RosterBlobFileValue> | null;
  return Boolean(
    v
    && typeof v === 'object'
    && !Array.isArray(v)
    && typeof v.name === 'string'
    && typeof v.mime_type === 'string'
    && typeof v.size === 'number'
    && typeof v.sha256 === 'string'
    && typeof v.doc_id === 'string'
    && v.blob_ref
    && typeof v.blob_ref === 'object'
    && typeof v.blob_ref.blob_id === 'string'
    && typeof v.blob_ref.blob_key === 'string'
    && typeof v.blob_ref.blob_iv === 'string',
  );
}

export function isRosterAnyFileValue(value: unknown): value is RosterAnyFileValue {
  return isRosterFileValue(value) || isRosterBlobFileValue(value) || isRosterCredentialAttachmentValue(value);
}

export function isRosterFileListValue(value: unknown): value is RosterAnyFileValue[] {
  return Array.isArray(value) && value.length > 0 && value.every((item) => isRosterAnyFileValue(item));
}

export function isRosterGroupValue(value: unknown): value is RosterGroupRow[] {
  return Array.isArray(value)
    && value.every((row) => Boolean(row) && typeof row === 'object' && !Array.isArray(row) && !isRosterAnyFileValue(row));
}

export type RosterTemplateKind = 'evacuee' | 'attendee' | 'employee' | 'custom';
export type RosterFieldType =
  | 'text'
  | 'textarea'
  | 'select'
  | 'multiselect'
  | 'boolean'
  | 'number'
  | 'date'
  | 'file'
  | 'repeatable_group';
export type RosterFileStorageMode = 'inline' | 'blob';
export type RosterFieldSensitivity = 'general' | 'restricted';
export type RosterExportMask = 'none' | 'partial' | 'omit';
export type RosterTrustLevel = 'self_asserted' | 'staff_verified' | 'vc_attested';
export type RosterEntryStatus = 'pending' | 'active' | 'temporarily_away' | 'checked_out' | 'removed';
export type RosterFieldValue =
  | string
  | number
  | boolean
  | string[]
  | RosterFileValue
  | RosterBlobFileValue
  | RosterCredentialAttachmentValue
  | RosterAnyFileValue[]
  | RosterGroupRow[];

export interface RosterFieldCondition {
  field: string;
  equals?: string | number | boolean;
  in?: Array<string | number | boolean>;
}

export interface Oid4vpClaimHint {
  doctype?: string;
  namespace?: string;
  element?: string;
  sd_jwt_claim?: string;
}

export interface RosterField {
  id: string;
  label: string;
  type: RosterFieldType;
  options?: string[];
  accept?: string[];
  accept_credentials?: AcceptedCredentialSpec[];
  max_file_bytes?: number;
  max_files?: number;
  storage_mode?: RosterFileStorageMode;
  subfields?: RosterField[];
  max_items?: number;
  visible_when?: RosterFieldCondition;
  required: boolean;
  sensitivity: RosterFieldSensitivity;
  allowed_roles?: string[];
  oid4vp_claim_hint?: Oid4vpClaimHint;
  dedup_key?: boolean;
  export_mask?: RosterExportMask;
}

export interface MdocTemplateSpec {
  doctype: string;
  namespace: string;
  validity_days: number;
  claim_map: Record<string, string>; // mdoc elementIdentifier -> roster field id
}

export interface SdJwtTemplateSpec {
  vct: string;
  validity_days: number;
  claim_map: Record<string, string>; // SD-JWT claim name -> roster field id
}

export interface CredentialTemplate {
  template_id: string;
  formats: Array<'mso_mdoc' | 'dc+sd-jwt'>;
  mdoc?: MdocTemplateSpec;
  sd_jwt?: SdJwtTemplateSpec;
  status_list_url?: string;
  auto_revoke_on_statuses: RosterEntryStatus[];
}

export interface RetentionPolicy {
  expires_at?: number; // unix seconds
  crypto_shred_key_id: string;
}

export interface Roster {
  schema: typeof ROSTER_SCHEMA;
  roster_id: string;
  template_kind: RosterTemplateKind;
  title: string;
  owner_anchor_did: string;
  intake_channel_did?: string;
  dedup_salt: string; // base64url random salt scoped to this roster
  fields: RosterField[];
  retention_policy: RetentionPolicy;
  credential_templates: CredentialTemplate[];
  staff_roles: Record<string, string[]>;
  created_at: number; // unix ms
  updated_at: number; // unix ms
}

export interface ProxyRegistrationMeta {
  entry_id?: string;
  staff_did?: string;
  relation?: string;
}

export interface ReplyTarget {
  did: string;
  manifest?: EndpointManifest;
  manifest_seq?: number;
}

export interface CheckinRecord {
  checkin_id: string;
  kind: string; // e.g. 'admission', 'attendance', 'supply', 'safety_check'
  recorded_at: number; // unix ms
  actor_did: string;
  note?: string;
  verified_credential_id?: string;
}

export interface IssuedCredentialRef {
  credential_id: string;
  template_id: string;
  format: 'mso_mdoc' | 'dc+sd-jwt';
  issued_at: number; // unix ms
  expires_at?: number; // unix ms
  status_list_url?: string;
  status_list_index?: number;
  status: 'active' | 'revoked';
  revoked_at?: number; // unix ms
  revocation_reason?: string;
}

export interface RosterEntry {
  entry_id: string;
  roster_id: string;
  contact_id?: string;
  channel_id?: string;
  reply_target?: ReplyTarget;
  trust_level: RosterTrustLevel;
  status: RosterEntryStatus;
  household_id?: string;
  proxy_by?: ProxyRegistrationMeta;
  general_values: Record<string, RosterFieldValue>;
  restricted_envelopes: Record<string, string>; // roleKey (sorted roles joined by ',') -> COSE envelope
  dedup_digests: string[];
  vc_attested_fields: string[];
  unverified_override_fields: string[];
  checkins: CheckinRecord[];
  issued_credentials: IssuedCredentialRef[];
  source_envelope_id?: string;
  merged_into_entry_id?: string;
  created_at: number;
  updated_at: number;
}

export type RosterEventBody =
  | {
      kind: 'entry.created';
      /** Applicant-provided hint for manual review, never proof of identity. */
      correction_request_id?: string;
      trust_level: RosterTrustLevel;
      status?: Exclude<RosterEntryStatus, 'removed'>;
      contact_id?: string;
      channel_id?: string;
      reply_target?: ReplyTarget;
      household_id?: string;
      proxy_by?: ProxyRegistrationMeta;
      general_values: Record<string, RosterFieldValue>;
      restricted_envelopes?: Record<string, string>;
      dedup_digests?: string[];
      vc_attested_fields?: string[];
      source_envelope_id?: string;
    }
  | {
      kind: 'entry.updated';
      trust_level?: RosterTrustLevel;
      contact_id?: string;
      channel_id?: string;
      reply_target?: ReplyTarget;
      household_id?: string;
      general_values?: Record<string, RosterFieldValue>;
      restricted_envelopes?: Record<string, string>;
      dedup_digests?: string[];
      vc_attested_fields?: string[];
    }
  | {
      kind: 'entry.status_changed';
      status: RosterEntryStatus;
      reason?: string;
      correction_requested?: boolean;
      replaces_entry_id?: string;
    }
  | {
      kind: 'entry.checkin';
      checkin: CheckinRecord;
    }
  | {
      kind: 'entry.credential_issued';
      credential: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'>;
    }
  | {
      kind: 'entry.credential_revoked';
      credential_id: string;
      reason?: string;
    }
  | {
      kind: 'entry.merged';
      target_entry_id: string;
    }
  | {
      kind: 'entry.removed';
      reason?: string;
      replaced_by_entry_id?: string;
    };

export interface SignedRosterEvent {
  schema: typeof ROSTER_EVENT_SCHEMA;
  event_id: string;
  roster_id: string;
  entry_id: string;
  hlc: number; // monotonic timestamp (ms)
  actor_did: string;
  body: RosterEventBody;
  proof: string; // base64url(COSE_Sign1 by actor_did)
}

export interface RosterSummary {
  roster_id: string;
  title: string;
  template_kind: RosterTemplateKind;
  total_entries: number;
  active_entries: number;
  counts_by_status: Record<RosterEntryStatus, number>;
  counts_by_trust_level: Record<RosterTrustLevel, number>;
  distinct_households: number;
  entries_with_restricted_data: number;
  entries_with_reply_target: number;
  total_checkins: number;
  credentials_active: number;
  credentials_revoked: number;
  credentials_needing_revocation: number;
}

export interface RosterSyncPullResult {
  events: SignedRosterEvent[];
  relayEnvelopeIds?: string[];
  rejected: number;
  errors: Array<{ source: string; error: string }>;
}

export interface RosterSyncAdapter {
  readonly kind: string;
  pushEvents(events: readonly SignedRosterEvent[]): Promise<{ pushed: number; errors: Array<{ target: string; error: string }> }>;
  pullEvents(): Promise<RosterSyncPullResult>;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder('utf-8', { fatal: true });
const FIELD_ID_RE = /^[a-z][a-z0-9_]{0,31}$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const VALID_FIELD_TYPES = new Set<RosterFieldType>([
  'text', 'textarea', 'select', 'multiselect', 'boolean', 'number', 'date', 'file', 'repeatable_group',
]);

function randomId(prefix: string): string {
  return `${prefix}_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;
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

function canonicalEventBytes(ev: Omit<SignedRosterEvent, 'proof'>): Uint8Array {
  return textEncoder.encode(JSON.stringify(sortJsonValue({
    schema: ev.schema,
    event_id: ev.event_id,
    roster_id: ev.roster_id,
    entry_id: ev.entry_id,
    hlc: ev.hlc,
    actor_did: ev.actor_did,
    body: ev.body,
  })));
}

export function roleGroupKey(allowedRoles: readonly string[]): string {
  const normalized = [...new Set(allowedRoles.map((r) => r.trim()).filter(Boolean))].sort();
  if (normalized.length === 0) {
    throw new Error('Restricted roster field requires at least one allowed role');
  }
  return normalized.join(',');
}

function isConditionScalar(v: unknown): v is string | number | boolean {
  return typeof v === 'string' || (typeof v === 'number' && Number.isFinite(v)) || typeof v === 'boolean';
}

function validateConditionDefinition(cond: RosterFieldCondition, ownerFieldId: string): RosterFieldCondition {
  if (!cond || typeof cond !== 'object' || Array.isArray(cond)) {
    throw new Error(`Invalid visible_when condition for ${ownerFieldId}`);
  }
  if (typeof cond.field !== 'string' || !FIELD_ID_RE.test(cond.field)) {
    throw new Error(`Invalid visible_when.field for ${ownerFieldId}`);
  }
  if (cond.field === ownerFieldId) {
    throw new Error(`Self-referencing visible_when is not allowed for ${ownerFieldId}`);
  }
  const hasEquals = cond.equals !== undefined;
  const hasIn = cond.in !== undefined;
  if (hasEquals === hasIn) {
    throw new Error(`visible_when for ${ownerFieldId} requires exactly one of equals or in`);
  }
  if (hasEquals) {
    if (!isConditionScalar(cond.equals)) {
      throw new Error(`visible_when.equals for ${ownerFieldId} must be string, number, or boolean`);
    }
    return { field: cond.field, equals: cond.equals };
  }
  if (!Array.isArray(cond.in) || cond.in.length === 0 || cond.in.length > 32 || !cond.in.every(isConditionScalar)) {
    throw new Error(`visible_when.in for ${ownerFieldId} must be a non-empty list of scalars`);
  }
  return { field: cond.field, in: [...cond.in] };
}

/** Validates that all `visible_when` references exist and form an acyclic DAG (fail-closed). */
export function validateRosterFieldConditions(fields: readonly RosterField[]): void {
  const byId = new Map(fields.map((f) => [f.id, f]));
  for (const field of fields) {
    if (!field.visible_when) continue;
    validateConditionDefinition(field.visible_when, field.id);
    if (!byId.has(field.visible_when.field)) {
      throw new Error(`visible_when in field ${field.id} references unknown field ${field.visible_when.field}`);
    }
  }
  const visiting = new Set<string>();
  const visited = new Set<string>();
  function visit(id: string) {
    if (visited.has(id)) return;
    if (visiting.has(id)) {
      throw new Error(`Cycle detected in visible_when conditions involving ${id}`);
    }
    visiting.add(id);
    const dep = byId.get(id)?.visible_when?.field;
    if (dep) visit(dep);
    visiting.delete(id);
    visited.add(id);
  }
  for (const field of fields) {
    if (field.visible_when) visit(field.id);
  }
}

/** Pure declarative visibility check for a field given current form values. */
export function isRosterFieldVisible(field: RosterField, values: Record<string, unknown>): boolean {
  const cond = field.visible_when;
  if (!cond) return true;
  const actual = Object.hasOwn(values, cond.field) ? values[cond.field] : undefined;
  if (actual === undefined || actual === null) return false;
  if (cond.equals !== undefined) {
    return Array.isArray(actual) ? actual.includes(cond.equals) : actual === cond.equals;
  }
  if (Array.isArray(cond.in)) {
    return Array.isArray(actual)
      ? actual.some((item) => cond.in!.includes(item as string | number | boolean))
      : cond.in.includes(actual as string | number | boolean);
  }
  return false;
}

export function validateRosterFieldDefinition(field: RosterField, depth = 0): RosterField {
  if (!FIELD_ID_RE.test(field.id)) {
    throw new Error(`Invalid roster field id: ${field.id}`);
  }
  if (typeof field.label !== 'string' || !field.label.trim() || field.label.length > 64) {
    throw new Error(`Invalid roster field label for ${field.id}`);
  }
  if (!VALID_FIELD_TYPES.has(field.type)) {
    throw new Error(`Unsupported roster field type for ${field.id}`);
  }
  if ((field.type === 'select' || field.type === 'multiselect')
    && (!Array.isArray(field.options) || field.options.length === 0 || field.options.length > 64
      || field.options.some((o) => typeof o !== 'string' || !o.trim() || o.length > 64))) {
    throw new Error(`Invalid options for roster field ${field.id}`);
  }
  let validatedAcceptCredentials: AcceptedCredentialSpec[] | undefined;
  if (field.type === 'file') {
    if (!Array.isArray(field.accept) || field.accept.length === 0 || field.accept.length > 16
      || field.accept.some((m) => typeof m !== 'string' || !SAFE_ROSTER_FILE_MIME_SET.has(m.trim().toLowerCase()))) {
      throw new Error(`Invalid accept MIME allowlist for file field ${field.id}`);
    }
    const storageMode: RosterFileStorageMode = field.storage_mode ?? 'inline';
    if (storageMode !== 'inline' && storageMode !== 'blob') {
      throw new Error(`Invalid storage_mode for file field ${field.id}`);
    }
    const maxCap = storageMode === 'blob' ? MAX_ROSTER_BLOB_FILE_BYTES : MAX_ROSTER_FILE_BYTES;
    const defaultMax = storageMode === 'blob' ? 10 * 1024 * 1024 : MAX_ROSTER_FILE_BYTES;
    const maxBytes = field.max_file_bytes ?? defaultMax;
    if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > maxCap) {
      throw new Error(`Invalid max_file_bytes for file field ${field.id}`);
    }
    const maxFiles = field.max_files ?? 1;
    if (!Number.isSafeInteger(maxFiles) || maxFiles < 1 || maxFiles > MAX_ROSTER_MULTI_FILES) {
      throw new Error(`Invalid max_files for file field ${field.id}`);
    }
    if (field.accept_credentials !== undefined) {
      if (!Array.isArray(field.accept_credentials) || field.accept_credentials.length === 0 || field.accept_credentials.length > MAX_ACCEPTED_CREDENTIALS) {
        throw new Error(`Invalid accept_credentials for file field ${field.id}`);
      }
      validatedAcceptCredentials = field.accept_credentials.map((spec, idx) => {
        if (!spec || typeof spec !== 'object' || Array.isArray(spec)) {
          throw new Error(`Invalid accept_credentials[${idx}] for file field ${field.id}`);
        }
        if (typeof spec.label !== 'string' || !spec.label.trim() || spec.label.length > 64) {
          throw new Error(`Invalid accept_credentials[${idx}].label for file field ${field.id}`);
        }
        if (!Array.isArray(spec.formats) || spec.formats.length === 0
          || spec.formats.some((fmt) => !VALID_CREDENTIAL_FORMATS.has(fmt))
          || new Set(spec.formats).size !== spec.formats.length) {
          throw new Error(`Invalid accept_credentials[${idx}].formats for file field ${field.id}`);
        }
        const vct = typeof spec.vct === 'string' && spec.vct.trim() ? spec.vct.trim() : undefined;
        const doctype = typeof spec.doctype === 'string' && spec.doctype.trim() ? spec.doctype.trim() : undefined;
        if (spec.vct !== undefined && !vct) {
          throw new Error(`Invalid accept_credentials[${idx}].vct for file field ${field.id}`);
        }
        if (spec.doctype !== undefined && !doctype) {
          throw new Error(`Invalid accept_credentials[${idx}].doctype for file field ${field.id}`);
        }
        if (!vct && !doctype) {
          throw new Error(`accept_credentials[${idx}] requires vct or doctype for file field ${field.id}`);
        }
        if (!Array.isArray(spec.required_claims) || spec.required_claims.length === 0 || spec.required_claims.length > MAX_CREDENTIAL_CLAIMS
          || spec.required_claims.some((c) => typeof c !== 'string' || !c.trim() || c.length > 64)
          || new Set(spec.required_claims.map((c) => c.trim())).size !== spec.required_claims.length) {
          throw new Error(`Invalid accept_credentials[${idx}].required_claims for file field ${field.id}`);
        }
        const reqClaims = spec.required_claims.map((c) => c.trim());
        const reqSet = new Set(reqClaims);
        let optClaims: string[] | undefined;
        if (spec.optional_claims !== undefined) {
          if (!Array.isArray(spec.optional_claims) || spec.optional_claims.length > MAX_CREDENTIAL_CLAIMS
            || spec.optional_claims.some((c) => typeof c !== 'string' || !c.trim() || c.length > 64)
            || new Set(spec.optional_claims.map((c) => c.trim())).size !== spec.optional_claims.length) {
            throw new Error(`Invalid accept_credentials[${idx}].optional_claims for file field ${field.id}`);
          }
          optClaims = spec.optional_claims.map((c) => c.trim());
          if (optClaims.some((c) => reqSet.has(c))) {
            throw new Error(`accept_credentials[${idx}] has overlapping required_claims and optional_claims for file field ${field.id}`);
          }
        }
        return {
          label: spec.label.trim(),
          formats: [...spec.formats],
          ...(vct ? { vct } : {}),
          ...(doctype ? { doctype } : {}),
          required_claims: reqClaims,
          ...(optClaims ? { optional_claims: optClaims } : {}),
        };
      });
    }
  } else if (
    field.accept !== undefined
    || field.accept_credentials !== undefined
    || field.max_file_bytes !== undefined
    || field.max_files !== undefined
    || field.storage_mode !== undefined
  ) {
    throw new Error(`accept, accept_credentials, max_file_bytes, max_files and storage_mode are only allowed for file fields (${field.id})`);
  }

  let validatedSubfields: RosterField[] | undefined;
  let validatedMaxItems: number | undefined;
  if (field.type === 'repeatable_group') {
    if (depth > 0) {
      throw new Error(`Nested repeatable_group is not allowed (${field.id})`);
    }
    if (!Array.isArray(field.subfields) || field.subfields.length === 0 || field.subfields.length > MAX_ROSTER_SUBFIELDS) {
      throw new Error(`repeatable_group ${field.id} requires 1..${MAX_ROSTER_SUBFIELDS} subfields`);
    }
    const subIds = new Set<string>();
    validatedSubfields = field.subfields.map((sf) => {
      if (sf.type === 'repeatable_group') {
        throw new Error(`Nested repeatable_group is not allowed inside ${field.id}`);
      }
      if (sf.sensitivity === 'restricted') {
        throw new Error(`Restricted subfields are not allowed inside repeatable_group ${field.id}`);
      }
      const checked = validateRosterFieldDefinition(sf, depth + 1);
      if (subIds.has(checked.id)) {
        throw new Error(`Duplicate subfield id ${checked.id} in repeatable_group ${field.id}`);
      }
      subIds.add(checked.id);
      return checked;
    });
    validatedMaxItems = field.max_items ?? 10;
    if (!Number.isSafeInteger(validatedMaxItems) || validatedMaxItems < 1 || validatedMaxItems > MAX_ROSTER_REPEATABLE_ITEMS) {
      throw new Error(`Invalid max_items for repeatable_group ${field.id}`);
    }
  } else if (field.subfields !== undefined || field.max_items !== undefined) {
    throw new Error(`subfields and max_items are only allowed for repeatable_group fields (${field.id})`);
  }

  const validatedCondition = field.visible_when
    ? validateConditionDefinition(field.visible_when, field.id)
    : undefined;

  if (field.sensitivity !== 'general' && field.sensitivity !== 'restricted') {
    throw new Error(`Invalid sensitivity for roster field ${field.id}`);
  }
  if (field.sensitivity === 'restricted') {
    roleGroupKey(field.allowed_roles ?? []);
  }
  const storageMode = field.type === 'file' ? (field.storage_mode ?? 'inline') : undefined;
  const defaultMax = storageMode === 'blob' ? 10 * 1024 * 1024 : MAX_ROSTER_FILE_BYTES;
  return {
    ...field,
    ...(field.options ? { options: [...field.options] } : {}),
    ...(field.type === 'file' ? {
      accept: [...new Set((field.accept ?? []).map((m) => m.trim().toLowerCase()))],
      ...(validatedAcceptCredentials ? { accept_credentials: validatedAcceptCredentials } : {}),
      max_file_bytes: field.max_file_bytes ?? defaultMax,
      ...(storageMode === 'blob' ? { storage_mode: 'blob' as const } : {}),
      ...(field.max_files !== undefined ? { max_files: field.max_files } : {}),
    } : {}),
    ...(validatedSubfields ? { subfields: validatedSubfields, max_items: validatedMaxItems } : {}),
    ...(validatedCondition ? { visible_when: validatedCondition } : {}),
    ...(field.allowed_roles ? { allowed_roles: [...new Set(field.allowed_roles.map((r) => r.trim()).filter(Boolean))].sort() } : {}),
  };
}

function isValidIsoDate(value: string): boolean {
  if (!DATE_RE.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function validateSingleRosterFileValue(field: RosterField, raw: unknown): RosterAnyFileValue {
  const allowedMimes = (field.accept ?? []).map((m) => m.trim().toLowerCase());
  const storageMode: RosterFileStorageMode = field.storage_mode ?? 'inline';
  const maxCap = storageMode === 'blob' ? MAX_ROSTER_BLOB_FILE_BYTES : MAX_ROSTER_FILE_BYTES;
  const maxBytes = Math.min(field.max_file_bytes ?? maxCap, maxCap);

  if (isRosterCredentialAttachmentValue(raw)) {
    const specs = field.accept_credentials;
    if (!specs?.length) {
      throw new Error(`Credential presentations are not accepted for file field ${field.id}`);
    }
    if (!HEX_SHA256_RE.test(raw.sha256)) {
      throw new Error(`Invalid credential presentation sha256 for ${field.id}`);
    }
    if (!Number.isSafeInteger(raw.presented_at) || raw.presented_at <= 0) {
      throw new Error(`Invalid credential presentation presented_at for ${field.id}`);
    }
    const rawVct = typeof raw.vct === 'string' && raw.vct.trim() ? raw.vct.trim() : undefined;
    const rawDoctype = typeof raw.doctype === 'string' && raw.doctype.trim() ? raw.doctype.trim() : undefined;
    if (!rawVct && !rawDoctype) {
      throw new Error(`Credential presentation requires vct or doctype for ${field.id}`);
    }
    const matchedSpec = specs.find((spec) => {
      if (!spec.formats.includes(raw.format)) return false;
      const vctMatches = raw.format === 'dc+sd-jwt'
        ? (spec.vct ? rawVct === spec.vct : true)
        : (spec.vct && rawVct ? rawVct === spec.vct : true);
      const doctypeMatches = raw.format === 'mso_mdoc'
        ? (spec.doctype ? rawDoctype === spec.doctype : true)
        : (spec.doctype && rawDoctype ? rawDoctype === spec.doctype : true);
      if (!vctMatches || !doctypeMatches) return false;
      return Boolean((spec.vct && rawVct === spec.vct) || (spec.doctype && rawDoctype === spec.doctype));
    });
    if (!matchedSpec) {
      throw new Error(`Credential presentation format or type does not match accepted specifications for ${field.id}`);
    }
    let presentationToken: string | undefined;
    let deviceResponseB64u: string | undefined;
    if (raw.format === 'dc+sd-jwt') {
      if (typeof raw.presentation_token !== 'string' || !raw.presentation_token.trim()
        || raw.presentation_token.length > MAX_CREDENTIAL_TOKEN_CHARS) {
        throw new Error(`Invalid dc+sd-jwt presentation_token for ${field.id}`);
      }
      presentationToken = raw.presentation_token.trim();
    } else {
      if (typeof raw.device_response_b64u !== 'string' || !raw.device_response_b64u.trim()
        || raw.device_response_b64u.length > MAX_CREDENTIAL_TOKEN_CHARS
        || !B64U_RE.test(raw.device_response_b64u.trim())) {
        throw new Error(`Invalid mso_mdoc device_response_b64u for ${field.id}`);
      }
      deviceResponseB64u = raw.device_response_b64u.trim();
    }
    const allowedKeys = new Set([...matchedSpec.required_claims, ...(matchedSpec.optional_claims ?? [])]);
    const cleanClaims: Record<string, string | number | boolean> = {};
    for (const [k, v] of Object.entries(raw.disclosed_claims)) {
      if (!allowedKeys.has(k)) {
        throw new Error(`Disclosed claim ${k} is not permitted for ${field.id}`);
      }
      if (typeof v !== 'string' && !(typeof v === 'number' && Number.isFinite(v)) && typeof v !== 'boolean') {
        throw new Error(`Disclosed claim ${k} must be a scalar value for ${field.id}`);
      }
      if (typeof v === 'string' && v.length > 512) {
        throw new Error(`Disclosed claim ${k} exceeds maximum length for ${field.id}`);
      }
      cleanClaims[k] = v;
    }
    for (const reqKey of matchedSpec.required_claims) {
      if (!Object.hasOwn(cleanClaims, reqKey)) {
        throw new Error(`Missing required disclosed claim ${reqKey} for ${field.id}`);
      }
      if (typeof cleanClaims[reqKey] === 'string' && !(cleanClaims[reqKey] as string).trim()) {
        throw new Error(`Empty required disclosed claim ${reqKey} for ${field.id}`);
      }
    }
    return {
      kind: 'credential_presentation',
      format: raw.format,
      label: typeof raw.label === 'string' && raw.label.trim() ? raw.label.trim().slice(0, 64) : matchedSpec.label,
      ...(rawVct ? { vct: rawVct } : {}),
      ...(rawDoctype ? { doctype: rawDoctype } : {}),
      disclosed_claims: cleanClaims,
      ...(presentationToken ? { presentation_token: presentationToken } : {}),
      ...(deviceResponseB64u ? { device_response_b64u: deviceResponseB64u } : {}),
      presented_at: raw.presented_at,
      sha256: raw.sha256,
    };
  }

  if (isRosterBlobFileValue(raw)) {
    if (storageMode !== 'blob') {
      throw new Error(`Blob file reference is not allowed for inline file field ${field.id}`);
    }
    const mime = raw.mime_type.trim().toLowerCase();
    if (!allowedMimes.includes(mime) || !SAFE_ROSTER_FILE_MIME_SET.has(mime)) {
      throw new Error(`Disallowed file MIME type for ${field.id}: ${mime}`);
    }
    if (!Number.isSafeInteger(raw.size) || raw.size < 1 || raw.size > maxBytes) {
      throw new Error(`File size out of bounds for ${field.id}`);
    }
    if (!HEX_SHA256_RE.test(raw.sha256) || !raw.doc_id.trim()) {
      throw new Error(`Invalid blob file integrity metadata for ${field.id}`);
    }
    if (!HEX_SHA256_RE.test(raw.blob_ref.blob_id) || !B64U_RE.test(raw.blob_ref.blob_key) || !B64U_RE.test(raw.blob_ref.blob_iv)) {
      throw new Error(`Invalid blob_ref metadata for ${field.id}`);
    }
    if (raw.blob_ref.plain_sha256 && raw.blob_ref.plain_sha256 !== raw.sha256) {
      throw new Error(`Blob plain_sha256 mismatch for ${field.id}`);
    }
    const safety = assessAttachmentSafety({
      filename: raw.name,
      declaredMimeType: mime,
    });
    if (safety.risk === 'high') {
      throw new Error(`High-risk file rejected for ${field.id}: ${safety.reasons.join(', ')}`);
    }
    return {
      name: safety.sanitizedFilename,
      mime_type: mime,
      size: raw.size,
      sha256: raw.sha256,
      blob_ref: raw.blob_ref,
      doc_id: raw.doc_id,
      ...(typeof raw.captured_at === 'string' && raw.captured_at.trim() ? { captured_at: raw.captured_at.trim() } : {}),
    };
  }

  if (!isRosterFileValue(raw)) {
    throw new Error(`Invalid file value for ${field.id}`);
  }
  const mime = raw.mime_type.trim().toLowerCase();
  if (!allowedMimes.includes(mime) || !SAFE_ROSTER_FILE_MIME_SET.has(mime)) {
    throw new Error(`Disallowed file MIME type for ${field.id}: ${mime}`);
  }
  const inlineLimit = Math.min(maxBytes, MAX_ROSTER_FILE_BYTES);
  if (!Number.isSafeInteger(raw.size) || raw.size < 1 || raw.size > inlineLimit) {
    throw new Error(`File size out of bounds for ${field.id}`);
  }
  if (!HEX_SHA256_RE.test(raw.sha256) || !B64U_RE.test(raw.data_b64u)) {
    throw new Error(`Invalid file integrity metadata for ${field.id}`);
  }
  const bytes = base64UrlDecode(raw.data_b64u);
  if (bytes.byteLength !== raw.size) {
    throw new Error(`File byte length mismatch for ${field.id}`);
  }
  const safety = assessAttachmentSafety({
    filename: raw.name,
    declaredMimeType: mime,
    headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
  });
  if (safety.risk === 'high') {
    throw new Error(`High-risk file rejected for ${field.id}: ${safety.reasons.join(', ')}`);
  }
  if (mime === 'application/xml' || mime === 'text/xml') {
    const xmlText = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xmlText)) {
      throw new Error(`XML attachment for ${field.id} containing DOCTYPE or ENTITY declarations is forbidden (XXE protection)`);
    }
    if (!xmlText.trimStart().startsWith('<')) {
      throw new Error(`XML attachment for ${field.id} must start with an XML declaration or element`);
    }
  }
  return {
    name: safety.sanitizedFilename,
    mime_type: mime,
    size: raw.size,
    sha256: raw.sha256,
    data_b64u: raw.data_b64u,
  };
}

export function validateRosterFieldValue(field: RosterField, raw: unknown): RosterFieldValue | undefined {
  if (raw === undefined || raw === null || raw === '') {
    if (field.required) {
      throw new Error(`Missing required roster field: ${field.id}`);
    }
    return undefined;
  }
  switch (field.type) {
    case 'text':
    case 'textarea': {
      if (typeof raw !== 'string') throw new Error(`Invalid text value for ${field.id}`);
      if (field.required && !raw.trim()) throw new Error(`Missing required roster field: ${field.id}`);
      if (raw.length > 2048) throw new Error(`Value too long for ${field.id}`);
      return raw;
    }
    case 'select': {
      if (typeof raw !== 'string' || !field.options?.includes(raw)) {
        throw new Error(`Invalid select option for ${field.id}`);
      }
      return raw;
    }
    case 'multiselect': {
      if (!Array.isArray(raw) || raw.some((v) => typeof v !== 'string' || !field.options?.includes(v))) {
        throw new Error(`Invalid multiselect option for ${field.id}`);
      }
      const unique = [...new Set(raw)];
      if (field.required && unique.length === 0) {
        throw new Error(`Missing required roster field: ${field.id}`);
      }
      return unique;
    }
    case 'boolean': {
      if (typeof raw !== 'boolean') throw new Error(`Invalid boolean value for ${field.id}`);
      return raw;
    }
    case 'number': {
      if (typeof raw !== 'number' || !Number.isFinite(raw)) {
        throw new Error(`Invalid number value for ${field.id}`);
      }
      return raw;
    }
    case 'date': {
      if (typeof raw !== 'string' || !isValidIsoDate(raw)) {
        throw new Error(`Invalid date value for ${field.id}`);
      }
      return raw;
    }
    case 'file': {
      const maxFiles = field.max_files ?? 1;
      if (Array.isArray(raw)) {
        if (maxFiles <= 1 && raw.length > 1) {
          throw new Error(`Multiple files are not allowed for ${field.id}`);
        }
        if (raw.length === 0) {
          if (field.required) throw new Error(`Missing required roster field: ${field.id}`);
          return undefined;
        }
        if (raw.length > maxFiles) {
          throw new Error(`Too many files for ${field.id} (max ${maxFiles})`);
        }
        const validatedList = raw.map((item) => validateSingleRosterFileValue(field, item));
        return maxFiles > 1 ? validatedList : validatedList[0];
      }
      const validatedSingle = validateSingleRosterFileValue(field, raw);
      return maxFiles > 1 ? [validatedSingle] : validatedSingle;
    }
    case 'repeatable_group': {
      if (!Array.isArray(raw)) {
        throw new Error(`Invalid repeatable_group value for ${field.id}`);
      }
      if (raw.length === 0) {
        if (field.required) throw new Error(`Missing required roster field: ${field.id}`);
        return undefined;
      }
      const maxItems = field.max_items ?? 10;
      if (raw.length > maxItems) {
        throw new Error(`Too many items in repeatable_group ${field.id} (max ${maxItems})`);
      }
      const subfields = field.subfields ?? [];
      const subById = new Map(subfields.map((sf) => [sf.id, sf]));
      const outRows: RosterGroupRow[] = [];
      for (const rawRow of raw) {
        if (!rawRow || typeof rawRow !== 'object' || Array.isArray(rawRow)) {
          throw new Error(`Invalid row object in repeatable_group ${field.id}`);
        }
        const rowObj = rawRow as Record<string, unknown>;
        for (const k of Object.keys(rowObj)) {
          if (!subById.has(k)) {
            throw new Error(`Unknown subfield ${k} in repeatable_group ${field.id}`);
          }
        }
        const cleanRow: RosterGroupRow = {};
        for (const sf of subfields) {
          if (!isRosterFieldVisible(sf, rowObj)) continue;
          const val = validateRosterFieldValue(sf, Object.hasOwn(rowObj, sf.id) ? rowObj[sf.id] : undefined);
          if (val !== undefined) {
            cleanRow[sf.id] = val as RosterGroupRow[string];
          }
        }
        outRows.push(cleanRow);
      }
      return outRows;
    }
  }
}

export function validateRosterValues(
  fields: readonly RosterField[],
  values: Record<string, unknown>,
  options: { partial?: boolean } = {},
): {
  general: Record<string, RosterFieldValue>;
  restrictedByRoleGroup: Record<string, Record<string, RosterFieldValue>>;
} {
  const byId = new Map(fields.map((f) => [f.id, f]));
  for (const key of Object.keys(values)) {
    if (!byId.has(key)) throw new Error(`Unknown roster field: ${key}`);
  }
  const general: Record<string, RosterFieldValue> = {};
  const restrictedByRoleGroup: Record<string, Record<string, RosterFieldValue>> = {};

  for (const field of fields) {
    if (!isRosterFieldVisible(field, values)) continue;
    const hasOwn = Object.hasOwn(values, field.id);
    if (options.partial && !hasOwn) continue;
    const validated = validateRosterFieldValue(field, hasOwn ? values[field.id] : undefined);
    if (validated === undefined) continue;
    if (field.sensitivity === 'restricted') {
      const groupKey = roleGroupKey(field.allowed_roles ?? []);
      restrictedByRoleGroup[groupKey] ??= {};
      restrictedByRoleGroup[groupKey][field.id] = validated;
    } else {
      general[field.id] = validated;
    }
  }
  return { general, restrictedByRoleGroup };
}

function normalizeForDedup(value: RosterFieldValue): string {
  if (Array.isArray(value)) {
    return value
      .map((v) => (typeof v === 'string' ? v : JSON.stringify(sortJsonValue(v))).normalize('NFKC').trim().toLowerCase())
      .sort()
      .join('|');
  }
  if (isRosterAnyFileValue(value)) {
    return value.sha256.toLowerCase();
  }
  return String(value).normalize('NFKC').replace(/\s+/g, ' ').trim().toLowerCase();
}

/** Computes roster-scoped blind HMAC-SHA-256 digests for duplicate candidate detection without exposing raw PII. */
export async function computeDedupDigests(
  dedupSalt: string,
  fields: readonly RosterField[],
  values: Record<string, RosterFieldValue>,
): Promise<string[]> {
  const key = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(textEncoder.encode(dedupSalt)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const dedupFields = fields.filter((f) => f.dedup_key).sort((a, b) => a.id.localeCompare(b.id));
  const digests: string[] = [];
  const compositeParts: string[] = [];

  for (const field of dedupFields) {
    if (!Object.hasOwn(values, field.id)) continue;
    const norm = normalizeForDedup(values[field.id]);
    if (!norm) continue;
    compositeParts.push(`${field.id}=${norm}`);
    const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(textEncoder.encode(`field:${field.id}:${norm}`)));
    digests.push(base64UrlEncode(new Uint8Array(sig)));
  }

  if (compositeParts.length >= 2) {
    const sig = await crypto.subtle.sign('HMAC', key, toArrayBuffer(textEncoder.encode(`composite:${compositeParts.join('&')}`)));
    digests.push(`c:${base64UrlEncode(new Uint8Array(sig))}`);
  }
  return digests;
}

export function findDuplicateCandidates(
  entries: readonly RosterEntry[],
  candidateDigests: readonly string[],
  excludeEntryId?: string,
): Array<{ entry: RosterEntry; matchedDigests: string[]; score: number }> {
  const targetSet = new Set(candidateDigests);
  if (targetSet.size === 0) return [];
  const matches: Array<{ entry: RosterEntry; matchedDigests: string[]; score: number }> = [];
  for (const entry of entries) {
    if (entry.status === 'removed' || entry.entry_id === excludeEntryId) continue;
    const matched = entry.dedup_digests.filter((d) => targetSet.has(d));
    if (matched.length === 0) continue;
    const hasComposite = matched.some((d) => d.startsWith('c:'));
    matches.push({ entry, matchedDigests: matched, score: matched.length + (hasComposite ? 10 : 0) });
  }
  return matches.sort((a, b) => b.score - a.score);
}

/** Encrypts restricted roster fields strictly to manifest keys matching `allowedRoles` (and optional HQ escrow key). */
export async function sealRestrictedRosterFields(input: {
  senderPrivateJwk: DeliverySigningPrivateJwk;
  senderPublicJwk: DeliverySigningPublicJwk;
  recipientManifest: EndpointManifest;
  rosterId: string;
  entryId: string;
  allowedRoles: readonly string[];
  includeHqEscrow?: boolean;
  values: Record<string, RosterFieldValue>;
}): Promise<string> {
  const roles = roleGroupKey(input.allowedRoles).split(',');
  const hasEscrowKey = Boolean(
    input.includeHqEscrow
    && input.recipientManifest.encryption_keys.some((k) => k.role === HQ_ESCROW_ROLE && k.status !== 'retiring'),
  );
  const wrapRoles = hasEscrowKey && !roles.includes(HQ_ESCROW_ROLE) ? [...roles, HQ_ESCROW_ROLE] : roles;
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: input.senderPrivateJwk,
    senderPublicJwk: input.senderPublicJwk,
    recipientManifest: input.recipientManifest,
    docId: `${input.rosterId}:${input.entryId}:${roles.join(',')}`,
    contentType: ROSTER_RESTRICTED_CONTENT_TYPE,
    allowedRoles: wrapRoles,
    payload: {
      roster_id: input.rosterId,
      entry_id: input.entryId,
      allowed_roles: roles,
      values: input.values,
    },
  });
  return sealed.envelope;
}

/** Decrypts a role-restricted field envelope and returns an audit metadata record for OrgOpenAuditEntry logging. */
export async function openRestrictedRosterFields(input: {
  envelope: string;
  recipientPrivateJwk: DeliveryPrivateJwk;
  recipientDid: string;
  expectedRosterId: string;
  expectedEntryId: string;
}): Promise<{
  allowedRoles: string[];
  values: Record<string, RosterFieldValue>;
  audit: { envelope_id: string; roster_id: string; entry_id: string; opened_at: number; recipient_did: string };
}> {
  const opened = await openDeliveryEnvelope(input.envelope, {
    recipientPrivateJwk: input.recipientPrivateJwk,
    recipientDid: input.recipientDid,
  });
  if (opened.contentType !== ROSTER_RESTRICTED_CONTENT_TYPE || !opened.payload || typeof opened.payload !== 'object') {
    throw new Error('Invalid restricted roster field envelope');
  }
  const body = opened.payload as Record<string, unknown>;
  if (body.roster_id !== input.expectedRosterId || body.entry_id !== input.expectedEntryId
    || !Array.isArray(body.allowed_roles) || !body.values || typeof body.values !== 'object') {
    throw new Error('Restricted roster field envelope binding mismatch');
  }
  return {
    allowedRoles: body.allowed_roles as string[],
    values: body.values as Record<string, RosterFieldValue>,
    audit: {
      envelope_id: opened.envelopeId,
      roster_id: input.expectedRosterId,
      entry_id: input.expectedEntryId,
      opened_at: Date.now(),
      recipient_did: input.recipientDid,
    },
  };
}

export async function createSignedRosterEvent(input: {
  rosterId: string;
  entryId: string;
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  body: RosterEventBody;
  hlc?: number;
  eventId?: string;
}): Promise<SignedRosterEvent> {
  const actorDid = didJwkFromPublicJwk(input.actorSigning.publicJwk);
  const unsigned: Omit<SignedRosterEvent, 'proof'> = {
    schema: ROSTER_EVENT_SCHEMA,
    event_id: input.eventId ?? randomId('rev'),
    roster_id: input.rosterId,
    entry_id: input.entryId,
    hlc: input.hlc ?? Date.now(),
    actor_did: actorDid,
    body: input.body,
  };
  const signed = await signCoseSign1(canonicalEventBytes(unsigned), input.actorSigning.privateJwk, {
    kid: `${actorDid}#root`,
  });
  return { ...unsigned, proof: base64UrlEncode(signed) };
}

export async function verifySignedRosterEvent(
  event: SignedRosterEvent,
  options: { expectedRosterId?: string; allowedActorDids?: readonly string[] } = {},
): Promise<boolean> {
  if (event.schema !== ROSTER_EVENT_SCHEMA || !event.event_id || !event.roster_id || !event.entry_id
    || typeof event.hlc !== 'number' || !Number.isFinite(event.hlc) || !event.actor_did || !event.proof) {
    return false;
  }
  if (options.expectedRosterId && event.roster_id !== options.expectedRosterId) {
    return false;
  }
  if (options.allowedActorDids && !options.allowedActorDids.includes(event.actor_did)) {
    return false;
  }
  try {
    const pubJwk = publicJwkFromDidJwk(event.actor_did);
    const verified = await verifyCoseSign1(base64UrlDecode(event.proof), pubJwk);
    if (verified.kid !== `${event.actor_did}#root`) return false;
    const expected = canonicalEventBytes({
      schema: event.schema,
      event_id: event.event_id,
      roster_id: event.roster_id,
      entry_id: event.entry_id,
      hlc: event.hlc,
      actor_did: event.actor_did,
      body: event.body,
    });
    if (verified.payload.length !== expected.length) return false;
    for (let i = 0; i < expected.length; i++) {
      if (verified.payload[i] !== expected[i]) return false;
    }
    return true;
  } catch {
    return false;
  }
}

function compareEventOrder(a: SignedRosterEvent, b: SignedRosterEvent): number {
  if (a.hlc !== b.hlc) return a.hlc - b.hlc;
  const actorCmp = a.actor_did.localeCompare(b.actor_did);
  if (actorCmp !== 0) return actorCmp;
  return a.event_id.localeCompare(b.event_id);
}

/** Join-semilattice merge of two event logs (idempotent, commutative, associative). */
export function mergeRosterEvents(
  localEvents: readonly SignedRosterEvent[],
  remoteEvents: readonly SignedRosterEvent[],
): SignedRosterEvent[] {
  const byId = new Map<string, SignedRosterEvent>();
  for (const ev of localEvents) byId.set(ev.event_id, ev);
  for (const ev of remoteEvents) {
    if (!byId.has(ev.event_id)) byId.set(ev.event_id, ev);
  }
  return [...byId.values()].sort(compareEventOrder);
}

const TRUST_RANK: Record<RosterTrustLevel, number> = {
  self_asserted: 0,
  staff_verified: 1,
  vc_attested: 2,
};

/** Deterministically materializes RosterEntry views from a merged RosterEvent log (Removal Wins + LWW). */
export function materializeRosterEntries(
  roster: Pick<Roster, 'roster_id'>,
  events: readonly SignedRosterEvent[],
): RosterEntry[] {
  const sorted = [...events]
    .filter((ev) => ev.roster_id === roster.roster_id)
    .sort(compareEventOrder);

  const entries = new Map<string, RosterEntry>();

  for (const ev of sorted) {
    const existing = entries.get(ev.entry_id);
    const b = ev.body;

    if (b.kind === 'entry.created') {
      if (!existing) {
        entries.set(ev.entry_id, {
          entry_id: ev.entry_id,
          roster_id: ev.roster_id,
          contact_id: b.contact_id,
          channel_id: b.channel_id,
          reply_target: b.reply_target,
          trust_level: b.trust_level,
          status: b.status ?? 'pending',
          household_id: b.household_id,
          proxy_by: b.proxy_by,
          general_values: { ...b.general_values },
          restricted_envelopes: { ...(b.restricted_envelopes ?? {}) },
          dedup_digests: [...new Set(b.dedup_digests ?? [])],
          vc_attested_fields: [...new Set(b.vc_attested_fields ?? [])],
          unverified_override_fields: [],
          checkins: [],
          issued_credentials: [],
          source_envelope_id: b.source_envelope_id,
          created_at: ev.hlc,
          updated_at: ev.hlc,
        });
      }
      continue;
    }

    if (!existing) continue;

    existing.updated_at = Math.max(existing.updated_at, ev.hlc);

    if (b.kind === 'entry.removed') {
      // Terminal state: Removal Wins irreversibly.
      existing.status = 'removed';
      continue;
    }

    if (b.kind === 'entry.status_changed') {
      if (existing.status !== 'removed') {
        existing.status = b.status;
      }
      continue;
    }

    if (b.kind === 'entry.updated') {
      if (b.contact_id !== undefined) existing.contact_id = b.contact_id;
      if (b.channel_id !== undefined) existing.channel_id = b.channel_id;
      if (b.reply_target !== undefined) existing.reply_target = b.reply_target;
      if (b.household_id !== undefined) existing.household_id = b.household_id;
      if (b.trust_level && TRUST_RANK[b.trust_level] > TRUST_RANK[existing.trust_level]) {
        existing.trust_level = b.trust_level;
      }
      const incomingAttested = new Set(b.vc_attested_fields ?? []);
      if (b.general_values) {
        for (const [k, v] of Object.entries(b.general_values)) {
          if (existing.vc_attested_fields.includes(k) && !incomingAttested.has(k) && b.trust_level === 'self_asserted') {
            if (!existing.unverified_override_fields.includes(k)) {
              existing.unverified_override_fields.push(k);
            }
          }
          existing.general_values[k] = v;
        }
      }
      if (b.vc_attested_fields?.length) {
        existing.vc_attested_fields = [...new Set([...existing.vc_attested_fields, ...b.vc_attested_fields])];
        existing.unverified_override_fields = existing.unverified_override_fields.filter((f) => !incomingAttested.has(f));
      }
      if (b.restricted_envelopes) {
        existing.restricted_envelopes = { ...existing.restricted_envelopes, ...b.restricted_envelopes };
      }
      if (b.dedup_digests?.length) {
        existing.dedup_digests = [...new Set([...existing.dedup_digests, ...b.dedup_digests])];
      }
      continue;
    }

    if (b.kind === 'entry.checkin') {
      if (!existing.checkins.some((c) => c.checkin_id === b.checkin.checkin_id)) {
        existing.checkins.push(b.checkin);
      }
      continue;
    }

    if (b.kind === 'entry.credential_issued') {
      if (!existing.issued_credentials.some((c) => c.credential_id === b.credential.credential_id)) {
        existing.issued_credentials.push({ ...b.credential, status: 'active' });
      }
      continue;
    }

    if (b.kind === 'entry.credential_revoked') {
      const target = existing.issued_credentials.find((c) => c.credential_id === b.credential_id);
      if (target) {
        target.status = 'revoked';
        target.revoked_at = ev.hlc;
        target.revocation_reason = b.reason;
      }
      continue;
    }

    if (b.kind === 'entry.merged') {
      existing.merged_into_entry_id = b.target_entry_id;
      existing.status = 'removed';
    }
  }

  return [...entries.values()].sort((a, b) => a.created_at - b.created_at || a.entry_id.localeCompare(b.entry_id));
}

/** Returns active credentials whose roster entry entered an auto-revoke status (e.g. checked_out / removed). */
export function listCredentialsRequiringRevocation(
  roster: Pick<Roster, 'credential_templates'>,
  entries: readonly RosterEntry[],
): Array<{ entry_id: string; entry_status: RosterEntryStatus; credential: IssuedCredentialRef }> {
  const templates = new Map(roster.credential_templates.map((t) => [t.template_id, t]));
  const due: Array<{ entry_id: string; entry_status: RosterEntryStatus; credential: IssuedCredentialRef }> = [];
  for (const entry of entries) {
    for (const cred of entry.issued_credentials) {
      if (cred.status !== 'active') continue;
      const tpl = templates.get(cred.template_id);
      if (!tpl) continue;
      if (tpl.auto_revoke_on_statuses.includes(entry.status)) {
        due.push({ entry_id: entry.entry_id, entry_status: entry.status, credential: cred });
      }
    }
  }
  return due;
}

/** PII-free summary suitable for AI agents holding only `roster:read_summary`. */
export function summarizeRoster(roster: Roster, entries: readonly RosterEntry[]): RosterSummary {
  const countsByStatus: Record<RosterEntryStatus, number> = {
    pending: 0,
    active: 0,
    temporarily_away: 0,
    checked_out: 0,
    removed: 0,
  };
  const countsByTrust: Record<RosterTrustLevel, number> = {
    self_asserted: 0,
    staff_verified: 0,
    vc_attested: 0,
  };
  const households = new Set<string>();
  let withRestricted = 0;
  let withReply = 0;
  let totalCheckins = 0;
  let credActive = 0;
  let credRevoked = 0;

  for (const entry of entries) {
    countsByStatus[entry.status]++;
    countsByTrust[entry.trust_level]++;
    if (entry.household_id && entry.status !== 'removed') households.add(entry.household_id);
    if (Object.keys(entry.restricted_envelopes).length > 0 && entry.status !== 'removed') withRestricted++;
    if (entry.reply_target && entry.status !== 'removed') withReply++;
    totalCheckins += entry.checkins.length;
    for (const cred of entry.issued_credentials) {
      if (cred.status === 'active') credActive++;
      else credRevoked++;
    }
  }

  return {
    roster_id: roster.roster_id,
    title: roster.title,
    template_kind: roster.template_kind,
    total_entries: entries.length,
    active_entries: countsByStatus.active + countsByStatus.temporarily_away,
    counts_by_status: countsByStatus,
    counts_by_trust_level: countsByTrust,
    distinct_households: households.size,
    entries_with_restricted_data: withRestricted,
    entries_with_reply_target: withReply,
    total_checkins: totalCheckins,
    credentials_active: credActive,
    credentials_revoked: credRevoked,
    credentials_needing_revocation: listCredentialsRequiringRevocation(roster, entries).length,
  };
}

function csvCell(value: string): string {
  const escaped = /^[\s\u0000-\u001f\u007f]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(value) ? `'${value}` : value;
  return `"${escaped.replaceAll('"', '""')}"`;
}

function maskPartialValue(raw: string): string {
  const chars = [...raw];
  if (chars.length <= 2) return '*'.repeat(chars.length);
  return `${chars[0]}${'*'.repeat(Math.max(1, chars.length - 2))}${chars[chars.length - 1]}`;
}

/** Exports UTF-8 CSV with spreadsheet formula-injection protection and column export_mask enforcement. */
export function formatRosterCsv(
  roster: Roster,
  entries: readonly RosterEntry[],
  options: {
    includeRemoved?: boolean;
    applyMask?: boolean;
    decryptedRestrictedByEntry?: Record<string, Record<string, RosterFieldValue>>;
  } = {},
): string {
  const applyMask = options.applyMask ?? true;
  const visibleFields = roster.fields.filter((f) => {
    if (f.sensitivity === 'restricted' && !options.decryptedRestrictedByEntry) return false;
    // Masked export omits unknown policies in records saved by older clients.
    if (applyMask && f.export_mask !== undefined && f.export_mask !== 'none' && f.export_mask !== 'partial') return false;
    return true;
  });

  const headers = [
    'entry_id', 'status', 'trust_level', 'household_id',
    ...visibleFields.map((f) => f.label),
  ].map(csvCell);

  const rows = entries
    .filter((e) => options.includeRemoved || e.status !== 'removed')
    .map((entry) => {
      const restricted = options.decryptedRestrictedByEntry?.[entry.entry_id];
      const fieldCells = visibleFields.map((field) => {
        const val = field.sensitivity === 'restricted'
          ? restricted?.[field.id]
          : entry.general_values[field.id];
        if (val === undefined) return '';
        let text: string;
        const formatFileCell = (f: RosterAnyFileValue): string => isRosterCredentialAttachmentValue(f)
          ? `${f.label ?? f.format} (vc:${f.format}, sha256:${f.sha256.slice(0, 8)})`
          : `${f.name} (${f.size}B, sha256:${f.sha256.slice(0, 8)})`;
        if (isRosterAnyFileValue(val)) {
          text = formatFileCell(val);
        } else if (isRosterFileListValue(val)) {
          text = val.map(formatFileCell).join('; ');
        } else if (field.type === 'repeatable_group' && isRosterGroupValue(val)) {
          text = val.map((r) => Object.values(r).map((v) => String(v)).join('/')).join('; ');
        } else if (Array.isArray(val)) {
          text = val.join('; ');
        } else {
          text = String(val);
        }
        return applyMask && field.export_mask === 'partial' ? maskPartialValue(text) : text;
      });
      return [
        entry.entry_id,
        entry.status,
        entry.trust_level,
        entry.household_id ?? '',
        ...fieldCells,
      ].map(csvCell).join(',');
    });

  return [headers.join(','), ...rows, ''].join('\r\n');
}

/** Offline encrypted-or-signed bundle export/import for air-gapped sync (Option E local fallback). */
export function exportRosterEventsBundle(rosterId: string, events: readonly SignedRosterEvent[]): string {
  return JSON.stringify({
    schema: ROSTER_EVENT_BUNDLE_SCHEMA,
    roster_id: rosterId,
    exported_at: Date.now(),
    events: events.filter((e) => e.roster_id === rosterId),
  });
}

export async function importRosterEventsBundle(
  bundleJson: string,
  options: { expectedRosterId: string; allowedActorDids?: readonly string[] },
): Promise<{ accepted: SignedRosterEvent[]; rejected: number }> {
  const parsed = JSON.parse(bundleJson) as Record<string, unknown>;
  if (parsed.schema !== ROSTER_EVENT_BUNDLE_SCHEMA || parsed.roster_id !== options.expectedRosterId
    || !Array.isArray(parsed.events)) {
    throw new Error('Invalid roster event bundle');
  }
  const accepted: SignedRosterEvent[] = [];
  let rejected = 0;
  for (const candidate of parsed.events) {
    if (candidate && typeof candidate === 'object'
      && await verifySignedRosterEvent(candidate as SignedRosterEvent, options)) {
      accepted.push(candidate as SignedRosterEvent);
    } else {
      rejected++;
    }
  }
  return { accepted, rejected };
}

/** Option E / Stage 1 Sync Adapter: propagates SignedRosterEvent batches over existing Send Relay COSE envelopes. */
export function createRelayEnvelopeRosterSyncAdapter(config: {
  rosterId: string;
  senderSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  syncRecipientManifest: EndpointManifest;
  /** Additional peer manifests (other shelter lanes, shift replacements, HQ escrow) to fan out signed events to. */
  peerManifests?: readonly EndpointManifest[];
  syncRecipientKeys?: {
    signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
    encryption: DeliveryPrivateJwk;
  };
  allowedActorDids?: readonly string[];
  fetchImpl?: FetchLike;
}): RosterSyncAdapter {
  function targetManifests(): EndpointManifest[] {
    const seen = new Set<string>([config.syncRecipientManifest.subject_did]);
    const list: EndpointManifest[] = [config.syncRecipientManifest];
    for (const peer of config.peerManifests ?? []) {
      if (peer?.subject_did && !seen.has(peer.subject_did)) {
        seen.add(peer.subject_did);
        list.push(peer);
      }
    }
    return list;
  }

  return {
    kind: 'relay-envelope',
    async pushEvents(events) {
      if (events.length === 0) return { pushed: 0, errors: [] };
      const targets = targetManifests();
      const errors: Array<{ target: string; error: string }> = [];
      let anySucceeded = false;
      for (const manifest of targets) {
        try {
          const sealed = await sealDeliveryEnvelope({
            senderPrivateJwk: config.senderSigning.privateJwk,
            senderPublicJwk: config.senderSigning.publicJwk,
            recipientManifest: manifest,
            docId: `${config.rosterId}:${randomId('sync')}`,
            contentType: ROSTER_EVENT_CONTENT_TYPE,
            payload: {
              schema: ROSTER_EVENT_BUNDLE_SCHEMA,
              roster_id: config.rosterId,
              events,
            },
          });
          const bytes = base64UrlDecode(sealed.envelope.slice('sdd1:'.length));
          const envelopeId = await sha256Hex(bytes);
          const delivered = await deliverEnvelopeToRelays(
            manifest,
            { envelope: sealed.envelope, envelopeId, bytes },
            { binary: true, fetchImpl: config.fetchImpl },
          );
          if (delivered.succeeded.length > 0) anySucceeded = true;
          for (const f of delivered.failed) {
            errors.push({ target: f.url, error: f.error ?? 'delivery_failed' });
          }
        } catch (err) {
          errors.push({
            target: manifest.subject_did,
            error: err instanceof Error ? err.message : String(err),
          });
        }
      }
      return {
        pushed: anySucceeded ? events.length : 0,
        errors,
      };
    },
    async pullEvents() {
      if (!config.syncRecipientKeys) {
        throw new Error('syncRecipientKeys is required to pull roster events from relay');
      }
      const inbox = await collectInboxFromRelays(
        config.syncRecipientManifest.relays,
        config.syncRecipientKeys.signing.privateJwk,
        config.syncRecipientKeys.signing.publicJwk,
        { fetchImpl: config.fetchImpl },
      );
      const events: SignedRosterEvent[] = [];
      const relayEnvelopeIds: string[] = [];
      let rejected = 0;

      for (const item of inbox.items) {
        try {
          const opened = await openDeliveryEnvelope(item.envelope, {
            recipientPrivateJwk: config.syncRecipientKeys.encryption,
            recipientDid: config.syncRecipientManifest.subject_did,
          });
          if (opened.contentType !== ROSTER_EVENT_CONTENT_TYPE || !opened.payload || typeof opened.payload !== 'object') {
            rejected++;
            continue;
          }
          const payload = opened.payload as Record<string, unknown>;
          if (payload.schema !== ROSTER_EVENT_BUNDLE_SCHEMA || payload.roster_id !== config.rosterId
            || !Array.isArray(payload.events)) {
            rejected++;
            continue;
          }
          let validAny = false;
          for (const rawEv of payload.events) {
            if (rawEv && typeof rawEv === 'object'
              && await verifySignedRosterEvent(rawEv as SignedRosterEvent, {
                expectedRosterId: config.rosterId,
                allowedActorDids: config.allowedActorDids,
              })) {
              events.push(rawEv as SignedRosterEvent);
              validAny = true;
            } else {
              rejected++;
            }
          }
          if (validAny) relayEnvelopeIds.push(item.envelope_id);
        } catch {
          rejected++;
        }
      }

      return {
        events: mergeRosterEvents([], events),
        relayEnvelopeIds,
        rejected,
        errors: inbox.errors.map((e) => ({ source: e.url, error: e.error })),
      };
    },
  };
}

export const ROSTER_SNAPSHOT_MIME_TYPE = 'application/vnd.sorane.roster-snapshot-v1+json';

/**
 * Option E / Stage 2 Sync Adapter: Hybrid Relay + Custom S3 Snapshot sync.
 * Small event deltas stay inline in COSE envelopes; large snapshots or explicit `storageBucketId`
 * offload encrypted chunked-AEAD bundles to the organizer's Custom S3 bucket (Claim Check pattern),
 * keeping relay Inbox traffic tiny while preserving data sovereignty and supporting late-joining staff.
 */
export function createS3SnapshotRosterSyncAdapter(config: {
  rosterId: string;
  senderSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  syncRecipientManifest: EndpointManifest;
  /** Additional peer manifests (e.g. HQ escrow or relief staff) that also receive snapshot pointers. */
  peerManifests?: readonly EndpointManifest[];
  syncRecipientKeys?: {
    signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
    encryption: DeliveryPrivateJwk;
  };
  /** Custom S3 bucket profile ID registered on the relay, or 'default'. */
  storageBucketId?: string;
  /** Bytes above which snapshots offload to S3/Blob storage (defaults to 64 KiB; set 0 to always offload). */
  inlineThresholdBytes?: number;
  allowedActorDids?: readonly string[];
  fetchImpl?: FetchLike;
}): RosterSyncAdapter & {
  pushSnapshot(events: readonly SignedRosterEvent[]): Promise<{
    pushed: number;
    tier: 'inline' | 'presign_single' | 'multipart';
    blobRef?: DeliveryBlobRef;
    errors: Array<{ target: string; error: string }>;
  }>;
} {
  async function pushSnapshot(events: readonly SignedRosterEvent[]) {
    if (events.length === 0) {
      return { pushed: 0, tier: 'inline' as const, errors: [] };
    }
    const bundleBytes = textEncoder.encode(exportRosterEventsBundle(config.rosterId, events));
    const seen = new Set<string>([config.syncRecipientManifest.subject_did]);
    const targets: EndpointManifest[] = [config.syncRecipientManifest];
    for (const peer of config.peerManifests ?? []) {
      if (peer?.subject_did && !seen.has(peer.subject_did)) {
        seen.add(peer.subject_did);
        targets.push(peer);
      }
    }
    const errors: Array<{ target: string; error: string }> = [];
    let primaryTier: 'inline' | 'presign_single' | 'multipart' = 'inline';
    let primaryBlobRef: DeliveryBlobRef | undefined;
    let anySucceeded = false;

    for (let i = 0; i < targets.length; i++) {
      const manifest = targets[i];
      try {
        const docId = `${config.rosterId}:${randomId('snap')}`;
        const delivered = await sealAndDeliverDocumentAuto(
          {
            senderPrivateJwk: config.senderSigning.privateJwk,
            senderPublicJwk: config.senderSigning.publicJwk,
            recipientManifest: manifest,
            docId,
            filename: `${config.rosterId}-snapshot.json`,
            mimeType: ROSTER_SNAPSHOT_MIME_TYPE,
            kind: 'roster.snapshot',
            bytes: bundleBytes,
            oneShotLimitBytes: config.inlineThresholdBytes ?? 64 * 1024,
            ...(config.storageBucketId ? { storageBucketId: config.storageBucketId } : {}),
          },
          { binary: true, fetchImpl: config.fetchImpl },
        );
        if (i === 0) {
          primaryTier = delivered.tier;
          primaryBlobRef = delivered.blobRef;
        }
        if (delivered.result.succeeded.length > 0) anySucceeded = true;
        for (const f of delivered.result.failed) {
          errors.push({ target: f.url, error: f.error ?? 'delivery_failed' });
        }
      } catch (err) {
        errors.push({
          target: manifest.subject_did,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
    return {
      pushed: anySucceeded ? events.length : 0,
      tier: primaryTier,
      blobRef: primaryBlobRef,
      errors,
    };
  }

  return {
    kind: 'hybrid-s3-snapshot',
    pushSnapshot,
    async pushEvents(events) {
      const res = await pushSnapshot(events);
      return { pushed: res.pushed, errors: res.errors };
    },
    async pullEvents() {
      if (!config.syncRecipientKeys) {
        throw new Error('syncRecipientKeys is required to pull roster snapshots');
      }
      const inbox = await collectInboxFromRelays(
        config.syncRecipientManifest.relays,
        config.syncRecipientKeys.signing.privateJwk,
        config.syncRecipientKeys.signing.publicJwk,
        { fetchImpl: config.fetchImpl },
      );
      const events: SignedRosterEvent[] = [];
      const relayEnvelopeIds: string[] = [];
      let rejected = 0;

      for (const item of inbox.items) {
        try {
          const opened = await openDeliveryEnvelope(item.envelope, {
            recipientPrivateJwk: config.syncRecipientKeys.encryption,
            recipientDid: config.syncRecipientManifest.subject_did,
          });
          if (!opened.payload || typeof opened.payload !== 'object') {
            rejected++;
            continue;
          }
          const payload = opened.payload as Record<string, unknown>;
          let bundleJson: string | null = null;

          if (payload.blob_ref && typeof payload.blob_ref === 'object') {
            const chunks: Uint8Array[] = [];
            const sink = new WritableStream<Uint8Array>({
              write(chunk) { chunks.push(chunk); },
            });
            await downloadBlobToWritable(
              config.syncRecipientManifest.relays,
              payload.blob_ref as DeliveryBlobRef,
              opened.docId,
              sink,
              {
                auth: {
                  rootPrivateJwk: config.syncRecipientKeys.signing.privateJwk,
                  rootPublicJwk: config.syncRecipientKeys.signing.publicJwk,
                },
                fetchImpl: config.fetchImpl,
              },
            );
            const total = chunks.reduce((sum, c) => sum + c.byteLength, 0);
            const merged = new Uint8Array(total);
            let offset = 0;
            for (const c of chunks) {
              merged.set(c, offset);
              offset += c.byteLength;
            }
            bundleJson = textDecoder.decode(merged);
          } else if (typeof payload.body_b64u === 'string' && payload.mime_type === ROSTER_SNAPSHOT_MIME_TYPE) {
            bundleJson = textDecoder.decode(base64UrlDecode(payload.body_b64u));
          } else if (payload.schema === ROSTER_EVENT_BUNDLE_SCHEMA && payload.roster_id === config.rosterId) {
            bundleJson = JSON.stringify(payload);
          } else {
            rejected++;
            continue;
          }

          const imported = await importRosterEventsBundle(bundleJson, {
            expectedRosterId: config.rosterId,
            allowedActorDids: config.allowedActorDids,
          });
          rejected += imported.rejected;
          if (imported.accepted.length > 0) {
            events.push(...imported.accepted);
            relayEnvelopeIds.push(item.envelope_id);
          }
        } catch {
          rejected++;
        }
      }

      return {
        events: mergeRosterEvents([], events),
        relayEnvelopeIds,
        rejected,
        errors: inbox.errors.map((e) => ({ source: e.url, error: e.error })),
      };
    },
  };
}

// --- Shelter Operational Helpers (Safety Disclosure, Supply Rounds, HQ Periodic Report) ---

export const SAFETY_DISCLOSURE_ALLOW = '公開可';
export const SAFETY_DISCLOSURE_DENY = '非公開';
export const SAFETY_DISCLOSURE_PROTECTED = '支援措置（厳格非公開）';

export interface ShelterSituationReport {
  roster_id: string;
  title: string;
  generated_at: number;
  active_entries: number;
  active_households: number;
  estimated_headcount: number;
  by_shelter_type: Record<string, number>;
  by_assistance_category: Record<string, number>;
  by_safety_disclosure: Record<string, number>;
  by_supply_round: Record<string, number>;
  needs_assistance_count: number;
  restricted_medical_records_count: number;
}

/**
 * Strictly filters entries eligible for third-party safety inquiry (安否照会).
 * Excludes removed entries, entries that declined disclosure, DV/stalker protected entries,
 * and entries with no explicit consent recorded (fail-closed).
 */
export function filterForSafetyInquiry(entries: readonly RosterEntry[]): RosterEntry[] {
  return entries.filter((entry) => (
    entry.status !== 'removed'
    && entry.general_values.consent_safety_disclosure === SAFETY_DISCLOSURE_ALLOW
  ));
}

/** Returns true if the entry has already received the specified supply distribution round (double-issue guard). */
export function hasReceivedSupplyRound(entry: RosterEntry, roundId: string): boolean {
  const normalized = roundId.trim();
  if (!normalized) return false;
  return entry.checkins.some((c) => c.kind === normalized);
}

/** Generates a strictly PII-free Disaster Response HQ periodic situation report (災害対策本部 定時報告). */
export function generateShelterSituationReport(
  roster: Roster,
  entries: readonly RosterEntry[],
): ShelterSituationReport {
  const active = entries.filter((e) => e.status === 'active' || e.status === 'temporarily_away');
  const households = new Set<string>();
  const byShelterType: Record<string, number> = {};
  const byAssistance: Record<string, number> = {};
  const byDisclosure: Record<string, number> = {};
  const bySupplyRound: Record<string, number> = {};

  let estimatedHeadcount = 0;
  let needsAssistanceCount = 0;
  let restrictedMedicalCount = 0;

  for (const entry of active) {
    if (entry.household_id) households.add(entry.household_id);
    const hhSize = typeof entry.general_values.household_size === 'number' && entry.general_values.household_size > 0
      ? entry.general_values.household_size
      : 1;
    estimatedHeadcount += hhSize;

    const sType = typeof entry.general_values.shelter_type === 'string' && entry.general_values.shelter_type
      ? entry.general_values.shelter_type
      : '未区分';
    byShelterType[sType] = (byShelterType[sType] ?? 0) + 1;

    const consent = typeof entry.general_values.consent_safety_disclosure === 'string' && entry.general_values.consent_safety_disclosure
      ? entry.general_values.consent_safety_disclosure
      : '未回答';
    byDisclosure[consent] = (byDisclosure[consent] ?? 0) + 1;

    if (entry.general_values.needs_assistance === true) needsAssistanceCount++;
    if (Array.isArray(entry.general_values.assistance_categories)) {
      for (const cat of entry.general_values.assistance_categories) {
        if (typeof cat === 'string') {
          byAssistance[cat] = (byAssistance[cat] ?? 0) + 1;
        }
      }
    }
    if (Object.keys(entry.restricted_envelopes).length > 0) restrictedMedicalCount++;

    const seenRounds = new Set<string>();
    for (const chk of entry.checkins) {
      if (!seenRounds.has(chk.kind)) {
        seenRounds.add(chk.kind);
        bySupplyRound[chk.kind] = (bySupplyRound[chk.kind] ?? 0) + 1;
      }
    }
  }

  return {
    roster_id: roster.roster_id,
    title: roster.title,
    generated_at: Date.now(),
    active_entries: active.length,
    active_households: households.size,
    estimated_headcount: estimatedHeadcount,
    by_shelter_type: byShelterType,
    by_assistance_category: byAssistance,
    by_safety_disclosure: byDisclosure,
    by_supply_round: bySupplyRound,
    needs_assistance_count: needsAssistanceCount,
    restricted_medical_records_count: restrictedMedicalCount,
  };
}

// --- Preset Roster Templates (Evacuee / Attendee / Employee) ---

export function createEvacueeRosterTemplate(params: {
  title: string;
  ownerAnchorDid: string;
  rosterId?: string;
  expiresAt?: number;
}): Roster {
  const now = Date.now();
  return {
    schema: ROSTER_SCHEMA,
    roster_id: params.rosterId ?? randomId('rst_evac'),
    template_kind: 'evacuee',
    title: params.title,
    owner_anchor_did: params.ownerAnchorDid,
    dedup_salt: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
    fields: [
      {
        id: 'full_name', label: '氏名', type: 'text', required: true,
        sensitivity: 'general', dedup_key: true, export_mask: 'none',
        oid4vp_claim_hint: { doctype: 'org.iso.18013.5.1.mDL', namespace: 'org.iso.18013.5.1', element: 'family_name' },
      },
      { id: 'kana', label: 'フリガナ', type: 'text', required: false, sensitivity: 'general', export_mask: 'none' },
      {
        id: 'birth_date', label: '生年月日', type: 'date', required: false,
        sensitivity: 'general', dedup_key: true, export_mask: 'partial',
        oid4vp_claim_hint: { doctype: 'org.iso.18013.5.1.mDL', namespace: 'org.iso.18013.5.1', element: 'birth_date' },
      },
      { id: 'pre_disaster_address', label: '被災前住所', type: 'text', required: false, sensitivity: 'general', dedup_key: true, export_mask: 'partial' },
      {
        id: 'shelter_type', label: '避難区分', type: 'select',
        options: ['避難所内', '車中泊', '在宅避難', '親戚宅', '福祉避難所'],
        required: false, sensitivity: 'general', export_mask: 'none',
      },
      { id: 'zone_or_room', label: '区画・班', type: 'text', required: false, sensitivity: 'general', export_mask: 'none' },
      { id: 'household_size', label: '世帯人数', type: 'number', required: false, sensitivity: 'general', export_mask: 'none' },
      { id: 'contact_phone', label: '電話番号', type: 'text', required: false, sensitivity: 'general', export_mask: 'partial' },
      {
        id: 'consent_safety_disclosure', label: '安否公開同意', type: 'select',
        options: [SAFETY_DISCLOSURE_ALLOW, SAFETY_DISCLOSURE_DENY, SAFETY_DISCLOSURE_PROTECTED],
        required: false, sensitivity: 'general', export_mask: 'none',
      },
      {
        id: 'needs_assistance', label: '要配慮あり', type: 'boolean', required: false,
        sensitivity: 'general', export_mask: 'none',
      },
      {
        id: 'assistance_categories', label: '要配慮内訳', type: 'multiselect',
        options: ['乳幼児', '妊産婦', '要介護', '障がい', '食物アレルギー', '外国人', 'ペット同行'],
        required: false, sensitivity: 'general', export_mask: 'none',
      },
      {
        id: 'medical_notes', label: '持病・服薬等（救護班限定）', type: 'textarea', required: false,
        sensitivity: 'restricted', allowed_roles: ['medical_officer'], export_mask: 'omit',
      },
    ],
    retention_policy: {
      expires_at: params.expiresAt,
      crypto_shred_key_id: randomId('dek'),
    },
    credential_templates: [
      {
        template_id: 'evacuee-pass-v1',
        formats: ['mso_mdoc', 'dc+sd-jwt'],
        mdoc: {
          doctype: 'dev.sorane.evacuee.1',
          namespace: 'dev.sorane.evacuee.1',
          validity_days: 30,
          claim_map: {
            full_name: 'full_name',
            household_size: 'household_size',
          },
        },
        sd_jwt: {
          vct: 'https://send.sorane.dev/vct/evacuee-pass/v1',
          validity_days: 30,
          claim_map: {
            name: 'full_name',
            shelter_type: 'shelter_type',
            household_size: 'household_size',
          },
        },
        auto_revoke_on_statuses: ['checked_out', 'removed'],
      },
    ],
    staff_roles: { general: [params.ownerAnchorDid], medical_officer: [] },
    created_at: now,
    updated_at: now,
  };
}

export function createAttendeeRosterTemplate(params: {
  title: string;
  ownerAnchorDid: string;
  rosterId?: string;
  expiresAt?: number;
}): Roster {
  const now = Date.now();
  return {
    schema: ROSTER_SCHEMA,
    roster_id: params.rosterId ?? randomId('rst_evnt'),
    template_kind: 'attendee',
    title: params.title,
    owner_anchor_did: params.ownerAnchorDid,
    dedup_salt: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
    fields: [
      { id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general', dedup_key: true, export_mask: 'none' },
      { id: 'organization', label: '所属', type: 'text', required: false, sensitivity: 'general', export_mask: 'none' },
      {
        id: 'ticket_tier', label: '参加区分', type: 'select',
        options: ['一般', '登壇者', 'スタッフ', '招待'], required: true,
        sensitivity: 'general', export_mask: 'none',
      },
      {
        id: 'dietary_or_access', label: '配慮事項・緊急連絡先（主催者限定）', type: 'textarea', required: false,
        sensitivity: 'restricted', allowed_roles: ['organizer_admin'], export_mask: 'omit',
      },
    ],
    retention_policy: {
      expires_at: params.expiresAt,
      crypto_shred_key_id: randomId('dek'),
    },
    credential_templates: [
      {
        template_id: 'attendee-pass-v1',
        formats: ['mso_mdoc', 'dc+sd-jwt'],
        mdoc: {
          doctype: 'dev.sorane.attendee.1',
          namespace: 'dev.sorane.attendee.1',
          validity_days: 7,
          claim_map: {
            full_name: 'full_name',
            organization: 'organization',
            ticket_tier: 'ticket_tier',
          },
        },
        sd_jwt: {
          vct: 'https://send.sorane.dev/vct/attendee-pass/v1',
          validity_days: 7,
          claim_map: {
            name: 'full_name',
            organization: 'organization',
            ticket_tier: 'ticket_tier',
          },
        },
        auto_revoke_on_statuses: ['checked_out', 'removed'],
      },
    ],
    staff_roles: { general: [params.ownerAnchorDid], organizer_admin: [params.ownerAnchorDid] },
    created_at: now,
    updated_at: now,
  };
}

export function createEmployeeRosterTemplate(params: {
  title: string;
  ownerAnchorDid: string;
  rosterId?: string;
}): Roster {
  const now = Date.now();
  return {
    schema: ROSTER_SCHEMA,
    roster_id: params.rosterId ?? randomId('rst_emp'),
    template_kind: 'employee',
    title: params.title,
    owner_anchor_did: params.ownerAnchorDid,
    dedup_salt: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
    fields: [
      { id: 'employee_no', label: '社員番号', type: 'text', required: true, sensitivity: 'general', dedup_key: true, export_mask: 'none' },
      { id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general', dedup_key: true, export_mask: 'none' },
      { id: 'department', label: '部署', type: 'text', required: true, sensitivity: 'general', export_mask: 'none' },
      { id: 'job_title', label: '役職', type: 'text', required: false, sensitivity: 'general', export_mask: 'none' },
      { id: 'joined_date', label: '入社日', type: 'date', required: false, sensitivity: 'general', export_mask: 'none' },
      {
        id: 'emergency_contact', label: '緊急連絡先・特定個人情報（人事担当限定）', type: 'textarea', required: false,
        sensitivity: 'restricted', allowed_roles: ['pii_officer'], export_mask: 'omit',
      },
    ],
    retention_policy: {
      crypto_shred_key_id: randomId('dek'),
    },
    credential_templates: [
      {
        template_id: 'employee-id-v1',
        formats: ['mso_mdoc', 'dc+sd-jwt'],
        mdoc: {
          doctype: 'dev.sorane.employee.1',
          namespace: 'dev.sorane.employee.1',
          validity_days: 365,
          claim_map: {
            employee_no: 'employee_no',
            full_name: 'full_name',
            department: 'department',
            job_title: 'job_title',
          },
        },
        sd_jwt: {
          vct: 'https://send.sorane.dev/vct/employee-id/v1',
          validity_days: 365,
          claim_map: {
            employee_no: 'employee_no',
            name: 'full_name',
            department: 'department',
            title: 'job_title',
          },
        },
        auto_revoke_on_statuses: ['checked_out', 'removed'],
      },
    ],
    staff_roles: { general: [params.ownerAnchorDid], pii_officer: [] },
    created_at: now,
    updated_at: now,
  };
}

// ============================================================================
// Shelter BCP Step 1: HQ Escrow Manifest, Encrypted Offline Bundle, EVAC1 Pass
// ============================================================================

export type RosterEncryptionKeyEntry = EndpointManifest['encryption_keys'][number];

export interface ShelterKeySpec {
  id: string;
  alg: RosterEncryptionKeyEntry['alg'];
  publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'];
  role: string;
}

/**
 * Builds a signed manifest combining the shelter operator's general key with optional
 * role-restricted keys (e.g. `medical_officer`) and an HQ disaster-recovery escrow key (`hq_escrow`).
 */
export async function buildShelterRecipientManifest(input: {
  rootSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  generalKey: { id: string; alg: RosterEncryptionKeyEntry['alg']; publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'] };
  roleKeys?: readonly ShelterKeySpec[];
  hqEscrowKey?: { id?: string; alg: RosterEncryptionKeyEntry['alg']; publicKeyJwk: RosterEncryptionKeyEntry['publicKeyJwk'] };
  relays: EndpointManifest['relays'];
  seq?: number;
}): Promise<EndpointManifest> {
  const encryptionKeys: RosterEncryptionKeyEntry[] = [
    {
      id: input.generalKey.id,
      alg: input.generalKey.alg,
      publicKeyJwk: input.generalKey.publicKeyJwk,
      role: 'general',
    },
  ];
  const seenIds = new Set<string>([input.generalKey.id]);
  for (const rk of input.roleKeys ?? []) {
    if (!rk?.id || !rk.role || seenIds.has(rk.id)) continue;
    seenIds.add(rk.id);
    encryptionKeys.push({
      id: rk.id,
      alg: rk.alg,
      publicKeyJwk: rk.publicKeyJwk,
      role: rk.role,
    });
  }
  if (input.hqEscrowKey) {
    const escrowId = input.hqEscrowKey.id?.trim() || '#hq_escrow';
    if (!seenIds.has(escrowId)) {
      seenIds.add(escrowId);
      encryptionKeys.push({
        id: escrowId,
        alg: input.hqEscrowKey.alg,
        publicKeyJwk: input.hqEscrowKey.publicKeyJwk,
        role: HQ_ESCROW_ROLE,
      });
    }
  }
  return createSignedManifest({
    rootPrivateJwk: input.rootSigning.privateJwk,
    rootPublicJwk: input.rootSigning.publicJwk,
    seq: input.seq ?? 1,
    encryptionKeys,
    relays: input.relays,
  });
}

/**
 * Exports a signed roster event bundle sealed inside a multi-recipient COSE envelope (`sdd1:...`)
 * so USB/AirDrop offline handoff never exposes plaintext PII and remains recoverable by HQ escrow keys.
 */
export async function exportEncryptedRosterEventsBundle(input: {
  rosterId: string;
  events: readonly SignedRosterEvent[];
  senderSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  recipientManifest: EndpointManifest;
  /** Restrict wrapping to specific roles (defaults to `['general', 'hq_escrow']` if present, else all keys). */
  allowedRoles?: readonly string[];
}): Promise<string> {
  const filtered = input.events.filter((e) => e.roster_id === input.rosterId);
  const rolesToUse = input.allowedRoles
    ?? (input.recipientManifest.encryption_keys.some((k) => k.role === 'general' || k.role === HQ_ESCROW_ROLE)
      ? ['general', HQ_ESCROW_ROLE]
      : undefined);
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: input.senderSigning.privateJwk,
    senderPublicJwk: input.senderSigning.publicJwk,
    recipientManifest: input.recipientManifest,
    docId: `${input.rosterId}:bundle:${randomId('off')}`,
    contentType: ROSTER_EVENT_CONTENT_TYPE,
    allowedRoles: rolesToUse,
    payload: {
      schema: ROSTER_EVENT_BUNDLE_SCHEMA,
      roster_id: input.rosterId,
      exported_at: Date.now(),
      events: filtered,
    },
  });
  return sealed.envelope;
}

/**
 * Opens an encrypted offline sync bundle (`sdd1:...`) using either the shelter staff key
 * or an HQ escrow recovery key and verifies all embedded SignedRosterEvent proofs.
 */
export async function importEncryptedRosterEventsBundle(
  envelope: string,
  options: {
    expectedRosterId: string;
    recipientPrivateJwk: DeliveryPrivateJwk;
    recipientDid: string;
    allowedActorDids?: readonly string[];
  },
): Promise<{ accepted: SignedRosterEvent[]; rejected: number; senderDid: string }> {
  const trimmed = envelope.trim();
  if (!trimmed.startsWith('sdd1:')) {
    throw new Error('Encrypted roster bundle must start with sdd1:');
  }
  const opened = await openDeliveryEnvelope<Record<string, unknown>>(trimmed, {
    recipientPrivateJwk: options.recipientPrivateJwk,
    recipientDid: options.recipientDid,
  });
  if (opened.contentType !== ROSTER_EVENT_CONTENT_TYPE || !opened.payload || typeof opened.payload !== 'object') {
    throw new Error('Invalid encrypted roster bundle content type');
  }
  const { accepted, rejected } = await importRosterEventsBundle(JSON.stringify(opened.payload), {
    expectedRosterId: options.expectedRosterId,
    allowedActorDids: options.allowedActorDids,
  });
  return { accepted, rejected, senderDid: opened.senderDid };
}

/**
 * Auto-detects encrypted (`sdd1:...`) or legacy signed-JSON offline sync bundles.
 */
export async function importAnyRosterEventsBundle(
  rawText: string,
  options: {
    expectedRosterId: string;
    recipientPrivateJwk?: DeliveryPrivateJwk;
    recipientDid?: string;
    allowedActorDids?: readonly string[];
  },
): Promise<{ accepted: SignedRosterEvent[]; rejected: number; encrypted: boolean }> {
  const trimmed = rawText.trim();
  if (trimmed.startsWith('sdd1:')) {
    if (!options.recipientPrivateJwk || !options.recipientDid) {
      throw new Error('暗号化同期バンドルの復号には受信者秘密鍵が必要です');
    }
    const res = await importEncryptedRosterEventsBundle(trimmed, {
      expectedRosterId: options.expectedRosterId,
      recipientPrivateJwk: options.recipientPrivateJwk,
      recipientDid: options.recipientDid,
      allowedActorDids: options.allowedActorDids,
    });
    return { accepted: res.accepted, rejected: res.rejected, encrypted: true };
  }
  const res = await importRosterEventsBundle(trimmed, {
    expectedRosterId: options.expectedRosterId,
    allowedActorDids: options.allowedActorDids,
  });
  return { ...res, encrypted: false };
}

export interface EvacueePassPayload {
  s: typeof EVACUEE_PASS_SCHEMA;
  r: string; // roster_id
  e: string; // entry_id (PII-free opaque reference)
  i: number; // issued_at unix seconds
  c?: string; // optional short human-readable receipt code (e.g. "A-0042")
}

export interface VerifiedEvacueePass {
  rosterId: string;
  entryId: string;
  issuedAt: number;
  receiptCode?: string;
  issuerDid: string;
}

/**
 * Creates a compact, PII-free signed paper-QR evacuee pass (`EVAC1:...`) for no-smartphone
 * evacuees so supply distribution and roll-call check-ins work offline without leaking PII if dropped.
 */
export async function createEvacueePassToken(input: {
  rosterId: string;
  entryId: string;
  issuerSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  receiptCode?: string;
  issuedAtSec?: number;
}): Promise<{ token: string; payload: EvacueePassPayload }> {
  if (!input.rosterId.trim() || !input.entryId.trim()) {
    throw new Error('rosterId and entryId are required for EVAC1 pass');
  }
  const receiptCode = input.receiptCode?.trim();
  if (receiptCode && receiptCode.length > 32) {
    throw new Error('receiptCode must be <= 32 characters');
  }
  const issuerDid = didJwkFromPublicJwk(input.issuerSigning.publicJwk);
  const payload: EvacueePassPayload = {
    s: EVACUEE_PASS_SCHEMA,
    r: input.rosterId,
    e: input.entryId,
    i: input.issuedAtSec ?? Math.floor(Date.now() / 1000),
    ...(receiptCode ? { c: receiptCode } : {}),
  };
  const payloadBytes = textEncoder.encode(JSON.stringify(payload));
  const signed = await signCoseSign1(payloadBytes, input.issuerSigning.privateJwk, {
    kid: `${issuerDid}#root`,
    externalAad: textEncoder.encode(EVACUEE_PASS_AAD_CONTEXT),
  });
  return {
    token: `${EVACUEE_PASS_PREFIX}${base64UrlEncode(signed)}`,
    payload,
  };
}

/**
 * Verifies an `EVAC1:...` paper-QR evacuee pass against allowed shelter/HQ issuer DIDs and expected roster ID.
 */
export async function verifyEvacueePassToken(
  token: string,
  options: {
    expectedRosterId: string;
    allowedIssuerDids: readonly string[];
  },
): Promise<VerifiedEvacueePass> {
  const trimmed = token.trim();
  if (!trimmed.startsWith(EVACUEE_PASS_PREFIX)) {
    throw new Error('Invalid evacuee pass prefix');
  }
  if (!options.allowedIssuerDids.length) {
    throw new Error('At least one allowed issuer DID is required');
  }
  const rawBytes = base64UrlDecode(trimmed.slice(EVACUEE_PASS_PREFIX.length));
  const externalAad = textEncoder.encode(EVACUEE_PASS_AAD_CONTEXT);

  let verifiedPayload: Uint8Array | null = null;
  let matchedIssuerDid: string | null = null;
  for (const issuerDid of options.allowedIssuerDids) {
    try {
      const pubJwk = publicJwkFromDidJwk(issuerDid);
      const res = await verifyCoseSign1(rawBytes, pubJwk, externalAad);
      if (res.kid === `${issuerDid}#root`) {
        verifiedPayload = res.payload;
        matchedIssuerDid = issuerDid;
        break;
      }
    } catch {
      // Try next allowed issuer DID.
    }
  }
  if (!verifiedPayload || !matchedIssuerDid) {
    throw new Error('Evacuee pass signature verification failed');
  }
  const parsed = JSON.parse(textDecoder.decode(verifiedPayload)) as Partial<EvacueePassPayload>;
  if (
    parsed.s !== EVACUEE_PASS_SCHEMA
    || typeof parsed.r !== 'string'
    || typeof parsed.e !== 'string'
    || typeof parsed.i !== 'number'
    || !Number.isFinite(parsed.i)
  ) {
    throw new Error('Malformed evacuee pass payload');
  }
  if (parsed.r !== options.expectedRosterId) {
    throw new Error('Evacuee pass belongs to a different roster');
  }
  return {
    rosterId: parsed.r,
    entryId: parsed.e,
    issuedAt: parsed.i,
    receiptCode: typeof parsed.c === 'string' ? parsed.c : undefined,
    issuerDid: matchedIssuerDid,
  };
}

export interface SupplyRoundDuplicateResult {
  duplicate: boolean;
  scope?: 'entry' | 'household';
  matchedEntryId?: string;
  matchedName?: string;
  recordedAt?: number;
}

/**
 * Checks whether an evacuee or any member sharing the same `household_id` has already
 * received supplies for `roundId` (prevents duplicate distribution across lanes).
 */
export function checkSupplyRoundDuplicate(
  targetEntry: RosterEntry,
  allEntries: readonly RosterEntry[],
  roundId: string,
): SupplyRoundDuplicateResult {
  const normalizedRound = roundId.trim();
  if (!normalizedRound) return { duplicate: false };
  const selfHit = targetEntry.checkins.find((c) => c.kind === normalizedRound);
  if (selfHit) {
    return {
      duplicate: true,
      scope: 'entry',
      matchedEntryId: targetEntry.entry_id,
      matchedName: typeof targetEntry.general_values.full_name === 'string'
        ? targetEntry.general_values.full_name
        : targetEntry.entry_id,
      recordedAt: selfHit.recorded_at,
    };
  }
  const hh = targetEntry.household_id?.trim();
  if (hh) {
    for (const other of allEntries) {
      if (other.entry_id === targetEntry.entry_id || other.status === 'removed') continue;
      if (other.household_id?.trim() !== hh) continue;
      const hhHit = other.checkins.find((c) => c.kind === normalizedRound);
      if (hhHit) {
        return {
          duplicate: true,
          scope: 'household',
          matchedEntryId: other.entry_id,
          matchedName: typeof other.general_values.full_name === 'string'
            ? other.general_values.full_name
            : other.entry_id,
          recordedAt: hhHit.recorded_at,
        };
      }
    }
  }
  return { duplicate: false };
}
