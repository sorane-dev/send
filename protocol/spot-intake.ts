// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecode, base64UrlEncode, sha256Hex, toArrayBuffer } from './cose-envelope.js';
import { isCorrectionRequestId } from './online-form-link.js';
import {
  collectInboxFromRelays, deliverEnvelopeToRelays, downloadBlobToWritable,
  uploadEncryptedBlobViaPresign, validateSafeHttpsUrl, type FetchLike,
} from './delivery-client.js';
import {
  didJwkFromPublicJwk, encryptBlobBytes, generateSigningKeyPair, keyHashFromDid, openDeliveryEnvelope,
  publicJwkFromDidJwk, sealDeliveryEnvelope, signCoseSign1, verifyCoseSign1, verifySignedManifest,
  type DeliveryPrivateJwk, type DeliverySigningPrivateJwk, type DeliverySigningPublicJwk,
  type EndpointManifest, type OpenedDeliveryEnvelope, type RelayEndpoint,
} from './delivery-envelope.js';
import {
  APPLICATION_PAYLOAD_SCHEMA,
  applicationPayloadFromSpotFormV2,
  compileSpotFormToCddl,
  decodeApplicationPayloadCbor,
  decodeDeterministicCbor,
  restrictedBlocksFromSpotEnvelopes,
  type ApplicationPayloadV1,
  type CompiledProcedureCddl,
} from './application-payload.js';
import { assessAttachmentSafety, type FileSafetyAssessment } from './file-safety.js';
import { isProcedureFieldHelp, validateProcedureGuidance, type ProcedureGuidance, type ProcedureInputHint } from './procedure-guidance.js';
import type { Oid4vpResponsePayload } from './oid4vp-mdoc.js';
import type { SpotIdentityVerificationSpec } from './spot-oid4vp.js';
import {
  MAX_ROSTER_BLOB_FILE_BYTES, SAFE_ROSTER_FILE_MIMES,
  computeDedupDigests, createSignedRosterEvent, isRosterBlobFileValue, isRosterCredentialAttachmentValue, isRosterFileListValue,
  isRosterFileValue, sealRestrictedRosterFields, validateRosterFieldConditions,
  validateRosterFieldDefinition, validateRosterValues,
  type ProxyRegistrationMeta, type ReplyTarget, type Roster, type RosterBlobFileValue,
  type RosterField, type RosterFieldValue, type RosterTrustLevel, type SignedRosterEvent,
} from './roster.js';

const INVITE_PREFIX = 'sorane-spot:';
const ENVELOPE_PREFIX = 'sdd1:';
const RESPONSE_QR_PREFIX = 'SPOT1:';
const BASE45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
const MAX_ALPHANUMERIC_QR_LENGTH = 4296;
const INVITE_SCHEMA = 'sorane.spot.form.v1';
export const SPOT_RESPONSE_CONTENT_TYPE = 'application/vnd.sorane.spot-v1+json';
// QR Code Model 2, version 40, level L, byte mode. All published tokens are ASCII.
export const SPOT_QR_MAX_BYTES = 2953;
const MAX_ANSWER_BYTES = 2048;
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });

export interface SpotField {
  id: string;
  label: string;
  required: boolean;
}

export interface SpotForm {
  schema: typeof INVITE_SCHEMA;
  id: string;
  title: string;
  receiverDid: string;
  relay: string;
  fields: SpotField[];
}

export interface OpenSpotForm {
  form: SpotForm;
  manifest: EndpointManifest;
}

interface SpotReceiverKeys {
  signing: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  encryption: DeliveryPrivateJwk | DeliveryPrivateJwk[];
}

export interface SpotRosterRow {
  envelopeId: string;
  answers: Record<string, string>;
  submittedAt: number;
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error('Expected a Spot JSON object');
  }
  return value as Record<string, unknown>;
}

function parseForm(raw: unknown): SpotForm {
  const { schema, id, title, receiverDid, relay, fields } = object(raw);
  if (schema !== INVITE_SCHEMA || typeof id !== 'string' || !/^[a-z0-9-]{1,64}$/.test(id)
      || typeof title !== 'string' || !title.trim() || title.length > 80
      || typeof receiverDid !== 'string' || typeof relay !== 'string'
      || !Array.isArray(fields) || !fields.length || fields.length > 8) {
    throw new Error('Invalid Spot form definition');
  }
  const relayUrl = validateSafeHttpsUrl(relay);
  if (relayUrl.pathname !== '/api/delivery/v1' || relayUrl.search || relayUrl.hash) {
    throw new Error('Spot requires a Send relay API base URL');
  }

  const ids = new Set<string>();
  const parsedFields = fields.map((definition: unknown) => {
    const field = object(definition);
    if (typeof field.id !== 'string' || !/^[a-z][a-z0-9_]{0,31}$/.test(field.id) || ids.has(field.id)
        || typeof field.label !== 'string' || !field.label.trim() || field.label.length > 50
        || typeof field.required !== 'boolean') {
      throw new Error('Invalid or repeated Spot field');
    }
    ids.add(field.id);
    return { id: field.id, label: field.label, required: field.required };
  });
  return { schema, id, title, receiverDid, relay: relayUrl.href, fields: parsedFields };
}

function answersFor(form: SpotForm, value: unknown): Record<string, string> {
  const answers = object(value);
  for (const id of Object.keys(answers)) {
    if (!form.fields.some((field) => field.id === id)) throw new Error(`Unknown Spot field: ${id}`);
  }
  const collected: Array<[string, string]> = [];
  for (const field of form.fields) {
    const value = Object.hasOwn(answers, field.id) ? answers[field.id] : '';
    if (typeof value !== 'string' || (field.required && !value.trim())) {
      throw new Error(`Invalid Spot answer for ${field.id}`);
    }
    collected.push([field.id, value]);
  }
  const normalized = Object.fromEntries(collected);
  if (encoder.encode(JSON.stringify(normalized)).length > MAX_ANSWER_BYTES) {
    throw new Error('Spot answers exceed the size limit');
  }
  return normalized;
}

function qrValue(value: string, prefix: string): string {
  if (value.length > SPOT_QR_MAX_BYTES) throw new Error('Spot token exceeds single-QR capacity; shorten the form or answer');
  if (!value.startsWith(prefix) || !/^[A-Za-z0-9_-]+$/.test(value.slice(prefix.length))) {
    throw new Error('Invalid Spot token');
  }
  return value;
}

async function formDigest(form: SpotForm): Promise<string> {
  const definition = encoder.encode(JSON.stringify(parseForm(form)));
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(definition));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function createSpotInvitation(
  definition: Omit<SpotForm, 'schema' | 'receiverDid'>,
  signing: SpotReceiverKeys['signing'],
): Promise<{ form: SpotForm; invitation: string }> {
  const receiverDid = didJwkFromPublicJwk(signing.publicJwk);
  const form = parseForm({ ...definition, schema: INVITE_SCHEMA, receiverDid });
  const signed = await signCoseSign1(encoder.encode(JSON.stringify(form)), signing.privateJwk, { kid: `${receiverDid}#root` });
  return { form, invitation: qrValue(`${INVITE_PREFIX}${base64UrlEncode(signed)}`, INVITE_PREFIX) };
}

export async function loadSpotForm(
  invitation: string,
  trustedReceiverDid: string,
  fetchImpl: FetchLike = fetch,
): Promise<OpenSpotForm> {
  qrValue(invitation, INVITE_PREFIX);
  const verified = await verifyCoseSign1(
    base64UrlDecode(invitation.slice(INVITE_PREFIX.length)), publicJwkFromDidJwk(trustedReceiverDid),
  );
  const form = parseForm(JSON.parse(decoder.decode(verified.payload)));
  if (form.receiverDid !== trustedReceiverDid || verified.kid !== `${trustedReceiverDid}#root`) {
    throw new Error('Spot invitation does not match the trusted receiver');
  }
  const bucket = await keyHashFromDid(trustedReceiverDid);
  const response = await fetchImpl(`${form.relay}/manifests/${bucket}`, { redirect: 'error' });
  if (!response.ok) throw new Error(`Could not load the Spot receiver manifest (HTTP ${response.status})`);
  const manifest = await verifySignedManifest(await response.json() as EndpointManifest);
  if (manifest.subject_did !== trustedReceiverDid
      || manifest.relays.length !== 1 || manifest.relays[0].url !== form.relay
      || !['cloudflare', 'custom'].includes(manifest.relays[0].provider)) {
    throw new Error('Spot manifest does not match the signed intake route');
  }
  return { form, manifest };
}

// No account or reused sender key is required. Retain the resulting ciphertext for offline delivery and retry.
export async function prepareSpotResponse({ form, manifest }: OpenSpotForm, value: unknown): Promise<string> {
  if (manifest.subject_did !== form.receiverDid) throw new Error('Spot manifest does not match the form');
  const answers = answersFor(form, value);
  const sender = await generateSigningKeyPair();
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: base64UrlEncode(crypto.getRandomValues(new Uint8Array(16))),
    contentType: SPOT_RESPONSE_CONTENT_TYPE,
    payload: {
      form_sha256: await formDigest(form),
      submitted_at: Math.floor(Date.now() / 1000), answers,
    },
  });
  return qrValue(sealed.envelope, 'sdd1:');
}

export async function submitSpotResponse(
  { manifest }: OpenSpotForm,
  envelope: string,
  fetchImpl: FetchLike = fetch,
) {
  qrValue(envelope, ENVELOPE_PREFIX);
  const bytes = base64UrlDecode(envelope.slice(ENVELOPE_PREFIX.length));
  const envelopeId = await sha256Hex(bytes);
  return deliverEnvelopeToRelays(manifest, { envelope, envelopeId, bytes }, { binary: true, fetchImpl });
}

/** Encode the same COSE bytes in QR alphanumeric mode for a smaller symbol. */
function base45QrLength(byteLength: number): number {
  return RESPONSE_QR_PREFIX.length + Math.floor(byteLength / 2) * 3 + (byteLength % 2 ? 2 : 0);
}

/** Returns true when a `sdd1:` response envelope fits inside a single Base45 Alphanumeric `SPOT1:` QR code. */
export function canEncodeSpotResponseQr(envelope: string): boolean {
  if (!envelope.startsWith(ENVELOPE_PREFIX) || !/^[A-Za-z0-9_-]+$/.test(envelope.slice(ENVELOPE_PREFIX.length))) {
    return false;
  }
  try {
    const bytes = base64UrlDecode(envelope.slice(ENVELOPE_PREFIX.length));
    return bytes.length > 0 && base45QrLength(bytes.length) <= MAX_ALPHANUMERIC_QR_LENGTH;
  } catch {
    return false;
  }
}

export function spotResponseToQr(envelope: string): string {
  if (!envelope.startsWith(ENVELOPE_PREFIX) || !/^[A-Za-z0-9_-]+$/.test(envelope.slice(ENVELOPE_PREFIX.length))) {
    throw new Error('Invalid Spot token');
  }
  const bytes = base64UrlDecode(envelope.slice(ENVELOPE_PREFIX.length));
  if (bytes.length === 0 || base45QrLength(bytes.length) > MAX_ALPHANUMERIC_QR_LENGTH) {
    throw new Error('Spot token exceeds single-QR capacity; shorten the form or answer');
  }
  let encoded = RESPONSE_QR_PREFIX;
  for (let i = 0; i < bytes.length; i += 2) {
    const hasPair = i + 1 < bytes.length;
    const value = hasPair ? bytes[i] * 256 + bytes[i + 1] : bytes[i];
    encoded += BASE45[value % 45] + BASE45[Math.floor(value / 45) % 45];
    if (hasPair) encoded += BASE45[Math.floor(value / 2025)];
  }
  return encoded;
}

export function spotResponseFromQr(value: string): string {
  if (!value.startsWith(RESPONSE_QR_PREFIX) || value.length > MAX_ALPHANUMERIC_QR_LENGTH) {
    throw new Error('Invalid Spot response QR');
  }
  const encoded = value.slice(RESPONSE_QR_PREFIX.length);
  if (!encoded.length || encoded.length % 3 === 1) throw new Error('Invalid Spot response QR');
  const bytes: number[] = [];
  for (let i = 0; i < encoded.length; i += 3) {
    const hasPair = i + 2 < encoded.length;
    const a = BASE45.indexOf(encoded[i]);
    const b = BASE45.indexOf(encoded[i + 1]);
    const c = hasPair ? BASE45.indexOf(encoded[i + 2]) : 0;
    const group = a + b * 45 + c * 2025;
    if (a < 0 || b < 0 || c < 0 || group > (hasPair ? 65535 : 255)) {
      throw new Error('Invalid Spot response QR');
    }
    if (hasPair) bytes.push(group >> 8);
    bytes.push(group & 255);
  }
  return ENVELOPE_PREFIX + base64UrlEncode(Uint8Array.from(bytes));
}

// QR data reaches the receiver directly. Relay data is fetched with the receiver's challenge proof.
// Leave acknowledgment to the caller after the roster is durably stored.
export async function collectSpotRoster(
  { form, manifest }: OpenSpotForm,
  keys: SpotReceiverKeys,
  offlineEnvelopes: readonly string[],
  options: { offlineOnly?: boolean; fetchImpl?: FetchLike } = {},
): Promise<{
  rows: SpotRosterRow[];
  relayEnvelopeIds: string[];
  relayErrors: Array<{ url: string; error: string }>;
  rejected: number;
}> {
  if (didJwkFromPublicJwk(keys.signing.publicJwk) !== form.receiverDid || manifest.subject_did !== form.receiverDid) {
    throw new Error('Spot receiver key does not match the form');
  }
  const digest = await formDigest(form);
  const rows = new Map<string, SpotRosterRow>();
  const relayEnvelopeIds = new Set<string>();
  let rejected = 0;
  async function read(envelope: string, relayId?: string) {
    try {
      const token = envelope.startsWith(RESPONSE_QR_PREFIX) ? spotResponseFromQr(envelope) : envelope;
      const opened = await openDeliveryEnvelope(qrValue(token, ENVELOPE_PREFIX), {
        recipientPrivateJwk: keys.encryption,
        recipientDid: form.receiverDid,
        recipientSubmissionPolicy: manifest.submission_policy,
      });
      const payload = object(opened.payload);
      const submittedAt = payload.submitted_at;
      if (opened.contentType !== SPOT_RESPONSE_CONTENT_TYPE || payload.form_sha256 !== digest
          || typeof submittedAt !== 'number' || !Number.isSafeInteger(submittedAt) || submittedAt <= 0
          || (relayId !== undefined && opened.envelopeId !== relayId)) {
        throw new Error('Spot response does not match this form');
      }
      rows.set(opened.envelopeId, {
        envelopeId: opened.envelopeId, answers: answersFor(form, payload.answers), submittedAt,
      });
      if (relayId !== undefined) relayEnvelopeIds.add(relayId);
    } catch {
      rejected++;
    }
  }
  for (const envelope of offlineEnvelopes) await read(envelope);
  const relay = options.offlineOnly ? { items: [], errors: [] } : await collectInboxFromRelays(
    manifest.relays, keys.signing.privateJwk, keys.signing.publicJwk, { fetchImpl: options.fetchImpl },
  );
  for (const item of relay.items) await read(item.envelope, item.envelope_id);
  return { rows: [...rows.values()], relayEnvelopeIds: [...relayEnvelopeIds], relayErrors: relay.errors, rejected };
}

/** Export UTF-8 CSV for spreadsheet import. Prefix potential spreadsheet formulas with an apostrophe. */
export function formatSpotRosterCsv(form: SpotForm, rows: readonly SpotRosterRow[]): string {
  function cell(value: string): string {
    const escaped = /^[\s\u0000-\u001f\u007f]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(value) ? `'${value}` : value;
    return `"${escaped.replaceAll('"', '""')}"`;
  }
  const headers = ['envelope_id', ...form.fields.map((field) => field.label)].map(cell);
  const records = rows.map((row) => [
    row.envelopeId, ...form.fields.map((field) => row.answers[field.id] ?? ''),
  ].map(cell).join(','));
  return [headers.join(','), ...records, ''].join('\r\n');
}

// ============================================================================
// soraneSpot v2: Typed fields, Hybrid Inline/Reference QR, Bidirectional Reply,
// Column-level role_restricted Encryption, Household/Proxy, RosterCore bridge
// ============================================================================

const INVITE_REF_PREFIX = 'sorane-spot-ref:';
const INVITE_V2_SCHEMA = 'sorane.spot.form.v2';
const INVITE_REF_V2_SCHEMA = 'sorane.spot.ref.v2';
export const SPOT_RESPONSE_CONTENT_TYPE_V2 = 'application/vnd.sorane.spot-v2+json';
export const SPOT_V2_MAX_FIELDS = 24;
const MAX_V2_ANSWER_BYTES = 8192;

export class SpotV2QrCapacityError extends Error {
  constructor(readonly tokenBytes: number) {
    super('Spot v2 form exceeds single-QR capacity; provide formUrl for hybrid reference QR mode');
  }
}

export class SpotV2AnswerSizeError extends Error {
  constructor() {
    super('Spot v2 general answers exceed size limit');
  }
}

export interface SpotFormV2 {
  schema: typeof INVITE_V2_SCHEMA;
  id: string;
  rosterId: string;
  title: string;
  receiverDid: string;
  relay: string;
  fields: Array<RosterField & { input_help?: string; input_hint?: ProcedureInputHint; from_id_claim?: string }>;
  procedure?: { id: string; version: string; guidance?: ProcedureGuidance };
  identityVerification?: SpotIdentityVerificationSpec;
  allowReplyChannel?: boolean;
  allowProxy?: boolean;
  allowOid4vp?: boolean;
  expiresAt?: number; // unix seconds
}

export interface SpotFormRefV2 {
  schema: typeof INVITE_REF_V2_SCHEMA;
  id: string;
  rosterId: string;
  receiverDid: string;
  formUrl: string;
  formSha256: string;
}

export interface SpotInvitationV2Result {
  mode: 'inline' | 'reference';
  form: SpotFormV2;
  formSha256: string;
  invitation: string;
  signedFormToken: string;
}

export interface OpenSpotFormV2 {
  form: SpotFormV2;
  formSha256: string;
  manifest: EndpointManifest;
}

export interface SpotApplicationPayloadPin {
  schema: typeof APPLICATION_PAYLOAD_SCHEMA;
  schema_uri: string;
  schema_version: string;
  cddl_sha256: string;
  payload_sha256: string;
  cbor_b64u?: string;
}

export interface SpotResponseV2Options {
  correctionRequestId?: string;
  replyTarget?: ReplyTarget;
  householdId?: string;
  proxyBy?: ProxyRegistrationMeta;
  vcAttestedFields?: string[];
  oid4vpPresentation?: Oid4vpResponsePayload;
  singleQrOnly?: boolean;
  /** Embed canonical dCBOR + CDDL digest pin (defaults to true when form.procedure is present and !singleQrOnly). */
  embedApplicationPayload?: boolean;
}

export interface SpotRosterRowV2 {
  correctionRequestId?: string;
  envelopeId: string;
  entryId: string;
  generalValues: Record<string, RosterFieldValue>;
  restrictedEnvelopes: Record<string, string>;
  replyTarget?: ReplyTarget;
  householdId?: string;
  proxyBy?: ProxyRegistrationMeta;
  oid4vpPresentation?: Oid4vpResponsePayload;
  applicationPayload?: SpotApplicationPayloadPin;
  trustLevel: RosterTrustLevel;
  vcAttestedFields: string[];
  submittedAt: number;
}

function parseIdentityVerificationSpec(raw: unknown): SpotIdentityVerificationSpec {
  const obj = object(raw);
  if (typeof obj.required !== 'boolean' || typeof obj.require_identity_match !== 'boolean') {
    throw new Error('Invalid Spot v2 identityVerification flags');
  }
  if (!Array.isArray(obj.accepted_documents)
    || !obj.accepted_documents.every((d) => typeof d === 'string' && d.trim().length > 0 && d.length <= 64)) {
    throw new Error('Invalid Spot v2 identityVerification accepted_documents');
  }
  let statutoryBasis: { law: string; purpose: string } | undefined;
  if (obj.statutory_basis !== undefined) {
    const sb = object(obj.statutory_basis);
    if (typeof sb.law !== 'string' || !sb.law.trim() || typeof sb.purpose !== 'string' || !sb.purpose.trim()) {
      throw new Error('Invalid Spot v2 identityVerification statutory_basis');
    }
    statutoryBasis = { law: sb.law, purpose: sb.purpose };
  }
  if (!Array.isArray(obj.claims)) {
    throw new Error('Invalid Spot v2 identityVerification claims');
  }
  const claims = obj.claims.map((rawClaim) => {
    const c = object(rawClaim);
    if (typeof c.id !== 'string' || !c.id.trim()
      || typeof c.doctype !== 'string' || !c.doctype.trim()
      || typeof c.namespace !== 'string' || !c.namespace.trim()
      || typeof c.element !== 'string' || !c.element.trim()
      || typeof c.required !== 'boolean'
      || !Array.isArray(c.field_ids) || !c.field_ids.every((fid) => typeof fid === 'string' && fid.trim())) {
      throw new Error('Invalid Spot v2 identityVerification claim mapping');
    }
    return {
      id: c.id,
      doctype: c.doctype,
      namespace: c.namespace,
      element: c.element,
      required: c.required,
      field_ids: [...(c.field_ids as string[])],
    };
  });
  let oid4vpRequest: SpotIdentityVerificationSpec['oid4vp_request'];
  if (obj.oid4vp_request !== undefined) {
    const req = object(obj.oid4vp_request);
    if (typeof req.protocol !== 'string' || !req.protocol.trim()
      || typeof req.nonce !== 'string' || !req.nonce.trim()
      || typeof req.client_id !== 'string' || !req.client_id.trim()
      || typeof req.dcql_query_json !== 'string' || !req.dcql_query_json.trim()) {
      throw new Error('Invalid Spot v2 identityVerification oid4vp_request');
    }
    oid4vpRequest = obj.oid4vp_request as SpotIdentityVerificationSpec['oid4vp_request'];
  }
  return {
    required: obj.required,
    accepted_documents: [...(obj.accepted_documents as SpotIdentityVerificationSpec['accepted_documents'])],
    require_identity_match: obj.require_identity_match,
    ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
    claims,
    ...(oid4vpRequest ? { oid4vp_request: oid4vpRequest } : {}),
    ...(typeof obj.expected_origin === 'string' && obj.expected_origin.trim() ? { expected_origin: obj.expected_origin } : {}),
    ...(typeof obj.query_id === 'string' && obj.query_id.trim() ? { query_id: obj.query_id } : {}),
  };
}

function parseOid4vpPresentation(raw: unknown): Oid4vpResponsePayload {
  const obj = object(raw);
  if (typeof obj.protocol !== 'string' || !obj.protocol.trim()
    || typeof obj.credential_json !== 'string' || !obj.credential_json.trim()) {
    throw new Error('Invalid OID4VP presentation payload');
  }
  return { protocol: obj.protocol, credential_json: obj.credential_json };
}

function parseFormV2(raw: unknown): SpotFormV2 {
  const data = object(raw);
  const { schema, id, rosterId, title, receiverDid, relay, fields, procedure, identityVerification, allowReplyChannel, allowProxy, allowOid4vp, expiresAt } = data;
  if (schema !== INVITE_V2_SCHEMA
    || typeof id !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(id)
    || typeof rosterId !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(rosterId)
    || typeof title !== 'string' || !title.trim() || title.length > 120
    || typeof receiverDid !== 'string' || typeof relay !== 'string'
    || !Array.isArray(fields) || fields.length === 0 || fields.length > SPOT_V2_MAX_FIELDS) {
    throw new Error('Invalid Spot v2 form definition');
  }
  const relayUrl = validateSafeHttpsUrl(relay);
  if (relayUrl.pathname !== '/api/delivery/v1' || relayUrl.search || relayUrl.hash) {
    throw new Error('Spot v2 requires a Send relay API base URL');
  }
  if (expiresAt !== undefined && (typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt <= 0)) {
    throw new Error('Invalid Spot v2 expiresAt');
  }
  const ids = new Set<string>();
  const parseSpotField = (f: unknown, depth = 0): SpotFormV2['fields'][number] => {
    const rawField = object(f);
    const { input_help: inputHelp, input_hint: inputHint, from_id_claim: fromIdClaim, subfields: rawSubfields, ...rosterField } = rawField;
    const parsedSubfields = Array.isArray(rawSubfields)
      ? rawSubfields.map((sf) => parseSpotField(sf, depth + 1))
      : undefined;
    const normalizedInput: RosterField = {
      ...(rosterField as unknown as RosterField),
      ...(parsedSubfields ? { subfields: parsedSubfields } : {}),
      required: typeof rawField.required === 'boolean' ? rawField.required : false,
      sensitivity: rawField.sensitivity === 'restricted' ? 'restricted' : 'general',
    };
    const validated = validateRosterFieldDefinition(normalizedInput, depth);
    if (depth === 0) {
      if (ids.has(validated.id)) throw new Error(`Repeated Spot v2 field: ${validated.id}`);
      ids.add(validated.id);
    }
    if (fromIdClaim !== undefined && (typeof fromIdClaim !== 'string' || !fromIdClaim.trim())) {
      throw new Error(`Invalid Spot v2 from_id_claim: ${validated.id}`);
    }
    const idClaimProp = typeof fromIdClaim === 'string' && fromIdClaim.trim() ? { from_id_claim: fromIdClaim.trim() } : {};
    if (procedure === undefined) return { ...validated, ...idClaimProp };
    if (inputHelp !== undefined && !isProcedureFieldHelp(inputHelp)) {
      throw new Error(`Invalid Spot v2 field help: ${validated.id}`);
    }
    if (inputHint !== undefined && (validated.type !== 'text' || (inputHint !== 'name' && inputHint !== 'tel'))) {
      throw new Error(`Invalid Spot v2 field input hint: ${validated.id}`);
    }
    return {
      ...validated,
      ...(isProcedureFieldHelp(inputHelp) ? { input_help: inputHelp.trim() } : {}),
      ...(inputHint === 'name' || inputHint === 'tel' ? { input_hint: inputHint } : {}),
      ...idClaimProp,
    };
  };
  const parsedFields = fields.map((f) => parseSpotField(f, 0));
  validateRosterFieldConditions(parsedFields);
  let procedureInfo: SpotFormV2['procedure'];
  if (procedure !== undefined) {
    const info = object(procedure);
    if (typeof info.id !== 'string' || !/^[a-z0-9_-]{1,64}$/i.test(info.id)
      || typeof info.version !== 'string' || !info.version.trim() || info.version.length > 64) {
      throw new Error('Invalid Spot procedure id or version');
    }
    const guidance = info.guidance === undefined ? undefined : validateProcedureGuidance(info.guidance);
    procedureInfo = { id: info.id, version: info.version, ...(guidance ? { guidance } : {}) };
  }
  const parsedIdVer = identityVerification === undefined ? undefined : parseIdentityVerificationSpec(identityVerification);
  return {
    schema,
    id,
    rosterId,
    title,
    receiverDid,
    relay: relayUrl.href,
    fields: parsedFields,
    ...(procedureInfo ? { procedure: procedureInfo } : {}),
    ...(parsedIdVer ? { identityVerification: parsedIdVer } : {}),
    ...(allowReplyChannel !== undefined ? { allowReplyChannel: Boolean(allowReplyChannel) } : {}),
    ...(allowProxy !== undefined ? { allowProxy: Boolean(allowProxy) } : {}),
    ...(allowOid4vp !== undefined ? { allowOid4vp: Boolean(allowOid4vp) } : {}),
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };
}

function compactFieldForWire(f: SpotFormV2['fields'][number]): Record<string, unknown> {
  return {
    id: f.id,
    label: f.label,
    type: f.type,
    ...(f.options ? { options: f.options } : {}),
    ...(f.accept ? { accept: f.accept } : {}),
    ...(f.accept_credentials ? { accept_credentials: f.accept_credentials.map((c) => ({ ...c, formats: [...c.formats], required_claims: [...c.required_claims], ...(c.optional_claims ? { optional_claims: [...c.optional_claims] } : {}) })) } : {}),
    ...(f.max_file_bytes !== undefined ? { max_file_bytes: f.max_file_bytes } : {}),
    ...(f.max_files !== undefined ? { max_files: f.max_files } : {}),
    ...(f.storage_mode ? { storage_mode: f.storage_mode } : {}),
    ...(f.subfields ? { subfields: f.subfields.map((sf) => compactFieldForWire(sf as SpotFormV2['fields'][number])) } : {}),
    ...(f.max_items !== undefined ? { max_items: f.max_items } : {}),
    ...(f.visible_when ? { visible_when: f.visible_when } : {}),
    ...(f.required ? { required: true } : {}),
    ...(f.sensitivity === 'restricted' ? { sensitivity: 'restricted', allowed_roles: f.allowed_roles } : {}),
    ...(f.input_help ? { input_help: f.input_help } : {}),
    ...(f.input_hint ? { input_hint: f.input_hint } : {}),
    ...(f.from_id_claim ? { from_id_claim: f.from_id_claim } : {}),
  };
}

function compactFormV2ForWire(form: SpotFormV2): Record<string, unknown> {
  return {
    ...form,
    fields: form.fields.map(compactFieldForWire),
  };
}

async function formV2Digest(form: SpotFormV2): Promise<string> {
  const canonical = encoder.encode(JSON.stringify(compactFormV2ForWire(parseFormV2(form))));
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(canonical));
  return base64UrlEncode(new Uint8Array(digest));
}

export function spotFormV2FromRoster(
  roster: Roster,
  relay: string,
  options: {
    formId?: string;
    allowReplyChannel?: boolean;
    allowProxy?: boolean;
    allowOid4vp?: boolean;
    expiresAt?: number;
  } = {},
): Omit<SpotFormV2, 'schema' | 'receiverDid'> {
  const copyField = (f: RosterField): RosterField => ({
    id: f.id,
    label: f.label,
    type: f.type,
    required: f.required,
    sensitivity: f.sensitivity,
    ...(f.options ? { options: f.options } : {}),
    ...(f.accept ? { accept: f.accept } : {}),
    ...(f.accept_credentials ? { accept_credentials: f.accept_credentials.map((c) => ({ ...c, formats: [...c.formats], required_claims: [...c.required_claims], ...(c.optional_claims ? { optional_claims: [...c.optional_claims] } : {}) })) } : {}),
    ...(f.max_file_bytes !== undefined ? { max_file_bytes: f.max_file_bytes } : {}),
    ...(f.max_files !== undefined ? { max_files: f.max_files } : {}),
    ...(f.storage_mode ? { storage_mode: f.storage_mode } : {}),
    ...(f.subfields ? { subfields: f.subfields.map(copyField) } : {}),
    ...(f.max_items !== undefined ? { max_items: f.max_items } : {}),
    ...(f.visible_when ? { visible_when: f.visible_when } : {}),
    ...(f.allowed_roles ? { allowed_roles: f.allowed_roles } : {}),
  });
  const fields: RosterField[] = roster.fields.map(copyField);
  return {
    id: options.formId ?? `${roster.roster_id}-intake`,
    rosterId: roster.roster_id,
    title: roster.title,
    relay,
    fields,
    allowReplyChannel: options.allowReplyChannel ?? true,
    allowProxy: options.allowProxy ?? true,
    allowOid4vp: options.allowOid4vp ?? true,
    expiresAt: options.expiresAt ?? roster.retention_policy.expires_at,
  };
}

export async function createSignedSpotFormV2(
  definition: Omit<SpotFormV2, 'schema' | 'receiverDid'>,
  signing: SpotReceiverKeys['signing'],
): Promise<Pick<SpotInvitationV2Result, 'form' | 'formSha256' | 'signedFormToken'>> {
  const receiverDid = didJwkFromPublicJwk(signing.publicJwk);
  const form = parseFormV2({ ...definition, schema: INVITE_V2_SCHEMA, receiverDid });
  const formSha256 = await formV2Digest(form);
  const signedFormBytes = await signCoseSign1(
    encoder.encode(JSON.stringify(compactFormV2ForWire(form))),
    signing.privateJwk,
    { kid: `${receiverDid}#root` },
  );
  return { form, formSha256, signedFormToken: `${INVITE_PREFIX}${base64UrlEncode(signedFormBytes)}` };
}

/**
 * Creates an inline invitation for QR, or a signed reference pinning an externally hosted form.
 */
export async function createSpotInvitationV2(
  definition: Omit<SpotFormV2, 'schema' | 'receiverDid'>,
  signing: SpotReceiverKeys['signing'],
  options: { formUrl?: string; forceReference?: boolean } = {},
): Promise<SpotInvitationV2Result> {
  const { form, formSha256, signedFormToken } = await createSignedSpotFormV2(definition, signing);
  const { receiverDid } = form;

  if (!options.forceReference && signedFormToken.length <= SPOT_QR_MAX_BYTES) {
    return { mode: 'inline', form, formSha256, invitation: signedFormToken, signedFormToken };
  }

  if (!options.formUrl) {
    throw new SpotV2QrCapacityError(signedFormToken.length);
  }
  const safeFormUrl = validateSafeHttpsUrl(options.formUrl).href;
  const refPayload: SpotFormRefV2 = {
    schema: INVITE_REF_V2_SCHEMA,
    id: form.id,
    rosterId: form.rosterId,
    receiverDid,
    formUrl: safeFormUrl,
    formSha256,
  };
  const signedRefBytes = await signCoseSign1(encoder.encode(JSON.stringify(refPayload)), signing.privateJwk, {
    kid: `${receiverDid}#root`,
  });
  const invitation = qrValue(`${INVITE_REF_PREFIX}${base64UrlEncode(signedRefBytes)}`, INVITE_REF_PREFIX);
  return { mode: 'reference', form, formSha256, invitation, signedFormToken };
}

export async function loadSpotFormV2(
  invitation: string,
  trustedReceiverDid: string,
  fetchImpl: FetchLike = fetch,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<OpenSpotFormV2> {
  let signedFormToken: string;
  let pinnedHash: string | undefined;

  if (invitation.startsWith(INVITE_REF_PREFIX)) {
    qrValue(invitation, INVITE_REF_PREFIX);
    const verifiedRef = await verifyCoseSign1(
      base64UrlDecode(invitation.slice(INVITE_REF_PREFIX.length)),
      publicJwkFromDidJwk(trustedReceiverDid),
    );
    if (verifiedRef.kid !== `${trustedReceiverDid}#root`) {
      throw new Error('Spot v2 reference does not match the trusted receiver');
    }
    const refObj = object(JSON.parse(decoder.decode(verifiedRef.payload)));
    if (refObj.schema !== INVITE_REF_V2_SCHEMA || refObj.receiverDid !== trustedReceiverDid
      || typeof refObj.formUrl !== 'string' || typeof refObj.formSha256 !== 'string') {
      throw new Error('Invalid Spot v2 reference payload');
    }
    const safeUrl = validateSafeHttpsUrl(refObj.formUrl).href;
    const fetched = await fetchImpl(safeUrl, { redirect: 'error' });
    if (!fetched.ok) throw new Error(`Could not load referenced Spot v2 form (HTTP ${fetched.status})`);
    signedFormToken = (await fetched.text()).trim();
    pinnedHash = refObj.formSha256;
  } else {
    signedFormToken = qrValue(invitation, INVITE_PREFIX);
  }

  return openSignedSpotFormV2(signedFormToken, trustedReceiverDid, fetchImpl, nowSec, pinnedHash);
}

export async function verifySignedSpotFormV2(
  signedFormToken: string,
  trustedReceiverDid: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<Omit<OpenSpotFormV2, 'manifest'>> {
  if (!signedFormToken.startsWith(INVITE_PREFIX) || !/^[A-Za-z0-9_-]+$/.test(signedFormToken.slice(INVITE_PREFIX.length))) {
    throw new Error('Invalid Spot v2 signed form token');
  }
  const verified = await verifyCoseSign1(
    base64UrlDecode(signedFormToken.slice(INVITE_PREFIX.length)),
    publicJwkFromDidJwk(trustedReceiverDid),
  );
  const form = parseFormV2(JSON.parse(decoder.decode(verified.payload)));
  if (form.receiverDid !== trustedReceiverDid || verified.kid !== `${trustedReceiverDid}#root`) {
    throw new Error('Spot v2 form does not match the trusted receiver');
  }
  if (form.expiresAt !== undefined && nowSec > form.expiresAt) {
    throw new Error('Spot v2 form has expired');
  }
  return { form, formSha256: await formV2Digest(form) };
}

export async function openSignedSpotFormV2(
  signedFormToken: string,
  trustedReceiverDid: string,
  fetchImpl: FetchLike = fetch,
  nowSec = Math.floor(Date.now() / 1000),
  pinnedHash?: string,
): Promise<OpenSpotFormV2> {
  const { form, formSha256 } = await verifySignedSpotFormV2(signedFormToken, trustedReceiverDid, nowSec);
  if (pinnedHash !== undefined && formSha256 !== pinnedHash) {
    throw new Error('Referenced Spot v2 form digest mismatch');
  }

  const bucket = await keyHashFromDid(trustedReceiverDid);
  const response = await fetchImpl(`${form.relay}/manifests/${bucket}`, { redirect: 'error' });
  if (!response.ok) throw new Error(`Could not load the Spot receiver manifest (HTTP ${response.status})`);
  const manifest = await verifySignedManifest(await response.json() as EndpointManifest);
  if (manifest.subject_did !== trustedReceiverDid
      || manifest.relays.length !== 1 || manifest.relays[0].url !== form.relay
      || !['cloudflare', 'custom'].includes(manifest.relays[0].provider)) {
    throw new Error('Spot manifest does not match the signed intake route');
  }
  return { form, formSha256, manifest };
}

const MAX_V2_FILES_TOTAL_BYTES = 327_680; // 320 KiB total raw file bytes across inline file fields
const MAX_V2_BLOB_REFS_TOTAL = 32; // Maximum E2EE blob attachment references per Spot v2 submission
const SAFE_BLOB_MIME_SET = new Set<string>(SAFE_ROSTER_FILE_MIMES);

export function validateSpotResponseV2Values(
  fields: readonly RosterField[],
  values: Record<string, unknown>,
  options: { deferIdClaimFields?: boolean } = {},
) {
  const effectiveFields = options.deferIdClaimFields
    ? fields.map((f) => ((f as { from_id_claim?: string }).from_id_claim ? { ...f, required: false } : f))
    : fields;
  const normalized = validateRosterValues(effectiveFields, values);
  const nonFileGeneral: Record<string, RosterFieldValue> = {};
  let totalInlineFileBytes = 0;
  let totalBlobRefs = 0;
  for (const [k, v] of Object.entries(normalized.general)) {
    if (isRosterFileValue(v)) {
      totalInlineFileBytes += v.size;
    } else if (isRosterCredentialAttachmentValue(v)) {
      totalInlineFileBytes += encoder.encode(JSON.stringify(v)).length;
    } else if (isRosterBlobFileValue(v)) {
      totalBlobRefs += 1;
    } else if (isRosterFileListValue(v)) {
      for (const item of v) {
        if (isRosterBlobFileValue(item)) totalBlobRefs += 1;
        else if (isRosterCredentialAttachmentValue(item)) totalInlineFileBytes += encoder.encode(JSON.stringify(item)).length;
        else totalInlineFileBytes += item.size;
      }
    } else {
      nonFileGeneral[k] = v;
    }
  }
  if (encoder.encode(JSON.stringify(nonFileGeneral)).length > MAX_V2_ANSWER_BYTES) {
    throw new SpotV2AnswerSizeError();
  }
  if (totalInlineFileBytes > MAX_V2_FILES_TOTAL_BYTES || totalBlobRefs > MAX_V2_BLOB_REFS_TOTAL) {
    throw new SpotV2AnswerSizeError();
  }
  return normalized;
}

/**
 * Encrypts a large applicant attachment (e.g. damage photos for 罹災証明書) with AES-256-GCM
 * and uploads the ciphertext to the organizer's relay/object storage using the Claim Check pattern.
 * The returned `RosterBlobFileValue` carries the per-file key and integrity digests and is meant
 * to be embedded inside a COSE-encrypted Spot v2 response envelope.
 */
export async function uploadSpotAttachmentBlob(
  { form, manifest }: Pick<OpenSpotFormV2, 'form' | 'manifest'>,
  file: { name: string; mimeType: string; bytes: Uint8Array; capturedAt?: string },
  options: {
    sender?: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
    fetchImpl?: FetchLike;
    maxBytes?: number;
  } = {},
): Promise<RosterBlobFileValue> {
  if (manifest.subject_did !== form.receiverDid) {
    throw new Error('Spot v2 manifest does not match the form');
  }
  const mime = file.mimeType.trim().toLowerCase();
  if (!SAFE_BLOB_MIME_SET.has(mime)) {
    throw new Error(`Disallowed blob attachment MIME type: ${mime}`);
  }
  const maxBytes = Math.min(options.maxBytes ?? MAX_ROSTER_BLOB_FILE_BYTES, MAX_ROSTER_BLOB_FILE_BYTES);
  if (file.bytes.byteLength < 1 || file.bytes.byteLength > maxBytes) {
    throw new Error(`Blob attachment size out of bounds (${file.bytes.byteLength} bytes, limit ${maxBytes})`);
  }
  const safety = assessAttachmentSafety({
    filename: file.name,
    declaredMimeType: mime,
    headBytes: file.bytes.subarray(0, Math.min(file.bytes.byteLength, 512)),
  });
  if (safety.risk === 'high') {
    throw new Error(`High-risk attachment rejected: ${safety.reasons.join(', ')}`);
  }

  const { encryptedBytes, ref } = await encryptBlobBytes(file.bytes, {
    filename: safety.sanitizedFilename,
    mimeType: mime,
  });
  const sender = options.sender ?? await generateSigningKeyPair();
  const recipientBucket = await keyHashFromDid(form.receiverDid);
  const relay: RelayEndpoint = manifest.relays[0] ?? {
    url: form.relay,
    provider: 'custom',
    priority: 1,
  };
  await uploadEncryptedBlobViaPresign(relay, ref.blob_id, encryptedBytes, {
    fetchImpl: options.fetchImpl,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    recipientBuckets: [recipientBucket],
  });

  const docId = `satt_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;
  return {
    name: safety.sanitizedFilename,
    mime_type: mime,
    size: file.bytes.byteLength,
    sha256: ref.plain_sha256,
    blob_ref: ref,
    doc_id: docId,
    ...(file.capturedAt ? { captured_at: file.capturedAt } : {}),
  };
}

/**
 * Downloads, decrypts, integrity-verifies (ciphertext blob_id + plaintext SHA-256),
 * and safety-scans a `RosterBlobFileValue` attachment for organizer review.
 */
export async function downloadSpotAttachmentBlob(
  relays: RelayEndpoint[],
  file: RosterBlobFileValue,
  auth: { rootPrivateJwk: DeliverySigningPrivateJwk; rootPublicJwk: DeliverySigningPublicJwk },
  options: { fetchImpl?: FetchLike } = {},
): Promise<{ bytes: Uint8Array; filename: string; mimeType: string; sha256: string; safety: FileSafetyAssessment }> {
  const chunks: Uint8Array[] = [];
  let total = 0;
  const sink = new WritableStream<Uint8Array>({
    write(chunk) {
      chunks.push(new Uint8Array(chunk));
      total += chunk.byteLength;
    },
  });
  await downloadBlobToWritable(relays, file.blob_ref, file.doc_id, sink, {
    fetchImpl: options.fetchImpl,
    auth,
  });
  const bytes = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }
  if (bytes.byteLength !== file.size) {
    throw new Error(`Decrypted blob size mismatch: expected ${file.size}, got ${bytes.byteLength}`);
  }
  const actualSha = await sha256Hex(bytes);
  if (actualSha !== file.sha256) {
    throw new Error('Decrypted blob SHA-256 mismatch');
  }
  const safety = assessAttachmentSafety({
    filename: file.name,
    declaredMimeType: file.mime_type,
    headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
  });
  if (safety.risk === 'high') {
    throw new Error(`High-risk attachment blocked on download: ${safety.reasons.join(', ')}`);
  }
  return {
    bytes,
    filename: safety.sanitizedFilename,
    mimeType: file.mime_type,
    sha256: actualSha,
    safety,
  };
}

export async function prepareSpotResponseV2(
  { form, formSha256, manifest }: OpenSpotFormV2,
  values: Record<string, unknown>,
  options: SpotResponseV2Options = {},
): Promise<{ envelope: string; entryId: string; fitsSingleQr: boolean }> {
  if (manifest.subject_did !== form.receiverDid) {
    throw new Error('Spot v2 manifest does not match the form');
  }
  const oid4vpPresentation = options.oid4vpPresentation !== undefined
    ? parseOid4vpPresentation(options.oid4vpPresentation)
    : undefined;
  if (form.identityVerification?.required && form.identityVerification.oid4vp_request && !oid4vpPresentation) {
    throw new Error('OID4VP identity verification presentation is required for this Spot v2 form');
  }
  if (oid4vpPresentation && form.allowOid4vp === false) {
    throw new Error('OID4VP attestation is not enabled for this Spot v2 form');
  }
  const { general, restrictedByRoleGroup } = validateSpotResponseV2Values(form.fields, values, {
    deferIdClaimFields: Boolean(oid4vpPresentation),
  });
  if (options.correctionRequestId !== undefined && (!form.procedure || !isCorrectionRequestId(options.correctionRequestId))) {
    throw new Error('Invalid correction request reference');
  }
  if (options.replyTarget && form.allowReplyChannel === false) {
    throw new Error('Reply channel is not enabled for this Spot v2 form');
  }
  if (options.proxyBy && form.allowProxy === false) {
    throw new Error('Proxy registration is not enabled for this Spot v2 form');
  }
  if (options.vcAttestedFields?.length && form.allowOid4vp === false) {
    throw new Error('OID4VP attestation is not enabled for this Spot v2 form');
  }

  const sender = await generateSigningKeyPair();
  const entryId = `ent_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;

  const restrictedEnvelopes: Record<string, string> = {};
  for (const [roleKey, restrictedValues] of Object.entries(restrictedByRoleGroup)) {
    restrictedEnvelopes[roleKey] = await sealRestrictedRosterFields({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      rosterId: form.rosterId,
      entryId,
      allowedRoles: roleKey.split(','),
      includeHqEscrow: true,
      values: restrictedValues,
    });
  }

  const submittedAt = Math.floor(Date.now() / 1000);
  const shouldEmbedPayload = options.embedApplicationPayload ?? (Boolean(form.procedure) && !options.singleQrOnly);
  let applicationPayloadPin: SpotApplicationPayloadPin | undefined;
  if (shouldEmbedPayload) {
    const restrictedBlocks = restrictedBlocksFromSpotEnvelopes(form.fields, restrictedEnvelopes, manifest);
    const built = await applicationPayloadFromSpotFormV2(form, general, {
      submittedAt,
      submissionId: entryId,
      organizerDid: form.receiverDid,
      ...(Object.keys(restrictedBlocks).length > 0 ? { restrictedBlocks } : {}),
    });
    applicationPayloadPin = {
      schema: APPLICATION_PAYLOAD_SCHEMA,
      schema_uri: built.compiledCddl.schemaUri,
      schema_version: built.compiledCddl.schemaVersion,
      cddl_sha256: built.compiledCddl.cddlSha256Hex,
      payload_sha256: built.payloadSha256Hex,
      ...(built.cborBytes.byteLength <= 256 * 1024 ? { cbor_b64u: base64UrlEncode(built.cborBytes) } : {}),
    };
  }

  const basePayload = {
    form_sha256: formSha256,
    roster_id: form.rosterId,
    entry_id: entryId,
    ...(options.correctionRequestId ? { correction_request_id: options.correctionRequestId } : {}),
    submitted_at: submittedAt,
    general_values: general,
    restricted_envelopes: restrictedEnvelopes,
    ...(options.replyTarget ? { reply_target: options.replyTarget } : {}),
    ...(options.householdId ? { household_id: options.householdId } : {}),
    ...(options.proxyBy ? { proxy_by: options.proxyBy } : {}),
    ...(oid4vpPresentation ? { oid4vp_presentation: oid4vpPresentation } : {}),
    ...(options.vcAttestedFields?.length ? { vc_attested_fields: [...new Set(options.vcAttestedFields)] } : {}),
  };

  let sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: entryId,
    contentType: SPOT_RESPONSE_CONTENT_TYPE_V2,
    payload: applicationPayloadPin
      ? { ...basePayload, application_payload_cbor: applicationPayloadPin }
      : basePayload,
  });

  let fitsSingleQr = canEncodeSpotResponseQr(sealed.envelope);
  if (applicationPayloadPin && options.embedApplicationPayload !== true && !fitsSingleQr) {
    const compact = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: entryId,
      contentType: SPOT_RESPONSE_CONTENT_TYPE_V2,
      payload: basePayload,
    });
    if (canEncodeSpotResponseQr(compact.envelope)) {
      sealed = compact;
      fitsSingleQr = true;
    }
  }
  if (options.singleQrOnly && !fitsSingleQr) {
    throw new Error('Spot v2 response exceeds single-QR capacity');
  }
  return { envelope: sealed.envelope, entryId, fitsSingleQr };
}

/** Online delivery for Spot v2 envelopes (supports PQC multi-key and role_restricted inner envelopes beyond single-QR size). */
export async function submitSpotResponseV2(
  { manifest }: OpenSpotFormV2,
  envelope: string,
  fetchImpl: FetchLike = fetch,
) {
  if (!envelope.startsWith(ENVELOPE_PREFIX)
    || !/^[A-Za-z0-9_-]+$/.test(envelope.slice(ENVELOPE_PREFIX.length))
    || envelope.length > 512 * 1024) {
    throw new Error('Invalid Spot v2 envelope');
  }
  const bytes = base64UrlDecode(envelope.slice(ENVELOPE_PREFIX.length));
  const envelopeId = await sha256Hex(bytes);
  return deliverEnvelopeToRelays(manifest, { envelope, envelopeId, bytes }, { binary: true, fetchImpl });
}

/** Validate a previously opened envelope using the same checks for polling, collection and QR import. */
export function readSpotRosterRowV2(
  { form, formSha256 }: Pick<OpenSpotFormV2, 'form' | 'formSha256'>,
  opened: OpenedDeliveryEnvelope,
  relayId?: string,
): SpotRosterRowV2 | null {
  if (relayId !== undefined && opened.contentType !== SPOT_RESPONSE_CONTENT_TYPE_V2) return null;
  const payload = object(opened.payload);
  // A recipient inbox can contain several forms in addition to ordinary messages.
  if (relayId !== undefined && typeof payload.roster_id === 'string' && payload.roster_id !== form.rosterId) return null;
  const submittedAt = payload.submitted_at;
  if (opened.contentType !== SPOT_RESPONSE_CONTENT_TYPE_V2
    || opened.recipientDid !== form.receiverDid
    || payload.form_sha256 !== formSha256
    || payload.roster_id !== form.rosterId
    || typeof payload.entry_id !== 'string' || !payload.entry_id
    || (payload.correction_request_id !== undefined && (!form.procedure || !isCorrectionRequestId(payload.correction_request_id)))
    || typeof submittedAt !== 'number' || !Number.isSafeInteger(submittedAt) || submittedAt <= 0
    || (relayId !== undefined && opened.envelopeId !== relayId)) {
    throw new Error('Spot v2 response does not match this form');
  }
  const oid4vpPresentation = payload.oid4vp_presentation !== undefined
    ? parseOid4vpPresentation(payload.oid4vp_presentation)
    : undefined;
  if (form.identityVerification?.required && form.identityVerification.oid4vp_request && !oid4vpPresentation) {
    throw new Error('Spot v2 response missing required OID4VP identity presentation');
  }
  const generalRaw = object(payload.general_values);
  const generalFields = form.fields
    .filter((f) => f.sensitivity === 'general')
    .map((f) => (oid4vpPresentation && f.from_id_claim ? { ...f, required: false } : f));
  const { general } = validateRosterValues(generalFields, generalRaw);

  const restrictedEnvelopes: Record<string, string> = {};
  if (payload.restricted_envelopes && typeof payload.restricted_envelopes === 'object' && !Array.isArray(payload.restricted_envelopes)) {
    for (const [k, v] of Object.entries(payload.restricted_envelopes as Record<string, unknown>)) {
      if (typeof v === 'string' && v.startsWith(ENVELOPE_PREFIX)) {
        restrictedEnvelopes[k] = v;
      }
    }
  }

  let applicationPayload: SpotApplicationPayloadPin | undefined;
  if (payload.application_payload_cbor !== undefined) {
    const pinRaw = object(payload.application_payload_cbor);
    if (pinRaw.schema !== APPLICATION_PAYLOAD_SCHEMA
      || typeof pinRaw.schema_uri !== 'string' || !pinRaw.schema_uri
      || typeof pinRaw.schema_version !== 'string' || !pinRaw.schema_version
      || typeof pinRaw.cddl_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pinRaw.cddl_sha256)
      || typeof pinRaw.payload_sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(pinRaw.payload_sha256)) {
      throw new Error('Invalid application_payload_cbor pin in Spot v2 response');
    }
    let cborB64u: string | undefined;
    if (pinRaw.cbor_b64u !== undefined) {
      if (typeof pinRaw.cbor_b64u !== 'string' || !/^[A-Za-z0-9_-]+$/.test(pinRaw.cbor_b64u)) {
        throw new Error('Invalid application_payload_cbor.cbor_b64u encoding');
      }
      // Fail-closed: reject non-canonical/corrupted dCBOR synchronously upon collection
      decodeDeterministicCbor(base64UrlDecode(pinRaw.cbor_b64u));
      cborB64u = pinRaw.cbor_b64u;
    }
    applicationPayload = {
      schema: APPLICATION_PAYLOAD_SCHEMA,
      schema_uri: pinRaw.schema_uri,
      schema_version: pinRaw.schema_version,
      cddl_sha256: pinRaw.cddl_sha256,
      payload_sha256: pinRaw.payload_sha256,
      ...(cborB64u ? { cbor_b64u: cborB64u } : {}),
    };
  }

  return {
    envelopeId: opened.envelopeId,
    entryId: payload.entry_id,
    ...(isCorrectionRequestId(payload.correction_request_id) ? { correctionRequestId: payload.correction_request_id } : {}),
    generalValues: general,
    restrictedEnvelopes,
    replyTarget: payload.reply_target as ReplyTarget | undefined,
    householdId: typeof payload.household_id === 'string' ? payload.household_id : undefined,
    proxyBy: payload.proxy_by as ProxyRegistrationMeta | undefined,
    ...(oid4vpPresentation ? { oid4vpPresentation } : {}),
    ...(applicationPayload ? { applicationPayload } : {}),
    // The envelope authenticates its sender. Applicant-provided field hints are not VC proof.
    trustLevel: 'self_asserted',
    vcAttestedFields: [],
    submittedAt,
  };
}

/**
 * Verifies a collected Spot v2 row's embedded dCBOR payload against the form's
 * deterministically compiled RFC 8610 CDDL schema digest and SHA-256 payload digest.
 */
export async function verifySpotRowApplicationPayload(
  form: SpotFormV2,
  row: SpotRosterRowV2,
): Promise<{
  payload: ApplicationPayloadV1;
  compiledCddl: CompiledProcedureCddl;
  cborBytes: Uint8Array;
}> {
  const pin = row.applicationPayload;
  if (!pin) {
    throw new Error('Spot v2 row does not contain an embedded application_payload_cbor pin');
  }
  const compiledCddl = await compileSpotFormToCddl(form);
  if (pin.cddl_sha256 !== compiledCddl.cddlSha256Hex) {
    throw new Error('Spot v2 application payload cddl_sha256 does not match compiled form CDDL digest');
  }
  if (pin.schema_uri !== compiledCddl.schemaUri || pin.schema_version !== compiledCddl.schemaVersion) {
    throw new Error('Spot v2 application payload schema URI or version mismatch');
  }
  if (!pin.cbor_b64u) {
    throw new Error('Spot v2 application payload pin omits inline cbor_b64u bytes');
  }
  const cborBytes = base64UrlDecode(pin.cbor_b64u);
  const actualSha = await sha256Hex(cborBytes);
  if (actualSha !== pin.payload_sha256) {
    throw new Error('Spot v2 application payload SHA-256 mismatch');
  }
  const payload = await decodeApplicationPayloadCbor(cborBytes, {
    expectedSchemaUri: compiledCddl.schemaUri,
    expectedCddlSha256: compiledCddl.cddlSha256,
  });
  return { payload, compiledCddl, cborBytes };
}

export async function collectSpotRosterV2(
  { form, formSha256, manifest }: OpenSpotFormV2,
  keys: SpotReceiverKeys,
  offlineEnvelopes: readonly string[],
  options: { offlineOnly?: boolean; fetchImpl?: FetchLike } = {},
): Promise<{
  rows: SpotRosterRowV2[];
  relayEnvelopeIds: string[];
  relayErrors: Array<{ url: string; error: string }>;
  rejected: number;
}> {
  if (didJwkFromPublicJwk(keys.signing.publicJwk) !== form.receiverDid || manifest.subject_did !== form.receiverDid) {
    throw new Error('Spot v2 receiver key does not match the form');
  }
  const rows = new Map<string, SpotRosterRowV2>();
  const relayEnvelopeIds = new Set<string>();
  let rejected = 0;

  async function read(envelope: string, relayId?: string) {
    try {
      const token = envelope.startsWith(RESPONSE_QR_PREFIX) ? spotResponseFromQr(envelope) : envelope;
      if (!token.startsWith(ENVELOPE_PREFIX)) throw new Error('Invalid Spot v2 envelope prefix');
      const opened = await openDeliveryEnvelope(token, {
        recipientPrivateJwk: keys.encryption,
        recipientDid: form.receiverDid,
      });
      const row = readSpotRosterRowV2({ form, formSha256 }, opened, relayId);
      if (!row) return;
      rows.set(opened.envelopeId, row);
      if (relayId !== undefined) relayEnvelopeIds.add(relayId);
    } catch {
      rejected++;
    }
  }

  for (const envelope of offlineEnvelopes) await read(envelope);
  const relay = options.offlineOnly ? { items: [], errors: [] } : await collectInboxFromRelays(
    manifest.relays, keys.signing.privateJwk, keys.signing.publicJwk, { fetchImpl: options.fetchImpl },
  );
  for (const item of relay.items) await read(item.envelope, item.envelope_id);
  return { rows: [...rows.values()], relayEnvelopeIds: [...relayEnvelopeIds], relayErrors: relay.errors, rejected };
}

/** Converts a collected Spot v2 submission into a signed RosterCore `entry.created` event. */
export async function spotRowV2ToRosterCreatedEvent(
  roster: Roster,
  row: SpotRosterRowV2,
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk },
  options: { initialStatus?: 'pending' | 'active'; hlc?: number } = {},
): Promise<SignedRosterEvent> {
  const dedupDigests = await computeDedupDigests(roster.dedup_salt, roster.fields, row.generalValues);
  return createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: row.entryId,
    actorSigning,
    hlc: options.hlc ?? row.submittedAt * 1000,
    body: {
      kind: 'entry.created',
      ...(row.correctionRequestId ? { correction_request_id: row.correctionRequestId } : {}),
      trust_level: row.trustLevel,
      status: options.initialStatus ?? 'pending',
      reply_target: row.replyTarget,
      household_id: row.householdId,
      proxy_by: row.proxyBy,
      general_values: row.generalValues,
      restricted_envelopes: row.restrictedEnvelopes,
      dedup_digests: dedupDigests,
      vc_attested_fields: row.vcAttestedFields,
      source_envelope_id: row.envelopeId,
    },
  });
}

export async function spotOrganizerCode(receiverDid: string): Promise<string> {
  const hash = await keyHashFromDid(receiverDid);
  return `${hash.slice(0, 8)}-${hash.slice(8, 16)}`.toUpperCase();
}

/**
 * Extracts unverified receiverDid and title from a Spot v1/v2 invitation token purely to pre-fill
 * the recipient confirmation UI (with a short human-verifiable keyHash fingerprint).
 * Callers MUST still verify the signature via `loadSpotForm` / `loadSpotFormV2` after user confirmation.
 */
export async function inspectSpotInvitationUnverified(invitation: string): Promise<{
  receiverDid: string;
  keyHashShort: string;
  title?: string;
  mode: 'inline' | 'reference';
}> {
  const isRef = invitation.startsWith(INVITE_REF_PREFIX);
  const prefix = isRef ? INVITE_REF_PREFIX : INVITE_PREFIX;
  if (!invitation.startsWith(prefix)) throw new Error('Invalid Spot invitation prefix');
  const raw = base64UrlDecode(invitation.slice(prefix.length));
  // Extract JSON object payload embedded inside COSE_Sign1 (unverified preview only)
  const text = new TextDecoder('utf-8', { fatal: false }).decode(raw);
  const start = text.indexOf('{"schema":"sorane.spot.');
  if (start < 0) throw new Error('Could not inspect Spot invitation payload');
  let depth = 0;
  let end = -1;
  for (let i = start; i < text.length; i++) {
    if (text[i] === '{') depth++;
    else if (text[i] === '}') {
      depth--;
      if (depth === 0) { end = i + 1; break; }
    }
  }
  if (end < 0) throw new Error('Malformed Spot invitation JSON preview');
  const preview = object(JSON.parse(text.slice(start, end)));
  if (typeof preview.receiverDid !== 'string' || !preview.receiverDid.startsWith('did:jwk:')) {
    throw new Error('Spot invitation missing receiverDid');
  }
  return {
    receiverDid: preview.receiverDid,
    keyHashShort: await spotOrganizerCode(preview.receiverDid),
    ...(typeof preview.title === 'string' ? { title: preview.title } : {}),
    mode: isRef ? 'reference' : 'inline',
  };
}

