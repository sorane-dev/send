// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecode, base64UrlEncode, sha256Hex, toArrayBuffer } from './cose-envelope.js';
import {
  collectInboxFromRelays, deliverEnvelopeToRelays, validateSafeHttpsUrl, type FetchLike,
} from './delivery-client.js';
import {
  didJwkFromPublicJwk, generateSigningKeyPair, keyHashFromDid, openDeliveryEnvelope,
  publicJwkFromDidJwk, sealDeliveryEnvelope, signCoseSign1, verifyCoseSign1, verifySignedManifest,
  type DeliveryPrivateJwk, type DeliverySigningPrivateJwk, type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';

const INVITE_PREFIX = 'sorane-spot:';
const ENVELOPE_PREFIX = 'sdd1:';
const RESPONSE_QR_PREFIX = 'SPOT1:';
const BASE45 = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
const MAX_ALPHANUMERIC_QR_LENGTH = 4296;
const INVITE_SCHEMA = 'sorane.spot.form.v1';
const CONTENT_TYPE = 'application/vnd.sorane.spot-v1+json';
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
  encryption: DeliveryPrivateJwk;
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
    contentType: CONTENT_TYPE,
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
export function spotResponseToQr(envelope: string): string {
  qrValue(envelope, ENVELOPE_PREFIX);
  const bytes = base64UrlDecode(envelope.slice(ENVELOPE_PREFIX.length));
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
  return qrValue(ENVELOPE_PREFIX + base64UrlEncode(Uint8Array.from(bytes)), ENVELOPE_PREFIX);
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
      if (opened.contentType !== CONTENT_TYPE || payload.form_sha256 !== digest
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
