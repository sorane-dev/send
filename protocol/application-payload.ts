// SPDX-License-Identifier: MIT OR Apache-2.0
// Deterministic CBOR (RFC 8949 Section 4.2 Core Deterministic Encoding) and
// CDDL-governed Application Payload v1 (`sorane.application.payload.v1`) for soraneSend.
//
// Provides:
// - Strict RFC 8949 Section 4.2 deterministic CBOR encoder & fail-closed decoder
//   (shortest-length integers/lengths, definite-length only, bytewise lexicographic
//   map key sorting, duplicate key & float rejection, Tag 1004 full-date / Tag 0 / Tag 4).
// - Deterministic CDDL (RFC 8610) schema compilation from `.procedure.md` templates.
// - Five-form attachment union (structured dCBOR, VC presentation, lossless XML document,
//   inline binary file, E2EE Blob ref) covering Japanese e-Gov / municipal XML payloads
//   such as Child Allowance (児童手当) applications and attachments.
// - COSE_Sign1 signing & verification with schema/CDDL digest binding in External AAD.

import { base64UrlDecode, base64UrlEncode, concatBytes, sha256Hex, toArrayBuffer } from './cose-envelope.js';
import {
  signCoseSign1,
  verifyCoseSign1,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import type { CompiledProcedureArtifacts } from './procedure-template.js';
import {
  isRosterBlobFileValue,
  isRosterCredentialAttachmentValue,
  isRosterFieldVisible,
  isRosterFileListValue,
  isRosterFileValue,
  openRestrictedRosterFields,
  type RosterAnyFileValue,
  type RosterField,
  type RosterFieldValue,
} from './roster.js';

export const APPLICATION_PAYLOAD_SCHEMA = 'sorane.application.payload.v1' as const;
export const APPLICATION_PAYLOAD_CONTENT_TYPE = 'application/vnd.sorane.application-payload-v1+cbor' as const;
export const APPLICATION_PAYLOAD_AAD_DOMAIN = 'sorane.application.payload.v1.cose' as const;

export const CBOR_TAG_ISO_DATETIME = 0;
export const CBOR_TAG_DECIMAL_FRACTION = 4;
export const CBOR_TAG_FULL_DATE = 1004;

export const MAX_DCBOR_DEPTH = 32;
export const MAX_INLINE_ATTACHMENT_BYTES = 4 * 1024 * 1024;

const TE = new TextEncoder();
const TD = new TextDecoder('utf-8', { fatal: true });

// ============================================================================
// 1. RFC 8949 Section 4.2 Core Deterministic CBOR (dCBOR)
// ============================================================================

export class CborTag {
  readonly tag: number;
  readonly value: DcborValue;

  constructor(tag: number, value: DcborValue) {
    if (!Number.isSafeInteger(tag) || tag < 0) {
      throw new Error(`Invalid CBOR tag number: ${tag}`);
    }
    this.tag = tag;
    this.value = value;
  }
}

export type DcborScalar =
  | string
  | number
  | bigint
  | boolean
  | null
  | Uint8Array
  | CborTag;

export type DcborValue =
  | DcborScalar
  | DcborValue[]
  | Map<DcborValue, DcborValue>
  | { [key: string]: DcborValue | undefined };

export function cborTag(tag: number, value: DcborValue): CborTag {
  return new CborTag(tag, value);
}

/** RFC 8943 full-date (`#6.1004("YYYY-MM-DD")`). */
export function cborFullDate(yyyyMmDd: string): CborTag {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(yyyyMmDd)) {
    throw new Error(`Invalid ISO full-date (expected YYYY-MM-DD): ${yyyyMmDd}`);
  }
  const [y, m, d] = yyyyMmDd.split('-').map(Number);
  const check = new Date(Date.UTC(y, m - 1, d));
  if (
    check.getUTCFullYear() !== y
    || check.getUTCMonth() + 1 !== m
    || check.getUTCDate() !== d
  ) {
    throw new Error(`Non-existent calendar date: ${yyyyMmDd}`);
  }
  return new CborTag(CBOR_TAG_FULL_DATE, yyyyMmDd);
}

/** RFC 8949 Tag 0 UTC date-time (`#6.0("YYYY-MM-DDTHH:MM:SSZ")`). */
export function cborDateTime(isoUtc: string): CborTag {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$/.test(isoUtc)) {
    throw new Error(`Invalid RFC 3339 UTC timestamp: ${isoUtc}`);
  }
  return new CborTag(CBOR_TAG_ISO_DATETIME, isoUtc);
}

/** RFC 8949 Tag 4 exact base-10 decimal fraction (`#6.4([exponent, mantissa])`). */
export function cborDecimalFraction(exponent: number, mantissa: number | bigint): CborTag {
  if (!Number.isSafeInteger(exponent)) {
    throw new Error('Decimal fraction exponent must be a safe integer');
  }
  if (typeof mantissa === 'number' && !Number.isSafeInteger(mantissa)) {
    throw new Error('Decimal fraction mantissa must be a safe integer or bigint');
  }
  return new CborTag(CBOR_TAG_DECIMAL_FRACTION, [exponent, mantissa]);
}

function encodeMajorBigInt(major: number, n: bigint): Uint8Array {
  if (n < 0n || n > 0xffff_ffff_ffff_ffffn) {
    throw new Error(`CBOR integer argument out of u64 range: ${n}`);
  }
  const prefix = major << 5;
  if (n < 24n) return new Uint8Array([prefix | Number(n)]);
  if (n <= 0xffn) return new Uint8Array([prefix | 24, Number(n)]);
  if (n <= 0xffffn) {
    const out = new Uint8Array(3);
    out[0] = prefix | 25;
    out[1] = Number((n >> 8n) & 0xffn);
    out[2] = Number(n & 0xffn);
    return out;
  }
  if (n <= 0xffff_ffffn) {
    const out = new Uint8Array(5);
    out[0] = prefix | 26;
    const view = new DataView(out.buffer);
    view.setUint32(1, Number(n), false);
    return out;
  }
  const out = new Uint8Array(9);
  out[0] = prefix | 27;
  const view = new DataView(out.buffer);
  view.setBigUint64(1, n, false);
  return out;
}

/** RFC 8949 Section 4.2.1 bytewise lexicographic comparison of encoded CBOR keys. */
export function compareCborBytes(a: Uint8Array, b: Uint8Array): number {
  const min = Math.min(a.length, b.length);
  for (let i = 0; i < min; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

/**
 * Encodes a value using RFC 8949 Section 4.2 Core Deterministic Encoding (dCBOR).
 * - Shortest integer/length/tag encoding
 * - Definite-length only
 * - Map keys sorted strictly by encoded CBOR bytewise lexicographic order
 * - Floats forbidden (only exact integers, bigints, or Tag 4 decimal fractions)
 */
export function encodeDeterministicCbor(value: DcborValue, depth = 0): Uint8Array {
  if (depth > MAX_DCBOR_DEPTH) {
    throw new Error(`dCBOR nesting depth exceeded limit ${MAX_DCBOR_DEPTH}`);
  }
  if (value === null) return new Uint8Array([0xf6]);
  if (value === false) return new Uint8Array([0xf4]);
  if (value === true) return new Uint8Array([0xf5]);

  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Error(`dCBOR forbids floating-point or unsafe numbers: ${value}`);
    }
    return value >= 0
      ? encodeMajorBigInt(0, BigInt(value))
      : encodeMajorBigInt(1, BigInt(-1 - value));
  }

  if (typeof value === 'bigint') {
    if (value >= 0n) return encodeMajorBigInt(0, value);
    return encodeMajorBigInt(1, -1n - value);
  }

  if (typeof value === 'string') {
    const utf8 = TE.encode(value);
    return concatBytes(encodeMajorBigInt(3, BigInt(utf8.length)), utf8);
  }

  if (value instanceof Uint8Array) {
    return concatBytes(encodeMajorBigInt(2, BigInt(value.length)), value);
  }

  if (value instanceof CborTag) {
    return concatBytes(
      encodeMajorBigInt(6, BigInt(value.tag)),
      encodeDeterministicCbor(value.value, depth + 1),
    );
  }

  if (Array.isArray(value)) {
    const items = value.map((item) => encodeDeterministicCbor(item, depth + 1));
    return concatBytes(encodeMajorBigInt(4, BigInt(items.length)), ...items);
  }

  if (value instanceof Map) {
    const encodedEntries: Array<{ keyBytes: Uint8Array; valBytes: Uint8Array }> = [];
    for (const [k, v] of value.entries()) {
      encodedEntries.push({
        keyBytes: encodeDeterministicCbor(k, depth + 1),
        valBytes: encodeDeterministicCbor(v, depth + 1),
      });
    }
    encodedEntries.sort((a, b) => compareCborBytes(a.keyBytes, b.keyBytes));
    for (let i = 1; i < encodedEntries.length; i++) {
      if (compareCborBytes(encodedEntries[i - 1].keyBytes, encodedEntries[i].keyBytes) === 0) {
        throw new Error('dCBOR duplicate map key');
      }
    }
    const parts: Uint8Array[] = [encodeMajorBigInt(5, BigInt(encodedEntries.length))];
    for (const entry of encodedEntries) {
      parts.push(entry.keyBytes, entry.valBytes);
    }
    return concatBytes(...parts);
  }

  if (typeof value === 'object') {
    const encodedEntries: Array<{ keyBytes: Uint8Array; valBytes: Uint8Array }> = [];
    for (const [k, v] of Object.entries(value)) {
      if (v === undefined) continue;
      encodedEntries.push({
        keyBytes: encodeDeterministicCbor(k, depth + 1),
        valBytes: encodeDeterministicCbor(v, depth + 1),
      });
    }
    encodedEntries.sort((a, b) => compareCborBytes(a.keyBytes, b.keyBytes));
    const parts: Uint8Array[] = [encodeMajorBigInt(5, BigInt(encodedEntries.length))];
    for (const entry of encodedEntries) {
      parts.push(entry.keyBytes, entry.valBytes);
    }
    return concatBytes(...parts);
  }

  throw new Error(`Unsupported dCBOR value type: ${typeof value}`);
}

export interface DecodeDcborOptions {
  /** Convert string-keyed CBOR maps to plain JS objects (default: true). */
  stringMapsAsObjects?: boolean;
}

function readCanonicalArg(buf: Uint8Array, offset: number, ai: number): { arg: bigint; next: number } {
  if (ai < 24) return { arg: BigInt(ai), next: offset };
  if (ai === 24) {
    if (offset + 1 > buf.length) throw new Error('dCBOR truncated 1-byte argument');
    const v = buf[offset];
    if (v < 24) throw new Error(`dCBOR non-canonical 1-byte argument: ${v}`);
    return { arg: BigInt(v), next: offset + 1 };
  }
  if (ai === 25) {
    if (offset + 2 > buf.length) throw new Error('dCBOR truncated 2-byte argument');
    const v = (buf[offset] << 8) | buf[offset + 1];
    if (v <= 0xff) throw new Error(`dCBOR non-canonical 2-byte argument: ${v}`);
    return { arg: BigInt(v), next: offset + 2 };
  }
  if (ai === 26) {
    if (offset + 4 > buf.length) throw new Error('dCBOR truncated 4-byte argument');
    const view = new DataView(buf.buffer, buf.byteOffset + offset, 4);
    const v = view.getUint32(0, false);
    if (v <= 0xffff) throw new Error(`dCBOR non-canonical 4-byte argument: ${v}`);
    return { arg: BigInt(v), next: offset + 4 };
  }
  if (ai === 27) {
    if (offset + 8 > buf.length) throw new Error('dCBOR truncated 8-byte argument');
    const view = new DataView(buf.buffer, buf.byteOffset + offset, 8);
    const v = view.getBigUint64(0, false);
    if (v <= 0xffff_ffffn) throw new Error(`dCBOR non-canonical 8-byte argument: ${v}`);
    return { arg: v, next: offset + 8 };
  }
  if (ai === 31) throw new Error('dCBOR forbids indefinite-length items');
  throw new Error(`dCBOR invalid additional info: ${ai}`);
}

function decodeDcborItem(
  buf: Uint8Array,
  offset: number,
  depth: number,
  stringMapsAsObjects: boolean,
): { value: DcborValue; next: number } {
  if (depth > MAX_DCBOR_DEPTH) {
    throw new Error(`dCBOR nesting depth exceeded limit ${MAX_DCBOR_DEPTH}`);
  }
  if (offset >= buf.length) {
    throw new Error('dCBOR unexpected EOF');
  }
  const ib = buf[offset];
  const major = ib >> 5;
  const ai = ib & 0x1f;

  if (major === 7) {
    if (ai === 20) return { value: false, next: offset + 1 };
    if (ai === 21) return { value: true, next: offset + 1 };
    if (ai === 22) return { value: null, next: offset + 1 };
    if (ai === 25 || ai === 26 || ai === 27) {
      throw new Error('dCBOR forbids IEEE 754 floating-point values in application payloads');
    }
    throw new Error(`dCBOR unsupported simple value: ai=${ai}`);
  }

  const { arg, next: afterHeader } = readCanonicalArg(buf, offset + 1, ai);

  if (major === 0) {
    const val = arg <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(arg) : arg;
    return { value: val, next: afterHeader };
  }

  if (major === 1) {
    const neg = -1n - arg;
    const val = neg >= BigInt(Number.MIN_SAFE_INTEGER) ? Number(neg) : neg;
    return { value: val, next: afterHeader };
  }

  if (major === 2) {
    const len = Number(arg);
    if (!Number.isSafeInteger(len) || afterHeader + len > buf.length) {
      throw new Error('dCBOR byte string extends past EOF');
    }
    return { value: buf.slice(afterHeader, afterHeader + len), next: afterHeader + len };
  }

  if (major === 3) {
    const len = Number(arg);
    if (!Number.isSafeInteger(len) || afterHeader + len > buf.length) {
      throw new Error('dCBOR text string extends past EOF');
    }
    const text = TD.decode(buf.subarray(afterHeader, afterHeader + len));
    return { value: text, next: afterHeader + len };
  }

  if (major === 4) {
    const count = Number(arg);
    if (!Number.isSafeInteger(count) || count > buf.length - afterHeader) {
      throw new Error('dCBOR array length invalid');
    }
    const arr: DcborValue[] = [];
    let pos = afterHeader;
    for (let i = 0; i < count; i++) {
      const item = decodeDcborItem(buf, pos, depth + 1, stringMapsAsObjects);
      arr.push(item.value);
      pos = item.next;
    }
    return { value: arr, next: pos };
  }

  if (major === 5) {
    const count = Number(arg);
    if (!Number.isSafeInteger(count) || count * 2 > buf.length - afterHeader) {
      throw new Error('dCBOR map length invalid');
    }
    const entries: Array<[DcborValue, DcborValue]> = [];
    let pos = afterHeader;
    let prevKeyBytes: Uint8Array | null = null;
    let allStringKeys = true;

    for (let i = 0; i < count; i++) {
      const keyStart = pos;
      const k = decodeDcborItem(buf, pos, depth + 1, stringMapsAsObjects);
      const keyBytes = buf.subarray(keyStart, k.next);
      if (prevKeyBytes !== null) {
        const cmp = compareCborBytes(prevKeyBytes, keyBytes);
        if (cmp === 0) throw new Error('dCBOR duplicate map key');
        if (cmp > 0) throw new Error('dCBOR map keys are not in RFC 8949 Section 4.2.1 canonical order');
      }
      prevKeyBytes = keyBytes;
      if (typeof k.value !== 'string') allStringKeys = false;
      const v = decodeDcborItem(buf, k.next, depth + 1, stringMapsAsObjects);
      entries.push([k.value, v.value]);
      pos = v.next;
    }

    if (stringMapsAsObjects && allStringKeys) {
      const obj: Record<string, DcborValue> = Object.create(null);
      for (const [k, v] of entries) {
        const key = k as string;
        if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
          throw new Error(`dCBOR forbidden object property key: ${key}`);
        }
        obj[key] = v;
      }
      return { value: obj, next: pos };
    }
    return { value: new Map(entries), next: pos };
  }

  if (major === 6) {
    const tag = Number(arg);
    if (!Number.isSafeInteger(tag)) {
      throw new Error(`dCBOR tag number exceeds safe integer range: ${arg}`);
    }
    const inner = decodeDcborItem(buf, afterHeader, depth + 1, stringMapsAsObjects);
    return { value: new CborTag(tag, inner.value), next: inner.next };
  }

  throw new Error(`dCBOR unknown major type: ${major}`);
}

/**
 * Decodes RFC 8949 Section 4.2 deterministic CBOR with fail-closed rejection of
 * non-canonical lengths, unsorted/duplicate map keys, floats, indefinite lengths,
 * excessive nesting, and trailing bytes.
 */
export function decodeDeterministicCbor(
  bytes: Uint8Array,
  options: DecodeDcborOptions = {},
): DcborValue {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    throw new Error('dCBOR input must be a non-empty Uint8Array');
  }
  const res = decodeDcborItem(bytes, 0, 0, options.stringMapsAsObjects ?? true);
  if (res.next !== bytes.length) {
    throw new Error(`dCBOR trailing bytes (${bytes.length - res.next} remaining)`);
  }
  return res.value;
}

export async function sha256Bytes(bytes: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes)));
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex: string): Uint8Array {
  if (!/^[0-9a-f]{2,}$/i.test(hex) || hex.length % 2 !== 0) {
    throw new Error('Invalid hex string');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export async function cborSha256Hex(value: DcborValue): Promise<string> {
  return sha256Hex(encodeDeterministicCbor(value));
}

// ============================================================================
// 2. CDDL Canonicalization & Automatic `.procedure.md` -> CDDL Compiler
// ============================================================================

/** Canonicalizes a CDDL document for deterministic SHA-256 schema pinning. */
export function canonicalizeCddlText(cddlText: string): string {
  return String(cddlText)
    .replace(/\r\n?/g, '\n')
    .split('\n')
    .map((line) => line.replace(/;.*$/, '').trimEnd())
    .filter((line) => line.trim().length > 0)
    .join('\n')
    .concat('\n');
}

export async function computeCddlSha256(cddlText: string): Promise<Uint8Array> {
  return sha256Bytes(TE.encode(canonicalizeCddlText(cddlText)));
}

function escapeCddlString(s: string): string {
  return JSON.stringify(s);
}

function cddlTypeForProcedureField(field: {
  type: string;
  options?: string[];
  min_items?: number;
  max_items?: number;
  max_files?: number;
  max_length?: number;
  subfields?: Array<{ id: string; type: string; required?: boolean; options?: string[]; max_length?: number }>;
  item_fields?: Array<{ id: string; type: string; required?: boolean; options?: string[]; max_length?: number }>;
  accept_credentials?: unknown[];
}): string {
  switch (field.type) {
    case 'text':
    case 'textarea': {
      const maxLen = field.max_length ?? (field.type === 'textarea' ? 2000 : 256);
      return `tstr .size (0..${maxLen})`;
    }
    case 'date':
      return 'full-date';
    case 'number':
      return 'int';
    case 'boolean':
      return 'bool';
    case 'select':
      if (field.options?.length) {
        return field.options.map(escapeCddlString).join(' / ');
      }
      return 'tstr';
    case 'multiselect': {
      const itemType = field.options?.length
        ? `(${field.options.map(escapeCddlString).join(' / ')})`
        : 'tstr';
      return `[* ${itemType}]`;
    }
    case 'file': {
      const min = field.min_items ?? 0;
      const max = field.max_files ?? field.max_items ?? 10;
      return max <= 1 ? 'ApplicationAttachment' : `[${min}*${max} ApplicationAttachment]`;
    }
    case 'repeatable_group': {
      const min = field.min_items ?? 0;
      const max = field.max_items ?? 20;
      const subs = field.subfields ?? field.item_fields ?? [];
      const subLines = subs.map((sf) => {
        const opt = sf.required ? '' : '? ';
        return `${opt}${sf.id}: ${cddlTypeForProcedureField(sf)}`;
      });
      return `[${min}*${max} { ${subLines.join(', ')} }]`;
    }
    default:
      return 'FieldValue';
  }
}

export interface CompiledProcedureCddl {
  schemaUri: string;
  schemaVersion: string;
  cddl: string;
  cddlSha256: Uint8Array;
  cddlSha256Hex: string;
}

type CddlFieldLike = {
  id: string;
  type: string;
  required?: boolean;
  sensitivity?: string;
  allowed_roles?: string[];
  options?: string[];
  min_items?: number;
  max_items?: number;
  max_files?: number;
  max_length?: number;
  subfields?: Array<{ id: string; type: string; required?: boolean; options?: string[]; max_length?: number }>;
  item_fields?: Array<{ id: string; type: string; required?: boolean; options?: string[]; max_length?: number }>;
  accept_credentials?: unknown[];
};

async function compileFieldsToCddl(
  procedureId: string,
  version: string,
  fields: ReadonlyArray<CddlFieldLike>,
): Promise<CompiledProcedureCddl> {
  const schemaVersion = String(version || '1');
  const schemaUri = `https://send.sorane.dev/schemas/procedures/${procedureId}/v${schemaVersion}`;

  const publicFields = fields.filter((f) => f.sensitivity !== 'restricted');
  const restrictedFields = fields.filter((f) => f.sensitivity === 'restricted');

  const lines: string[] = [
    `; Auto-generated deterministic CDDL schema for procedure: ${procedureId}`,
    `; Schema URI: ${schemaUri}`,
    '',
    'ProcedureFields = {',
  ];

  for (const field of publicFields) {
    const opt = field.required ? '' : '? ';
    lines.push(`  ${opt}${field.id}: ${cddlTypeForProcedureField(field)},`);
  }
  lines.push('}');

  if (restrictedFields.length > 0) {
    const roles = Array.from(
      new Set(restrictedFields.flatMap((f) => f.allowed_roles ?? ['restricted_officer'])),
    ).sort();
    lines.push('');
    lines.push(`; Role-restricted fields MUST be placed inside restricted_blocks (${roles.join(', ')})`);
    lines.push('RestrictedFieldIds = ' + restrictedFields.map((f) => escapeCddlString(f.id)).join(' / '));
  }

  lines.push('');
  lines.push('full-date = #6.1004(tstr .regexp "^[0-9]{4}-[0-9]{2}-[0-9]{2}$")');

  const cddl = `${lines.join('\n')}\n`;
  const cddlSha256 = await computeCddlSha256(cddl);
  return {
    schemaUri,
    schemaVersion,
    cddl,
    cddlSha256,
    cddlSha256Hex: bytesToHex(cddlSha256),
  };
}

/**
 * Deterministically compiles a `.procedure.md` (`CompiledProcedureTemplate`) into
 * a standards-compliant RFC 8610 CDDL schema and computes its canonical SHA-256 digest.
 */
export async function compileProcedureToCddl(
  compiled: CompiledProcedureArtifacts,
): Promise<CompiledProcedureCddl> {
  return compileFieldsToCddl(
    compiled.template.id,
    compiled.template.version,
    compiled.template.intake_fields,
  );
}

/**
 * Deterministically compiles a `SpotFormV2` descriptor into the exact same RFC 8610 CDDL schema
 * and SHA-256 digest as `compileProcedureToCddl` when backed by a `.procedure.md` template.
 */
export async function compileSpotFormToCddl(form: {
  id?: string;
  rosterId?: string;
  title?: string;
  fields: ReadonlyArray<CddlFieldLike>;
  procedure?: { id?: string; version?: string };
}): Promise<CompiledProcedureCddl> {
  const procedureId = form.procedure?.id || form.rosterId || form.id || 'spot-form';
  const version = form.procedure?.version || '1.0.0';
  return compileFieldsToCddl(procedureId, version, form.fields);
}

// ============================================================================
// 3. ApplicationPayloadV1 & Five-Form Attachments
// ============================================================================

export interface XmlInteropMeta {
  namespace: string;
  root_element: string;
  standard_ref?: string;
  xsd_sha256?: Uint8Array;
}

export interface AttachmentBase {
  slot_id: string;
  document_type?: string;
  title?: string;
  statutory_basis?: string;
  issued_date?: CborTag; // Tag 1004 full-date
}

export interface StructuredCborAttachment extends AttachmentBase {
  kind: 'structured_cbor';
  schema_uri: string;
  schema_version: string;
  cddl_sha256: Uint8Array; // 32 bytes
  cbor_body: Uint8Array;   // deterministic CBOR bytes
  sha256: Uint8Array;      // 32 bytes SHA-256(cbor_body)
}

export interface CredentialPresentationAttachment extends AttachmentBase {
  kind: 'credential_presentation';
  format: 'dc+sd-jwt' | 'mso_mdoc' | 'application/vc+cose';
  vct?: string;
  doctype?: string;
  disclosed_claims: Record<string, DcborValue>;
  presentation_token?: string;
  device_response?: Uint8Array;
  cose_credential?: Uint8Array;
  presented_at: number; // unix sec
  sha256: Uint8Array;   // 32 bytes
}

export interface XmlDocumentAttachment extends AttachmentBase {
  kind: 'xml_document';
  filename: string;
  media_type: 'application/xml' | 'text/xml';
  namespace: string;
  root_element: string;
  standard_ref?: string;
  xml_bytes: Uint8Array;
  sha256: Uint8Array; // 32 bytes SHA-256(xml_bytes)
}

export interface BinaryFileAttachment extends AttachmentBase {
  kind: 'binary_file';
  filename: string;
  mime: string;
  bytes: Uint8Array;
  sha256: Uint8Array; // 32 bytes SHA-256(bytes)
}

export interface BlobRefAttachment extends AttachmentBase {
  kind: 'blob_ref';
  blob_id: string;
  filename: string;
  mime: string;
  size_bytes: number;
  plaintext_sha256: Uint8Array;
  ciphertext_sha256: Uint8Array;
}

export type ApplicationAttachment =
  | StructuredCborAttachment
  | CredentialPresentationAttachment
  | XmlDocumentAttachment
  | BinaryFileAttachment
  | BlobRefAttachment;

export interface RestrictedCipherBlock {
  role: string;
  key_id: string;
  cose_encrypt: Uint8Array;
  field_ids: string[];
}

export interface ApplicationPayloadV1 {
  schema: typeof APPLICATION_PAYLOAD_SCHEMA;
  schema_uri: string;
  schema_version: string;
  cddl_sha256: Uint8Array; // 32 bytes
  procedure_id: string;
  submission_id?: string;
  submitted_at: number; // unix sec
  organizer_did?: string;
  applicant_ref?: string;
  xml_interop?: XmlInteropMeta;
  fields: Record<string, DcborValue>;
  attachments?: ApplicationAttachment[];
  restricted_blocks?: Record<string, RestrictedCipherBlock>;
  metadata?: Record<string, DcborScalar>;
}

const SLUG_RE = /^[a-z0-9][a-z0-9._:-]{0,127}$/;
const ROLE_RE = /^[a-z][a-z0-9_]{0,63}$/;
const DID_RE = /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/;

function assertDigest32(value: unknown, label: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== 32) {
    throw new Error(`${label} must be a 32-byte SHA-256 digest`);
  }
  return value;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

/** Rejects XML DTD / external entity constructs (XXE / Billion Laughs) on lossless XML attachments. */
function assertSafeXmlBytes(xmlBytes: Uint8Array): string {
  if (xmlBytes.length === 0 || xmlBytes.length > MAX_INLINE_ATTACHMENT_BYTES) {
    throw new Error(`XML attachment size out of bounds (1..${MAX_INLINE_ATTACHMENT_BYTES} bytes)`);
  }
  const text = TD.decode(xmlBytes);
  if (/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(text)) {
    throw new Error('XML attachments containing DOCTYPE or ENTITY declarations are forbidden (XXE protection)');
  }
  if (!text.trimStart().startsWith('<')) {
    throw new Error('XML attachment must start with an XML declaration or element');
  }
  return text;
}

/** Builds a `StructuredCborAttachment` governed by its own pinned CDDL schema. */
export async function createStructuredCborAttachment(input: {
  slotId: string;
  documentType?: string;
  title?: string;
  statutoryBasis?: string;
  issuedDate?: string;
  schemaUri: string;
  schemaVersion: string;
  cddlText: string;
  body: DcborValue;
}): Promise<StructuredCborAttachment> {
  const cborBody = encodeDeterministicCbor(input.body);
  if (cborBody.length === 0 || cborBody.length > MAX_INLINE_ATTACHMENT_BYTES) {
    throw new Error('Structured CBOR attachment exceeds inline size limit');
  }
  const [cddlSha256, sha256] = await Promise.all([
    computeCddlSha256(input.cddlText),
    sha256Bytes(cborBody),
  ]);
  return {
    kind: 'structured_cbor',
    slot_id: input.slotId,
    ...(input.documentType ? { document_type: input.documentType } : {}),
    ...(input.title ? { title: input.title } : {}),
    ...(input.statutoryBasis ? { statutory_basis: input.statutoryBasis } : {}),
    ...(input.issuedDate ? { issued_date: cborFullDate(input.issuedDate) } : {}),
    schema_uri: input.schemaUri,
    schema_version: input.schemaVersion,
    cddl_sha256: cddlSha256,
    cbor_body: cborBody,
    sha256,
  };
}

/** Builds a lossless `XmlDocumentAttachment` with XXE rejection and SHA-256 pinning. */
export async function createXmlDocumentAttachment(input: {
  slotId: string;
  documentType?: string;
  title?: string;
  statutoryBasis?: string;
  issuedDate?: string;
  filename: string;
  mediaType?: 'application/xml' | 'text/xml';
  namespace: string;
  rootElement: string;
  standardRef?: string;
  xml: string | Uint8Array;
}): Promise<XmlDocumentAttachment> {
  const xmlBytes = typeof input.xml === 'string' ? TE.encode(input.xml) : input.xml;
  assertSafeXmlBytes(xmlBytes);
  return {
    kind: 'xml_document',
    slot_id: input.slotId,
    ...(input.documentType ? { document_type: input.documentType } : {}),
    ...(input.title ? { title: input.title } : {}),
    ...(input.statutoryBasis ? { statutory_basis: input.statutoryBasis } : {}),
    ...(input.issuedDate ? { issued_date: cborFullDate(input.issuedDate) } : {}),
    filename: input.filename,
    media_type: input.mediaType ?? 'application/xml',
    namespace: input.namespace,
    root_element: input.rootElement,
    ...(input.standardRef ? { standard_ref: input.standardRef } : {}),
    xml_bytes: xmlBytes,
    sha256: await sha256Bytes(xmlBytes),
  };
}

/** Builds a `BinaryFileAttachment` with SHA-256 pinning. */
export async function createBinaryFileAttachment(input: {
  slotId: string;
  documentType?: string;
  title?: string;
  statutoryBasis?: string;
  filename: string;
  mime: string;
  bytes: Uint8Array;
}): Promise<BinaryFileAttachment> {
  if (input.bytes.length === 0 || input.bytes.length > MAX_INLINE_ATTACHMENT_BYTES) {
    throw new Error(`Binary attachment size out of bounds (1..${MAX_INLINE_ATTACHMENT_BYTES} bytes)`);
  }
  return {
    kind: 'binary_file',
    slot_id: input.slotId,
    ...(input.documentType ? { document_type: input.documentType } : {}),
    ...(input.title ? { title: input.title } : {}),
    ...(input.statutoryBasis ? { statutory_basis: input.statutoryBasis } : {}),
    filename: input.filename,
    mime: input.mime,
    bytes: input.bytes,
    sha256: await sha256Bytes(input.bytes),
  };
}

function assertNoPlaintextIndividualNumber(obj: unknown, path = 'fields'): void {
  if (obj === null || typeof obj !== 'object') return;
  if (Array.isArray(obj)) {
    for (let i = 0; i < obj.length; i++) {
      assertNoPlaintextIndividualNumber(obj[i], `${path}[${i}]`);
    }
    return;
  }
  if (obj instanceof Uint8Array || obj instanceof CborTag) return;
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const lk = k.toLowerCase();
    if (lk === 'individual_number' || lk === 'my_number' || lk === 'personal_number') {
      throw new Error(
        `Plaintext My Number field "${path}.${k}" is forbidden; place it in restricted_blocks["my_number_officer"]`,
      );
    }
    assertNoPlaintextIndividualNumber(v, `${path}.${k}`);
  }
}

/** Validates an `ApplicationPayloadV1` structure and verifies all attachment SHA-256 digests. */
export async function validateApplicationPayload(payload: ApplicationPayloadV1): Promise<ApplicationPayloadV1> {
  if (!payload || typeof payload !== 'object') {
    throw new Error('ApplicationPayloadV1 must be an object');
  }
  if (payload.schema !== APPLICATION_PAYLOAD_SCHEMA) {
    throw new Error(`Unsupported application payload schema: ${String((payload as { schema?: unknown }).schema)}`);
  }
  if (typeof payload.schema_uri !== 'string' || !payload.schema_uri.trim() || payload.schema_uri.length > 2048) {
    throw new Error('Invalid schema_uri');
  }
  if (typeof payload.schema_version !== 'string' || !payload.schema_version.trim() || payload.schema_version.length > 64) {
    throw new Error('Invalid schema_version');
  }
  assertDigest32(payload.cddl_sha256, 'cddl_sha256');
  if (typeof payload.procedure_id !== 'string' || !SLUG_RE.test(payload.procedure_id)) {
    throw new Error(`Invalid procedure_id: ${String(payload.procedure_id)}`);
  }
  if (!Number.isSafeInteger(payload.submitted_at) || payload.submitted_at < 0) {
    throw new Error('submitted_at must be a non-negative unix timestamp (seconds)');
  }
  if (payload.organizer_did !== undefined && (typeof payload.organizer_did !== 'string' || !DID_RE.test(payload.organizer_did))) {
    throw new Error('Invalid organizer_did');
  }
  if (!payload.fields || typeof payload.fields !== 'object' || Array.isArray(payload.fields)) {
    throw new Error('fields must be a map');
  }
  assertNoPlaintextIndividualNumber(payload.fields);

  if (payload.xml_interop !== undefined) {
    if (!payload.xml_interop.namespace || !payload.xml_interop.root_element) {
      throw new Error('xml_interop requires namespace and root_element');
    }
    if (payload.xml_interop.xsd_sha256 !== undefined) {
      assertDigest32(payload.xml_interop.xsd_sha256, 'xml_interop.xsd_sha256');
    }
  }

  if (payload.attachments !== undefined) {
    if (!Array.isArray(payload.attachments)) throw new Error('attachments must be an array');
    for (const att of payload.attachments) {
      if (!att || typeof att !== 'object' || !SLUG_RE.test(att.slot_id)) {
        throw new Error('Invalid attachment slot_id');
      }
      if (att.issued_date !== undefined) {
        if (!(att.issued_date instanceof CborTag) || att.issued_date.tag !== CBOR_TAG_FULL_DATE) {
          throw new Error('attachment.issued_date must be CBOR Tag 1004 full-date');
        }
      }
      switch (att.kind) {
        case 'structured_cbor': {
          assertDigest32(att.cddl_sha256, 'structured_cbor.cddl_sha256');
          assertDigest32(att.sha256, 'structured_cbor.sha256');
          if (!(att.cbor_body instanceof Uint8Array) || att.cbor_body.length === 0) {
            throw new Error('structured_cbor.cbor_body must be non-empty bytes');
          }
          // Fail-closed: verify inner body is itself canonical deterministic CBOR and matches sha256
          decodeDeterministicCbor(att.cbor_body);
          const actual = await sha256Bytes(att.cbor_body);
          if (!bytesEqual(actual, att.sha256)) {
            throw new Error(`structured_cbor attachment "${att.slot_id}" SHA-256 mismatch`);
          }
          break;
        }
        case 'credential_presentation': {
          assertDigest32(att.sha256, 'credential_presentation.sha256');
          if (att.format !== 'dc+sd-jwt' && att.format !== 'mso_mdoc' && att.format !== 'application/vc+cose') {
            throw new Error(`Unsupported credential_presentation format: ${String((att as { format?: unknown }).format)}`);
          }
          const material = att.presentation_token
            ? TE.encode(att.presentation_token)
            : att.device_response ?? att.cose_credential;
          if (!material || material.length === 0) {
            throw new Error(`credential_presentation "${att.slot_id}" missing presentation bytes`);
          }
          const actual = await sha256Bytes(material);
          if (!bytesEqual(actual, att.sha256)) {
            throw new Error(`credential_presentation "${att.slot_id}" SHA-256 mismatch`);
          }
          break;
        }
        case 'xml_document': {
          assertDigest32(att.sha256, 'xml_document.sha256');
          if (!att.namespace || !att.root_element) {
            throw new Error('xml_document requires namespace and root_element');
          }
          assertSafeXmlBytes(att.xml_bytes);
          const actual = await sha256Bytes(att.xml_bytes);
          if (!bytesEqual(actual, att.sha256)) {
            throw new Error(`xml_document "${att.slot_id}" SHA-256 mismatch`);
          }
          break;
        }
        case 'binary_file': {
          assertDigest32(att.sha256, 'binary_file.sha256');
          if (!(att.bytes instanceof Uint8Array) || att.bytes.length === 0 || att.bytes.length > MAX_INLINE_ATTACHMENT_BYTES) {
            throw new Error(`binary_file "${att.slot_id}" bytes out of bounds`);
          }
          const actual = await sha256Bytes(att.bytes);
          if (!bytesEqual(actual, att.sha256)) {
            throw new Error(`binary_file "${att.slot_id}" SHA-256 mismatch`);
          }
          break;
        }
        case 'blob_ref': {
          assertDigest32(att.plaintext_sha256, 'blob_ref.plaintext_sha256');
          assertDigest32(att.ciphertext_sha256, 'blob_ref.ciphertext_sha256');
          if (!att.blob_id || !Number.isSafeInteger(att.size_bytes) || att.size_bytes < 0) {
            throw new Error(`Invalid blob_ref "${att.slot_id}"`);
          }
          break;
        }
        default:
          throw new Error(`Unsupported attachment kind: ${String((att as { kind?: unknown }).kind)}`);
      }
    }
  }

  if (payload.restricted_blocks !== undefined) {
    for (const [role, block] of Object.entries(payload.restricted_blocks)) {
      if (!ROLE_RE.test(role) || block.role !== role) {
        throw new Error(`Invalid restricted_blocks role: ${role}`);
      }
      if (!(block.cose_encrypt instanceof Uint8Array) || block.cose_encrypt.length === 0) {
        throw new Error(`restricted_blocks[${role}] missing cose_encrypt bytes`);
      }
      if (!Array.isArray(block.field_ids) || block.field_ids.length === 0) {
        throw new Error(`restricted_blocks[${role}] must declare field_ids`);
      }
    }
  }

  return payload;
}

/** Validates and encodes `ApplicationPayloadV1` into canonical deterministic CBOR bytes. */
export async function encodeApplicationPayloadCbor(payload: ApplicationPayloadV1): Promise<Uint8Array> {
  await validateApplicationPayload(payload);
  return encodeDeterministicCbor(payload as unknown as DcborValue);
}

/** Decodes deterministic CBOR bytes into a verified `ApplicationPayloadV1`. */
export async function decodeApplicationPayloadCbor(
  bytes: Uint8Array,
  options: { expectedCddlSha256?: Uint8Array; expectedSchemaUri?: string } = {},
): Promise<ApplicationPayloadV1> {
  const decoded = decodeDeterministicCbor(bytes) as unknown as ApplicationPayloadV1;
  await validateApplicationPayload(decoded);
  if (options.expectedSchemaUri && decoded.schema_uri !== options.expectedSchemaUri) {
    throw new Error(
      `Application payload schema_uri mismatch: got ${decoded.schema_uri}, expected ${options.expectedSchemaUri}`,
    );
  }
  if (options.expectedCddlSha256 && !bytesEqual(decoded.cddl_sha256, options.expectedCddlSha256)) {
    throw new Error('Application payload cddl_sha256 does not match expected pinned schema digest');
  }
  return decoded;
}

function buildApplicationPayloadAad(payload: Pick<ApplicationPayloadV1, 'schema_uri' | 'schema_version' | 'cddl_sha256' | 'procedure_id'>): Uint8Array {
  return encodeDeterministicCbor([
    APPLICATION_PAYLOAD_AAD_DOMAIN,
    payload.schema_uri,
    payload.schema_version,
    payload.cddl_sha256,
    payload.procedure_id,
  ]);
}

/**
 * Signs an `ApplicationPayloadV1` dCBOR payload using `COSE_Sign1`, binding
 * `(schema_uri, schema_version, cddl_sha256, procedure_id)` into External AAD.
 */
export async function signApplicationPayloadCbor(
  payload: ApplicationPayloadV1,
  privateJwk: DeliverySigningPrivateJwk,
  options: { kid?: string } = {},
): Promise<{ cborBytes: Uint8Array; coseSign1: Uint8Array; payloadSha256Hex: string }> {
  const cborBytes = await encodeApplicationPayloadCbor(payload);
  const externalAad = buildApplicationPayloadAad(payload);
  const coseSign1 = await signCoseSign1(cborBytes, privateJwk, {
    ...(options.kid ? { kid: options.kid } : {}),
    externalAad,
  });
  return {
    cborBytes,
    coseSign1,
    payloadSha256Hex: await sha256Hex(cborBytes),
  };
}

/**
 * Verifies a `COSE_Sign1`-wrapped `ApplicationPayloadV1` dCBOR payload, checking
 * External AAD schema/CDDL binding, canonical dCBOR encoding, and attachment digests.
 */
export async function verifyApplicationPayloadCbor(
  coseSign1: Uint8Array,
  publicJwk: DeliverySigningPublicJwk,
  expected: {
    schemaUri: string;
    schemaVersion: string;
    cddlSha256: Uint8Array;
    procedureId: string;
  },
): Promise<{ payload: ApplicationPayloadV1; cborBytes: Uint8Array; payloadSha256Hex: string; kid: string | null }> {
  const externalAad = buildApplicationPayloadAad({
    schema_uri: expected.schemaUri,
    schema_version: expected.schemaVersion,
    cddl_sha256: expected.cddlSha256,
    procedure_id: expected.procedureId,
  });
  const verified = await verifyCoseSign1(coseSign1, publicJwk, externalAad);
  const payload = await decodeApplicationPayloadCbor(verified.payload, {
    expectedSchemaUri: expected.schemaUri,
    expectedCddlSha256: expected.cddlSha256,
  });
  if (payload.procedure_id !== expected.procedureId || payload.schema_version !== expected.schemaVersion) {
    throw new Error('Verified payload procedure_id or schema_version mismatch');
  }
  return {
    payload,
    cborBytes: verified.payload,
    payloadSha256Hex: await sha256Hex(verified.payload),
    kid: verified.kid ?? null,
  };
}

// ============================================================================
// 4. Bridge from `.procedure.md` / `SpotFormV2` Values -> ApplicationPayloadV1
// ============================================================================

function extractXmlMetaFromText(xmlText: string): { namespace: string; rootElement: string } {
  const withoutDecl = xmlText.replace(/^\uFEFF?\s*(?:<\?[\s\S]*?\?>\s*)?(?:<!--[\s\S]*?-->\s*)*/, '');
  const tagMatch = withoutDecl.match(/^<([A-Za-z_][A-Za-z0-9_.:-]*)\b([^>]*)>/);
  const rootElement = tagMatch?.[1] || 'Document';
  const attrs = tagMatch?.[2] || '';
  const nsMatch = attrs.match(/\bxmlns(?::[A-Za-z_][A-Za-z0-9_.-]*)?=["']([^"']+)["']/);
  const namespace = nsMatch?.[1] || 'urn:sorane:xml:untyped';
  return { namespace, rootElement };
}

async function convertRosterFileToAttachment(
  slotId: string,
  file: RosterAnyFileValue,
): Promise<ApplicationAttachment> {
  if (isRosterCredentialAttachmentValue(file)) {
    const material = file.presentation_token
      ? TE.encode(file.presentation_token)
      : file.device_response_b64u
        ? TE.encode(file.device_response_b64u)
        : TE.encode(JSON.stringify(file.disclosed_claims));
    return {
      kind: 'credential_presentation',
      slot_id: slotId,
      ...(file.label ? { title: file.label } : {}),
      format: file.format,
      ...(file.vct ? { vct: file.vct } : {}),
      ...(file.doctype ? { doctype: file.doctype } : {}),
      disclosed_claims: file.disclosed_claims as Record<string, DcborValue>,
      ...(file.presentation_token ? { presentation_token: file.presentation_token } : {}),
      ...(file.device_response_b64u ? { device_response: TE.encode(file.device_response_b64u) } : {}),
      presented_at: file.presented_at,
      sha256: await sha256Bytes(material),
    };
  }
  if (isRosterBlobFileValue(file)) {
    const ciphertextHex = file.blob_ref.cipher_sha256 ?? file.sha256;
    return {
      kind: 'blob_ref',
      slot_id: slotId,
      blob_id: file.blob_ref.blob_id,
      filename: file.name,
      mime: file.mime_type,
      size_bytes: file.size,
      plaintext_sha256: hexToBytes(file.sha256),
      ciphertext_sha256: hexToBytes(ciphertextHex),
    };
  }
  if (isRosterFileValue(file)) {
    const raw = base64UrlDecode(file.data_b64u);
    const mime = file.mime_type.trim().toLowerCase();
    if (mime === 'application/xml' || mime === 'text/xml') {
      const xmlText = assertSafeXmlBytes(raw);
      const { namespace, rootElement } = extractXmlMetaFromText(xmlText);
      return createXmlDocumentAttachment({
        slotId,
        filename: file.name,
        mediaType: mime,
        namespace,
        rootElement,
        xml: raw,
      });
    }
    if (mime === 'application/cbor') {
      // Fail-closed: verify uploaded CBOR bytes obey RFC 8949 Section 4.2 deterministic encoding
      decodeDeterministicCbor(raw);
    }
    return createBinaryFileAttachment({
      slotId,
      filename: file.name,
      mime,
      bytes: raw,
    });
  }
  throw new Error(`Unsupported roster file attachment on slot ${slotId}`);
}

const MY_NUMBER_KEY_RE = /^(?:individual_number|my_number|personal_number)$/i;

/**
 * Converts a `SpotFormV2` (or roster field descriptor) + submitted `general` field values
 * into a canonical dCBOR `ApplicationPayloadV1` with auto-compiled CDDL digest pinning.
 */
export async function applicationPayloadFromSpotFormV2(
  form: {
    id?: string;
    rosterId?: string;
    title?: string;
    fields: ReadonlyArray<CddlFieldLike>;
    procedure?: { id?: string; version?: string };
  },
  values: Record<string, RosterFieldValue>,
  options: {
    submittedAt?: number;
    submissionId?: string;
    organizerDid?: string;
    applicantRef?: string;
    restrictedBlocks?: Record<string, RestrictedCipherBlock>;
    extraAttachments?: ApplicationAttachment[];
  } = {},
): Promise<{
  payload: ApplicationPayloadV1;
  compiledCddl: CompiledProcedureCddl;
  cborBytes: Uint8Array;
  payloadSha256Hex: string;
}> {
  const compiledCddl = await compileSpotFormToCddl(form);
  const procedureId = form.procedure?.id || form.rosterId || form.id || 'spot-form';
  const fields: Record<string, DcborValue> = {};
  const attachments: ApplicationAttachment[] = [...(options.extraAttachments ?? [])];
  const fieldById = new Map(form.fields.map((f) => [f.id, f]));

  for (const [key, raw] of Object.entries(values)) {
    if (raw === undefined) continue;
    if (MY_NUMBER_KEY_RE.test(key)) continue; // never store plaintext My Number in dCBOR fields
    const def = fieldById.get(key);
    if (def?.sensitivity === 'restricted') continue;

    if (isRosterFileListValue(raw)) {
      for (const item of raw) {
        attachments.push(await convertRosterFileToAttachment(key, item));
      }
      continue;
    }
    if (isRosterFileValue(raw) || isRosterBlobFileValue(raw) || isRosterCredentialAttachmentValue(raw)) {
      attachments.push(await convertRosterFileToAttachment(key, raw));
      continue;
    }
    if (def?.type === 'date' && typeof raw === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(raw)) {
      fields[key] = cborFullDate(raw);
    } else if (def?.type === 'number' && typeof raw === 'string' && /^-?\d+$/.test(raw.trim())) {
      fields[key] = Number(raw.trim());
    } else if (def?.type === 'repeatable_group' && Array.isArray(raw)) {
      const subDefs = new Map((def.subfields ?? def.item_fields ?? []).map((sf) => [sf.id, sf]));
      fields[key] = raw.map((item) => {
        if (!item || typeof item !== 'object' || Array.isArray(item)) return item as unknown as DcborValue;
        const row: Record<string, DcborValue> = {};
        for (const [sk, sv] of Object.entries(item as Record<string, unknown>)) {
          if (sv === undefined || MY_NUMBER_KEY_RE.test(sk)) continue;
          const sDef = subDefs.get(sk);
          if (sDef?.type === 'date' && typeof sv === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(sv)) {
            row[sk] = cborFullDate(sv);
          } else {
            row[sk] = sv as unknown as DcborValue;
          }
        }
        return row;
      });
    } else {
      fields[key] = raw as unknown as DcborValue;
    }
  }

  const payload: ApplicationPayloadV1 = {
    schema: APPLICATION_PAYLOAD_SCHEMA,
    schema_uri: compiledCddl.schemaUri,
    schema_version: compiledCddl.schemaVersion,
    cddl_sha256: compiledCddl.cddlSha256,
    procedure_id: procedureId,
    ...(options.submissionId ? { submission_id: options.submissionId } : {}),
    submitted_at: options.submittedAt ?? Math.floor(Date.now() / 1000),
    ...(options.organizerDid ? { organizer_did: options.organizerDid } : {}),
    ...(options.applicantRef ? { applicant_ref: options.applicantRef } : {}),
    fields,
    ...(attachments.length > 0 ? { attachments } : {}),
    ...(options.restrictedBlocks && Object.keys(options.restrictedBlocks).length > 0
      ? { restricted_blocks: options.restrictedBlocks }
      : {}),
  };

  const cborBytes = await encodeApplicationPayloadCbor(payload);
  return {
    payload,
    compiledCddl,
    cborBytes,
    payloadSha256Hex: await sha256Hex(cborBytes),
  };
}

/**
 * Converts a `.procedure.md` template + submitted `SpotFormV2` field values into
 * a canonical dCBOR `ApplicationPayloadV1` with auto-compiled CDDL digest pinning.
 */
export async function applicationPayloadFromSpotValues(
  compiled: CompiledProcedureArtifacts,
  values: Record<string, RosterFieldValue>,
  options: {
    submittedAt?: number;
    submissionId?: string;
    organizerDid?: string;
    applicantRef?: string;
    restrictedBlocks?: Record<string, RestrictedCipherBlock>;
    extraAttachments?: ApplicationAttachment[];
  } = {},
): Promise<{ payload: ApplicationPayloadV1; compiledCddl: CompiledProcedureCddl; cborBytes: Uint8Array }> {
  const { payload, compiledCddl, cborBytes } = await applicationPayloadFromSpotFormV2(
    {
      id: compiled.template.id,
      title: compiled.template.title,
      fields: compiled.template.intake_fields,
      procedure: { id: compiled.template.id, version: compiled.template.version },
    },
    values,
    options,
  );
  return { payload, compiledCddl, cborBytes };
}

function escapeXml(value: string): string {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function serializeDcborValueToXml(value: DcborValue, tagName: string, indent: string, keyAttr?: string): string {
  const keyPart = keyAttr !== undefined ? ` key="${escapeXml(keyAttr)}"` : '';
  if (value === null) {
    return `${indent}<${tagName}${keyPart} type="null"/>`;
  }
  if (typeof value === 'boolean') {
    return `${indent}<${tagName}${keyPart} type="bool">${value ? 'true' : 'false'}</${tagName}>`;
  }
  if (typeof value === 'number' || typeof value === 'bigint') {
    return `${indent}<${tagName}${keyPart} type="int">${String(value)}</${tagName}>`;
  }
  if (typeof value === 'string') {
    return `${indent}<${tagName}${keyPart} type="tstr">${escapeXml(value)}</${tagName}>`;
  }
  if (value instanceof Uint8Array) {
    return `${indent}<${tagName}${keyPart} type="bstr" encoding="hex">${bytesToHex(value)}</${tagName}>`;
  }
  if (value instanceof CborTag) {
    if (value.tag === CBOR_TAG_FULL_DATE && typeof value.value === 'string') {
      return `${indent}<${tagName}${keyPart} type="full-date">${escapeXml(value.value)}</${tagName}>`;
    }
    return `${indent}<${tagName}${keyPart} type="tag" tag="${value.tag}">${escapeXml(String(value.value))}</${tagName}>`;
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return `${indent}<${tagName}${keyPart} type="array"/>`;
    const children = value.map((item) => serializeDcborValueToXml(item, 'Item', `${indent}  `));
    return `${indent}<${tagName}${keyPart} type="array">\n${children.join('\n')}\n${indent}</${tagName}>`;
  }
  if (value instanceof Map) {
    const entries = Array.from(value.entries())
      .map(([k, v]) => [String(k), v] as const)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    if (entries.length === 0) return `${indent}<${tagName}${keyPart} type="map"/>`;
    const children = entries.map(([k, v]) => serializeDcborValueToXml(v, 'Entry', `${indent}  `, k));
    return `${indent}<${tagName}${keyPart} type="map">\n${children.join('\n')}\n${indent}</${tagName}>`;
  }
  const entries = Object.entries(value)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  if (entries.length === 0) return `${indent}<${tagName}${keyPart} type="map"/>`;
  const children = entries.map(([k, v]) => serializeDcborValueToXml(v as DcborValue, 'Entry', `${indent}  `, k));
  return `${indent}<${tagName}${keyPart} type="map">\n${children.join('\n')}\n${indent}</${tagName}>`;
}

/**
 * Deterministically exports an `ApplicationPayloadV1` into clean, strictly escaped UTF-8 XML
 * for compatibility with legacy Japanese municipal / e-Gov XML intake systems.
 * Preserves IVS/MJ kanji verbatim and emits zero DTD/ENTITY constructs.
 */
export function exportApplicationPayloadToXml(payload: ApplicationPayloadV1): string {
  const attrs = [
    'xmlns="urn:sorane:application:payload:v1"',
    `schema="${escapeXml(payload.schema)}"`,
    `schema_uri="${escapeXml(payload.schema_uri)}"`,
    `schema_version="${escapeXml(payload.schema_version)}"`,
    `cddl_sha256="${bytesToHex(payload.cddl_sha256)}"`,
    `procedure_id="${escapeXml(payload.procedure_id)}"`,
    `submitted_at="${payload.submitted_at}"`,
  ];
  if (payload.submission_id) attrs.push(`submission_id="${escapeXml(payload.submission_id)}"`);
  if (payload.organizer_did) attrs.push(`organizer_did="${escapeXml(payload.organizer_did)}"`);

  const sections: string[] = [];
  const fieldEntries = Object.entries(payload.fields)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  if (fieldEntries.length === 0) {
    sections.push('  <Fields/>');
  } else {
    const fieldXml = fieldEntries.map(([k, v]) => serializeDcborValueToXml(v, 'Field', '    ', k));
    sections.push(`  <Fields>\n${fieldXml.join('\n')}\n  </Fields>`);
  }

  if (payload.attachments?.length) {
    const attXml = payload.attachments.map((att) => {
      const a = [
        `slot_id="${escapeXml(att.slot_id)}"`,
        `kind="${escapeXml(att.kind)}"`,
      ];
      if (att.kind === 'blob_ref') {
        a.push(`blob_id="${escapeXml(att.blob_id)}"`);
        a.push(`filename="${escapeXml(att.filename)}"`);
        a.push(`mime="${escapeXml(att.mime)}"`);
        a.push(`sha256="${bytesToHex(att.plaintext_sha256)}"`);
      } else if (att.kind === 'xml_document') {
        a.push(`filename="${escapeXml(att.filename)}"`);
        a.push(`media_type="${escapeXml(att.media_type)}"`);
        a.push(`namespace="${escapeXml(att.namespace)}"`);
        a.push(`root_element="${escapeXml(att.root_element)}"`);
        a.push(`sha256="${bytesToHex(att.sha256)}"`);
      } else if (att.kind === 'binary_file') {
        a.push(`filename="${escapeXml(att.filename)}"`);
        a.push(`mime="${escapeXml(att.mime)}"`);
        a.push(`sha256="${bytesToHex(att.sha256)}"`);
      } else if (att.kind === 'structured_cbor') {
        a.push(`schema_uri="${escapeXml(att.schema_uri)}"`);
        a.push(`cddl_sha256="${bytesToHex(att.cddl_sha256)}"`);
        a.push(`sha256="${bytesToHex(att.sha256)}"`);
      } else if (att.kind === 'credential_presentation') {
        a.push(`format="${escapeXml(att.format)}"`);
        if (att.vct) a.push(`vct="${escapeXml(att.vct)}"`);
        a.push(`sha256="${bytesToHex(att.sha256)}"`);
      }
      return `    <Attachment ${a.join(' ')}/>`;
    });
    sections.push(`  <Attachments>\n${attXml.join('\n')}\n  </Attachments>`);
  }

  return `<?xml version="1.0" encoding="UTF-8"?>\n<SoraneApplicationPayload ${attrs.join(' ')}>\n${sections.join('\n')}\n</SoraneApplicationPayload>\n`;
}

// ============================================================================
// 5. Role-Restricted Cipher Block Bridge (`restricted_envelopes` <-> `restricted_blocks`)
// ============================================================================

const SPOT_ENVELOPE_PREFIX = 'sdd1:';

/**
 * Converts Spot v2 role-separated encrypted envelopes (`sdd1:...`) into dCBOR
 * `RestrictedCipherBlock` entries bound to their declared role and field IDs.
 */
export function restrictedBlocksFromSpotEnvelopes(
  fields: ReadonlyArray<Pick<CddlFieldLike, 'id' | 'sensitivity' | 'allowed_roles'>>,
  restrictedEnvelopes: Record<string, string>,
  manifest?: Pick<EndpointManifest, 'encryption_keys'>,
): Record<string, RestrictedCipherBlock> {
  const blocks: Record<string, RestrictedCipherBlock> = {};
  for (const [roleKey, envelope] of Object.entries(restrictedEnvelopes)) {
    if (typeof envelope !== 'string' || !envelope.startsWith(SPOT_ENVELOPE_PREFIX)) {
      throw new Error(`Invalid restricted envelope prefix for role group "${roleKey}"`);
    }
    const roles = roleKey.split(',').map((r) => r.trim()).filter(Boolean).sort();
    const role = roles[0];
    if (!role || !ROLE_RE.test(role)) {
      throw new Error(`Invalid restricted role key "${roleKey}"`);
    }
    const coseEncrypt = base64UrlDecode(envelope.slice(SPOT_ENVELOPE_PREFIX.length));
    if (coseEncrypt.length === 0) {
      throw new Error(`Empty restricted envelope ciphertext for role "${role}"`);
    }
    const matchedFieldIds = fields
      .filter((f) => {
        if (f.sensitivity !== 'restricted') return false;
        const fieldRoleKey = [...new Set((f.allowed_roles ?? []).map((r) => r.trim()).filter(Boolean))].sort().join(',');
        return fieldRoleKey === roles.join(',');
      })
      .map((f) => f.id)
      .sort();
    const fieldIds = matchedFieldIds.length > 0 ? matchedFieldIds : [role];
    const activeKey = manifest?.encryption_keys?.find((k) => k.role === role && k.status !== 'retiring');
    const keyId = activeKey?.id || `role:${role}`;
    blocks[role] = {
      role,
      key_id: keyId,
      cose_encrypt: coseEncrypt,
      field_ids: fieldIds,
    };
  }
  return blocks;
}

/**
 * Decrypts a single role-restricted block from an `ApplicationPayloadV1` dCBOR container,
 * enforcing role membership and declared `field_ids` confinement (fail-closed).
 */
export async function openApplicationPayloadRestrictedBlock(
  payload: ApplicationPayloadV1,
  options: {
    role: string;
    recipientPrivateJwk: DeliveryPrivateJwk;
    recipientDid: string;
    expectedRosterId: string;
    expectedEntryId: string;
  },
): Promise<{
  role: string;
  fieldIds: string[];
  allowedRoles: string[];
  values: Record<string, RosterFieldValue>;
  audit: { envelope_id: string; roster_id: string; entry_id: string; opened_at: number; recipient_did: string };
}> {
  const block = payload.restricted_blocks?.[options.role];
  if (!block) {
    throw new Error(`No restricted_blocks entry found for role "${options.role}"`);
  }
  const envelope = `${SPOT_ENVELOPE_PREFIX}${base64UrlEncode(block.cose_encrypt)}`;
  const opened = await openRestrictedRosterFields({
    envelope,
    recipientPrivateJwk: options.recipientPrivateJwk,
    recipientDid: options.recipientDid,
    expectedRosterId: options.expectedRosterId,
    expectedEntryId: options.expectedEntryId,
  });
  if (!opened.allowedRoles.includes(options.role)) {
    throw new Error(`Decrypted restricted block does not authorize role "${options.role}"`);
  }
  const allowedFieldSet = new Set(block.field_ids);
  for (const key of Object.keys(opened.values)) {
    if (!allowedFieldSet.has(key)) {
      throw new Error(`Decrypted restricted block contains undeclared field "${key}"`);
    }
  }
  return {
    role: options.role,
    fieldIds: [...block.field_ids],
    ...opened,
  };
}

// ============================================================================
// 6. Runtime RFC 8610 CDDL Subset Parser & Structural/Constraint Validator
// ============================================================================

export interface CddlValidationIssue {
  path: string;
  rule: string;
  message: string;
}

export interface CddlValidationResult {
  valid: boolean;
  issues: CddlValidationIssue[];
}

function stripCddlComments(text: string): string {
  let out = '';
  let inStr = false;
  let escape = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inStr) {
      out += ch;
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inStr = false;
    } else if (ch === '"') {
      inStr = true;
      out += ch;
    } else if (ch === ';') {
      while (i < text.length && text[i] !== '\n') i++;
      if (i < text.length) out += '\n';
    } else {
      out += ch;
    }
  }
  return out;
}

function splitTopLevel(expr: string, delimiters: Set<string>): string[] {
  const parts: string[] = [];
  let start = 0;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let inStr = false;
  let escape = false;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (inStr) {
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') {
      inStr = true;
    } else if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === '{') brace++;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (paren === 0 && bracket === 0 && brace === 0 && delimiters.has(ch)) {
      const part = expr.slice(start, i).trim();
      if (part) parts.push(part);
      start = i + 1;
    }
  }
  const tail = expr.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function findTopLevelColon(entry: string): number {
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  let inStr = false;
  let escape = false;
  for (let i = 0; i < entry.length; i++) {
    const ch = entry[i];
    if (inStr) {
      if (escape) escape = false;
      else if (ch === '\\') escape = true;
      else if (ch === '"') inStr = false;
      continue;
    }
    if (ch === '"') inStr = true;
    else if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === '{') brace++;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (paren === 0 && bracket === 0 && brace === 0 && ch === ':') return i;
  }
  return -1;
}

function parseCddlRules(cddlText: string): { rules: Map<string, string>; firstRule: string | null } {
  const cleaned = stripCddlComments(cddlText);
  const rules = new Map<string, string>();
  let firstRule: string | null = null;
  let i = 0;
  const len = cleaned.length;

  while (i < len) {
    while (i < len && /\s/.test(cleaned[i])) i++;
    if (i >= len) break;

    const nameMatch = cleaned.slice(i).match(/^([A-Za-z_][A-Za-z0-9._-]*)\s*=\s*/);
    if (!nameMatch) {
      // Skip to next line if unrecognized header line
      const nl = cleaned.indexOf('\n', i);
      if (nl === -1) break;
      i = nl + 1;
      continue;
    }
    const name = nameMatch[1];
    i += nameMatch[0].length;
    const exprStart = i;
    let paren = 0;
    let bracket = 0;
    let brace = 0;
    let inStr = false;
    let escape = false;

    while (i < len) {
      const ch = cleaned[i];
      if (inStr) {
        if (escape) escape = false;
        else if (ch === '\\') escape = true;
        else if (ch === '"') inStr = false;
        i++;
        continue;
      }
      if (ch === '"') inStr = true;
      else if (ch === '(') paren++;
      else if (ch === ')') paren = Math.max(0, paren - 1);
      else if (ch === '[') bracket++;
      else if (ch === ']') bracket = Math.max(0, bracket - 1);
      else if (ch === '{') brace++;
      else if (ch === '}') brace = Math.max(0, brace - 1);
      else if (ch === '\n' && paren === 0 && bracket === 0 && brace === 0) {
        const rest = cleaned.slice(i + 1);
        // Continue expression if next non-empty line starts a choice branch or rule continuation
        if (/^[ \t]*(\/[ \t]|\.[a-z]+)/.test(rest)) {
          i++;
          continue;
        }
        break;
      }
      i++;
    }
    const expr = cleaned.slice(exprStart, i).trim();
    if (expr) {
      rules.set(name, expr);
      if (firstRule === null) firstRule = name;
    }
  }
  return { rules, firstRule };
}

function asPlainRecord(value: DcborValue): Record<string, DcborValue> | null {
  if (value === null || typeof value !== 'object' || Array.isArray(value) || value instanceof Uint8Array || value instanceof CborTag) {
    return null;
  }
  if (value instanceof Map) {
    const rec: Record<string, DcborValue> = {};
    for (const [k, v] of value.entries()) {
      rec[String(k)] = v;
    }
    return rec;
  }
  return value as Record<string, DcborValue>;
}

function parseControlClause(clause: string): {
  sizeMin?: number;
  sizeMax?: number;
  regexp?: string;
  ge?: number;
  le?: number;
  gt?: number;
  lt?: number;
} | null {
  const sizeRange = clause.match(/^\.size\s*\(\s*(\d+)\s*\.\.\s*(\d+)\s*\)$/);
  if (sizeRange) return { sizeMin: Number(sizeRange[1]), sizeMax: Number(sizeRange[2]) };
  const sizeExact = clause.match(/^\.size\s*(\d+)$/);
  if (sizeExact) {
    const n = Number(sizeExact[1]);
    return { sizeMin: n, sizeMax: n };
  }
  const reMatch = clause.match(/^\.regexp\s+("(?:[^"\\]|\\.)*")$/);
  if (reMatch) return { regexp: JSON.parse(reMatch[1]) as string };
  const cmpMatch = clause.match(/^\.(ge|le|gt|lt)\s+(-?\d+)$/);
  if (cmpMatch) return { [cmpMatch[1]]: Number(cmpMatch[2]) };
  return null;
}

function validateBuiltinAttachment(value: DcborValue, path: string): CddlValidationIssue[] {
  const rec = asPlainRecord(value);
  if (!rec) {
    return [{ path, rule: 'ApplicationAttachment', message: 'Expected attachment map' }];
  }
  const kind = rec.kind;
  const validKinds = new Set(['structured_cbor', 'credential_presentation', 'xml_document', 'binary_file', 'blob_ref']);
  if (typeof kind !== 'string' || !validKinds.has(kind)) {
    return [{ path: `${path}.kind`, rule: 'ApplicationAttachment', message: `Invalid attachment kind: ${String(kind)}` }];
  }
  if (typeof rec.slot_id !== 'string' || !rec.slot_id) {
    return [{ path: `${path}.slot_id`, rule: 'ApplicationAttachment', message: 'Attachment requires slot_id' }];
  }
  return [];
}

function validateCddlExpr(
  value: DcborValue,
  rawExpr: string,
  rules: Map<string, string>,
  path: string,
  depth: number,
  visiting: Set<string>,
): CddlValidationIssue[] {
  if (depth > MAX_DCBOR_DEPTH) {
    return [{ path, rule: rawExpr, message: `Validation nesting depth exceeded ${MAX_DCBOR_DEPTH}` }];
  }
  const expr = rawExpr.trim();
  if (!expr) return [];

  // Choice union: Expr1 / Expr2 / ...
  const branches = splitTopLevel(expr, new Set(['/']));
  if (branches.length > 1) {
    for (const branch of branches) {
      if (validateCddlExpr(value, branch, rules, path, depth + 1, visiting).length === 0) {
        return [];
      }
    }
    return [{ path, rule: expr, message: `Value does not match any choice in (${expr})` }];
  }

  // Strip redundant outer parentheses
  if (expr.startsWith('(') && expr.endsWith(')')) {
    let paren = 0;
    let wrapsAll = true;
    for (let i = 0; i < expr.length - 1; i++) {
      if (expr[i] === '(') paren++;
      else if (expr[i] === ')') {
        paren--;
        if (paren === 0) {
          wrapsAll = false;
          break;
        }
      }
    }
    if (wrapsAll) {
      return validateCddlExpr(value, expr.slice(1, -1), rules, path, depth + 1, visiting);
    }
  }

  // Control operators: <base> .size ... / .regexp ... / .ge ... etc.
  const controlMatch = expr.match(/^(.+?)\s+(\.(?:size|regexp|ge|le|gt|lt)\b[\s\S]*)$/);
  if (controlMatch && !expr.startsWith('{') && !expr.startsWith('[') && !expr.startsWith('#6.')) {
    const baseIssues = validateCddlExpr(value, controlMatch[1], rules, path, depth + 1, visiting);
    if (baseIssues.length > 0) return baseIssues;
    const ctrl = parseControlClause(controlMatch[2].trim());
    if (!ctrl) return [];
    const issues: CddlValidationIssue[] = [];
    if (ctrl.sizeMin !== undefined || ctrl.sizeMax !== undefined) {
      const actualLen = typeof value === 'string'
        ? value.length
        : value instanceof Uint8Array
          ? value.byteLength
          : null;
      if (actualLen === null) {
        issues.push({ path, rule: expr, message: 'Cannot apply .size to non-text/bytes value' });
      } else {
        if (ctrl.sizeMin !== undefined && actualLen < ctrl.sizeMin) {
          issues.push({ path, rule: expr, message: `Length ${actualLen} is less than minimum ${ctrl.sizeMin}` });
        }
        if (ctrl.sizeMax !== undefined && actualLen > ctrl.sizeMax) {
          issues.push({ path, rule: expr, message: `Length ${actualLen} exceeds maximum ${ctrl.sizeMax}` });
        }
      }
    }
    if (ctrl.regexp !== undefined) {
      if (typeof value !== 'string') {
        issues.push({ path, rule: expr, message: 'Cannot apply .regexp to non-string value' });
      } else {
        const re = new RegExp(ctrl.regexp, 'u');
        if (!re.test(value)) {
          issues.push({ path, rule: expr, message: `String does not match pattern ${ctrl.regexp}` });
        }
      }
    }
    if (ctrl.ge !== undefined || ctrl.le !== undefined || ctrl.gt !== undefined || ctrl.lt !== undefined) {
      if (typeof value !== 'number' && typeof value !== 'bigint') {
        issues.push({ path, rule: expr, message: 'Cannot apply numeric comparison to non-integer value' });
      } else {
        const n = Number(value);
        if (ctrl.ge !== undefined && n < ctrl.ge) issues.push({ path, rule: expr, message: `Value ${n} < ${ctrl.ge}` });
        if (ctrl.le !== undefined && n > ctrl.le) issues.push({ path, rule: expr, message: `Value ${n} > ${ctrl.le}` });
        if (ctrl.gt !== undefined && n <= ctrl.gt) issues.push({ path, rule: expr, message: `Value ${n} <= ${ctrl.gt}` });
        if (ctrl.lt !== undefined && n >= ctrl.lt) issues.push({ path, rule: expr, message: `Value ${n} >= ${ctrl.lt}` });
      }
    }
    return issues;
  }

  // CBOR Tag: #6.<tag>(InnerExpr)
  const tagMatch = expr.match(/^#6\.(\d+)\(([\s\S]+)\)$/);
  if (tagMatch) {
    const expectedTag = Number(tagMatch[1]);
    if (!(value instanceof CborTag) || value.tag !== expectedTag) {
      return [{ path, rule: expr, message: `Expected CBOR tag #6.${expectedTag}` }];
    }
    return validateCddlExpr(value.value, tagMatch[2], rules, path, depth + 1, visiting);
  }

  // Array: [(* | + | min*max) Expr]
  if (expr.startsWith('[') && expr.endsWith(']')) {
    if (!Array.isArray(value)) {
      return [{ path, rule: expr, message: 'Expected array' }];
    }
    const inner = expr.slice(1, -1).trim();
    const occMatch = inner.match(/^(\d*)\s*([*+])\s*(\d*)\s+([\s\S]+)$/);
    let minItems = 0;
    let maxItems = Number.POSITIVE_INFINITY;
    let elemExpr = inner;
    if (occMatch) {
      if (occMatch[2] === '+') {
        minItems = occMatch[1] ? Number(occMatch[1]) : 1;
        maxItems = occMatch[3] ? Number(occMatch[3]) : Number.POSITIVE_INFINITY;
      } else {
        minItems = occMatch[1] ? Number(occMatch[1]) : 0;
        maxItems = occMatch[3] ? Number(occMatch[3]) : Number.POSITIVE_INFINITY;
      }
      elemExpr = occMatch[4];
    }
    const issues: CddlValidationIssue[] = [];
    if (value.length < minItems) {
      issues.push({ path, rule: expr, message: `Array length ${value.length} is less than minimum ${minItems}` });
    }
    if (value.length > maxItems) {
      issues.push({ path, rule: expr, message: `Array length ${value.length} exceeds maximum ${maxItems}` });
    }
    for (let idx = 0; idx < value.length; idx++) {
      issues.push(...validateCddlExpr(value[idx], elemExpr, rules, `${path}[${idx}]`, depth + 1, visiting));
    }
    return issues;
  }

  // Map: { (? key: Expr,)* }
  if (expr.startsWith('{') && expr.endsWith('}')) {
    const rec = asPlainRecord(value);
    if (!rec) {
      return [{ path, rule: expr, message: 'Expected map/object' }];
    }
    const inner = expr.slice(1, -1).trim();
    const entries = inner ? splitTopLevel(inner, new Set([','])) : [];
    const allowedKeys = new Set<string>();
    const issues: CddlValidationIssue[] = [];

    for (const rawEntry of entries) {
      const colonIdx = findTopLevelColon(rawEntry);
      if (colonIdx === -1) continue;
      let keyPart = rawEntry.slice(0, colonIdx).trim();
      const valExpr = rawEntry.slice(colonIdx + 1).trim();
      let optional = false;
      if (keyPart.startsWith('?')) {
        optional = true;
        keyPart = keyPart.slice(1).trim();
      }
      if (keyPart.startsWith('"') && keyPart.endsWith('"')) {
        keyPart = JSON.parse(keyPart) as string;
      }
      allowedKeys.add(keyPart);
      if (!Object.hasOwn(rec, keyPart) || rec[keyPart] === undefined) {
        if (!optional) {
          issues.push({ path: `${path}.${keyPart}`, rule: expr, message: `Missing required field "${keyPart}"` });
        }
        continue;
      }
      issues.push(...validateCddlExpr(rec[keyPart], valExpr, rules, `${path}.${keyPart}`, depth + 1, visiting));
    }

    for (const actualKey of Object.keys(rec)) {
      if (rec[actualKey] !== undefined && !allowedKeys.has(actualKey)) {
        issues.push({ path: `${path}.${actualKey}`, rule: expr, message: `Unexpected field "${actualKey}"` });
      }
    }
    return issues;
  }

  // Quoted string literal
  if (expr.startsWith('"') && expr.endsWith('"')) {
    const expected = JSON.parse(expr) as string;
    return value === expected ? [] : [{ path, rule: expr, message: `Expected literal ${expr}, got ${JSON.stringify(value)}` }];
  }

  // Numeric literal
  if (/^-?\d+$/.test(expr)) {
    const expected = Number(expr);
    return (typeof value === 'number' || typeof value === 'bigint') && Number(value) === expected
      ? []
      : [{ path, rule: expr, message: `Expected integer literal ${expected}` }];
  }

  // Built-in primitives
  switch (expr) {
    case 'tstr':
    case 'text':
      return typeof value === 'string' ? [] : [{ path, rule: expr, message: 'Expected text string (tstr)' }];
    case 'bstr':
    case 'bytes':
      return value instanceof Uint8Array ? [] : [{ path, rule: expr, message: 'Expected byte string (bstr)' }];
    case 'uint':
      return (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) || (typeof value === 'bigint' && value >= 0n)
        ? []
        : [{ path, rule: expr, message: 'Expected unsigned integer (uint)' }];
    case 'int':
      return (typeof value === 'number' && Number.isSafeInteger(value)) || typeof value === 'bigint'
        ? []
        : [{ path, rule: expr, message: 'Expected integer (int)' }];
    case 'bool':
      return typeof value === 'boolean' ? [] : [{ path, rule: expr, message: 'Expected boolean (bool)' }];
    case 'true':
      return value === true ? [] : [{ path, rule: expr, message: 'Expected boolean true' }];
    case 'false':
      return value === false ? [] : [{ path, rule: expr, message: 'Expected boolean false' }];
    case 'null':
    case 'nil':
      return value === null ? [] : [{ path, rule: expr, message: 'Expected null' }];
    case 'any':
    case 'FieldValue':
      return [];
    case 'ApplicationAttachment':
      return validateBuiltinAttachment(value, path);
    default: {
      const target = rules.get(expr);
      if (target) {
        if (visiting.has(expr)) return [];
        const nextVisiting = new Set(visiting);
        nextVisiting.add(expr);
        return validateCddlExpr(value, target, rules, path, depth + 1, nextVisiting);
      }
      return [{ path, rule: expr, message: `Unknown CDDL rule "${expr}"` }];
    }
  }
}

/**
 * Validates a decoded dCBOR value against a standards-compliant RFC 8610 CDDL subset schema.
 */
export function validateDcborAgainstCddl(
  value: DcborValue,
  cddlText: string,
  rootRuleName?: string,
): CddlValidationResult {
  const { rules, firstRule } = parseCddlRules(cddlText);
  const root = rootRuleName || firstRule;
  if (!root || !rules.has(root)) {
    return {
      valid: false,
      issues: [{ path: '$', rule: root || '(empty)', message: `CDDL root rule "${root || ''}" not found` }],
    };
  }
  const issues = validateCddlExpr(value, rules.get(root)!, rules, '$', 0, new Set([root]));
  return { valid: issues.length === 0, issues };
}

/**
 * Validates an `ApplicationPayloadV1` against its compiled `.procedure.md` template:
 * pins `schema_uri` and `cddl_sha256`, maps attachment slots onto file fields, respects
 * `visible_when` conditional requiredness, and verifies `restricted_blocks` role bindings.
 */
export async function validateApplicationPayloadAgainstTemplate(
  payload: ApplicationPayloadV1,
  compiled: CompiledProcedureArtifacts,
): Promise<CddlValidationResult> {
  const compiledCddl = await compileProcedureToCddl(compiled);
  const issues: CddlValidationIssue[] = [];

  if (payload.schema_uri !== compiledCddl.schemaUri) {
    issues.push({
      path: '$.schema_uri',
      rule: 'schema_uri',
      message: `Expected ${compiledCddl.schemaUri}, got ${payload.schema_uri}`,
    });
  }
  if (!bytesEqual(payload.cddl_sha256, compiledCddl.cddlSha256)) {
    issues.push({
      path: '$.cddl_sha256',
      rule: 'cddl_sha256',
      message: `CDDL digest mismatch: expected ${compiledCddl.cddlSha256Hex}`,
    });
  }

  // Build subject map merging scalar fields with attachments mapped to their slot_id
  const subject: Record<string, DcborValue> = { ...payload.fields };
  const fileFieldsById = new Map(
    compiled.template.intake_fields
      .filter((f) => f.sensitivity !== 'restricted' && f.type === 'file')
      .map((f) => [f.id, f]),
  );
  const groupedAtts = new Map<string, DcborValue[]>();
  for (const att of payload.attachments ?? []) {
    const list = groupedAtts.get(att.slot_id) ?? [];
    list.push(att as unknown as DcborValue);
    groupedAtts.set(att.slot_id, list);
  }
  for (const [slotId, list] of groupedAtts.entries()) {
    const def = fileFieldsById.get(slotId);
    if (def && (def.max_files ?? 1) <= 1) {
      subject[slotId] = list[0];
    } else {
      subject[slotId] = list;
    }
  }

  const cddlRes = validateDcborAgainstCddl(subject, compiledCddl.cddl, 'ProcedureFields');
  const intakeById = new Map(compiled.template.intake_fields.map((f) => [f.id, f]));
  for (const issue of cddlRes.issues) {
    // Allow missing required fields when hidden by visible_when condition
    if (issue.message.startsWith('Missing required field "')) {
      const fid = issue.path.replace(/^\$\./, '');
      const fDef = intakeById.get(fid);
      if (fDef && !isRosterFieldVisible(fDef as unknown as RosterField, payload.fields)) {
        continue;
      }
    }
    issues.push(issue);
  }

  // Validate restricted_blocks declare only restricted fields authorized for that role
  for (const [role, block] of Object.entries(payload.restricted_blocks ?? {})) {
    for (const fid of block.field_ids) {
      const fDef = intakeById.get(fid);
      if (!fDef || fDef.sensitivity !== 'restricted') {
        issues.push({
          path: `$.restricted_blocks.${role}.field_ids`,
          rule: 'restricted_blocks',
          message: `Field "${fid}" is not a restricted intake field`,
        });
      } else if (!(fDef.allowed_roles ?? []).includes(role)) {
        issues.push({
          path: `$.restricted_blocks.${role}.field_ids`,
          rule: 'restricted_blocks',
          message: `Role "${role}" is not authorized for restricted field "${fid}"`,
        });
      }
    }
  }

  return { valid: issues.length === 0, issues };
}
