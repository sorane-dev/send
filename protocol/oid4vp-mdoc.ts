// SPDX-License-Identifier: MIT OR Apache-2.0
// Profile D × Profile E: OpenID4VP over W3C Digital Credentials API,
// ISO/IEC 18013-5 (mdoc / mDL) strict CBOR verification, ECDH-ES JWE decryption,
// Verifier Session Binding, Data Minimization (DCQL), and Japanese Individual Number
// (My Number) Statutory Guard & LLM PII Isolation.
// Runtime-neutral: compatible with Node.js 22, Cloudflare Workers, and Browsers.

import {
  base64UrlDecode,
  base64UrlEncode,
  concatBytes,
  encodeHeader,
  p256JwkFromCoseKey,
  toArrayBuffer,
} from './cose-envelope.js';
import {
  canonicalPublicP256Jwk,
  type P256PublicJwk,
} from './delivery-verify.js';
import type { DelegationConstraints } from './agent-delegation.js';

export interface StatutoryBasis {
  law_name: string;
  provision: string;
  purpose: string;
  authorized_verifier_id: string;
}

export interface DcqlClaimSpec {
  namespace: string;
  claim_name: string;
}

export interface Oid4vpRequestPayload {
  protocol: 'openid4vp-v1-signed' | 'openid4vp-v1-unsigned';
  nonce: string;
  client_id: string;
  dcql_query_json: string;
  signed_request_jwt?: string;
  ephemeral_public_jwk_json?: string;
  statutory_basis?: StatutoryBasis;
}

export interface Oid4vpResponsePayload {
  protocol: string;
  credential_json: string;
}

export interface EphemeralP256JweKeyPair {
  kid: string;
  publicJwk: P256PublicJwk & { kid?: string };
  privateJwk: P256PublicJwk & { d: string; kid?: string };
}

export interface Oid4vpVerifierSession {
  session_id: string;
  verifier_did: string;
  expected_holder_did: string;
  expected_origin: string;
  client_id: string;
  bound_nonce: string;
  ephemeral_jwe_key: EphemeralP256JweKeyPair;
  allowed_claims: DcqlClaimSpec[];
  statutory_basis?: StatutoryBasis;
  expires_at: number;
  consumed: boolean;
}

export interface VerifiedMdocDocument {
  doc_type: string;
  claims: Record<string, Record<string, unknown>>;
  issuer_cert_chain_der: Uint8Array[];
  device_key_jwk?: P256PublicJwk;
  valid_from?: string;
  valid_until?: string;
}

export interface IsolatedPiiRecord {
  vault_ref: string;
  namespace: string;
  claim_name: string;
  doc_type: string;
  value: unknown;
  isolated_at: number;
}

export interface RedactedMdocResult {
  redacted_documents: Array<{
    doc_type: string;
    claims: Record<string, Record<string, unknown>>;
    valid_from?: string;
    valid_until?: string;
    redacted_claim_count: number;
  }>;
  isolated_pii: IsolatedPiiRecord[];
}

export interface Oid4vpHolderTriageResult {
  policy_valid: boolean;
  rejection_reason?: string;
  protocol: string;
  client_id: string;
  is_signed_request: boolean;
  requested_claims: DcqlClaimSpec[];
  requests_individual_number: boolean;
  has_statutory_basis: boolean;
  escalation_required: true;
  action_hint: 'escalate_to_mobile_digital_credentials_api' | 'reject_policy_violation';
}

const TE = new TextEncoder();
const TD = new TextDecoder();

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, false);
  return b;
}

async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const copy = new Uint8Array(data.byteLength);
  copy.set(data);
  const digest = await crypto.subtle.digest('SHA-256', copy.buffer);
  return new Uint8Array(digest);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  let diff = 0;
  for (let i = 0; i < a.byteLength; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function randomHex(byteLen: number): string {
  const buf = crypto.getRandomValues(new Uint8Array(byteLen));
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Exact parity with Rust `crates/send-crypto/src/mdoc.rs::is_individual_number_claim`.
 */
export function isIndividualNumberClaim(claimName: string): boolean {
  const norm = claimName.trim().toLowerCase().replace(/[-.]/g, '_');
  const parts = norm.split(':');
  const leaf = parts[parts.length - 1] ?? norm;
  return (
    leaf === 'individual_number'
    || leaf === 'my_number'
    || leaf === 'mynumber'
    || leaf === 'personal_number'
    || leaf === 'kojin_bango'
    || leaf.endsWith('_individual_number')
    || leaf.endsWith('_my_number')
  );
}

export function validateStatutoryBasis(basis: StatutoryBasis | undefined | null): void {
  if (!basis || typeof basis !== 'object') {
    throw new Error('statutory_basis is required');
  }
  if (
    !basis.law_name?.trim()
    || !basis.provision?.trim()
    || !basis.purpose?.trim()
    || !basis.authorized_verifier_id?.trim()
  ) {
    throw new Error('statutory basis fields must be non-empty');
  }
}

function matchesAllowedClaimPattern(claim: DcqlClaimSpec, patterns: readonly string[]): boolean {
  const full = `${claim.namespace}:${claim.claim_name}`;
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p) continue;
    if (p === full) return true;
    if (p.endsWith(':*') && full.startsWith(p.slice(0, -1))) return true;
  }
  return false;
}

/**
 * Builds a strict DCQL query enumerating only explicitly requested claims (data minimization).
 * Individual Number claims are rejected by default unless a valid `statutoryBasis` is supplied.
 */
export function buildStrictDcqlQuery(params: {
  queryId: string;
  docType: string;
  claims: DcqlClaimSpec[];
  statutoryBasis?: StatutoryBasis;
}): string {
  if (!params.claims || params.claims.length === 0) {
    throw new Error('dcql_query must explicitly list at least one claim');
  }
  const hasMyNumber = params.claims.some((c) => isIndividualNumberClaim(c.claim_name));
  if (hasMyNumber) {
    if (!params.statutoryBasis) {
      throw new Error('individual_number claim requires explicit statutory_basis');
    }
    validateStatutoryBasis(params.statutoryBasis);
  }
  const dcql = {
    credentials: [
      {
        id: params.queryId,
        format: 'mso_mdoc',
        meta: { doctype_value: params.docType },
        claims: params.claims.map((c) => ({ path: [c.namespace, c.claim_name] })),
      },
    ],
  };
  return JSON.stringify(dcql);
}

/**
 * Validates a DCQL query JSON policy on Verifier, Holder, or Delegated AI Agent side:
 * - Rejects empty/wildcard claims (must enumerate explicit `[namespace, claim_name]` paths)
 * - Rejects Individual Number claims unless `isSignedRequest === true`, `statutoryBasis` is valid,
 *   and (for AI agents) `agentConstraints.allow_statutory_individual_number === true`.
 * - Enforces `agentConstraints.allowed_oid4vp_claims` allowlist when present.
 */
export function validateOid4vpDcqlPolicy(
  dcqlJson: string,
  options: {
    isSignedRequest: boolean;
    statutoryBasis?: StatutoryBasis;
    enforceAgentConstraints?: DelegationConstraints;
  },
): DcqlClaimSpec[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(dcqlJson);
  } catch {
    throw new Error('dcql_query is not valid JSON');
  }
  const creds = (parsed as { credentials?: unknown })?.credentials;
  if (!Array.isArray(creds) || creds.length === 0) {
    throw new Error('dcql_query missing non-empty credentials array');
  }
  const out: DcqlClaimSpec[] = [];
  for (const cred of creds) {
    const claims = (cred as { claims?: unknown })?.claims;
    if (!Array.isArray(claims) || claims.length === 0) {
      throw new Error('dcql_query must explicitly specify non-empty claims');
    }
    for (const c of claims) {
      const path = (c as { path?: unknown })?.path;
      if (!Array.isArray(path) || path.length < 2) {
        throw new Error('mdoc dcql claim path must contain [namespace, claim_name]');
      }
      const ns = path[0];
      const name = path[1];
      if (typeof ns !== 'string' || !ns.trim() || typeof name !== 'string' || !name.trim()) {
        throw new Error('dcql claim namespace and claim_name must be non-empty strings');
      }
      if (ns === '*' || name === '*') {
        throw new Error('wildcard claims are forbidden in dcql_query');
      }
      const spec: DcqlClaimSpec = { namespace: ns, claim_name: name };
      if (isIndividualNumberClaim(name)) {
        if (options.enforceAgentConstraints && options.enforceAgentConstraints.allow_statutory_individual_number !== true) {
          throw new Error('statutory_guard_blocked: agent delegation does not permit individual_number requests');
        }
        if (!options.isSignedRequest) {
          throw new Error('individual_number cannot be requested in an unsigned OID4VP request');
        }
        if (!options.statutoryBasis) {
          throw new Error('individual_number request rejected: missing statutory_basis');
        }
        validateStatutoryBasis(options.statutoryBasis);
      }
      if (
        options.enforceAgentConstraints?.allowed_oid4vp_claims
        && options.enforceAgentConstraints.allowed_oid4vp_claims.length > 0
        && !matchesAllowedClaimPattern(spec, options.enforceAgentConstraints.allowed_oid4vp_claims)
      ) {
        throw new Error(`claim_not_permitted_by_delegation: ${spec.namespace}:${spec.claim_name}`);
      }
      out.push(spec);
    }
  }
  return out;
}

/**
 * Exact parity with Rust `crates/send-crypto/src/mdoc.rs::derive_bound_nonce`.
 */
export async function deriveBoundNonce(
  verifierDid: string,
  expectedHolderDid: string,
  sessionId: string,
  saltHex: string,
): Promise<string> {
  const input = TE.encode(`sorane.oid4vp.nonce.v1:${verifierDid}:${expectedHolderDid}:${sessionId}:${saltHex}`);
  const digest = await sha256Bytes(input);
  return base64UrlEncode(digest);
}

/**
 * Computes RFC 7638 SHA-256 JWK thumbprint (base64url) for an EC P-256 public JWK.
 */
export async function computeP256JwkThumbprint(jwk: P256PublicJwk): Promise<string> {
  const canonical = `{"crv":"${jwk.crv}","kty":"EC","x":"${jwk.x}","y":"${jwk.y}"}`;
  return base64UrlEncode(await sha256Bytes(TE.encode(canonical)));
}

/**
 * RFC 7518 Concat KDF (SHA-256) matching `crates/send-crypto/src/mdoc.rs::concat_kdf_sha256`.
 */
async function concatKdfSha256(
  z: Uint8Array,
  algId: Uint8Array,
  apu: Uint8Array,
  apv: Uint8Array,
  keyDataLenBits: number,
): Promise<Uint8Array> {
  const input = concatBytes(
    u32be(1),
    z,
    u32be(algId.byteLength),
    algId,
    u32be(apu.byteLength),
    apu,
    u32be(apv.byteLength),
    apv,
    u32be(keyDataLenBits),
  );
  const digest = await sha256Bytes(input);
  return digest.subarray(0, keyDataLenBits / 8);
}

export async function generateEphemeralP256JweKey(kid = 'send-oid4vp-1'): Promise<EphemeralP256JweKeyPair> {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const pubRaw = (await crypto.subtle.exportKey('jwk', kp.publicKey)) as JsonWebKey;
  const privRaw = (await crypto.subtle.exportKey('jwk', kp.privateKey)) as JsonWebKey;
  const publicJwk: P256PublicJwk & { kid?: string } = {
    kty: 'EC',
    crv: 'P-256',
    x: String(pubRaw.x),
    y: String(pubRaw.y),
    kid,
  };
  const privateJwk: P256PublicJwk & { d: string; kid?: string } = {
    ...publicJwk,
    d: String(privRaw.d),
  };
  return { kid, publicJwk, privateJwk };
}

export async function encryptOid4vpJweCompact(
  recipientPublicJwk: P256PublicJwk & { kid?: string },
  plaintext: Uint8Array,
  enc: 'A128GCM' | 'A256GCM' = 'A256GCM',
): Promise<string> {
  const eph = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const ephPubRaw = (await crypto.subtle.exportKey('jwk', eph.publicKey)) as JsonWebKey;
  const peerPub = await crypto.subtle.importKey(
    'jwk',
    canonicalPublicP256Jwk(recipientPublicJwk),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPub },
    eph.privateKey,
    256,
  );
  const keyBits = enc === 'A128GCM' ? 128 : 256;
  const cek = await concatKdfSha256(
    new Uint8Array(sharedBits),
    TE.encode(enc),
    new Uint8Array(0),
    new Uint8Array(0),
    keyBits,
  );
  const header: Record<string, unknown> = {
    alg: 'ECDH-ES',
    enc,
    epk: {
      kty: 'EC',
      crv: 'P-256',
      x: String(ephPubRaw.x),
      y: String(ephPubRaw.y),
    },
    ...(recipientPublicJwk.kid ? { kid: recipientPublicJwk.kid } : {}),
  };
  const protectedB64 = base64UrlEncode(TE.encode(JSON.stringify(header)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(cek),
    { name: 'AES-GCM', length: keyBits },
    false,
    ['encrypt'],
  );
  const sealed = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(TE.encode(protectedB64)) },
      aesKey,
      toArrayBuffer(plaintext),
    ),
  );
  const ct = sealed.subarray(0, sealed.byteLength - 16);
  const tag = sealed.subarray(sealed.byteLength - 16);
  return `${protectedB64}..${base64UrlEncode(iv)}.${base64UrlEncode(ct)}.${base64UrlEncode(tag)}`;
}

export async function decryptOid4vpJweCompact(
  privateJwk: P256PublicJwk & { d: string },
  jwe: string,
): Promise<Uint8Array> {
  const parts = jwe.split('.');
  if (parts.length !== 5) {
    throw new Error('Expected 5-part compact JWE');
  }
  const [protectedB64, _encKey, ivB64, ctB64, tagB64] = parts;
  const header = JSON.parse(TD.decode(base64UrlDecode(protectedB64))) as Record<string, unknown>;
  if (header.alg !== 'ECDH-ES') {
    throw new Error(`Unsupported JWE alg: ${String(header.alg)}`);
  }
  const enc = String(header.enc ?? '');
  if (enc !== 'A128GCM' && enc !== 'A256GCM') {
    throw new Error(`Unsupported JWE enc: ${enc}`);
  }
  const keyBits = enc === 'A128GCM' ? 128 : 256;
  const epk = header.epk as P256PublicJwk | undefined;
  if (!epk || epk.kty !== 'EC' || epk.crv !== 'P-256' || !epk.x || !epk.y) {
    throw new Error('Missing or invalid P-256 epk in JWE header');
  }
  const privKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const peerPub = await crypto.subtle.importKey(
    'jwk',
    canonicalPublicP256Jwk(epk),
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: peerPub },
    privKey,
    256,
  );
  const apu = typeof header.apu === 'string' ? base64UrlDecode(header.apu) : new Uint8Array(0);
  const apv = typeof header.apv === 'string' ? base64UrlDecode(header.apv) : new Uint8Array(0);
  const cek = await concatKdfSha256(new Uint8Array(sharedBits), TE.encode(enc), apu, apv, keyBits);
  const aesKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(cek),
    { name: 'AES-GCM', length: keyBits },
    false,
    ['decrypt'],
  );
  const iv = base64UrlDecode(ivB64);
  const ctAndTag = concatBytes(base64UrlDecode(ctB64), base64UrlDecode(tagB64));
  const plain = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: toArrayBuffer(iv), additionalData: toArrayBuffer(TE.encode(protectedB64)) },
    aesKey,
    toArrayBuffer(ctAndTag),
  );
  return new Uint8Array(plain);
}

/**
 * Signs an OpenID4VP Request Object JWT (JAR: `typ = oauth-authz-req+jwt`) with ES256.
 */
export async function signOid4vpRequestJwt(params: {
  signerPrivateJwk: P256PublicJwk & { d: string };
  signerPublicJwk: P256PublicJwk;
  clientId: string;
  nonce: string;
  dcqlQueryJson: string;
  ephemeralPublicJwk: P256PublicJwk & { kid?: string };
  statutoryBasis?: StatutoryBasis;
  iatSec?: number;
  expSec: number;
}): Promise<string> {
  const dcqlVal = JSON.parse(params.dcqlQueryJson);
  const header = {
    alg: 'ES256',
    typ: 'oauth-authz-req+jwt',
    jwk: canonicalPublicP256Jwk(params.signerPublicJwk),
  };
  const claims: Record<string, unknown> = {
    iss: params.clientId,
    client_id: params.clientId,
    nonce: params.nonce,
    response_type: 'vp_token',
    response_mode: 'dc_api.jwt',
    dcql_query: dcqlVal,
    client_metadata: {
      jwks: { keys: [params.ephemeralPublicJwk] },
    },
    iat: params.iatSec ?? Math.floor(Date.now() / 1000),
    exp: params.expSec,
  };
  if (params.statutoryBasis) {
    validateStatutoryBasis(params.statutoryBasis);
    claims.statutory_basis = params.statutoryBasis;
  }
  const hB64 = base64UrlEncode(TE.encode(JSON.stringify(header)));
  const pB64 = base64UrlEncode(TE.encode(JSON.stringify(claims)));
  const signingInput = `${hB64}.${pB64}`;
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: params.signerPrivateJwk.x, y: params.signerPrivateJwk.y, d: params.signerPrivateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      key,
      toArrayBuffer(TE.encode(signingInput)),
    ),
  );
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

export class CborTag {
  constructor(
    public readonly tag: number,
    public readonly value: MdocCborValue,
  ) {}
}

export type MdocCborValue =
  | null
  | boolean
  | number
  | string
  | Uint8Array
  | CborTag
  | MdocCborValue[]
  | Map<number | string, MdocCborValue>;

export function encodeMdocCbor(value: MdocCborValue): Uint8Array {
  if (value === null) return new Uint8Array([0xf6]);
  if (value === false) return new Uint8Array([0xf4]);
  if (value === true) return new Uint8Array([0xf5]);
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('CBOR floats are not supported in mdoc');
    if (value >= 0) return encodeHeader(0, value);
    return encodeHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const utf8 = new TextEncoder().encode(value);
    return concatBytes(encodeHeader(3, utf8.length), utf8);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeHeader(2, value.length), value);
  }
  if (value instanceof CborTag) {
    return concatBytes(encodeHeader(6, value.tag), encodeMdocCbor(value.value));
  }
  if (Array.isArray(value)) {
    return concatBytes(encodeHeader(4, value.length), ...value.map((item) => encodeMdocCbor(item)));
  }
  if (value instanceof Map) {
    const parts: Uint8Array[] = [encodeHeader(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(encodeMdocCbor(k), encodeMdocCbor(v));
    }
    return concatBytes(...parts);
  }
  throw new Error('Unsupported mdoc CBOR value');
}

const MAX_MDOC_CBOR_DEPTH = 32;

function decodeMdocCborAt(buf: Uint8Array, offset: number, depth = 0): { value: MdocCborValue; next: number } {
  if (depth > MAX_MDOC_CBOR_DEPTH) throw new Error('CBOR nesting exceeds maximum depth');
  if (offset >= buf.length) throw new Error('Unexpected end of CBOR');
  const first = buf[offset];
  const major = first >> 5;
  const ai = first & 0x1f;
  let pos = offset + 1;

  if (major === 7) {
    if (ai === 20) return { value: false, next: pos };
    if (ai === 21) return { value: true, next: pos };
    if (ai === 22) return { value: null, next: pos };
    throw new Error(`Unsupported CBOR simple/float value: ${ai}`);
  }

  let arg = ai;
  if (ai === 24) {
    if (pos + 1 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = buf[pos++];
  } else if (ai === 25) {
    if (pos + 2 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = (buf[pos] << 8) | buf[pos + 1];
    pos += 2;
  } else if (ai === 26) {
    if (pos + 4 > buf.length) throw new Error('Unexpected end of CBOR integer');
    arg = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    pos += 4;
  } else if (ai === 27) {
    if (pos + 8 > buf.length) throw new Error('Unexpected end of CBOR 64-bit integer');
    const hi = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    const lo = ((buf[pos + 4] << 24) | (buf[pos + 5] << 16) | (buf[pos + 6] << 8) | buf[pos + 7]) >>> 0;
    arg = hi * 0x100000000 + lo;
    pos += 8;
  } else if (ai >= 28) {
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  switch (major) {
    case 0:
      return { value: arg, next: pos };
    case 1:
      return { value: -1 - arg, next: pos };
    case 2: {
      const end = pos + arg;
      if (end > buf.length) throw new Error('CBOR byte string out of bounds');
      return { value: buf.slice(pos, end), next: end };
    }
    case 3: {
      const end = pos + arg;
      if (end > buf.length) throw new Error('CBOR text string out of bounds');
      return { value: new TextDecoder().decode(buf.slice(pos, end)), next: end };
    }
    case 4: {
      const arr: MdocCborValue[] = [];
      for (let i = 0; i < arg; i++) {
        const item = decodeMdocCborAt(buf, pos, depth + 1);
        arr.push(item.value);
        pos = item.next;
      }
      return { value: arr, next: pos };
    }
    case 5: {
      const map = new Map<number | string, MdocCborValue>();
      for (let i = 0; i < arg; i++) {
        const k = decodeMdocCborAt(buf, pos, depth + 1);
        if (typeof k.value !== 'number' && typeof k.value !== 'string') {
          throw new Error('Unsupported CBOR map key type');
        }
        if (map.has(k.value)) {
          throw new Error(`Duplicate CBOR map key: ${String(k.value)}`);
        }
        const v = decodeMdocCborAt(buf, k.next, depth + 1);
        map.set(k.value, v.value);
        pos = v.next;
      }
      return { value: map, next: pos };
    }
    case 6: {
      const inner = decodeMdocCborAt(buf, pos, depth + 1);
      return { value: new CborTag(arg, inner.value), next: inner.next };
    }
    default:
      throw new Error(`Unsupported CBOR major type: ${major}`);
  }
}

export function decodeMdocCborExact(buf: Uint8Array): MdocCborValue {
  const decoded = decodeMdocCborAt(buf, 0, 0);
  if (decoded.next !== buf.length) {
    throw new Error('Trailing bytes after CBOR payload');
  }
  return decoded.value;
}

/**
 * Exact parity with Rust `build_oid4vp_session_transcript`:
 * `[null, null, ["OpenID4VPHandover", SHA256(CBOR([clientId, nonce, jwkThumbprint, origin]))]]`.
 */
export async function buildOid4vpSessionTranscriptCbor(params: {
  clientId: string;
  nonce: string;
  jwkThumbprint?: string | null;
  origin: string;
}): Promise<Uint8Array> {
  const handoverInfo = encodeMdocCbor([
    params.clientId,
    params.nonce,
    params.jwkThumbprint ?? null,
    params.origin,
  ]);
  const handoverHash = await sha256Bytes(handoverInfo);
  return encodeMdocCbor([null, null, ['OpenID4VPHandover', handoverHash]]);
}

function unwrapCborTag24(val: MdocCborValue | undefined): Uint8Array {
  if (val instanceof CborTag && val.tag === 24 && val.value instanceof Uint8Array) {
    return val.value;
  }
  throw new Error('Expected CBOR tag 24 embedded byte string');
}

function unwrapCoseSign1Array(val: MdocCborValue | undefined): [Uint8Array, Map<number | string, MdocCborValue>, Uint8Array | null, Uint8Array] {
  let raw = val;
  if (raw instanceof CborTag && raw.tag === 18) {
    raw = raw.value;
  }
  if (!Array.isArray(raw) || raw.length !== 4) {
    throw new Error('Expected 4-element COSE_Sign1 array');
  }
  const [prot, unprot, payload, sig] = raw;
  if (!(prot instanceof Uint8Array) || !(unprot instanceof Map) || !(sig instanceof Uint8Array)) {
    throw new Error('Malformed COSE_Sign1 elements');
  }
  if (payload !== null && !(payload instanceof Uint8Array)) {
    throw new Error('Malformed COSE_Sign1 payload');
  }
  return [prot, unprot, payload, sig];
}

async function verifyRawCoseSign1Es256(
  coseVal: MdocCborValue | undefined,
  detachedPayload: Uint8Array | null,
  publicJwk: P256PublicJwk,
): Promise<{ protectedBytes: Uint8Array; unprotected: Map<number | string, MdocCborValue>; payload: Uint8Array }> {
  const [prot, unprot, inlinePayload, sig] = unwrapCoseSign1Array(coseVal);
  const payload = inlinePayload ?? detachedPayload;
  if (!payload) {
    throw new Error('COSE_Sign1 missing both inline and detached payload');
  }
  const sigStructure = encodeMdocCbor(['Signature1', prot, new Uint8Array(0), payload]);
  const key = await crypto.subtle.importKey(
    'jwk',
    canonicalPublicP256Jwk(publicJwk),
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    toArrayBuffer(sig),
    toArrayBuffer(sigStructure),
  );
  if (!ok) {
    throw new Error('COSE_Sign1 ES256 signature verification failed');
  }
  return { protectedBytes: prot, unprotected: unprot, payload };
}

function unwrapTextOrTaggedDate(val: MdocCborValue | undefined): string | undefined {
  if (typeof val === 'string') return val;
  if (val instanceof CborTag && typeof val.value === 'string') {
    return val.value;
  }
  return undefined;
}

function extractX5ChainFromHeader(unprot: Map<number | string, MdocCborValue>): Uint8Array[] {
  const x5 = unprot.get(33);
  if (x5 instanceof Uint8Array) return [x5];
  if (Array.isArray(x5)) {
    return x5.filter((item): item is Uint8Array => item instanceof Uint8Array);
  }
  return [];
}

/**
 * Extracts `x5chain` DER certificate chains (COSE header 33) from each document in a CBOR `DeviceResponse`.
 */
export function extractX5ChainFromDeviceResponse(deviceResponseCbor: Uint8Array): Uint8Array[][] {
  const root = decodeMdocCborExact(deviceResponseCbor);
  if (!(root instanceof Map)) throw new Error('DeviceResponse must be a CBOR map');
  const docs = root.get('documents');
  if (!Array.isArray(docs)) throw new Error('DeviceResponse missing documents array');
  return docs.map((doc) => {
    if (!(doc instanceof Map)) throw new Error('Document must be a CBOR map');
    const issuerSigned = doc.get('issuerSigned');
    if (!(issuerSigned instanceof Map)) throw new Error('Document missing issuerSigned');
    const [, unprot] = unwrapCoseSign1Array(issuerSigned.get('issuerAuth'));
    return extractX5ChainFromHeader(unprot);
  });
}

function cborValueToJsonSafe(v: MdocCborValue | undefined): unknown {
  if (v === undefined || v === null || typeof v === 'boolean' || typeof v === 'number' || typeof v === 'string') {
    return v ?? null;
  }
  if (v instanceof Uint8Array) return base64UrlEncode(v);
  if (Array.isArray(v)) return v.map(cborValueToJsonSafe);
  if (v instanceof Map) {
    const obj: Record<string, unknown> = {};
    for (const [k, val] of v.entries()) obj[String(k)] = cborValueToJsonSafe(val);
    return obj;
  }
  if (v instanceof CborTag) {
    return cborValueToJsonSafe(v.value);
  }
  return String(v);
}

/**
 * Strict ISO/IEC 18013-5 Verifier verification:
 * verifies `issuerAuth` COSE_Sign1, MSO `valueDigests`, `DeviceAuthentication` signature over
 * `SessionTranscript`, `validityInfo` bounds, and enforces strict data minimization (`allowedClaims`).
 */
export async function verifyMdocDeviceResponseStrict(params: {
  deviceResponseCbor: Uint8Array;
  sessionTranscriptCbor: Uint8Array;
  issuerPublicJwk: P256PublicJwk;
  nowRfc3339?: string;
  allowedClaims?: DcqlClaimSpec[];
}): Promise<VerifiedMdocDocument[]> {
  const root = decodeMdocCborExact(params.deviceResponseCbor);
  if (!(root instanceof Map)) throw new Error('DeviceResponse must be a CBOR map');
  const docs = root.get('documents');
  if (!Array.isArray(docs) || docs.length === 0) {
    throw new Error('DeviceResponse missing non-empty documents array');
  }
  const transcriptVal = decodeMdocCborExact(params.sessionTranscriptCbor);

  const verifiedDocs: VerifiedMdocDocument[] = [];
  for (const doc of docs) {
    if (!(doc instanceof Map)) throw new Error('Document must be a CBOR map');
    const docType = doc.get('docType');
    if (typeof docType !== 'string' || !docType) throw new Error('Document missing docType');
    const issuerSigned = doc.get('issuerSigned');
    if (!(issuerSigned instanceof Map)) throw new Error('Document missing issuerSigned');

    // 1. Verify issuerAuth COSE_Sign1 -> MSO
    const issuerAuthRes = await verifyRawCoseSign1Es256(
      issuerSigned.get('issuerAuth'),
      null,
      params.issuerPublicJwk,
    );
    const certChain = extractX5ChainFromHeader(issuerAuthRes.unprotected);
    const msoOuter = decodeMdocCborExact(issuerAuthRes.payload);
    const msoBytes = unwrapCborTag24(msoOuter);
    const mso = decodeMdocCborExact(msoBytes);
    if (!(mso instanceof Map)) throw new Error('MSO must be a CBOR map');
    if (mso.get('docType') !== docType) {
      throw new Error(`MSO docType mismatch: expected ${docType}, got ${String(mso.get('docType'))}`);
    }
    const digestAlg = mso.get('digestAlgorithm');
    if (digestAlg !== 'SHA-256') {
      throw new Error(`Unsupported MSO digestAlgorithm: ${String(digestAlg)}`);
    }

    // 2. Verify IssuerSignedItem digests against MSO valueDigests
    const valueDigests = mso.get('valueDigests');
    if (!(valueDigests instanceof Map)) throw new Error('MSO missing valueDigests');
    const nameSpaces = issuerSigned.get('nameSpaces');
    const claims: Record<string, Record<string, unknown>> = {};
    if (nameSpaces instanceof Map) {
      for (const [ns, items] of nameSpaces.entries()) {
        if (typeof ns !== 'string' || !Array.isArray(items)) continue;
        const nsDigests = valueDigests.get(ns);
        if (!(nsDigests instanceof Map)) {
          throw new Error(`MSO missing digest map for namespace ${ns}`);
        }
        const nsClaims: Record<string, unknown> = {};
        for (const rawItem of items) {
          const itemInnerBytes = unwrapCborTag24(rawItem);
          const itemTagBytes = encodeMdocCbor(rawItem);
          const itemMap = decodeMdocCborExact(itemInnerBytes);
          if (!(itemMap instanceof Map)) throw new Error('IssuerSignedItem must be a CBOR map');
          const digestId = itemMap.get('digestID');
          const elemId = itemMap.get('elementIdentifier');
          const elemVal = itemMap.get('elementValue');
          if (typeof digestId !== 'number') throw new Error('IssuerSignedItem missing integer digestID');
          if (typeof elemId !== 'string') throw new Error('IssuerSignedItem missing elementIdentifier');
          const expectedDigest = nsDigests.get(digestId);
          if (!(expectedDigest instanceof Uint8Array)) {
            throw new Error(`MSO missing digestID ${String(digestId)} in namespace ${ns}`);
          }
          const actualDigest = await sha256Bytes(itemTagBytes);
          if (!bytesEqual(actualDigest, expectedDigest)) {
            throw new Error(`IssuerSignedItem digest mismatch for ${ns}:${elemId}`);
          }
          nsClaims[elemId] = cborValueToJsonSafe(elemVal);
        }
        claims[ns] = nsClaims;
      }
    }

    // 3. Extract deviceKey from MSO and verify deviceSigned.deviceAuth.deviceSignature
    let deviceKeyJwk: P256PublicJwk | undefined;
    const devKeyInfo = mso.get('deviceKeyInfo');
    if (devKeyInfo instanceof Map) {
      const devKeyCose = devKeyInfo.get('deviceKey');
      if (devKeyCose instanceof Map) {
        deviceKeyJwk = canonicalPublicP256Jwk(p256JwkFromCoseKey(devKeyCose));
      }
    }
    const deviceSigned = doc.get('deviceSigned');
    if (!(deviceSigned instanceof Map)) throw new Error('Document missing deviceSigned');
    const deviceNs = deviceSigned.get('nameSpaces');
    if (deviceNs === undefined) throw new Error('deviceSigned missing nameSpaces');
    const deviceAuth = deviceSigned.get('deviceAuth');
    if (!(deviceAuth instanceof Map)) throw new Error('deviceSigned missing deviceAuth');
    const deviceSig = deviceAuth.get('deviceSignature');
    if (!deviceSig || !deviceKeyJwk) {
      throw new Error('Missing deviceSignature or MSO deviceKey');
    }
    const deviceAuthInner = encodeMdocCbor(['DeviceAuthentication', transcriptVal, docType, deviceNs]);
    const deviceAuthTagged = encodeMdocCbor(new CborTag(24, deviceAuthInner));
    await verifyRawCoseSign1Es256(deviceSig, deviceAuthTagged, deviceKeyJwk);

    // 4. ValidityInfo checks
    const validity = mso.get('validityInfo');
    const validFrom = validity instanceof Map ? unwrapTextOrTaggedDate(validity.get('validFrom')) : undefined;
    const validUntil = validity instanceof Map ? unwrapTextOrTaggedDate(validity.get('validUntil')) : undefined;
    if (params.nowRfc3339) {
      if (validFrom && params.nowRfc3339 < validFrom) {
        throw new Error(`mdoc not yet valid (validFrom=${validFrom})`);
      }
      if (validUntil && params.nowRfc3339 > validUntil) {
        throw new Error(`mdoc expired (validUntil=${validUntil})`);
      }
    }

    // 5. Strict data minimization: reject any disclosed claim not in allowedClaims
    if (params.allowedClaims) {
      for (const [ns, nsClaims] of Object.entries(claims)) {
        for (const claimName of Object.keys(nsClaims)) {
          const ok = params.allowedClaims.some(
            (a) => a.namespace === ns && a.claim_name === claimName,
          );
          if (!ok) {
            throw new Error(`excess_claim_disclosed: ${ns}:${claimName}`);
          }
        }
      }
    }

    verifiedDocs.push({
      doc_type: docType,
      claims,
      issuer_cert_chain_der: certChain,
      device_key_jwk: deviceKeyJwk,
      valid_from: validFrom,
      valid_until: validUntil,
    });
  }

  return verifiedDocs;
}

export async function createOid4vpVerifierSession(params: {
  sessionId?: string;
  verifierDid: string;
  expectedHolderDid: string;
  expectedOrigin: string;
  clientId: string;
  saltHex?: string;
  allowedClaims: DcqlClaimSpec[];
  statutoryBasis?: StatutoryBasis;
  expiresAtSec: number;
}): Promise<Oid4vpVerifierSession> {
  if (!params.allowedClaims || params.allowedClaims.length === 0) {
    throw new Error('Oid4vpVerifierSession requires at least one allowed claim');
  }
  const sessionId = params.sessionId || `vp_${randomHex(12)}`;
  const saltHex = params.saltHex || randomHex(16);
  const boundNonce = await deriveBoundNonce(
    params.verifierDid,
    params.expectedHolderDid,
    sessionId,
    saltHex,
  );
  const ephemeralJweKey = await generateEphemeralP256JweKey(`jwe-${sessionId}`);
  return {
    session_id: sessionId,
    verifier_did: params.verifierDid,
    expected_holder_did: params.expectedHolderDid,
    expected_origin: params.expectedOrigin,
    client_id: params.clientId,
    bound_nonce: boundNonce,
    ephemeral_jwe_key: ephemeralJweKey,
    allowed_claims: params.allowedClaims,
    ...(params.statutoryBasis ? { statutory_basis: params.statutoryBasis } : {}),
    expires_at: params.expiresAtSec,
    consumed: false,
  };
}

export async function extractDeviceResponseCborFromCredentialJson(
  credentialJson: string,
  ephemeralPrivateJwk?: P256PublicJwk & { d: string },
  queryId = 'mdl',
): Promise<Uint8Array> {
  const root = JSON.parse(credentialJson) as { data?: Record<string, unknown> };
  const data = root?.data;
  if (!data || typeof data !== 'object') {
    throw new Error('DigitalCredential JSON missing data object');
  }
  if (typeof data.response === 'string' && ephemeralPrivateJwk) {
    const decrypted = await decryptOid4vpJweCompact(ephemeralPrivateJwk, data.response);
    const asText = TD.decode(decrypted).trimStart();
    if (asText.startsWith('{')) {
      const inner = JSON.parse(asText) as { vp_token?: Record<string, unknown> };
      const arr = inner?.vp_token?.[queryId];
      if (!Array.isArray(arr) || typeof arr[0] !== 'string') {
        throw new Error(`Decrypted JWE missing vp_token['${queryId}']`);
      }
      return base64UrlDecode(arr[0]);
    }
    return decrypted;
  }
  const vpToken = data.vp_token as Record<string, unknown> | undefined;
  const arr = vpToken?.[queryId];
  if (!Array.isArray(arr) || typeof arr[0] !== 'string') {
    throw new Error(`Missing vp_token entry for query '${queryId}'`);
  }
  return base64UrlDecode(arr[0]);
}

export async function verifyAndConsumeOid4vpSession(params: {
  session: Oid4vpVerifierSession;
  actualSenderDid: string;
  deviceResponseCbor: Uint8Array;
  issuerPublicJwk: P256PublicJwk;
  nowSec?: number;
  nowRfc3339?: string;
}): Promise<{ session: Oid4vpVerifierSession; documents: VerifiedMdocDocument[] }> {
  if (params.session.consumed) {
    throw new Error('oid4vp_session_replay: verifier session already consumed');
  }
  const updatedSession: Oid4vpVerifierSession = { ...params.session, consumed: true };
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (nowSec > params.session.expires_at) {
    throw new Error('oid4vp_session_expired');
  }
  if (params.actualSenderDid !== params.session.expected_holder_did) {
    throw new Error(
      `oid4vp_holder_did_mismatch: expected ${params.session.expected_holder_did}, got ${params.actualSenderDid}`,
    );
  }
  const thumbprint = await computeP256JwkThumbprint(params.session.ephemeral_jwe_key.publicJwk);
  const transcript = await buildOid4vpSessionTranscriptCbor({
    clientId: params.session.client_id,
    nonce: params.session.bound_nonce,
    jwkThumbprint: thumbprint,
    origin: params.session.expected_origin,
  });
  const documents = await verifyMdocDeviceResponseStrict({
    deviceResponseCbor: params.deviceResponseCbor,
    sessionTranscriptCbor: transcript,
    issuerPublicJwk: params.issuerPublicJwk,
    nowRfc3339: params.nowRfc3339 ?? new Date(nowSec * 1000).toISOString(),
    allowedClaims: params.session.allowed_claims,
  });
  return { session: updatedSession, documents };
}

/**
 * Isolates statutory Individual Number (My Number) claims so raw numbers NEVER enter LLM context.
 */
export function redactSensitiveMdocClaimsForLlm(
  documents: VerifiedMdocDocument[],
  nowSec = Math.floor(Date.now() / 1000),
): RedactedMdocResult {
  const isolatedPii: IsolatedPiiRecord[] = [];
  const redactedDocuments = documents.map((doc) => {
    const safeClaims: Record<string, Record<string, unknown>> = {};
    let redactedCount = 0;
    for (const [ns, nsClaims] of Object.entries(doc.claims)) {
      const safeNs: Record<string, unknown> = {};
      for (const [claimName, val] of Object.entries(nsClaims)) {
        if (isIndividualNumberClaim(claimName)) {
          const vaultRef = `pii_${randomHex(12)}`;
          isolatedPii.push({
            vault_ref: vaultRef,
            namespace: ns,
            claim_name: claimName,
            doc_type: doc.doc_type,
            value: val,
            isolated_at: nowSec,
          });
          safeNs[claimName] = {
            redacted: true,
            reason: 'statutory_pii_isolated_from_llm',
            vault_ref: vaultRef,
          };
          redactedCount++;
        } else {
          safeNs[claimName] = val;
        }
      }
      safeClaims[ns] = safeNs;
    }
    return {
      doc_type: doc.doc_type,
      claims: safeClaims,
      ...(doc.valid_from ? { valid_from: doc.valid_from } : {}),
      ...(doc.valid_until ? { valid_until: doc.valid_until } : {}),
      redacted_claim_count: redactedCount,
    };
  });
  return { redacted_documents: redactedDocuments, isolated_pii: isolatedPii };
}

/**
 * Holder-side AI Agent pre-flight triage for incoming `oid4vp.request` envelopes.
 * Rejects unsigned or unauthorized Individual Number requests automatically and prepares
 * a safe escalation summary for the human Principal's Android/iOS Digital Credentials API wallet.
 */
export function triageIncomingOid4vpRequest(
  payload: unknown,
): Oid4vpHolderTriageResult | null {
  if (!payload || typeof payload !== 'object') return null;
  const obj = payload as Record<string, unknown>;
  const reqObj =
    obj.kind === 'oid4vp.request' && obj.body && typeof obj.body === 'object'
      ? (obj.body as Record<string, unknown>)
      : obj.kind === 'oid4vp.request'
        ? obj
        : null;
  if (!reqObj) return null;

  // Support both snake_case (schema) and camelCase (Android/iOS JSON)
  const protocol = String(reqObj.protocol ?? 'openid4vp-v1-unsigned');
  const clientId = String(reqObj.client_id ?? reqObj.clientId ?? '');
  const dcqlJson = String(reqObj.dcql_query_json ?? reqObj.dcqlQueryJson ?? '');
  const signedJwt = (reqObj.signed_request_jwt ?? reqObj.signedRequestJwt) as string | undefined;
  const rawBasis = (reqObj.statutory_basis ?? reqObj.statutoryBasis) as Record<string, unknown> | undefined;
  const statutoryBasis: StatutoryBasis | undefined = rawBasis
    ? {
        law_name: String(rawBasis.law_name ?? rawBasis.lawName ?? ''),
        provision: String(rawBasis.provision ?? ''),
        purpose: String(rawBasis.purpose ?? ''),
        authorized_verifier_id: String(rawBasis.authorized_verifier_id ?? rawBasis.authorizedVerifierId ?? ''),
      }
    : undefined;
  const isSigned = protocol === 'openid4vp-v1-signed' && typeof signedJwt === 'string' && signedJwt.trim().length > 0;

  let requestsMyNum = false;
  try {
    const parsed = JSON.parse(dcqlJson) as { credentials?: Array<{ claims?: Array<{ path?: unknown[] }> }> };
    for (const c of parsed?.credentials ?? []) {
      for (const cl of c?.claims ?? []) {
        if (Array.isArray(cl.path) && typeof cl.path[1] === 'string' && isIndividualNumberClaim(cl.path[1])) {
          requestsMyNum = true;
        }
      }
    }
  } catch {
    // handled by validateOid4vpDcqlPolicy below
  }

  try {
    const claims = validateOid4vpDcqlPolicy(dcqlJson, {
      isSignedRequest: isSigned,
      statutoryBasis,
    });
    return {
      policy_valid: true,
      protocol,
      client_id: clientId,
      is_signed_request: isSigned,
      requested_claims: claims,
      requests_individual_number: claims.some((c) => isIndividualNumberClaim(c.claim_name)),
      has_statutory_basis: Boolean(statutoryBasis),
      escalation_required: true,
      action_hint: 'escalate_to_mobile_digital_credentials_api',
    };
  } catch (err) {
    return {
      policy_valid: false,
      rejection_reason: err instanceof Error ? err.message : String(err),
      protocol,
      client_id: clientId,
      is_signed_request: isSigned,
      requested_claims: [],
      requests_individual_number: requestsMyNum,
      has_statutory_basis: Boolean(statutoryBasis),
      escalation_required: true,
      action_hint: 'reject_policy_violation',
    };
  }
}
