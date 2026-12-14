// SPDX-License-Identifier: MIT OR Apache-2.0
// OpenID4VP + ISO/IEC 18013-5 (mDOC / mDL) verification, ECDH-ES JWE decryption,
// x5chain X.509 PKIX validation, My Number statutory guard, one-time Verifier session,
// and W3C Digital Credentials API bridge for TypeScript / Browser / Node.js SDKs.

import { base64UrlDecode, base64UrlEncode, concatBytes, toArrayBuffer } from './cose-envelope.js';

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
  protocol: string;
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

export interface JsonWebKeyWithKid extends JsonWebKey {
  kid?: string;
}

export interface EphemeralP256JweKeyPair {
  kid: string;
  publicJwk: JsonWebKeyWithKid;
  privateJwk: JsonWebKeyWithKid;
}

export interface VerifiedMdocDocument {
  doc_type: string;
  claims: Record<string, Record<string, unknown>>;
  issuer_cert_chain_der: Uint8Array[];
  device_key_jwk: JsonWebKey | null;
  valid_from: string | null;
  valid_until: string | null;
  status?: unknown;
}

export interface Oid4vpVerifierSession {
  /** Omitted for previously issued sessions using the original Send handover. */
  handover?: 'dc_api';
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

// ============================================================================
// 1. Data Minimization & Japanese Individual Number (My Number) Statutory Guard
// ============================================================================

export function validateStatutoryBasis(basis: StatutoryBasis): void {
  if (
    !basis.law_name?.trim() ||
    !basis.provision?.trim() ||
    !basis.purpose?.trim() ||
    !basis.authorized_verifier_id?.trim()
  ) {
    throw new Error('statutory_basis fields must be non-empty');
  }
}

export function isIndividualNumberClaim(claimName: string): boolean {
  const trimmed = claimName.trim();
  if (trimmed.includes('個人番号') || trimmed.includes('マイナンバー')) {
    return true;
  }
  const snake = trimmed.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase().replace(/[-.]/g, '_');
  const leaf = snake.includes(':') ? snake.slice(snake.lastIndexOf(':') + 1) : snake;
  const compact = leaf.replace(/_/g, '');
  return (
    leaf === 'individual_number' ||
    leaf === 'my_number' ||
    leaf === 'personal_number' ||
    leaf === 'kojin_bango' ||
    compact === 'individualnumber' ||
    compact === 'mynumber' ||
    compact === 'personalnumber' ||
    compact === 'kojinbango' ||
    leaf.endsWith('_individual_number') ||
    leaf.endsWith('_my_number') ||
    leaf.endsWith('_personal_number') ||
    leaf.endsWith('_kojin_bango')
  );
}

export function buildStrictDcqlQuery(
  queryId: string,
  docType: string,
  claims: DcqlClaimSpec[],
  statutoryBasis?: StatutoryBasis | null,
): string {
  if (!claims || claims.length === 0) {
    throw new Error('dcql_query must explicitly list at least one claim');
  }
  const hasMyNumber = claims.some((c) => isIndividualNumberClaim(c.claim_name));
  if (hasMyNumber) {
    if (!statutoryBasis) {
      throw new Error('individual_number claim requires explicit statutory_basis');
    }
    validateStatutoryBasis(statutoryBasis);
  }
  return JSON.stringify({
    credentials: [
      {
        id: queryId,
        format: 'mso_mdoc',
        meta: { doctype_value: docType },
        claims: claims.map((c) => ({ path: [c.namespace, c.claim_name] })),
      },
    ],
  });
}

export function validateDcqlPolicy(
  dcqlJson: string,
  isSignedRequest: boolean,
  statutoryBasis?: StatutoryBasis | null,
): DcqlClaimSpec[] {
  const parsed = JSON.parse(dcqlJson) as { credentials?: Array<{ claims?: Array<{ path?: unknown[] }> }> };
  if (!Array.isArray(parsed.credentials) || parsed.credentials.length === 0) {
    throw new Error('dcql_query missing non-empty credentials array');
  }
  const out: DcqlClaimSpec[] = [];
  for (const cred of parsed.credentials) {
    if (!Array.isArray(cred.claims) || cred.claims.length === 0) {
      throw new Error('dcql_query must explicitly specify non-empty claims');
    }
    for (const c of cred.claims) {
      if (!Array.isArray(c.path) || c.path.length < 2) {
        throw new Error('mdoc dcql claim path must contain [namespace, claim_name]');
      }
      if (!c.path.every((seg) => typeof seg === 'string' && seg.trim().length > 0)) {
        throw new Error('dcql claim path entries must be non-empty strings');
      }
      const pathStrs = c.path as string[];
      if (pathStrs.some((seg) => seg.includes('*'))) {
        throw new Error('Wildcard claims are forbidden in strict DCQL queries');
      }
      const [ns, name] = pathStrs;
      if (pathStrs.some((seg) => isIndividualNumberClaim(seg))) {
        if (!isSignedRequest) {
          throw new Error('individual_number cannot be requested in an unsigned OID4VP request');
        }
        if (!statutoryBasis) {
          throw new Error('individual_number request rejected: missing statutory_basis');
        }
        validateStatutoryBasis(statutoryBasis);
      }
      out.push({ namespace: ns, claim_name: name });
    }
  }
  return out;
}

// ============================================================================
// 2. Minimal CBOR Codec Supporting Tag 18 / Tag 24 / Tag 0 / Null / Bool
// ============================================================================

export class CborTag {
  constructor(
    public readonly tag: number,
    public readonly value: unknown,
  ) {}
}

function encodeCborHeader(major: number, len: number): Uint8Array {
  const mt = major << 5;
  if (len < 24) return new Uint8Array([mt | len]);
  if (len <= 0xff) return new Uint8Array([mt | 24, len]);
  if (len <= 0xffff) return new Uint8Array([mt | 25, len >> 8, len & 0xff]);
  return new Uint8Array([
    mt | 26,
    (len >>> 24) & 0xff,
    (len >>> 16) & 0xff,
    (len >>> 8) & 0xff,
    len & 0xff,
  ]);
}

export function encodeMdocCbor(value: unknown): Uint8Array {
  if (value === null || value === undefined) return new Uint8Array([0xf6]);
  if (value === false) return new Uint8Array([0xf4]);
  if (value === true) return new Uint8Array([0xf5]);
  if (value instanceof CborTag) {
    return concatBytes(encodeCborHeader(6, value.tag), encodeMdocCbor(value.value));
  }
  if (typeof value === 'number') {
    if (!Number.isInteger(value)) throw new Error('Non-integer CBOR numbers not supported');
    if (value >= 0) return encodeCborHeader(0, value);
    return encodeCborHeader(1, -1 - value);
  }
  if (typeof value === 'string') {
    const utf8 = new TextEncoder().encode(value);
    return concatBytes(encodeCborHeader(3, utf8.length), utf8);
  }
  if (value instanceof Uint8Array) {
    return concatBytes(encodeCborHeader(2, value.length), value);
  }
  if (Array.isArray(value)) {
    return concatBytes(encodeCborHeader(4, value.length), ...value.map(encodeMdocCbor));
  }
  if (value instanceof Map) {
    const parts: Uint8Array[] = [encodeCborHeader(5, value.size)];
    for (const [k, v] of value.entries()) {
      parts.push(encodeMdocCbor(k), encodeMdocCbor(v));
    }
    return concatBytes(...parts);
  }
  throw new Error(`Unsupported mDOC CBOR value type: ${typeof value}`);
}

const MAX_MDOC_CBOR_DEPTH = 32;

function decodeMdocCborAt(buf: Uint8Array, offset: number, depth = 0): { value: unknown; next: number } {
  if (depth > MAX_MDOC_CBOR_DEPTH) throw new Error('CBOR nesting exceeds maximum depth');
  if (offset >= buf.length) throw new Error('Unexpected end of CBOR');
  const first = buf[offset];
  const major = first >> 5;
  const ai = first & 0x1f;
  let pos = offset + 1;
  let arg = ai;
  if (ai === 24) {
    if (pos + 1 > buf.length) throw new Error('Truncated CBOR 1-byte arg');
    arg = buf[pos++];
  } else if (ai === 25) {
    if (pos + 2 > buf.length) throw new Error('Truncated CBOR 2-byte arg');
    arg = (buf[pos] << 8) | buf[pos + 1];
    pos += 2;
  } else if (ai === 26) {
    if (pos + 4 > buf.length) throw new Error('Truncated CBOR 4-byte arg');
    arg = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    pos += 4;
  } else if (ai === 27) {
    if (pos + 8 > buf.length) throw new Error('Truncated CBOR 8-byte arg');
    const hi = ((buf[pos] << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]) >>> 0;
    const lo = ((buf[pos + 4] << 24) | (buf[pos + 5] << 16) | (buf[pos + 6] << 8) | buf[pos + 7]) >>> 0;
    arg = hi * 2 ** 32 + lo;
    pos += 8;
  } else if (ai > 27) {
    throw new Error('Indefinite-length CBOR is not permitted');
  }

  switch (major) {
    case 0:
      return { value: arg, next: pos };
    case 1:
      return { value: -1 - arg, next: pos };
    case 2: {
      if (pos + arg > buf.length) throw new Error('Truncated CBOR byte string');
      return { value: buf.slice(pos, pos + arg), next: pos + arg };
    }
    case 3: {
      if (pos + arg > buf.length) throw new Error('Truncated CBOR text string');
      return { value: new TextDecoder().decode(buf.slice(pos, pos + arg)), next: pos + arg };
    }
    case 4: {
      const arr: unknown[] = [];
      let cur = pos;
      for (let i = 0; i < arg; i++) {
        const item = decodeMdocCborAt(buf, cur, depth + 1);
        arr.push(item.value);
        cur = item.next;
      }
      return { value: arr, next: cur };
    }
    case 5: {
      const map = new Map<unknown, unknown>();
      let cur = pos;
      for (let i = 0; i < arg; i++) {
        const k = decodeMdocCborAt(buf, cur, depth + 1);
        const v = decodeMdocCborAt(buf, k.next, depth + 1);
        if (map.has(k.value)) throw new Error('Duplicate CBOR map key');
        map.set(k.value, v.value);
        cur = v.next;
      }
      return { value: map, next: cur };
    }
    case 6: {
      const inner = decodeMdocCborAt(buf, pos, depth + 1);
      return { value: new CborTag(arg, inner.value), next: inner.next };
    }
    case 7: {
      if (ai === 20) return { value: false, next: pos };
      if (ai === 21) return { value: true, next: pos };
      if (ai === 22) return { value: null, next: pos };
      throw new Error(`Unsupported CBOR simple value: ${ai}`);
    }
    default:
      throw new Error('Invalid CBOR major type');
  }
}

export function decodeMdocCborExact(buf: Uint8Array): unknown {
  const res = decodeMdocCborAt(buf, 0, 0);
  if (res.next !== buf.length) {
    throw new Error('Trailing bytes after CBOR payload');
  }
  return res.value;
}

// ============================================================================
// 3. ECDH-ES + Concat KDF (SHA-256) + A128GCM/A256GCM JWE
// ============================================================================

async function concatKdfSha256(
  z: Uint8Array,
  algId: Uint8Array,
  apu: Uint8Array,
  apv: Uint8Array,
  keyDataLenBits: number,
): Promise<Uint8Array> {
  const u32be = (n: number): Uint8Array =>
    new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
  const input = concatBytes(
    u32be(1),
    z,
    u32be(algId.length),
    algId,
    u32be(apu.length),
    apu,
    u32be(apv.length),
    apv,
    u32be(keyDataLenBits),
  );
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(input)));
  return digest.slice(0, keyDataLenBits / 8);
}

export async function generateEphemeralP256JweKey(kid = 'send-oid4vp-1'): Promise<EphemeralP256JweKeyPair> {
  const kp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const pub = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const priv = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const publicJwk: JsonWebKeyWithKid = { kty: 'EC', crv: 'P-256', x: pub.x, y: pub.y, kid };
  const privateJwk: JsonWebKeyWithKid = { kty: 'EC', crv: 'P-256', x: priv.x, y: priv.y, d: priv.d, kid };
  return { kid, publicJwk, privateJwk };
}

export async function encryptJweCompactEcdhEs(
  recipientPublicJwk: JsonWebKeyWithKid,
  plaintext: Uint8Array,
  enc: 'A128GCM' | 'A256GCM' = 'A256GCM',
): Promise<string> {
  if (recipientPublicJwk.kty !== 'EC' || recipientPublicJwk.crv !== 'P-256') {
    throw new Error('Expected EC P-256 recipient JWK');
  }
  const ephKp = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const ephPub = await crypto.subtle.exportKey('jwk', ephKp.publicKey);
  const recipientKey = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: recipientPublicJwk.x, y: recipientPublicJwk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'ECDH', public: recipientKey }, ephKp.privateKey, 256),
  );
  const cekBytes = await concatKdfSha256(
    sharedBits,
    new TextEncoder().encode(enc),
    new Uint8Array(0),
    new Uint8Array(0),
    enc === 'A128GCM' ? 128 : 256,
  );
  const header: Record<string, unknown> = {
    alg: 'ECDH-ES',
    enc,
    epk: { kty: 'EC', crv: 'P-256', x: ephPub.x, y: ephPub.y },
  };
  if (recipientPublicJwk.kid) header.kid = recipientPublicJwk.kid;
  const protectedB64 = base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const aesKey = await crypto.subtle.importKey('raw', toArrayBuffer(cekBytes), 'AES-GCM', false, ['encrypt']);
  const ctAndTag = new Uint8Array(
    await crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: toArrayBuffer(new TextEncoder().encode(protectedB64)),
      },
      aesKey,
      toArrayBuffer(plaintext),
    ),
  );
  const ct = ctAndTag.slice(0, ctAndTag.length - 16);
  const tag = ctAndTag.slice(ctAndTag.length - 16);
  return `${protectedB64}..${base64UrlEncode(iv)}.${base64UrlEncode(ct)}.${base64UrlEncode(tag)}`;
}

export async function decryptJweCompactEcdhEs(
  recipientPrivateJwk: JsonWebKey,
  jweCompact: string,
): Promise<Uint8Array> {
  const parts = jweCompact.split('.');
  if (parts.length !== 5) throw new Error('Expected 5-part compact JWE');
  const [protectedB64, encKeyB64, ivB64, ctB64, tagB64] = parts;
  if (encKeyB64 !== '') {
    throw new Error('ECDH-ES direct JWE must have empty encrypted key segment');
  }
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(protectedB64))) as {
    alg?: string;
    enc?: string;
    epk?: { kty?: string; crv?: string; x?: string; y?: string };
    apu?: string;
    apv?: string;
  };
  if (header.alg !== 'ECDH-ES') throw new Error(`Unsupported JWE alg: ${header.alg}`);
  const keyLenBits = header.enc === 'A128GCM' ? 128 : header.enc === 'A256GCM' ? 256 : 0;
  if (!keyLenBits) throw new Error(`Unsupported JWE enc: ${header.enc}`);
  if (header.epk?.kty !== 'EC' || header.epk?.crv !== 'P-256' || !header.epk?.x || !header.epk?.y) {
    throw new Error('Missing or invalid JWE P-256 epk');
  }

  const privKey = await crypto.subtle.importKey(
    'jwk',
    {
      kty: 'EC',
      crv: 'P-256',
      x: recipientPrivateJwk.x,
      y: recipientPrivateJwk.y,
      d: recipientPrivateJwk.d,
    },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const epk = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: header.epk.x, y: header.epk.y },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = new Uint8Array(
    await crypto.subtle.deriveBits({ name: 'ECDH', public: epk }, privKey, 256),
  );
  const apu = header.apu ? base64UrlDecode(header.apu) : new Uint8Array(0);
  const apv = header.apv ? base64UrlDecode(header.apv) : new Uint8Array(0);
  const cekBytes = await concatKdfSha256(
    sharedBits,
    new TextEncoder().encode(header.enc!),
    apu,
    apv,
    keyLenBits,
  );
  const iv = base64UrlDecode(ivB64);
  const ct = base64UrlDecode(ctB64);
  const tag = base64UrlDecode(tagB64);
  if (iv.length !== 12 || tag.length !== 16) throw new Error('Invalid JWE IV or tag length');
  const aesKey = await crypto.subtle.importKey('raw', toArrayBuffer(cekBytes), 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt(
    {
      name: 'AES-GCM',
      iv: toArrayBuffer(iv),
      additionalData: toArrayBuffer(new TextEncoder().encode(protectedB64)),
    },
    aesKey,
    toArrayBuffer(concatBytes(ct, tag)),
  );
  return new Uint8Array(plain);
}

// ============================================================================
// 4. X.509v3 DER Parser & PKIX x5chain Validation (WebCrypto ECDSA P-256)
// ============================================================================

const OID_ECDSA_SHA256 = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
const OID_EC_PUBLIC_KEY = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
const OID_SECP256R1 = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
const OID_BASIC_CONSTRAINTS = new Uint8Array([0x55, 0x1d, 0x13]);
const OID_KEY_USAGE = new Uint8Array([0x55, 0x1d, 0x0f]);
const OID_SUBJECT_KEY_IDENTIFIER = new Uint8Array([0x55, 0x1d, 0x0e]);
const OID_EXTENDED_KEY_USAGE = new Uint8Array([0x55, 0x1d, 0x25]);
const OID_MDL_DS = new Uint8Array([0x28, 0x81, 0x8c, 0x5d, 0x05, 0x01, 0x02]); // 1.0.18013.5.1.2

type MdocSignerPurpose = 'mdoc-document' | 'mdoc-status';

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

interface DerTlv {
  tag: number;
  raw: Uint8Array;
  value: Uint8Array;
  next: number;
}

function readDerTlv(buf: Uint8Array, offset: number): DerTlv {
  if (offset + 2 > buf.length) throw new Error('Truncated DER TLV');
  const tag = buf[offset];
  const lenByte = buf[offset + 1];
  let len: number;
  let hdrLen: number;
  if ((lenByte & 0x80) === 0) {
    len = lenByte;
    hdrLen = 2;
  } else {
    const octets = lenByte & 0x7f;
    if (octets === 0 || octets > 4 || offset + 2 + octets > buf.length) {
      throw new Error('Invalid DER length');
    }
    len = 0;
    for (let i = 0; i < octets; i++) {
      len = len * 256 + buf[offset + 2 + i];
      if (len > buf.length) throw new Error('DER TLV extends past buffer');
    }
    if (len < 128) throw new Error('Non-canonical DER length');
    hdrLen = 2 + octets;
  }
  const end = offset + hdrLen + len;
  if (end > buf.length) throw new Error('DER TLV extends past buffer');
  return {
    tag,
    raw: buf.slice(offset, end),
    value: buf.slice(offset + hdrLen, end),
    next: end,
  };
}

function expectDerTlv(buf: Uint8Array, offset: number, expectedTag: number): DerTlv {
  const tlv = readDerTlv(buf, offset);
  if (tlv.tag !== expectedTag) {
    throw new Error(`Unexpected DER tag 0x${tlv.tag.toString(16)}, expected 0x${expectedTag.toString(16)}`);
  }
  return tlv;
}

function parseAsn1TimeToUnix(tlv: DerTlv): number {
  const s = new TextDecoder().decode(tlv.value);
  if (tlv.tag === 0x17) {
    if (!/^\d{12}Z$/.test(s)) throw new Error('Invalid UTCTime');
    const yy = Number(s.slice(0, 2));
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    const iso = `${year}-${s.slice(2, 4)}-${s.slice(4, 6)}T${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`;
    return Math.floor(Date.parse(iso) / 1000);
  }
  if (tlv.tag === 0x18) {
    if (!/^\d{14}Z$/.test(s)) throw new Error('Invalid GeneralizedTime');
    const iso = `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`;
    return Math.floor(Date.parse(iso) / 1000);
  }
  throw new Error('Expected ASN.1 UTCTime or GeneralizedTime');
}

function derEcdsaSigToRaw64(derSig: Uint8Array): Uint8Array {
  const seq = expectDerTlv(derSig, 0, 0x30);
  if (seq.next !== derSig.length) throw new Error('Trailing bytes after DER ECDSA signature');
  const rTlv = expectDerTlv(seq.value, 0, 0x02);
  const sTlv = expectDerTlv(seq.value, rTlv.next, 0x02);
  if (sTlv.next !== seq.value.length) throw new Error('Trailing bytes inside DER ECDSA signature');
  const toFixed32 = (v: Uint8Array): Uint8Array => {
    if (v.length === 0 || (v[0] & 0x80) !== 0) {
      throw new Error('Invalid negative or empty ASN.1 ECDSA integer');
    }
    if (v.length > 1 && v[0] === 0 && (v[1] & 0x80) === 0) {
      throw new Error('Non-minimal DER ASN.1 integer padding');
    }
    const trimmed = v[0] === 0 ? v.slice(1) : v;
    if (trimmed.length > 32) throw new Error('ECDSA integer exceeds 32 bytes');
    const out = new Uint8Array(32);
    out.set(trimmed, 32 - trimmed.length);
    return out;
  };
  return concatBytes(toFixed32(rTlv.value), toFixed32(sTlv.value));
}

interface ParsedX509Cert {
  rawDer: Uint8Array;
  tbsDer: Uint8Array;
  sigAlgOid: Uint8Array;
  signatureDer: Uint8Array;
  issuerDer: Uint8Array;
  subjectDer: Uint8Array;
  notBeforeUnix: number;
  notAfterUnix: number;
  p256Jwk: JsonWebKey | null;
  isCa: boolean;
  pathLenConstraint: number | null;
  keyCertSign: boolean | null;
  digitalSignature: boolean | null;
  subjectKeyIdentifier?: Uint8Array;
}

function parseDerNonNegativeInt(val: Uint8Array): number {
  if (val.length === 0 || (val[0] & 0x80) !== 0) {
    throw new Error('Invalid negative or empty DER INTEGER');
  }
  const digits = val.length > 1 && val[0] === 0x00 ? val.slice(1) : val;
  if (val.length > 1 && val[0] === 0x00 && (val[1] & 0x80) === 0) {
    throw new Error('Non-canonical DER INTEGER leading zero');
  }
  if (digits.length > 4) {
    throw new Error('DER INTEGER exceeds 32-bit range');
  }
  let out = 0;
  for (const b of digits) out = (out * 256) + b;
  return out;
}

function parseX509Der(der: Uint8Array, purpose?: MdocSignerPurpose): ParsedX509Cert {
  const certSeq = expectDerTlv(der, 0, 0x30);
  if (certSeq.next !== der.length) throw new Error('Trailing bytes after X.509 DER');
  const tbs = expectDerTlv(certSeq.value, 0, 0x30);
  const sigAlg = expectDerTlv(certSeq.value, tbs.next, 0x30);
  const sigBits = expectDerTlv(certSeq.value, sigAlg.next, 0x03);
  if (sigBits.value.length < 2 || sigBits.value[0] !== 0) {
    throw new Error('Invalid X.509 signatureValue BIT STRING');
  }
  const sigAlgOid = expectDerTlv(sigAlg.value, 0, 0x06).value;
  const signatureDer = sigBits.value.slice(1);

  let pos = 0;
  if (pos < tbs.value.length && tbs.value[pos] === 0xa0) {
    pos = readDerTlv(tbs.value, pos).next;
  }
  pos = expectDerTlv(tbs.value, pos, 0x02).next; // serialNumber
  const tbsSigAlg = expectDerTlv(tbs.value, pos, 0x30); // signature alg
  if (!bytesEqual(tbsSigAlg.raw, sigAlg.raw)) {
    throw new Error('tbsCertificate.signature does not match Certificate.signatureAlgorithm');
  }
  pos = tbsSigAlg.next;
  const issuer = expectDerTlv(tbs.value, pos, 0x30);
  pos = issuer.next;
  const validity = expectDerTlv(tbs.value, pos, 0x30);
  pos = validity.next;
  const nb = readDerTlv(validity.value, 0);
  const na = readDerTlv(validity.value, nb.next);
  const subject = expectDerTlv(tbs.value, pos, 0x30);
  pos = subject.next;
  const spki = expectDerTlv(tbs.value, pos, 0x30);
  pos = spki.next;

  // Parse SPKI for P-256 EC public key
  let p256Jwk: JsonWebKey | null = null;
  const spkiAlg = expectDerTlv(spki.value, 0, 0x30);
  const spkiAlgOid = expectDerTlv(spkiAlg.value, 0, 0x06);
  if (bytesEqual(spkiAlgOid.value, OID_EC_PUBLIC_KEY) && spkiAlgOid.next < spkiAlg.value.length) {
    const curveOid = expectDerTlv(spkiAlg.value, spkiAlgOid.next, 0x06);
    if (bytesEqual(curveOid.value, OID_SECP256R1)) {
      const pubBits = expectDerTlv(spki.value, spkiAlg.next, 0x03);
      if (pubBits.value.length === 66 && pubBits.value[0] === 0x00 && pubBits.value[1] === 0x04) {
        p256Jwk = {
          kty: 'EC',
          crv: 'P-256',
          x: base64UrlEncode(pubBits.value.slice(2, 34)),
          y: base64UrlEncode(pubBits.value.slice(34, 66)),
        };
      }
    }
  }

  let isCa = false;
  let pathLenConstraint: number | null = null;
  let keyCertSign: boolean | null = null;
  let digitalSignature: boolean | null = null;
  let subjectKeyIdentifier: Uint8Array | undefined;
  while (pos < tbs.value.length) {
    const field = readDerTlv(tbs.value, pos);
    pos = field.next;
    if (field.tag === 0xa3) {
      const extsSeq = expectDerTlv(field.value, 0, 0x30);
      const seenOids: Uint8Array[] = [];
      let epos = 0;
      while (epos < extsSeq.value.length) {
        const ext = expectDerTlv(extsSeq.value, epos, 0x30);
        epos = ext.next;
        const oid = expectDerTlv(ext.value, 0, 0x06);
        if (seenOids.some((s) => bytesEqual(s, oid.value))) {
          throw new Error('Duplicate X.509 extension OID');
        }
        seenOids.push(oid.value);
        let cur = oid.next;
        let critical = false;
        if (cur < ext.value.length && ext.value[cur] === 0x01) {
          const critBool = expectDerTlv(ext.value, cur, 0x01);
          critical = critBool.value.length > 0 && critBool.value[0] !== 0;
          cur = critBool.next;
        }
        const octets = expectDerTlv(ext.value, cur, 0x04);
        if (octets.next !== ext.value.length) {
          throw new Error('Trailing bytes in X.509 Extension');
        }
        if (bytesEqual(oid.value, OID_BASIC_CONSTRAINTS)) {
          const bcSeq = expectDerTlv(octets.value, 0, 0x30);
          if (bcSeq.next !== octets.value.length) {
            throw new Error('Trailing bytes in BasicConstraints');
          }
          let bcPos = 0;
          if (bcPos < bcSeq.value.length && bcSeq.value[bcPos] === 0x01) {
            const caBool = expectDerTlv(bcSeq.value, bcPos, 0x01);
            isCa = caBool.value.length > 0 && caBool.value[0] !== 0;
            bcPos = caBool.next;
          }
          if (bcPos < bcSeq.value.length && bcSeq.value[bcPos] === 0x02) {
            const plInt = expectDerTlv(bcSeq.value, bcPos, 0x02);
            pathLenConstraint = parseDerNonNegativeInt(plInt.value);
            bcPos = plInt.next;
          }
          if (bcPos !== bcSeq.value.length) {
            throw new Error('Unexpected trailing fields in BasicConstraints');
          }
        } else if (bytesEqual(oid.value, OID_KEY_USAGE)) {
          const kuBits = expectDerTlv(octets.value, 0, 0x03);
          if (kuBits.next !== octets.value.length || kuBits.value.length === 0 || kuBits.value[0] > 7) {
            throw new Error('Invalid KeyUsage BIT STRING');
          }
          if (kuBits.value.length >= 2) {
            digitalSignature = (kuBits.value[1] & 0x80) !== 0;
            keyCertSign = (kuBits.value[1] & 0x04) !== 0;
          }
        } else if (bytesEqual(oid.value, OID_SUBJECT_KEY_IDENTIFIER)) {
          subjectKeyIdentifier = expectDerTlv(octets.value, 0, 0x04).value;
        } else if (purpose && bytesEqual(oid.value, OID_EXTENDED_KEY_USAGE)) {
          const usages = expectDerTlv(octets.value, 0, 0x30);
          if (usages.next !== octets.value.length) throw new Error('Trailing bytes in ExtendedKeyUsage');
          let hasMdlDs = false;
          for (let pos = 0; pos < usages.value.length;) {
            const usage = expectDerTlv(usages.value, pos, 0x06);
            hasMdlDs ||= bytesEqual(usage.value, OID_MDL_DS);
            pos = usage.next;
          }
          // Status signers currently use KeyUsage without an assigned status-signing EKU.
          if (purpose !== 'mdoc-document' || !hasMdlDs) {
            throw new Error('ExtendedKeyUsage does not permit this mdoc signing purpose');
          }
        } else if (critical) {
          throw new Error('Unsupported critical X.509 extension');
        }
      }
    }
  }

  return {
    rawDer: der,
    tbsDer: tbs.raw,
    sigAlgOid,
    signatureDer,
    issuerDer: issuer.raw,
    subjectDer: subject.raw,
    notBeforeUnix: parseAsn1TimeToUnix(nb),
    notAfterUnix: parseAsn1TimeToUnix(na),
    p256Jwk,
    isCa,
    pathLenConstraint,
    keyCertSign,
    digitalSignature,
    subjectKeyIdentifier,
  };
}

export function mdocAuthorityKeyIdentifier(certDer: Uint8Array): string | undefined {
  const ski = parseX509Der(certDer).subjectKeyIdentifier;
  return ski && base64UrlEncode(ski);
}

async function verifyX509Signature(child: ParsedX509Cert, parent: ParsedX509Cert): Promise<boolean> {
  if (!bytesEqual(child.sigAlgOid, OID_ECDSA_SHA256) || !parent.p256Jwk) return false;
  const key = await crypto.subtle.importKey(
    'jwk',
    parent.p256Jwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const rawSig = derEcdsaSigToRaw64(child.signatureDer);
  return crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    toArrayBuffer(rawSig),
    toArrayBuffer(child.tbsDer),
  );
}

export function validateIacaRoot(der: Uint8Array, nowSec = Math.floor(Date.now() / 1000)): void {
  const cert = parseX509Der(der);
  if (!cert.isCa || cert.keyCertSign === false || nowSec < cert.notBeforeUnix || nowSec > cert.notAfterUnix) {
    throw new Error('Invalid or expired IACA trust anchor');
  }
}

export async function verifyX5chainAndExtractLeafP256Jwk(
  certChainDer: Uint8Array[],
  trustedIacaRootsDer: Uint8Array[],
  nowUnixSec: number = Math.floor(Date.now() / 1000),
  purpose?: MdocSignerPurpose,
): Promise<JsonWebKey> {
  if (!certChainDer || certChainDer.length === 0) {
    throw new Error('Missing x5chain certificates in mdoc issuerAuth');
  }
  if (!trustedIacaRootsDer || trustedIacaRootsDer.length === 0) {
    throw new Error('Trusted IACA root store must not be empty');
  }
  if (certChainDer.length > 8) {
    throw new Error('x5chain depth exceeds maximum (8)');
  }

  const chain = certChainDer.map((cert, index) => parseX509Der(cert, index === 0 ? purpose : undefined));
  const roots = trustedIacaRootsDer.map((cert) => parseX509Der(cert));
  const checkValid = (c: ParsedX509Cert): boolean =>
    nowUnixSec >= c.notBeforeUnix && nowUnixSec <= c.notAfterUnix;

  if (!checkValid(chain[0])) throw new Error('Leaf certificate expired or not yet valid');
  if (chain[0].isCa || chain[0].digitalSignature === false) {
    throw new Error('Leaf certificate violates end-entity BasicConstraints or digitalSignature KeyUsage');
  }
  if (!chain[0].p256Jwk) throw new Error('Leaf certificate public key is not P-256 EC');

  let anchored = false;
  for (let i = 0; i < chain.length; i++) {
    const cur = chain[i];
    if (!checkValid(cur)) throw new Error('Certificate in x5chain expired or not yet valid');

    if (i > 0 && roots.some((r) => bytesEqual(r.rawDer, cur.rawDer))) {
      if (!cur.isCa || cur.keyCertSign === false) {
        throw new Error('Trust anchor certificate lacks CA BasicConstraints or keyCertSign');
      }
      if (cur.pathLenConstraint !== null && (i - 1) > cur.pathLenConstraint) {
        throw new Error('x5chain exceeds root pathLenConstraint');
      }
      anchored = true;
      break;
    }
    for (const root of roots) {
      if (!root.isCa || root.keyCertSign === false) continue;
      if (root.pathLenConstraint !== null && i > root.pathLenConstraint) continue;
      if (
        bytesEqual(cur.issuerDer, root.subjectDer) &&
        checkValid(root) &&
        (await verifyX509Signature(cur, root))
      ) {
        anchored = true;
        break;
      }
    }
    if (anchored) break;

    const parent = chain[i + 1];
    if (!parent) break;
    if (!parent.isCa || parent.keyCertSign === false) {
      throw new Error('Intermediate certificate lacks CA BasicConstraints or keyCertSign');
    }
    if (parent.pathLenConstraint !== null && i > parent.pathLenConstraint) {
      throw new Error('x5chain exceeds intermediate pathLenConstraint');
    }
    if (!bytesEqual(cur.issuerDer, parent.subjectDer)) {
      throw new Error('x5chain issuer/subject mismatch');
    }
    if (!(await verifyX509Signature(cur, parent))) {
      throw new Error('x5chain signature verification failed');
    }
  }

  if (!anchored) {
    throw new Error('x5chain is not anchored to any trusted IACA root');
  }
  return chain[0].p256Jwk;
}

// ============================================================================
// 5. ISO 18013-5 mDOC DeviceResponse & OID4VP Session Verification
// ============================================================================

export async function buildOid4vpSessionTranscript(
  clientId: string,
  nonce: string,
  jwkThumbprint: string | null,
  origin: string,
): Promise<Uint8Array> {
  return hashOid4vpHandover([clientId, nonce, jwkThumbprint, origin]);
}

/** OpenID4VP 1.0 Appendix B.2.6.1, invocation via redirects. */
export async function buildOid4vpRedirectTranscript(
  clientId: string,
  nonce: string,
  encryptionKey: JsonWebKey,
  responseUri: string,
): Promise<Uint8Array> {
  const thumbprint = base64UrlDecode(await jwkThumbprintSha256(encryptionKey));
  return hashOid4vpHandover([clientId, nonce, thumbprint, responseUri]);
}

/** OpenID4VP 1.0 Appendix B.2.6.2, invocation via the Digital Credentials API. */
export async function buildOid4vpDcApiTranscript(
  origin: string,
  nonce: string,
  encryptionKey: JsonWebKey | null,
): Promise<Uint8Array> {
  const thumbprint = encryptionKey === null ? null :
    base64UrlDecode(await jwkThumbprintSha256(encryptionKey));
  return hashOid4vpHandover([origin, nonce, thumbprint], 'OpenID4VPDCAPIHandover');
}

async function hashOid4vpHandover(info: unknown[], type = 'OpenID4VPHandover'): Promise<Uint8Array> {
  const handoverInfo = encodeMdocCbor(info);
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(handoverInfo)));
  return encodeMdocCbor([null, null, [type, hash]]);
}

export async function deriveBoundNonce(
  verifierDid: string,
  expectedHolderDid: string,
  sessionId: string,
  saltHex: string,
): Promise<string> {
  const input = new TextEncoder().encode(
    `sorane.oid4vp.nonce.v1:${verifierDid}:${expectedHolderDid}:${sessionId}:${saltHex}`,
  );
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(input)));
  return base64UrlEncode(digest);
}

function unwrapTag(val: unknown, expectedTag?: number): unknown {
  if (val instanceof CborTag) {
    if (expectedTag !== undefined && val.tag !== expectedTag) {
      throw new Error(`Expected CBOR tag ${expectedTag}, got ${val.tag}`);
    }
    return val.value;
  }
  return val;
}

function asMap(val: unknown, label: string): Map<unknown, unknown> {
  if (!(val instanceof Map)) throw new Error(`${label} must be a CBOR map`);
  return val;
}

function coseKeyToP256Jwk(val: unknown): JsonWebKey {
  const m = asMap(val, 'COSE_Key');
  if (m.get(1) !== 2 || m.get(-1) !== 1) throw new Error('Only EC2 P-256 COSE_Key is supported');
  const x = m.get(-2);
  const y = m.get(-3);
  if (!(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
    throw new Error('Invalid P-256 COSE_Key coordinates');
  }
  return { kty: 'EC', crv: 'P-256', x: base64UrlEncode(x), y: base64UrlEncode(y) };
}

async function verifyCoseSign1Array(
  coseVal: unknown,
  detachedPayload: Uint8Array | null,
  pubJwk: JsonWebKey,
): Promise<{ payload: Uint8Array; unprotected: Map<unknown, unknown> }> {
  const arr = unwrapTag(coseVal, 18);
  if (!Array.isArray(arr) || arr.length !== 4) throw new Error('Invalid COSE_Sign1 structure');
  const [prot, unprot, payloadVal, sig] = arr;
  if (!(prot instanceof Uint8Array) || !(sig instanceof Uint8Array)) {
    throw new Error('COSE_Sign1 protected header and signature must be bytes');
  }
  const protMap = asMap(decodeMdocCborExact(prot), 'COSE_Sign1 protected');
  if (protMap.get(1) !== -7) throw new Error('Only ES256 (alg -7) COSE_Sign1 is supported');

  let payloadBytes: Uint8Array;
  if (detachedPayload !== null) {
    if (payloadVal !== null) {
      throw new Error('COSE_Sign1 must have null payload when detached payload is required');
    }
    payloadBytes = detachedPayload;
  } else if (payloadVal instanceof Uint8Array) {
    payloadBytes = payloadVal;
  } else {
    throw new Error('COSE_Sign1 missing payload');
  }

  const sigStructure = encodeMdocCbor(['Signature1', prot, new Uint8Array(0), payloadBytes]);
  const key = await crypto.subtle.importKey('jwk', pubJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  const ok = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    toArrayBuffer(sig),
    toArrayBuffer(sigStructure),
  );
  if (!ok) throw new Error('COSE_Sign1 ES256 signature invalid');
  return { payload: payloadBytes, unprotected: asMap(unprot, 'COSE_Sign1 unprotected') };
}

/** Authenticate a status CWT against the mdoc's IACA before reading its claims. */
export async function verifyMdocStatusCwt(
  cwt: Uint8Array,
  contentType: string,
  iaca: Uint8Array,
  nowSec: number,
): Promise<Map<unknown, unknown>> {
  const cose = decodeMdocCborExact(cwt);
  const arr = unwrapTag(cose, 18);
  if (!Array.isArray(arr) || !(arr[0] instanceof Uint8Array)) throw new Error('Invalid status CWT');
  const headers = asMap(decodeMdocCborExact(arr[0]), 'status CWT protected');
  const type = headers.get(16);
  if (type !== contentType && !(contentType === 'application/statuslist+cwt' && type === 279)) {
    throw new Error('Wrong status CWT content type');
  }
  const x5 = headers.get(33);
  const certs = Array.isArray(x5) ? x5 : [x5];
  if (!certs.every((cert) => cert instanceof Uint8Array)) throw new Error('Invalid status CWT chain');
  const jwk = await verifyX5chainAndExtractLeafP256Jwk(certs, [iaca], nowSec, 'mdoc-status');
  const { payload } = await verifyCoseSign1Array(cose, null, jwk);
  const claims = asMap(decodeMdocCborExact(payload), 'status CWT claims');
  const exp = claims.get(4);
  if (exp !== undefined) {
    if (typeof exp !== 'number' || !Number.isFinite(exp)) {
      throw new Error('Invalid status CWT exp claim');
    }
    if (nowSec >= exp) {
      throw new Error('Status CWT expired');
    }
  }
  const nbf = claims.get(5);
  if (nbf !== undefined) {
    if (typeof nbf !== 'number' || !Number.isFinite(nbf)) {
      throw new Error('Invalid status CWT nbf claim');
    }
    if (nowSec < nbf) {
      throw new Error('Status CWT not yet valid');
    }
  }
  return claims;
}

export function extractX5chainFromDeviceResponse(deviceResponseCbor: Uint8Array): Uint8Array[][] {
  const root = asMap(decodeMdocCborExact(deviceResponseCbor), 'DeviceResponse');
  const docs = root.get('documents');
  if (!Array.isArray(docs)) throw new Error('DeviceResponse missing documents array');
  const allChains: Uint8Array[][] = [];
  for (const docVal of docs) {
    const doc = asMap(docVal, 'Document');
    allChains.push(issuerSignedChain(asMap(doc.get('issuerSigned'), 'issuerSigned')));
  }
  return allChains;
}

function issuerSignedChain(issuerSigned: Map<unknown, unknown>): Uint8Array[] {
  const arr = unwrapTag(issuerSigned.get('issuerAuth'), 18);
  if (!Array.isArray(arr) || arr.length !== 4) throw new Error('Invalid issuerAuth COSE_Sign1');
  const x5 = asMap(arr[1], 'issuerAuth unprotected').get(33);
  if (x5 instanceof Uint8Array) return [x5];
  if (Array.isArray(x5) && x5.every((item) => item instanceof Uint8Array)) return x5;
  return [];
}

export async function verifyMdocDeviceResponse(
  deviceResponseCbor: Uint8Array,
  sessionTranscriptCbor: Uint8Array,
  issuerPublicJwk: JsonWebKey,
): Promise<VerifiedMdocDocument[]> {
  const root = asMap(decodeMdocCborExact(deviceResponseCbor), 'DeviceResponse');
  const transcriptVal = decodeMdocCborExact(sessionTranscriptCbor);
  const docs = root.get('documents');
  if (!Array.isArray(docs) || docs.length === 0) throw new Error('DeviceResponse missing documents');

  const verifiedDocs: VerifiedMdocDocument[] = [];
  for (const docVal of docs) {
    const doc = asMap(docVal, 'Document');
    const docType = doc.get('docType');
    if (typeof docType !== 'string') throw new Error('Document missing docType');

    const issuerSigned = asMap(doc.get('issuerSigned'), 'issuerSigned');
    const verified = await verifyMdocIssuerSigned(issuerSigned, docType, issuerPublicJwk);
    const deviceSigned = asMap(doc.get('deviceSigned'), 'deviceSigned');
    const deviceNsVal = deviceSigned.get('nameSpaces');
    const deviceAuth = asMap(deviceSigned.get('deviceAuth'), 'deviceAuth');
    const deviceSig = deviceAuth.get('deviceSignature');
    if (!deviceSig || !verified.device_key_jwk) {
      throw new Error('deviceSigned missing deviceSignature or MSO missing deviceKey');
    }

    const deviceAuthBytes = encodeMdocCbor(
      new CborTag(24, encodeMdocCbor(['DeviceAuthentication', transcriptVal, docType, deviceNsVal])),
    );
    await verifyCoseSign1Array(deviceSig, deviceAuthBytes, verified.device_key_jwk);
    verifiedDocs.push(verified);
  }
  return verifiedDocs;
}

async function verifyMdocIssuerSigned(
  issuerSigned: Map<unknown, unknown>,
  docType: string,
  issuerPublicJwk: JsonWebKey,
): Promise<VerifiedMdocDocument> {
  const { payload: msoRaw } = await verifyCoseSign1Array(
    issuerSigned.get('issuerAuth'),
    null,
    issuerPublicJwk,
  );

  const msoTagged = decodeMdocCborExact(msoRaw);
  const msoInner = unwrapTag(msoTagged, 24);
  const msoMap = asMap(
    msoInner instanceof Uint8Array ? decodeMdocCborExact(msoInner) : msoInner,
    'MobileSecurityObject',
  );
  if (msoMap.get('docType') !== docType) throw new Error('MSO docType mismatch');
  const digestAlg = msoMap.get('digestAlgorithm');
  if (digestAlg !== undefined && digestAlg !== 'SHA-256') {
    throw new Error(`Unsupported MSO digestAlgorithm: ${String(digestAlg)}`);
  }

  const valueDigests = asMap(msoMap.get('valueDigests'), 'MSO valueDigests');
  const claims = new Map<string, Record<string, unknown>>();
  const nameSpaces = issuerSigned.get('nameSpaces');
  if (nameSpaces instanceof Map) {
    for (const [ns, items] of nameSpaces.entries()) {
      if (typeof ns !== 'string' || !Array.isArray(items)) continue;
      const nsDigests = asMap(valueDigests.get(ns), `MSO digests for ${ns}`);
      const nsClaims = new Map<string, unknown>();
      for (const taggedItem of items) {
        const itemBytes = unwrapTag(taggedItem, 24);
        if (!(itemBytes instanceof Uint8Array)) throw new Error('IssuerSignedItem must be Tag 24 bstr');
        const reEncoded = encodeMdocCbor(new CborTag(24, itemBytes));
        const computedDigest = new Uint8Array(
          await crypto.subtle.digest('SHA-256', toArrayBuffer(reEncoded)),
        );
        const itemMap = asMap(decodeMdocCborExact(itemBytes), 'IssuerSignedItem');
        const digestId = itemMap.get('digestID');
        const elemId = itemMap.get('elementIdentifier');
        const expectedDigest = nsDigests.get(digestId);
        if (
          typeof elemId !== 'string' ||
          !(expectedDigest instanceof Uint8Array) ||
          !bytesEqual(computedDigest, expectedDigest)
        ) {
          throw new Error(`IssuerSignedItem digest mismatch for ${ns}:${String(elemId)}`);
        }
        if (nsClaims.has(elemId)) {
          throw new Error(`Duplicate IssuerSignedItem elementIdentifier: ${ns}:${elemId}`);
        }
        nsClaims.set(elemId, itemMap.get('elementValue'));
      }
      claims.set(ns, Object.fromEntries(nsClaims));
    }
  }

  const deviceKeyInfo = msoMap.get('deviceKeyInfo');
  const deviceKeyJwk =
    deviceKeyInfo instanceof Map && deviceKeyInfo.get('deviceKey')
      ? coseKeyToP256Jwk(deviceKeyInfo.get('deviceKey'))
      : null;

  const validityMap = msoMap.get('validityInfo') instanceof Map ? (msoMap.get('validityInfo') as Map<unknown, unknown>) : null;
  const readDate = (v: unknown): string | null => {
    const inner = unwrapTag(v);
    return typeof inner === 'string' ? inner : null;
  };

  return {
    doc_type: docType,
    claims: Object.fromEntries(claims),
    issuer_cert_chain_der: issuerSignedChain(issuerSigned),
    device_key_jwk: deviceKeyJwk,
    valid_from: validityMap ? readDate(validityMap.get('validFrom')) : null,
    valid_until: validityMap ? readDate(validityMap.get('validUntil')) : null,
    ...(msoMap.has('status') ? { status: msoMap.get('status') } : {}),
  };
}

/** Verify the IssuerSigned value delivered by OpenID4VCI, before matching its holder key. */
export async function verifyIssuedMdoc(
  credential: Uint8Array,
  docType: string,
  iacaRoots: Uint8Array[],
  nowSec: number,
): Promise<VerifiedMdocDocument> {
  const issuerSigned = asMap(decodeMdocCborExact(credential), 'OID4VCI IssuerSigned');
  const jwk = await verifyX5chainAndExtractLeafP256Jwk(issuerSignedChain(issuerSigned), iacaRoots, nowSec, 'mdoc-document');
  const doc = await verifyMdocIssuerSigned(issuerSigned, docType, jwk);
  checkMdocValidity(doc, nowSec * 1000);
  if (!doc.device_key_jwk) throw new Error('Issued mdoc lacks its holder key');
  return doc;
}

function checkMdocValidity(doc: VerifiedMdocDocument, nowMs: number): void {
  if (!Number.isFinite(nowMs)) throw new Error('Invalid mdoc verification time');
  if (!doc.valid_from || !doc.valid_until) throw new Error('mdoc missing required validityInfo validFrom/validUntil');
  const fromMs = Date.parse(doc.valid_from);
  const untilMs = Date.parse(doc.valid_until);
  if (!Number.isFinite(fromMs) || !Number.isFinite(untilMs)) {
    throw new Error('mdoc contains malformed RFC3339 validityInfo timestamps');
  }
  if (nowMs < fromMs) throw new Error('mdoc not yet valid');
  if (nowMs > untilMs) throw new Error('mdoc expired');
}

export async function verifyMdocDeviceResponseStrict(
  deviceResponseCbor: Uint8Array,
  sessionTranscriptCbor: Uint8Array,
  issuerPublicJwk: JsonWebKey,
  options: { nowRfc3339?: string; allowedClaims?: DcqlClaimSpec[] } = {},
): Promise<VerifiedMdocDocument[]> {
  const docs = await verifyMdocDeviceResponse(deviceResponseCbor, sessionTranscriptCbor, issuerPublicJwk);
  const nowMs = options.nowRfc3339 ? Date.parse(options.nowRfc3339) : Date.now();
  if (!Number.isFinite(nowMs)) {
    throw new Error('Invalid nowRfc3339 timestamp');
  }
  for (const doc of docs) {
    checkMdocValidity(doc, nowMs);
    if (options.allowedClaims) {
      for (const [ns, items] of Object.entries(doc.claims)) {
        for (const claimName of Object.keys(items)) {
          const allowed = options.allowedClaims.some((a) => a.namespace === ns && a.claim_name === claimName);
          if (!allowed) {
            throw new Error(`Excess claim disclosed beyond minimal request: ${ns}:${claimName}`);
          }
        }
      }
    }
  }
  return docs;
}

export async function createOid4vpVerifierSession(params: {
  sessionId: string;
  verifierDid: string;
  expectedHolderDid: string;
  expectedOrigin: string;
  clientId: string;
  saltHex: string;
  allowedClaims: DcqlClaimSpec[];
  statutoryBasis?: StatutoryBasis;
  expiresAtSec: number;
}): Promise<Oid4vpVerifierSession> {
  const boundNonce = await deriveBoundNonce(
    params.verifierDid,
    params.expectedHolderDid,
    params.sessionId,
    params.saltHex,
  );
  const ephemeralKey = await generateEphemeralP256JweKey(`jwe-${params.sessionId}`);
  return {
    session_id: params.sessionId,
    verifier_did: params.verifierDid,
    expected_holder_did: params.expectedHolderDid,
    expected_origin: params.expectedOrigin,
    client_id: params.clientId,
    bound_nonce: boundNonce,
    ephemeral_jwe_key: ephemeralKey,
    allowed_claims: params.allowedClaims,
    ...(params.statutoryBasis ? { statutory_basis: params.statutoryBasis } : {}),
    expires_at: params.expiresAtSec,
    consumed: false,
  };
}

export async function extractDeviceResponseCbor(
  credentialJson: string,
  ephemeralPrivateJwk: JsonWebKey | null,
  queryId = 'mdl',
  requireSingleToken = false,
): Promise<Uint8Array> {
  const root = JSON.parse(credentialJson) as {
    protocol?: string;
    data?: { response?: string; vp_token?: Record<string, string | string[]> };
  };
  if (!root.data) throw new Error("DigitalCredential JSON missing 'data' object");
  if (typeof root.data.response === 'string' && ephemeralPrivateJwk) {
    const decrypted = await decryptJweCompactEcdhEs(ephemeralPrivateJwk, root.data.response);
    const text = new TextDecoder().decode(decrypted);
    if (text.trimStart().startsWith('{')) {
      const inner = JSON.parse(text) as { vp_token?: Record<string, string | string[]> };
      const entry = inner.vp_token?.[queryId];
      if (requireSingleToken && (Object.keys(inner.vp_token ?? {}).length !== 1
        || (Array.isArray(entry) && entry.length !== 1))) {
        throw new Error('Expected exactly one mdoc presentation');
      }
      const b64 = Array.isArray(entry) ? entry[0] : entry;
      if (typeof b64 !== 'string') throw new Error(`Decrypted JWE missing vp_token['${queryId}']`);
      return base64UrlDecode(b64);
    }
    if (requireSingleToken) throw new Error('Missing encrypted vp_token');
    return decrypted;
  }
  const entry = root.data.vp_token?.[queryId];
  const b64 = Array.isArray(entry) ? entry[0] : entry;
  if (typeof b64 !== 'string') throw new Error(`Missing vp_token entry for query '${queryId}'`);
  return base64UrlDecode(b64);
}

export async function jwkThumbprintSha256(jwk: JsonWebKey): Promise<string> {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Expected EC P-256 public JWK for thumbprint');
  }
  const canonical = JSON.stringify({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y });
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(new TextEncoder().encode(canonical))));
  return base64UrlEncode(digest);
}

export async function verifyAndConsumeOid4vpSessionWithIacaRoots(
  session: Oid4vpVerifierSession,
  params: {
    actualSenderDid: string;
    credentialJson: string;
    trustedIacaRootsDer: Uint8Array[];
    queryId?: string;
    nowEpochSec?: number;
    nowRfc3339?: string;
  },
): Promise<VerifiedMdocDocument[]> {
  if (session.consumed) {
    throw new Error('OID4VP verifier session already consumed (replay detected)');
  }
  session.consumed = true;

  const nowSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);
  const nowIso = params.nowRfc3339 ?? new Date(nowSec * 1000).toISOString();
  if (nowSec > session.expires_at) {
    throw new Error('OID4VP verifier session expired');
  }
  if (params.actualSenderDid !== session.expected_holder_did) {
    throw new Error('OID4VP response sender DID does not match expected_holder_did');
  }

  const parsedRoot = JSON.parse(params.credentialJson) as { data?: { response?: unknown } };
  const isJweEncrypted = typeof parsedRoot?.data?.response === 'string';
  if (session.ephemeral_jwe_key && !isJweEncrypted) {
    throw new Error('OID4VP verifier session requires JWE-encrypted response');
  }

  const cbor = await extractDeviceResponseCbor(
    params.credentialJson,
    session.ephemeral_jwe_key.privateJwk,
    params.queryId ?? 'mdl',
    session.handover === 'dc_api',
  );
  const chains = extractX5chainFromDeviceResponse(cbor);
  if (chains.length === 0 || chains[0].length === 0) {
    throw new Error('No mdoc x5chain present in DeviceResponse');
  }
  const leafJwk = await verifyX5chainAndExtractLeafP256Jwk(
    chains[0],
    params.trustedIacaRootsDer,
    nowSec,
    'mdoc-document',
  );
  const key = isJweEncrypted ? session.ephemeral_jwe_key.publicJwk : null;
  const transcript = session.handover === 'dc_api'
    ? await buildOid4vpDcApiTranscript(session.expected_origin, session.bound_nonce, key)
    : await buildOid4vpSessionTranscript(session.client_id, session.bound_nonce,
      key ? await jwkThumbprintSha256(key) : null, session.expected_origin);
  return verifyMdocDeviceResponseStrict(cbor, transcript, leafJwk, {
    nowRfc3339: nowIso,
    allowedClaims: session.allowed_claims,
  });
}

// ============================================================================
// 6. W3C Digital Credentials API Bridge (Browser / PWA)
// ============================================================================

export function inspectSignedOid4vpRequestJwt(jwt: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
} {
  const parts = jwt.trim().split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
    throw new Error('Malformed OID4VP signed_request_jwt: expected 3-part compact JWS');
  }
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0]))) as Record<string, unknown>;
  const payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1]))) as Record<string, unknown>;
  if (header.alg !== 'ES256') {
    throw new Error(`Unsupported OID4VP JAR alg: ${String(header.alg)}`);
  }
  if (!payload || typeof payload !== 'object' || !payload.dcql_query) {
    throw new Error('OID4VP signed_request_jwt missing dcql_query claim');
  }
  return { header, payload };
}

export function buildDigitalCredentialRequest(req: Oid4vpRequestPayload): {
  requests: Array<{ protocol: string; data: Record<string, unknown> }>;
} {
  const hasJar = Boolean(req.signed_request_jwt?.trim());
  const isSigned = req.protocol === 'openid4vp-v1-signed' && hasJar;
  const outerClaims = validateDcqlPolicy(req.dcql_query_json, isSigned, req.statutory_basis);

  if (hasJar) {
    const { payload } = inspectSignedOid4vpRequestJwt(req.signed_request_jwt!);
    const innerDcqlJson = JSON.stringify(payload.dcql_query);
    const innerClaims = validateDcqlPolicy(innerDcqlJson, isSigned, req.statutory_basis);
    if (
      innerClaims.length !== outerClaims.length
      || innerClaims.some((c, i) => c.namespace !== outerClaims[i].namespace || c.claim_name !== outerClaims[i].claim_name)
    ) {
      throw new Error('OID4VP signed_request_jwt inner dcql_query does not match outer dcql_query_json');
    }
    if (typeof payload.nonce === 'string' && payload.nonce !== req.nonce) {
      throw new Error('OID4VP signed_request_jwt nonce mismatch');
    }
    if (typeof payload.client_id === 'string' && payload.client_id !== req.client_id) {
      throw new Error('OID4VP signed_request_jwt client_id mismatch');
    }
  }

  const data: Record<string, unknown> = req.signed_request_jwt
    ? { request: req.signed_request_jwt }
    : {
        client_id: req.client_id,
        nonce: req.nonce,
        response_type: 'vp_token',
        response_mode: 'dc_api',
        dcql_query: JSON.parse(req.dcql_query_json),
        ...(req.ephemeral_public_jwk_json
          ? { client_metadata: { jwks: { keys: [JSON.parse(req.ephemeral_public_jwk_json)] } } }
          : {}),
      };

  return {
    requests: [{ protocol: req.protocol, data }],
  };
}

export async function presentDigitalCredentialBrowser(
  req: Oid4vpRequestPayload,
): Promise<Oid4vpResponsePayload> {
  const digitalRequest = buildDigitalCredentialRequest(req);
  const nav = globalThis.navigator as
    | { credentials?: { get?: (opts: unknown) => Promise<{ protocol?: string; data?: unknown } | null> } }
    | undefined;
  if (!nav?.credentials?.get) {
    throw new Error('W3C Digital Credentials API (navigator.credentials.get) is not available');
  }
  const cred = await nav.credentials.get({ digital: digitalRequest });
  if (!cred || !cred.data) {
    throw new Error('Digital Credential presentation returned no credential');
  }
  const protocol = cred.protocol ?? req.protocol;
  return {
    protocol,
    credential_json: JSON.stringify({ protocol, data: cred.data }),
  };
}
