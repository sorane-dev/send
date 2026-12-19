// SPDX-License-Identifier: MIT OR Apache-2.0
// Cryptographic Agility Sandbox Stage 2 artifact inspection helpers:
// C2PA-signed OOXML (.docx/.xlsx/.pptx / JUMBF), SD-JWT VCs, and ISO 18013-5 mdoc CBOR payloads.

import { decodeCborExact } from './delivery-verify.js';

export interface C2paAttachmentInspection {
  kind: 'c2pa_ooxml' | 'c2pa_jumbf' | 'unknown';
  filename: string;
  byteLength: number;
  sha256: string;
  sha384: string;
  isZipContainer: boolean;
  hasOoxmlStructure: boolean;
  hasC2paManifest: boolean;
  detectedMarkers: string[];
}

export interface SdJwtInspection {
  kind: 'sd-jwt';
  alg: string;
  kid?: string;
  typ?: string;
  pqcReady: boolean;
  iss?: string;
  vct?: string;
  disclosureCount: number;
  hasKeyBindingJwt: boolean;
}

export interface MdocInspection {
  kind: 'mdoc';
  coseAlgId?: number;
  algName?: string;
  pqcReady: boolean;
  docTypes: string[];
}

const PQC_JWS_ALGS = new Set([
  'ML-DSA-65',
  'ML-DSA-87',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHAKE-128f',
  'SLH-DSA-SHA2-256f',
  'SLH-DSA-SHAKE-256f',
  'FN-DSA-512',
]);

const COSE_ID_TO_NAME: Record<number, { name: string; pqcReady: boolean }> = {
  [-7]: { name: 'ES256', pqcReady: false },
  [-35]: { name: 'ES384', pqcReady: false },
  [-49]: { name: 'ML-DSA-65', pqcReady: true },
  [-50]: { name: 'ML-DSA-87', pqcReady: true },
  [-65538]: { name: 'SLH-DSA-SHA2-128f', pqcReady: true },
};

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function asciiContains(haystack: Uint8Array, needle: string): boolean {
  const nb = new TextEncoder().encode(needle);
  if (nb.byteLength === 0 || haystack.byteLength < nb.byteLength) return false;
  outer: for (let i = 0; i <= haystack.byteLength - nb.byteLength; i++) {
    for (let j = 0; j < nb.byteLength; j++) {
      if (haystack[i + j] !== nb[j]) continue outer;
    }
    return true;
  }
  return false;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/**
 * Inspects an OOXML / JUMBF binary artifact for C2PA content credentials markers and cryptographic hashes.
 */
export async function inspectC2paAttachment(
  bytes: Uint8Array,
  filename: string,
): Promise<C2paAttachmentInspection> {
  const sha256 = toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(bytes))));
  const sha384 = toHex(new Uint8Array(await crypto.subtle.digest('SHA-384', toArrayBuffer(bytes))));
  const isZipContainer =
    bytes.byteLength >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
  const hasOoxml =
    isZipContainer
    && (asciiContains(bytes, '[Content_Types].xml')
      || asciiContains(bytes, 'word/document.xml')
      || asciiContains(bytes, 'xl/workbook.xml')
      || asciiContains(bytes, 'ppt/presentation.xml'));

  const markers = ['c2pa', 'jumb', 'jumbf', 'c2pa.manifest', 'c2pa.assertions'].filter((m) =>
    asciiContains(bytes, m),
  );
  const hasC2paManifest = markers.length > 0;
  const kind = hasOoxml && hasC2paManifest
    ? 'c2pa_ooxml'
    : hasC2paManifest
      ? 'c2pa_jumbf'
      : 'unknown';

  return {
    kind,
    filename,
    byteLength: bytes.byteLength,
    sha256,
    sha384,
    isZipContainer,
    hasOoxmlStructure: hasOoxml,
    hasC2paManifest,
    detectedMarkers: markers,
  };
}

function decodeBase64UrlJson<T>(segment: string): T {
  const norm = segment.replaceAll('-', '+').replaceAll('_', '/');
  const pad = '='.repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(norm + pad);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes)) as T;
}

/**
 * Inspects a compact SD-JWT (`issuerJwt~d1~...~kbJwt?`) and summarizes algorithm PQC readiness & disclosures.
 */
export function inspectSdJwtAttachment(raw: string): SdJwtInspection {
  const trimmed = String(raw || '').trim();
  const segments = trimmed.split('~');
  const issuerJwt = segments[0] ?? '';
  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3) {
    throw new Error('Malformed SD-JWT issuer JWT');
  }
  const header = decodeBase64UrlJson<{ alg?: string; kid?: string; typ?: string }>(jwtParts[0]);
  const claims = decodeBase64UrlJson<Record<string, unknown>>(jwtParts[1]);
  const trailing = segments[segments.length - 1] ?? '';
  const hasKeyBindingJwt = segments.length >= 2 && trailing.split('.').length === 3;
  const middle = hasKeyBindingJwt ? segments.slice(1, -1) : segments.slice(1);
  const disclosureCount = middle.filter((s) => s.length > 0).length;
  const alg = typeof header.alg === 'string' ? header.alg : 'unknown';

  return {
    kind: 'sd-jwt',
    alg,
    ...(typeof header.kid === 'string' ? { kid: header.kid } : {}),
    ...(typeof header.typ === 'string' ? { typ: header.typ } : {}),
    pqcReady: PQC_JWS_ALGS.has(alg),
    ...(typeof claims.iss === 'string' ? { iss: claims.iss } : {}),
    ...(typeof claims.vct === 'string' ? { vct: claims.vct } : {}),
    disclosureCount,
    hasKeyBindingJwt,
  };
}

/**
 * Inspects an ISO 18013-5 mdoc CBOR DeviceResponse/IssuerSigned object and reports issuerAuth COSE alg PQC readiness.
 */
export function inspectMdocAttachment(bytes: Uint8Array): MdocInspection {
  const { value: decoded } = decodeCborExact(bytes);
  const docTypes: string[] = [];
  let coseAlgId: number | undefined;

  const extractAlg = (issuerAuth: unknown) => {
    if (!Array.isArray(issuerAuth) || issuerAuth.length < 1 || !(issuerAuth[0] instanceof Uint8Array)) return;
    try {
      const { value: prot } = decodeCborExact(issuerAuth[0]);
      if (prot instanceof Map && typeof prot.get(1) === 'number') {
        coseAlgId = prot.get(1) as number;
      }
    } catch {
      // ignore malformed protected header
    }
  };

  const visit = (node: unknown) => {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (node instanceof Map) {
      for (const [k, v] of node.entries()) {
        if (k === 'docType' && typeof v === 'string') docTypes.push(v);
        if (k === 'issuerAuth') extractAlg(v);
        visit(v);
      }
      return;
    }
    const obj = node as Record<string, unknown>;
    for (const [k, v] of Object.entries(obj)) {
      if (k === 'docType' && typeof v === 'string') docTypes.push(v);
      if (k === 'issuerAuth') extractAlg(v);
      visit(v);
    }
  };

  visit(decoded);
  const mapped = coseAlgId !== undefined ? COSE_ID_TO_NAME[coseAlgId] : undefined;
  return {
    kind: 'mdoc',
    ...(coseAlgId !== undefined ? { coseAlgId } : {}),
    ...(mapped ? { algName: mapped.name } : {}),
    pqcReady: mapped?.pqcReady ?? false,
    docTypes,
  };
}
