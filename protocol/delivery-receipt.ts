// SPDX-License-Identifier: MIT OR Apache-2.0
// eDelivery Verifiable Credentials (W3C VC Data Model v2.0 with COSE_Sign1 proof).
// Supports SubmissionReceiptCredential (relay), RelayDeliveryReceiptCredential (relay),
// and RecipientReceiptCredential (recipient end-to-end receipt).

import { SIGNING_ALG_ML_DSA_65, type MlDsaPrivateJwk } from './ml-dsa.js';

import {
  base64UrlDecodeBytes,
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  type DeliveryPublicJwk,
  type P256PublicJwk,
} from './delivery-verify.js';

export type DeliveryReceiptType =
  | 'SubmissionReceiptCredential'
  | 'RelayDeliveryReceiptCredential'
  | 'RecipientReceiptCredential';

export interface DeliveryReceiptEvidence {
  tsa_token?: string;
  transparency_log?: {
    log_id: string;
    leaf_hash: string;
    proof?: string[];
  };
}

export interface DeliveryReceiptProof {
  type: 'CoseSign1Proof2024';
  verificationMethod: string;
  created: string;
  proofValue: string;
}

export interface SubmissionReceiptSubject {
  id: string;
  envelope_id: string;
  recipient_bucket: string;
  submitted_at: number;
  relay_url: string;
  sender_bucket?: string;
  actor_key_hash?: string;
  delegation_digest?: string;
}

export interface RelayDeliveryReceiptSubject {
  id: string;
  envelope_id: string;
  recipient_bucket: string;
  acked_at: number;
  relay_url: string;
  acked_by_actor_key_hash?: string;
  delegation_digest?: string;
}

export interface RecipientReceiptSubject {
  id: string;
  envelope_id: string;
  doc_sha256: string;
  sender_did: string;
  recipient_did: string;
  verified_at: number;
  acted_on_behalf_of?: string;
  actor_did?: string;
  actor_type?: 'principal' | 'ai_agent' | 'service_bot';
  delegation_digest?: string;
  receipt_level?: 'principal_confirmed' | 'agent_intake';
}

export interface DeliveryReceiptCredential<TSubject extends object = Record<string, unknown>> {
  '@context': 'https://www.w3.org/ns/credentials/v2'[];
  type: ('VerifiableCredential' | DeliveryReceiptType)[];
  issuer: string;
  validFrom: string;
  credentialSubject: TSubject;
  evidence?: DeliveryReceiptEvidence;
  proof: DeliveryReceiptProof;
}

export interface ReceiptSigningPrivateJwk extends JsonWebKey {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  d?: string;
}

function encodeBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function encodeCborUint(major: number, value: number): Uint8Array {
  const mt = major << 5;
  if (value < 24) return new Uint8Array([mt | value]);
  if (value <= 0xff) return new Uint8Array([mt | 24, value]);
  if (value <= 0xffff) return new Uint8Array([mt | 25, (value >> 8) & 0xff, value & 0xff]);
  return new Uint8Array([mt | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

function concatU8(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

function encodeCborBytes(bytes: Uint8Array): Uint8Array {
  return concatU8(encodeCborUint(2, bytes.byteLength), bytes);
}

function encodeCborText(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  return concatU8(encodeCborUint(3, bytes.byteLength), bytes);
}

function encodeCborArray(items: Uint8Array[]): Uint8Array {
  return concatU8(encodeCborUint(4, items.length), ...items);
}

function encodeEs256ProtectedHeader(): Uint8Array {
  // CBOR map { 1 (alg): -7 (ES256) } -> 0xa1 0x01 0x26
  return new Uint8Array([0xa1, 0x01, 0x26]);
}

async function signEs256CoseSign1(payload: Uint8Array, privateJwk: ReceiptSigningPrivateJwk, kid: string): Promise<Uint8Array> {
  const protectedBytes = encodeEs256ProtectedHeader();
  const sigStructure = encodeCborArray([
    encodeCborText('Signature1'),
    encodeCborBytes(protectedBytes),
    encodeCborBytes(new Uint8Array(0)),
    encodeCborBytes(payload),
  ]);
  const key = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    sigStructure as unknown as BufferSource,
  );
  const sigBytes = new Uint8Array(sigBuf);
  // Unprotected header: { 4 (kid): kid }
  const kidBytes = new TextEncoder().encode(kid);
  const unprotected = concatU8(new Uint8Array([0xa1, 0x04]), encodeCborBytes(kidBytes));
  // Tag 18 (0xd2) + 4-element array
  return concatU8(
    new Uint8Array([0xd2]),
    encodeCborArray([
      encodeCborBytes(protectedBytes),
      unprotected,
      encodeCborBytes(payload),
      encodeCborBytes(sigBytes),
    ]),
  );
}

function canonicalizeJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((v) => canonicalizeJson(v));
  }
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const k of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[k];
      if (v !== undefined) out[k] = canonicalizeJson(v);
    }
    return out;
  }
  return value;
}

function canonicalPayloadBytes(vcWithoutProof: Omit<DeliveryReceiptCredential<object>, 'proof'>): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(canonicalizeJson(vcWithoutProof)));
}

export async function issueDeliveryReceiptCredential<TSubject extends object>(params: {
  receiptType: DeliveryReceiptType;
  subject: TSubject;
  issuerPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
  issuerPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  issuedAtMs?: number;
  evidence?: DeliveryReceiptEvidence;
}): Promise<DeliveryReceiptCredential<TSubject>> {
  const issuedAtMs = params.issuedAtMs ?? Date.now();
  const issuerDid = didJwkFromPublicJwk(params.issuerPublicJwk);
  const created = new Date(issuedAtMs).toISOString();
  const verificationMethod = `${issuerDid}#root`;

  const unsigned: Omit<DeliveryReceiptCredential<TSubject>, 'proof'> = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential', params.receiptType],
    issuer: issuerDid,
    validFrom: created,
    credentialSubject: params.subject,
    ...(params.evidence ? { evidence: params.evidence } : {}),
  };

  const payload = canonicalPayloadBytes(unsigned);
  const coseBytes = params.issuerPrivateJwk.kty === 'AKP'
    ? await (await import('./delivery-envelope.js')).signCoseSign1(
      payload,
      params.issuerPrivateJwk as Parameters<typeof import('./delivery-envelope.js').signCoseSign1>[1],
      { kid: verificationMethod },
    )
    : await signEs256CoseSign1(payload, params.issuerPrivateJwk as ReceiptSigningPrivateJwk, verificationMethod);

  return {
    ...unsigned,
    proof: {
      type: 'CoseSign1Proof2024',
      verificationMethod,
      created,
      proofValue: encodeBase64Url(coseBytes),
    },
  };
}

export async function verifyDeliveryReceiptCredential(
  vc: DeliveryReceiptCredential<object>,
  expectedIssuerDid?: string,
): Promise<{
  valid: boolean;
  issuerDid: string;
  receiptType: DeliveryReceiptType;
  reason?: string;
}> {
  if (!vc || typeof vc !== 'object') {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'malformed_vc' };
  }
  if (!Array.isArray(vc['@context']) || !vc['@context'].includes('https://www.w3.org/ns/credentials/v2')) {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'invalid_context' };
  }
  if (!Array.isArray(vc.type) || vc.type[0] !== 'VerifiableCredential' || typeof vc.type[1] !== 'string') {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'invalid_type' };
  }
  const receiptType = vc.type[1] as DeliveryReceiptType;
  if (
    receiptType !== 'SubmissionReceiptCredential' &&
    receiptType !== 'RelayDeliveryReceiptCredential' &&
    receiptType !== 'RecipientReceiptCredential'
  ) {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'unsupported_receipt_type' };
  }
  if (typeof vc.issuer !== 'string' || !vc.issuer.startsWith('did:jwk:')) {
    return { valid: false, issuerDid: '', receiptType, reason: 'invalid_issuer_did' };
  }
  if (expectedIssuerDid !== undefined && vc.issuer !== expectedIssuerDid) {
    return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'untrusted_issuer' };
  }
  if (!vc.proof || vc.proof.type !== 'CoseSign1Proof2024' || typeof vc.proof.proofValue !== 'string') {
    return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'missing_proof' };
  }
  if (
    typeof vc.proof.verificationMethod !== 'string' ||
    !vc.proof.verificationMethod.startsWith(`${vc.issuer}#`)
  ) {
    return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'verification_method_mismatch' };
  }

  try {
    const publicJwk = publicJwkFromDidJwk(vc.issuer);
    const { proof: _proof, ...unsigned } = vc;
    const expectedPayload = canonicalPayloadBytes(unsigned);
    const coseBytes = base64UrlDecodeBytes(vc.proof.proofValue);
    const verified = await verifyCoseSign1(coseBytes, publicJwk);
    if (verified.payload.byteLength !== expectedPayload.byteLength) {
      return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'payload_mismatch' };
    }
    for (let i = 0; i < expectedPayload.byteLength; i++) {
      if (verified.payload[i] !== expectedPayload[i]) {
        return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'payload_mismatch' };
      }
    }
    return { valid: true, issuerDid: vc.issuer, receiptType };
  } catch (err) {
    return {
      valid: false,
      issuerDid: vc.issuer,
      receiptType,
      reason: err instanceof Error ? err.message : 'signature_verification_failed',
    };
  }
}

export async function issueRecipientReceiptCredential(params: {
  envelopeId: string;
  docSha256: string;
  senderDid: string;
  recipientPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
  recipientPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  verifiedAtMs?: number;
}): Promise<DeliveryReceiptCredential<RecipientReceiptSubject>> {
  const verifiedAtMs = params.verifiedAtMs ?? Date.now();
  const recipientDid = didJwkFromPublicJwk(params.recipientPublicJwk);
  return issueDeliveryReceiptCredential({
    receiptType: 'RecipientReceiptCredential',
    subject: {
      id: recipientDid,
      envelope_id: params.envelopeId,
      doc_sha256: params.docSha256,
      sender_did: params.senderDid,
      recipient_did: recipientDid,
      verified_at: verifiedAtMs,
      receipt_level: 'principal_confirmed',
    },
    issuerPrivateJwk: params.recipientPrivateJwk,
    issuerPublicJwk: params.recipientPublicJwk,
    issuedAtMs: verifiedAtMs,
  });
}

export async function issueAgentRecipientReceiptCredential(params: {
  envelopeId: string;
  docSha256: string;
  senderDid: string;
  principalDid: string;
  delegationDigest: string;
  actorType?: 'ai_agent' | 'service_bot';
  agentPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
  agentPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  verifiedAtMs?: number;
}): Promise<DeliveryReceiptCredential<RecipientReceiptSubject>> {
  const verifiedAtMs = params.verifiedAtMs ?? Date.now();
  const actorDid = didJwkFromPublicJwk(params.agentPublicJwk);
  return issueDeliveryReceiptCredential({
    receiptType: 'RecipientReceiptCredential',
    subject: {
      id: params.principalDid,
      envelope_id: params.envelopeId,
      doc_sha256: params.docSha256,
      sender_did: params.senderDid,
      recipient_did: params.principalDid,
      verified_at: verifiedAtMs,
      acted_on_behalf_of: params.principalDid,
      actor_did: actorDid,
      actor_type: params.actorType ?? 'ai_agent',
      delegation_digest: params.delegationDigest,
      receipt_level: 'agent_intake',
    },
    issuerPrivateJwk: params.agentPrivateJwk,
    issuerPublicJwk: params.agentPublicJwk,
    issuedAtMs: verifiedAtMs,
  });
}
