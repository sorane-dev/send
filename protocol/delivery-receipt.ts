// SPDX-License-Identifier: MIT OR Apache-2.0
// eDelivery Verifiable Credentials (W3C VC Data Model v2.0 with COSE_Sign1 proof).
// Supports SubmissionReceiptCredential (relay), RelayDeliveryReceiptCredential (relay),
// and RecipientReceiptCredential (recipient end-to-end receipt).

import {
  COSE_ALG_ML_DSA_65,
  COSE_ALG_ML_DSA_87,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  type MlDsaPrivateJwk,
} from './ml-dsa.js';
import {
  canMintState,
  canVerifyState,
  effectiveAlgorithmState,
  type AgilityPolicy,
} from './crypto-agility.js';

import {
  COSE_ALG_ES256,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_SLH_DSA_SHA2_256F,
  COSE_ALG_SLH_DSA_SHAKE_128F,
  COSE_ALG_SLH_DSA_SHAKE_256F,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  SIGNING_ALG_SLH_DSA_SHA2_256F,
  SIGNING_ALG_SLH_DSA_SHAKE_128F,
  SIGNING_ALG_SLH_DSA_SHAKE_256F,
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
  | 'RecipientReceiptCredential'
  | 'ComplianceReceiptCredential';

export type ComplianceAttestationStage =
  | 'received'
  | 'verified'
  | 'formally_submitted';

export interface ComplianceSchemaBinding {
  role: string;
  url: string;
  sha256: string;
}

export interface ComplianceRulesetBinding {
  regime: string;
  baseline: string;
  release: string;
  version: string;
  profile: string;
  profile_sha256: string;
  schema_url: string;
  schema_sha256: string;
}

export interface ComplianceReceiptSubject {
  id?: string;
  envelope_id: string;
  submission_id: string;
  evidence_bundle_manifest_sha256: string;
  ruleset: ComplianceRulesetBinding;
  verified_schemas: ComplianceSchemaBinding[];
  validation_passed: boolean;
  validation_report_sha256?: string;
  attested_stage: ComplianceAttestationStage;
  recipient_did?: string;
  sender_did?: string;
  verified_at?: number;
}

export interface PqcTimestampEvidence {
  token: string;
  hash_alg: 'sha-256' | 'sha-384';
  gen_time: string;
  tsa_did: string;
  rfc3161_req_b64u?: string;
  policy_oid?: string;
}

export interface DeliveryReceiptEvidence {
  tsa_token?: string;
  pqc_timestamp?: PqcTimestampEvidence;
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
  validFromIso?: string;
  evidence?: DeliveryReceiptEvidence;
}): Promise<DeliveryReceiptCredential<TSubject>> {
  const issuedAtMs = params.issuedAtMs ?? Date.now();
  const issuerDid = didJwkFromPublicJwk(params.issuerPublicJwk);
  const created = params.validFromIso ?? new Date(issuedAtMs).toISOString();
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

function receiptAlgName(alg: number): string | null {
  if (alg === COSE_ALG_ES256) return 'ES256';
  if (alg === COSE_ALG_ML_DSA_65) return SIGNING_ALG_ML_DSA_65;
  if (alg === COSE_ALG_ML_DSA_87) return SIGNING_ALG_ML_DSA_87;
  if (alg === COSE_ALG_SLH_DSA_SHA2_128F) return SIGNING_ALG_SLH_DSA_SHA2_128F;
  if (alg === COSE_ALG_SLH_DSA_SHAKE_128F) return SIGNING_ALG_SLH_DSA_SHAKE_128F;
  if (alg === COSE_ALG_SLH_DSA_SHA2_256F) return SIGNING_ALG_SLH_DSA_SHA2_256F;
  if (alg === COSE_ALG_SLH_DSA_SHAKE_256F) return SIGNING_ALG_SLH_DSA_SHAKE_256F;
  return null;
}

function isNonEmptyString(val: unknown): val is string {
  return typeof val === 'string' && val.trim().length > 0;
}

function isOptNonEmptyString(obj: Record<string, unknown>, key: string): boolean {
  return !(key in obj) || isNonEmptyString(obj[key]);
}

function isOptNonNegNumber(obj: Record<string, unknown>, key: string): boolean {
  if (!(key in obj)) return true;
  const v = obj[key];
  return typeof v === 'number' && Number.isFinite(v) && v >= 0;
}

function isHexSha256(value: unknown): value is string {
  return typeof value === 'string' && /^[0-9a-fA-F]{64}$/.test(value);
}

export function validateComplianceReceiptSubject(
  subject: Record<string, unknown>,
): string | null {
  if (!isNonEmptyString(subject.envelope_id)) return 'missing_envelope_id';
  if (!isNonEmptyString(subject.submission_id)) return 'missing_submission_id';
  if (!isHexSha256(subject.evidence_bundle_manifest_sha256)) return 'invalid_manifest_sha256';
  const ruleset = subject.ruleset;
  if (!ruleset || typeof ruleset !== 'object' || Array.isArray(ruleset)) {
    return 'invalid_ruleset';
  }
  const rs = ruleset as Record<string, unknown>;
  if (
    !isNonEmptyString(rs.regime)
    || !isNonEmptyString(rs.baseline)
    || !isNonEmptyString(rs.release)
    || !isNonEmptyString(rs.version)
    || !isNonEmptyString(rs.profile)
    || !isNonEmptyString(rs.schema_url)
    || !isHexSha256(rs.profile_sha256)
    || !isHexSha256(rs.schema_sha256)
  ) {
    return 'invalid_ruleset';
  }
  if (typeof subject.validation_passed !== 'boolean') return 'invalid_validation_passed';
  if (
    'validation_report_sha256' in subject
    && subject.validation_report_sha256 !== undefined
    && !isHexSha256(subject.validation_report_sha256)
  ) {
    return 'invalid_validation_report_sha256';
  }
  const schemas = subject.verified_schemas;
  if (!Array.isArray(schemas)) return 'invalid_verified_schemas';
  for (const item of schemas) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) return 'invalid_verified_schemas';
    const entry = item as Record<string, unknown>;
    if (!isNonEmptyString(entry.role) || !isNonEmptyString(entry.url) || !isHexSha256(entry.sha256)) {
      return 'invalid_verified_schemas';
    }
  }
  const stage = subject.attested_stage;
  if (stage !== 'received' && stage !== 'verified' && stage !== 'formally_submitted') {
    return 'invalid_attested_stage';
  }
  if ((stage === 'verified' || stage === 'formally_submitted') && schemas.length === 0) {
    return 'missing_verified_schemas';
  }
  if (stage === 'formally_submitted' && subject.validation_passed !== true) {
    return 'formal_submission_requires_validation_pass';
  }
  return null;
}

function validateReceiptSubject(
  receiptType: DeliveryReceiptType,
  subject: Record<string, unknown>,
): string | null {
  if (receiptType === 'ComplianceReceiptCredential') {
    return validateComplianceReceiptSubject(subject);
  }
  if (!isNonEmptyString(subject.envelope_id)) {
    return 'missing_envelope_id';
  }
  if (receiptType === 'SubmissionReceiptCredential') {
    if ('acked_at' in subject || 'verified_at' in subject) return 'incompatible_subject_fields';
    if (
      !isOptNonEmptyString(subject, 'recipient_bucket')
      || !isOptNonEmptyString(subject, 'relay_url')
      || !isOptNonNegNumber(subject, 'submitted_at')
    ) {
      return 'invalid_subject';
    }
    return null;
  }
  if (receiptType === 'RelayDeliveryReceiptCredential') {
    if ('submitted_at' in subject || 'verified_at' in subject) return 'incompatible_subject_fields';
    if (
      !isOptNonEmptyString(subject, 'recipient_bucket')
      || !isOptNonEmptyString(subject, 'relay_url')
      || !isOptNonNegNumber(subject, 'acked_at')
    ) {
      return 'invalid_subject';
    }
    return null;
  }
  if ('submitted_at' in subject || 'acked_at' in subject) return 'incompatible_subject_fields';
  if (
    !isNonEmptyString(subject.id)
    && !isNonEmptyString(subject.recipient_did)
    && !isNonEmptyString(subject.recipient_bucket)
  ) {
    return 'missing_recipient_id';
  }
  if ('receipt_level' in subject && subject.receipt_level !== 'principal_confirmed'
      && subject.receipt_level !== 'agent_intake' && subject.receipt_level !== 'agent_accepted') {
    return 'invalid_receipt_level';
  }
  if (
    !isOptNonEmptyString(subject, 'id')
    || !isOptNonEmptyString(subject, 'recipient_did')
    || !isOptNonEmptyString(subject, 'recipient_bucket')
    || !isOptNonEmptyString(subject, 'sender_did')
    || !isOptNonEmptyString(subject, 'doc_sha256')
    || !isOptNonEmptyString(subject, 'acted_on_behalf_of')
    || !isOptNonEmptyString(subject, 'actor_did')
    || !isOptNonEmptyString(subject, 'delegation_digest')
    || !isOptNonNegNumber(subject, 'verified_at')
  ) {
    return 'invalid_subject';
  }
  if ('acted_on_behalf_of' in subject && !isNonEmptyString(subject.delegation_digest)) {
    return 'missing_delegation_digest';
  }
  return null;
}

export async function verifyDeliveryReceiptCredential(
  vc: DeliveryReceiptCredential<object>,
  expectedIssuerDid?: string,
  agilityPolicy?: AgilityPolicy,
  options?: { requireMint?: boolean },
): Promise<{
  valid: boolean;
  issuerDid: string;
  receiptType: DeliveryReceiptType;
  reason?: string;
}> {
  if (!vc || typeof vc !== 'object') {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'malformed_vc' };
  }
  if (Object.keys(vc).some(k => !['@context','type','issuer','validFrom','credentialSubject','evidence','proof'].includes(k))
      || typeof vc.validFrom !== 'string' || !vc.validFrom
      || (vc.evidence !== undefined && (!vc.evidence || typeof vc.evidence !== 'object' || Array.isArray(vc.evidence)))) {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'malformed_vc' };
  }
  if (!Array.isArray(vc['@context']) || !vc['@context'].every(item => typeof item === 'string')
      || !vc['@context'].includes('https://www.w3.org/ns/credentials/v2')) {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'invalid_context' };
  }
  if (!Array.isArray(vc.type) || vc.type.length !== 2 || vc.type[0] !== 'VerifiableCredential' || typeof vc.type[1] !== 'string') {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'invalid_type' };
  }
  const receiptType = vc.type[1] as DeliveryReceiptType;
  if (
    receiptType !== 'SubmissionReceiptCredential' &&
    receiptType !== 'RelayDeliveryReceiptCredential' &&
    receiptType !== 'RecipientReceiptCredential' &&
    receiptType !== 'ComplianceReceiptCredential'
  ) {
    return { valid: false, issuerDid: '', receiptType: 'SubmissionReceiptCredential', reason: 'unsupported_receipt_type' };
  }
  const subject = vc.credentialSubject;
  if (!subject || typeof subject !== 'object' || Array.isArray(subject)) {
    return { valid: false, issuerDid: '', receiptType, reason: 'invalid_subject' };
  }
  const subjectError = validateReceiptSubject(receiptType, subject as Record<string, unknown>);
  if (subjectError) {
    return { valid: false, issuerDid: '', receiptType, reason: subjectError };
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
    Object.keys(vc.proof).some(k => !['type','verificationMethod','created','proofValue'].includes(k))
    || vc.proof.created !== vc.validFrom || vc.proof.verificationMethod !== `${vc.issuer}#root`
  ) {
    return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'verification_method_mismatch' };
  }

  try {
    const publicJwk = publicJwkFromDidJwk(vc.issuer);
    const { proof: _proof, ...unsigned } = vc;
    const expectedPayload = canonicalPayloadBytes(unsigned);
    const coseBytes = base64UrlDecodeBytes(vc.proof.proofValue);
    const verified = await verifyCoseSign1(coseBytes, publicJwk, undefined, agilityPolicy);
    const algName = receiptAlgName(verified.alg);
    if (!algName) {
      return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'unsupported_receipt_alg' };
    }
    if (agilityPolicy) {
      const state = effectiveAlgorithmState(agilityPolicy, algName);
      const allowed = options?.requireMint ? canMintState(state) : canVerifyState(state);
      if (!allowed) {
        return { valid: false, issuerDid: vc.issuer, receiptType, reason: 'receipt_alg_policy_denied' };
      }
    }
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

export async function issueComplianceReceiptCredential(params: {
  subject: ComplianceReceiptSubject;
  issuerPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
  issuerPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  issuedAtMs?: number;
  evidence?: DeliveryReceiptEvidence;
}): Promise<DeliveryReceiptCredential<ComplianceReceiptSubject>> {
  const err = validateComplianceReceiptSubject(params.subject as unknown as Record<string, unknown>);
  if (err) {
    throw new Error(`Invalid ComplianceReceiptCredential subject: ${err}`);
  }
  return issueDeliveryReceiptCredential({
    receiptType: 'ComplianceReceiptCredential',
    subject: params.subject,
    issuerPrivateJwk: params.issuerPrivateJwk,
    issuerPublicJwk: params.issuerPublicJwk,
    issuedAtMs: params.issuedAtMs,
    evidence: params.evidence,
  });
}

// ============================================================================
// CA-KEY-08: RFC 3161 DER TimeStampReq + PQC COSE Timestamp Evidence
// ============================================================================

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

function derLen(len: number): number[] {
  if (len < 0x80) return [len];
  if (len <= 0xff) return [0x81, len];
  return [0x82, (len >> 8) & 0xff, len & 0xff];
}

function derTlv(tag: number, content: Uint8Array): Uint8Array {
  const lenBytes = derLen(content.byteLength);
  const out = new Uint8Array(1 + lenBytes.length + content.byteLength);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

const OID_SHA256 = new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]);
const OID_SHA384 = new Uint8Array([0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]);
const DER_NULL = new Uint8Array([0x05, 0x00]);
const DER_INT_1 = new Uint8Array([0x02, 0x01, 0x01]);
const DER_BOOL_TRUE = new Uint8Array([0x01, 0x01, 0xff]);

/**
 * Encodes an RFC 3161 TimeStampReq (`SEQUENCE { INTEGER 1, MessageImprint, nonce?, certReq TRUE }`) in ASN.1 DER.
 */
export function buildRfc3161TimeStampReq(
  digest: Uint8Array,
  hashAlg: 'sha-256' | 'sha-384' = 'sha-384',
  nonceBytes?: Uint8Array,
): Uint8Array {
  if (hashAlg !== 'sha-256' && hashAlg !== 'sha-384') throw new Error('Unsupported timestamp digest');
  const expectedLen = hashAlg === 'sha-384' ? 48 : 32;
  if (digest.byteLength !== expectedLen) {
    throw new Error(`Expected ${expectedLen}-byte digest for ${hashAlg}, got ${digest.byteLength}`);
  }
  const oid = hashAlg === 'sha-384' ? OID_SHA384 : OID_SHA256;
  const algId = derTlv(0x30, concatU8(oid, DER_NULL));
  const msgImprint = derTlv(0x30, concatU8(algId, derTlv(0x04, digest)));
  const parts: Uint8Array[] = [DER_INT_1, msgImprint];
  if (nonceBytes && nonceBytes.byteLength > 0) {
    while (nonceBytes.length > 1 && nonceBytes[0] === 0) nonceBytes = nonceBytes.subarray(1);
    // Prefix 0x00 if MSB is set so DER INTEGER stays positive
    const intPayload = (nonceBytes[0] & 0x80) !== 0
      ? concatU8(new Uint8Array([0x00]), nonceBytes)
      : nonceBytes;
    parts.push(derTlv(0x02, intPayload));
  }
  parts.push(DER_BOOL_TRUE);
  return derTlv(0x30, concatU8(...parts));
}

export async function computeReceiptCanonicalDigest(
  vc: Omit<DeliveryReceiptCredential<object>, 'proof' | 'evidence'> & {
    evidence?: DeliveryReceiptEvidence;
    proof?: DeliveryReceiptProof;
  },
  hashAlg: 'sha-256' | 'sha-384' = 'sha-384',
): Promise<Uint8Array> {
  const target: Record<string, unknown> = {
    '@context': vc['@context'],
    type: vc.type,
    issuer: vc.issuer,
    validFrom: vc.validFrom,
    credentialSubject: vc.credentialSubject,
  };
  const payload = new TextEncoder().encode(JSON.stringify(canonicalizeJson(target)));
  if (hashAlg !== 'sha-256' && hashAlg !== 'sha-384') throw new Error('Unsupported timestamp digest');
  const webAlg = hashAlg === 'sha-384' ? 'SHA-384' : 'SHA-256';
  const ab = await crypto.subtle.digest(webAlg, toArrayBuffer(payload));
  return new Uint8Array(ab);
}

export interface PqcTimestampPayload {
  schema: 'sorane.timestamp.pqc.v1';
  hash_alg: 'sha-256' | 'sha-384';
  message_imprint_hex: string;
  gen_time: string;
  tsa_did: string;
  rfc3161_req_sha256: string;
  policy_oid?: string;
}

function validTsaTime(value: string): boolean {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(value)) return false;
  const ms = Date.parse(value);
  return ms >= 0 && new Date(ms).toISOString().slice(0, 19) === value.slice(0, 19);
}

export async function issuePqcTimestampToken(params: {
  messageImprint: Uint8Array;
  hashAlg?: 'sha-256' | 'sha-384';
  tsaPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
  tsaPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  genTimeIso?: string;
  policyOid?: string;
}): Promise<PqcTimestampEvidence> {
  const hashAlg = params.hashAlg ?? 'sha-384';
  const tsaDid = didJwkFromPublicJwk(params.tsaPublicJwk);
  const genTime = params.genTimeIso ?? new Date().toISOString();
  if (!validTsaTime(genTime)) throw new Error('Invalid TSA time');
  const rfc3161Req = buildRfc3161TimeStampReq(params.messageImprint, hashAlg);
  const reqHash = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(rfc3161Req)));
  const toHex = (b: Uint8Array) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');

  const payloadObj: PqcTimestampPayload = {
    schema: 'sorane.timestamp.pqc.v1',
    hash_alg: hashAlg,
    message_imprint_hex: toHex(params.messageImprint),
    gen_time: genTime,
    tsa_did: tsaDid,
    rfc3161_req_sha256: toHex(reqHash),
    ...(params.policyOid ? { policy_oid: params.policyOid } : {}),
  };
  const payloadBytes = new TextEncoder().encode(JSON.stringify(canonicalizeJson(payloadObj)));
  const kid = `${tsaDid}#tsa`;
  const coseBytes = params.tsaPrivateJwk.kty === 'AKP'
    ? await (await import('./delivery-envelope.js')).signCoseSign1(
      payloadBytes,
      params.tsaPrivateJwk as Parameters<typeof import('./delivery-envelope.js').signCoseSign1>[1],
      { kid },
    )
    : await signEs256CoseSign1(payloadBytes, params.tsaPrivateJwk as ReceiptSigningPrivateJwk, kid);

  return {
    token: encodeBase64Url(coseBytes),
    hash_alg: hashAlg,
    gen_time: genTime,
    tsa_did: tsaDid,
    rfc3161_req_b64u: encodeBase64Url(rfc3161Req),
    ...(params.policyOid ? { policy_oid: params.policyOid } : {}),
  };
}

export async function verifyPqcTimestampToken(
  evidence: PqcTimestampEvidence,
  expectedDigest: Uint8Array,
  expectedTsaDid: string,
  agilityPolicy?: AgilityPolicy,
): Promise<{ valid: boolean; tsaDid: string; genTime: string; reason?: string }> {
  if (!evidence || typeof evidence.token !== 'string' || typeof evidence.tsa_did !== 'string') {
    return { valid: false, tsaDid: '', genTime: '', reason: 'malformed_timestamp_evidence' };
  }
  if (!validTsaTime(evidence.gen_time)) {
    return { valid: false, tsaDid: evidence.tsa_did, genTime: '', reason: 'invalid_tsa_time' };
  }
  if (!expectedTsaDid || evidence.tsa_did !== expectedTsaDid) {
    return { valid: false, tsaDid: evidence.tsa_did, genTime: evidence.gen_time, reason: 'untrusted_tsa' };
  }
  if (agilityPolicy) {
    const strictPqc = !canMintState(effectiveAlgorithmState(agilityPolicy, 'ES256'))
      || (agilityPolicy.minQuantumSecurityLevel ?? 0) >= 3;
    if (strictPqc && evidence.hash_alg !== 'sha-384') {
      return { valid: false, tsaDid: evidence.tsa_did, genTime: evidence.gen_time, reason: 'timestamp_digest_policy_denied' };
    }
  }
  try {
    const pubJwk = publicJwkFromDidJwk(evidence.tsa_did);
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(evidence.token), pubJwk, undefined, agilityPolicy);
    const algName = receiptAlgName(verified.alg);
    if (!algName) {
      return { valid: false, tsaDid: evidence.tsa_did, genTime: evidence.gen_time, reason: 'unsupported_timestamp_alg' };
    }
    if (agilityPolicy && !canMintState(effectiveAlgorithmState(agilityPolicy, algName))) {
      return { valid: false, tsaDid: evidence.tsa_did, genTime: evidence.gen_time, reason: 'timestamp_alg_policy_denied' };
    }
    const payload = JSON.parse(new TextDecoder().decode(verified.payload)) as PqcTimestampPayload;
    const request = buildRfc3161TimeStampReq(expectedDigest, evidence.hash_alg);
    const requestHash = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(request)));
    const expectedHex = Array.from(expectedDigest, (b) => b.toString(16).padStart(2, '0')).join('');
    if (
      payload.schema !== 'sorane.timestamp.pqc.v1'
      || payload.tsa_did !== evidence.tsa_did
      || payload.gen_time !== evidence.gen_time
      || evidence.rfc3161_req_b64u !== encodeBase64Url(request)
      || payload.rfc3161_req_sha256 !== Array.from(requestHash, b => b.toString(16).padStart(2, '0')).join('')
      || payload.policy_oid !== evidence.policy_oid
      || payload.hash_alg !== evidence.hash_alg
      || payload.message_imprint_hex !== expectedHex
    ) {
      return { valid: false, tsaDid: evidence.tsa_did, genTime: evidence.gen_time, reason: 'timestamp_claim_mismatch' };
    }
    return { valid: true, tsaDid: evidence.tsa_did, genTime: evidence.gen_time };
  } catch (err) {
    return {
      valid: false,
      tsaDid: evidence.tsa_did,
      genTime: evidence.gen_time,
      reason: err instanceof Error ? err.message : 'timestamp_verify_failed',
    };
  }
}

export async function attachPqcTimestampToReceipt<TSubject extends object>(
  vc: DeliveryReceiptCredential<TSubject>,
  tsaParams: {
    issuerPrivateJwk: Parameters<typeof issueDeliveryReceiptCredential>[0]['issuerPrivateJwk'];
    issuerPublicJwk: Parameters<typeof issueDeliveryReceiptCredential>[0]['issuerPublicJwk'];
    hashAlg?: 'sha-256' | 'sha-384';
    tsaPrivateJwk: ReceiptSigningPrivateJwk | { kty: string; alg?: string; [key: string]: unknown };
    tsaPublicJwk: P256PublicJwk | DeliveryPublicJwk;
    genTimeIso?: string;
    policyOid?: string;
  },
): Promise<DeliveryReceiptCredential<TSubject>> {
  const issuer = didJwkFromPublicJwk(tsaParams.issuerPublicJwk);
  const original = await verifyDeliveryReceiptCredential(vc, issuer);
  if (!original.valid) throw new Error('Expected a valid receipt from the signing issuer');
  const hashAlg = tsaParams.hashAlg ?? 'sha-384';
  const digest = await computeReceiptCanonicalDigest(vc, hashAlg);
  const pqcTimestamp = await issuePqcTimestampToken({
    messageImprint: digest,
    hashAlg,
    tsaPrivateJwk: tsaParams.tsaPrivateJwk,
    tsaPublicJwk: tsaParams.tsaPublicJwk,
    genTimeIso: tsaParams.genTimeIso,
    policyOid: tsaParams.policyOid,
  });
  const result = await issueDeliveryReceiptCredential({
    subject: vc.credentialSubject, receiptType: original.receiptType,
    issuerPrivateJwk: tsaParams.issuerPrivateJwk, issuerPublicJwk: tsaParams.issuerPublicJwk,
    issuedAtMs: Date.parse(vc.validFrom), validFromIso: vc.validFrom,
    evidence: { ...vc.evidence, pqc_timestamp: pqcTimestamp },
  });
  if (!(await verifyDeliveryReceiptCredential(result, issuer)).valid
      || !(await verifyReceiptTimestampEvidence(result, pqcTimestamp.tsa_did, issuer)).valid) {
    throw new Error('Failed to bind timestamp to receipt');
  }
  return result;
}

export async function verifyReceiptTimestampEvidence(
  vc: DeliveryReceiptCredential<object>,
  expectedTsaDid: string,
  expectedIssuerDid?: string,
  agilityPolicy?: AgilityPolicy,
): Promise<{ valid: boolean; tsaDid: string; genTime: string; reason?: string }> {
  const ts = vc.evidence?.pqc_timestamp;
  if (!ts) {
    return { valid: false, tsaDid: '', genTime: '', reason: 'missing_pqc_timestamp' };
  }
  if (
    (ts.hash_alg !== 'sha-256' && ts.hash_alg !== 'sha-384')
    || !(await verifyDeliveryReceiptCredential(vc, expectedIssuerDid, agilityPolicy)).valid
  ) {
    return { valid: false, tsaDid: '', genTime: '', reason: 'invalid_timestamp_receipt' };
  }
  if (!validTsaTime(ts.gen_time)) {
    return { valid: false, tsaDid: ts.tsa_did, genTime: '', reason: 'invalid_tsa_time' };
  }
  const validFromMs = Date.parse(vc.validFrom);
  const tsaMs = Date.parse(ts.gen_time);
  if (!Number.isFinite(validFromMs) || tsaMs < validFromMs) {
    return { valid: false, tsaDid: ts.tsa_did, genTime: ts.gen_time, reason: 'timestamp_predates_receipt' };
  }
  const digest = await computeReceiptCanonicalDigest(vc, ts.hash_alg);
  return verifyPqcTimestampToken(ts, digest, expectedTsaDid, agilityPolicy);
}
