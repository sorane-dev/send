// SPDX-License-Identifier: MIT OR Apache-2.0
// Profile E: AI Agent Delegation (AgentDelegationCredential), Human-in-the-Loop
// ApprovalAttestation, Envelope ActorClaim verification, and Tamper-Evident
// Audit Log Hash Chain (OrgOpenAuditEntry v2).
// Runtime-neutral: compatible with Cloudflare Workers, Node.js 26, and Browsers.

import {
  ALL_DELEGATION_SCOPES,
  base64UrlDecodeBytes,
  base64UrlEncodeBytes,
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  type ActorType,
  type DelegationScope,
  type DeliveryPublicJwk,
  type EndpointManifest,
  type ManifestSigningKey,
  type P256PublicJwk,
  type SubmissionPolicy,
} from './delivery-verify.js';

import { SIGNING_ALG_ML_DSA_65, type MlDsaPrivateJwk } from './ml-dsa.js';

export type { ActorType, DelegationScope };
export { ALL_DELEGATION_SCOPES };

export const GENESIS_AUDIT_HASH = '0'.repeat(64);
const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const VALID_SCOPES = new Set<string>(ALL_DELEGATION_SCOPES);
const VALID_ACTOR_TYPES = new Set<string>(['principal', 'ai_agent', 'service_bot']);

export interface DelegationConstraints {
  allowed_recipients?: string[];
  allowed_payload_kinds?: string[];
  max_envelope_bytes?: number;
  max_blob_bytes?: number;
  require_human_countersign_for?: DelegationScope[];
  max_delegation_depth?: number;
  allow_statutory_individual_number?: boolean;
  allowed_oid4vp_claims?: string[];
  allowed_target_anchors?: string[];
}

export interface AgentDelegationSubject {
  id: string;
  principal_did: string;
  signing_key_id: string;
  encryption_key_id?: string;
  actor_type: ActorType;
  agent_label: string;
  scopes: DelegationScope[];
  constraints?: DelegationConstraints;
  min_manifest_seq?: number;
  parent_delegation?: AgentDelegationCredential;
}

export interface AgentDelegationProof {
  type: 'CoseSign1Proof2024';
  verificationMethod: string;
  created: string;
  proofValue: string;
}

export interface AgentDelegationCredential {
  '@context': 'https://www.w3.org/ns/credentials/v2'[];
  type: ['VerifiableCredential', 'AgentDelegationCredential'];
  id?: string;
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: AgentDelegationSubject;
  proof: AgentDelegationProof;
}

export interface ApprovalAttestation {
  schema: 'sorane.delivery.approval.v1';
  approved_by_did: string;
  recipient_did: string;
  doc_sha256: string;
  delegation_digest: string;
  approved_at: number;
  proof: string;
}

export interface ActorRuntimeMeta {
  client?: string;
  skill?: string;
  task_id?: string;
}

export interface ActorClaim {
  actor_type: ActorType;
  actor_did: string;
  on_behalf_of: string;
  signing_key_id: string;
  delegation_digest: string;
  delegation_vc?: AgentDelegationCredential;
  runtime?: ActorRuntimeMeta;
  human_approval?: ApprovalAttestation;
}

export type OrgOpenAuditAction =
  | 'open'
  | 'download_blob'
  | 'draft'
  | 'send'
  | 'ack'
  | 'thread_post'
  | 'policy_denied'
  | 'oid4vp_request'
  | 'oid4vp_verify'
  | 'statutory_guard_blocked';

export interface OrgOpenAuditEntryV2 {
  schema: 'sorane.delivery.audit.v2';
  seq: number;
  prev_entry_hash: string;
  action: OrgOpenAuditAction;
  envelope_id?: string;
  doc_id?: string;
  recipient_did: string;
  opened_by_did: string;
  opened_by_kid: string;
  on_behalf_of_did: string;
  actor_type: ActorType;
  delegation_digest?: string;
  task_id?: string;
  detail?: string;
  opened_at: number;
  proof: string;
}

export type VerifiedActor =
  | {
      kind: 'principal';
      principalDid: string;
      signingKeyId: string;
    }
  | {
      kind: 'delegated_agent';
      principalDid: string;
      actorDid: string;
      actorType: ActorType;
      agentLabel: string;
      signingKeyId: string;
      delegationDigest: string;
      effectiveScopes: DelegationScope[];
      humanApproved: boolean;
      runtime?: ActorRuntimeMeta;
    };

export interface DelegationSigningPrivateJwk {
  kty: string;
  crv?: string;
  x?: string;
  y?: string;
  d?: string;
  alg?: string;
  pub?: string;
  priv?: string;
}

export type CoseSign1PayloadSigner = (payload: Uint8Array, kid: string) => Promise<Uint8Array>;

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

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(JSON.stringify(canonicalizeJson(value)));
}

export async function sha256HexBytes(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', copy.buffer));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

function encodeCborUint(major: number, value: number): Uint8Array {
  const mt = major << 5;
  if (value < 24) return new Uint8Array([mt | value]);
  if (value <= 0xff) return new Uint8Array([mt | 24, value]);
  if (value <= 0xffff) return new Uint8Array([mt | 25, (value >> 8) & 0xff, value & 0xff]);
  return new Uint8Array([
    mt | 26,
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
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

async function signEs256CoseSign1(
  payload: Uint8Array,
  privateJwk: DelegationSigningPrivateJwk,
  kid: string,
): Promise<Uint8Array> {
  if (privateJwk.kty === 'AKP') {
    return (await import('./delivery-envelope.js')).signCoseSign1(
      payload,
      privateJwk as Parameters<typeof import('./delivery-envelope.js').signCoseSign1>[1],
      { kid },
    );
  }
  if (privateJwk.kty !== 'EC' || privateJwk.crv !== 'P-256') {
    throw new Error('Default signer requires ES256 or PQC AKP (ML-DSA-65 / FN-DSA-512 / SLH-DSA); provide signFn for other keys');
  }
  const kidBytes = new TextEncoder().encode(kid);
  // Protected header: { 1 (alg): -7 (ES256), 4 (kid): kidBytes }
  const protectedBytes = concatU8(
    new Uint8Array([0xa2, 0x01, 0x26, 0x04]),
    encodeCborBytes(kidBytes),
  );
  const sigStructure = encodeCborArray([
    encodeCborText('Signature1'),
    encodeCborBytes(protectedBytes),
    encodeCborBytes(new Uint8Array(0)),
    encodeCborBytes(payload),
  ]);
  const key = await crypto.subtle.importKey(
    'jwk',
    privateJwk as JsonWebKey,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const copy = new Uint8Array(sigStructure.byteLength);
  copy.set(sigStructure);
  const sigBuf = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    copy.buffer,
  );
  const sigBytes = new Uint8Array(sigBuf);
  const unprotected = new Uint8Array([0xa0]);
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

export function isDelegationScope(value: unknown): value is DelegationScope {
  return typeof value === 'string' && VALID_SCOPES.has(value);
}

export function isActorType(value: unknown): value is ActorType {
  return typeof value === 'string' && VALID_ACTOR_TYPES.has(value);
}

export function computeEffectiveScopes(
  manifestScopes: readonly DelegationScope[] | undefined,
  vcScopes: readonly DelegationScope[],
): DelegationScope[] {
  const vcFiltered = vcScopes.filter((s) => isDelegationScope(s));
  if (!manifestScopes) {
    return Array.from(new Set(vcFiltered));
  }
  const allowed = new Set<string>(manifestScopes);
  return Array.from(new Set(vcFiltered.filter((s) => allowed.has(s))));
}

export function matchesAllowedRecipient(
  recipientDid: string,
  recipientAliases: readonly string[],
  allowedRecipients: readonly string[] | undefined,
): boolean {
  if (!allowedRecipients || allowedRecipients.length === 0) return true;
  const candidates = [recipientDid, ...recipientAliases];
  for (const pattern of allowedRecipients) {
    if (pattern.endsWith('*')) {
      const prefix = pattern.slice(0, -1);
      if (candidates.some((c) => c.startsWith(prefix))) return true;
    } else if (candidates.includes(pattern)) {
      return true;
    }
  }
  return false;
}

export async function computeDelegationDigest(vc: AgentDelegationCredential): Promise<string> {
  return sha256HexBytes(canonicalJsonBytes(vc));
}

export async function issueAgentDelegationCredential(params: {
  issuerPrivateJwk?: DelegationSigningPrivateJwk;
  issuerPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  signFn?: CoseSign1PayloadSigner;
  subject: AgentDelegationSubject;
  id?: string;
  validFromMs?: number;
  validUntilMs: number;
  verificationMethod?: string;
}): Promise<AgentDelegationCredential> {
  const validFromMs = params.validFromMs ?? Date.now();
  if (!Number.isFinite(params.validUntilMs) || params.validUntilMs <= validFromMs) {
    throw new Error('AgentDelegationCredential validUntilMs must be strictly greater than validFromMs');
  }
  if (!Array.isArray(params.subject.scopes) || params.subject.scopes.length === 0) {
    throw new Error('AgentDelegationCredential requires at least one scope');
  }
  for (const s of params.subject.scopes) {
    if (!isDelegationScope(s)) {
      throw new Error(`Unsupported delegation scope: ${String(s)}`);
    }
  }
  const issuerDid = didJwkFromPublicJwk(params.issuerPublicJwk);
  const validFrom = new Date(validFromMs).toISOString();
  const validUntil = new Date(params.validUntilMs).toISOString();
  const verificationMethod = params.verificationMethod ?? `${issuerDid}#root`;

  const unsigned: Omit<AgentDelegationCredential, 'proof'> = {
    '@context': ['https://www.w3.org/ns/credentials/v2'],
    type: ['VerifiableCredential', 'AgentDelegationCredential'],
    ...(params.id ? { id: params.id } : {}),
    issuer: issuerDid,
    validFrom,
    validUntil,
    credentialSubject: params.subject,
  };

  const payload = canonicalJsonBytes(unsigned);
  let coseBytes: Uint8Array;
  if (params.signFn) {
    coseBytes = await params.signFn(payload, verificationMethod);
  } else if (params.issuerPrivateJwk) {
    coseBytes = await signEs256CoseSign1(payload, params.issuerPrivateJwk, verificationMethod);
  } else {
    throw new Error('Either issuerPrivateJwk or signFn must be provided');
  }

  return {
    ...unsigned,
    proof: {
      type: 'CoseSign1Proof2024',
      verificationMethod,
      created: validFrom,
      proofValue: base64UrlEncodeBytes(coseBytes),
    },
  };
}

export interface VerifiedDelegationResult {
  valid: boolean;
  reason?: string;
  principalDid: string;
  actorDid: string;
  signingKeyId: string;
  actorType: ActorType;
  agentLabel: string;
  scopes: DelegationScope[];
  constraints?: DelegationConstraints;
  digest: string;
  validFromMs: number;
  validUntilMs: number;
  depth: number;
}

const MAX_REDELEGATION_CHAIN_LENGTH = 5;

export async function verifyAgentDelegationCredential(
  vc: AgentDelegationCredential,
  options: {
    nowMs?: number;
    expectedPrincipalDid?: string;
    expectedActorDid?: string;
    expectedSigningKeyId?: string;
    _chainDepth?: number;
  } = {},
): Promise<VerifiedDelegationResult> {
  const fail = (reason: string): VerifiedDelegationResult => ({
    valid: false,
    reason,
    principalDid: '',
    actorDid: '',
    signingKeyId: '',
    actorType: 'ai_agent',
    agentLabel: '',
    scopes: [],
    digest: '',
    validFromMs: 0,
    validUntilMs: 0,
    depth: 0,
  });

  const chainDepth = options._chainDepth ?? 0;
  if (chainDepth > MAX_REDELEGATION_CHAIN_LENGTH) {
    return fail('delegation_chain_too_deep');
  }
  if (!vc || typeof vc !== 'object') return fail('malformed_delegation_vc');
  if (!Array.isArray(vc['@context']) || !vc['@context'].includes('https://www.w3.org/ns/credentials/v2')) {
    return fail('invalid_context');
  }
  if (
    !Array.isArray(vc.type)
    || vc.type.length !== 2
    || vc.type[0] !== 'VerifiableCredential'
    || vc.type[1] !== 'AgentDelegationCredential'
  ) {
    return fail('invalid_type');
  }
  if (typeof vc.issuer !== 'string' || !vc.issuer.startsWith('did:jwk:')) {
    return fail('invalid_issuer_did');
  }
  if (typeof vc.validFrom !== 'string' || typeof vc.validUntil !== 'string') {
    return fail('missing_validity_window');
  }
  const validFromMs = Date.parse(vc.validFrom);
  const validUntilMs = Date.parse(vc.validUntil);
  if (!Number.isFinite(validFromMs) || !Number.isFinite(validUntilMs) || validUntilMs <= validFromMs) {
    return fail('invalid_validity_window');
  }
  const nowMs = options.nowMs ?? Date.now();
  if (nowMs < validFromMs) return fail('delegation_not_yet_valid');
  if (nowMs >= validUntilMs) return fail('delegation_expired');

  const subj = vc.credentialSubject;
  if (!subj || typeof subj !== 'object') return fail('missing_credential_subject');
  if (typeof subj.id !== 'string' || !subj.id.startsWith('did:jwk:')) return fail('invalid_actor_did');
  if (typeof subj.principal_did !== 'string' || !subj.principal_did.startsWith('did:jwk:')) {
    return fail('invalid_principal_did');
  }
  if (typeof subj.signing_key_id !== 'string' || !subj.signing_key_id) return fail('missing_signing_key_id');
  if (!isActorType(subj.actor_type)) return fail('invalid_actor_type');
  if (typeof subj.agent_label !== 'string' || !subj.agent_label || subj.agent_label.length > 128) {
    return fail('invalid_agent_label');
  }
  if (!Array.isArray(subj.scopes) || subj.scopes.length === 0 || !subj.scopes.every(isDelegationScope)) {
    return fail('invalid_scopes');
  }

  if (options.expectedPrincipalDid && subj.principal_did !== options.expectedPrincipalDid) {
    return fail('principal_did_mismatch');
  }
  if (options.expectedActorDid && subj.id !== options.expectedActorDid) {
    return fail('actor_did_mismatch');
  }
  if (options.expectedSigningKeyId && subj.signing_key_id !== options.expectedSigningKeyId) {
    return fail('signing_key_id_mismatch');
  }

  if (!vc.proof || vc.proof.type !== 'CoseSign1Proof2024' || typeof vc.proof.proofValue !== 'string') {
    return fail('missing_proof');
  }
  if (typeof vc.proof.verificationMethod !== 'string' || !vc.proof.verificationMethod.startsWith(`${vc.issuer}#`)) {
    return fail('verification_method_mismatch');
  }

  // Verify COSE_Sign1 proof against vc.issuer public JWK.
  try {
    const issuerPubJwk = publicJwkFromDidJwk(vc.issuer);
    const { proof: _proof, ...unsigned } = vc;
    const expectedPayload = canonicalJsonBytes(unsigned);
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(vc.proof.proofValue), issuerPubJwk);
    if (
      verified.payload.byteLength !== expectedPayload.byteLength
      || verified.payload.some((b, i) => b !== expectedPayload[i])
    ) {
      return fail('proof_payload_mismatch');
    }
  } catch (err) {
    return fail(err instanceof Error ? err.message : 'proof_verification_failed');
  }

  // Verify root issuer or attenuated re-delegation chain.
  let depth = 0;
  if (subj.parent_delegation) {
    const parentRes = await verifyAgentDelegationCredential(subj.parent_delegation, {
      nowMs,
      expectedPrincipalDid: subj.principal_did,
      _chainDepth: chainDepth + 1,
    });
    if (!parentRes.valid) {
      return fail(`invalid_parent_delegation:${parentRes.reason ?? 'unknown'}`);
    }
    if (vc.issuer !== parentRes.actorDid) {
      return fail('redelegation_issuer_mismatch');
    }
    const parentMaxDepth = parentRes.constraints?.max_delegation_depth ?? 0;
    const childMaxDepth = subj.constraints?.max_delegation_depth ?? 0;
    if (parentMaxDepth <= 0 || childMaxDepth >= parentMaxDepth) {
      return fail('redelegation_depth_exceeded');
    }
    if (validFromMs < parentRes.validFromMs || validUntilMs > parentRes.validUntilMs) {
      return fail('redelegation_validity_exceeds_parent');
    }
    const parentScopeSet = new Set<string>(parentRes.scopes);
    if (!subj.scopes.every((s) => parentScopeSet.has(s))) {
      return fail('redelegation_scope_escalation');
    }
    if (parentRes.constraints?.allowed_recipients && parentRes.constraints.allowed_recipients.length > 0) {
      const childRecipients = subj.constraints?.allowed_recipients;
      if (!childRecipients || childRecipients.length === 0) {
        return fail('redelegation_recipient_constraint_dropped');
      }
      for (const r of childRecipients) {
        if (!matchesAllowedRecipient(r, [], parentRes.constraints.allowed_recipients)) {
          return fail('redelegation_recipient_escalation');
        }
      }
    }
    if (parentRes.constraints?.allowed_payload_kinds && parentRes.constraints.allowed_payload_kinds.length > 0) {
      const parentKinds = new Set(parentRes.constraints.allowed_payload_kinds);
      const childKinds = subj.constraints?.allowed_payload_kinds;
      if (!childKinds || childKinds.length === 0 || !childKinds.every((k) => parentKinds.has(k))) {
        return fail('redelegation_payload_kind_escalation');
      }
    }
    if (parentRes.constraints?.require_human_countersign_for) {
      const childReq = new Set(subj.constraints?.require_human_countersign_for ?? []);
      for (const reqScope of parentRes.constraints.require_human_countersign_for) {
        if (subj.scopes.includes(reqScope) && !childReq.has(reqScope)) {
          return fail('redelegation_dropped_hitl_requirement');
        }
      }
    }
    if (parentRes.constraints?.allowed_oid4vp_claims && parentRes.constraints.allowed_oid4vp_claims.length > 0) {
      const parentClaims = new Set(parentRes.constraints.allowed_oid4vp_claims);
      const childClaims = subj.constraints?.allowed_oid4vp_claims;
      if (!childClaims || childClaims.length === 0 || !childClaims.every((c) => parentClaims.has(c))) {
        return fail('redelegation_oid4vp_claims_escalation');
      }
    }
    if (parentRes.constraints?.allowed_target_anchors && parentRes.constraints.allowed_target_anchors.length > 0) {
      const parentAnchors = new Set(parentRes.constraints.allowed_target_anchors);
      const childAnchors = subj.constraints?.allowed_target_anchors;
      if (!childAnchors || childAnchors.length === 0 || !childAnchors.every((a) => parentAnchors.has(a))) {
        return fail('redelegation_target_anchor_escalation');
      }
    }
    const parentAllowMyNum = parentRes.constraints?.allow_statutory_individual_number === true;
    const childAllowMyNum = subj.constraints?.allow_statutory_individual_number === true;
    if (childAllowMyNum && !parentAllowMyNum) {
      return fail('redelegation_statutory_individual_number_escalation');
    }
    if (parentRes.constraints?.max_envelope_bytes !== undefined) {
      const childMaxEnv = subj.constraints?.max_envelope_bytes;
      if (childMaxEnv === undefined || childMaxEnv > parentRes.constraints.max_envelope_bytes) {
        return fail('redelegation_max_envelope_bytes_escalation');
      }
    }
    if (parentRes.constraints?.max_blob_bytes !== undefined) {
      const childMaxBlob = subj.constraints?.max_blob_bytes;
      if (childMaxBlob === undefined || childMaxBlob > parentRes.constraints.max_blob_bytes) {
        return fail('redelegation_max_blob_bytes_escalation');
      }
    }
    const parentMinSeq = subj.parent_delegation.credentialSubject.min_manifest_seq;
    if (parentMinSeq !== undefined) {
      if (subj.min_manifest_seq === undefined || subj.min_manifest_seq < parentMinSeq) {
        return fail('redelegation_min_manifest_seq_downgrade');
      }
    }
    depth = parentRes.depth + 1;
  } else if (vc.issuer !== subj.principal_did) {
    return fail('root_delegation_issuer_must_equal_principal');
  }

  const digest = await computeDelegationDigest(vc);
  return {
    valid: true,
    principalDid: subj.principal_did,
    actorDid: subj.id,
    signingKeyId: subj.signing_key_id,
    actorType: subj.actor_type,
    agentLabel: subj.agent_label,
    scopes: Array.from(new Set(subj.scopes)),
    constraints: subj.constraints,
    digest,
    validFromMs,
    validUntilMs,
    depth,
  };
}

export async function issueApprovalAttestation(input: {
  principalPrivateJwk?: DelegationSigningPrivateJwk;
  principalPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  signFn?: CoseSign1PayloadSigner;
  recipientDid: string;
  docSha256: string;
  delegationDigest: string;
  approvedAt?: number;
}): Promise<ApprovalAttestation> {
  if (!HEX_SHA256_RE.test(input.docSha256)) {
    throw new Error('ApprovalAttestation docSha256 must be a 64-char lowercase hex SHA-256');
  }
  if (!HEX_SHA256_RE.test(input.delegationDigest)) {
    throw new Error('ApprovalAttestation delegationDigest must be a 64-char lowercase hex SHA-256');
  }
  const approvedByDid = didJwkFromPublicJwk(input.principalPublicJwk);
  const approvedAt = input.approvedAt ?? Math.floor(Date.now() / 1000);
  const body = {
    schema: 'sorane.delivery.approval.v1' as const,
    approved_by_did: approvedByDid,
    recipient_did: input.recipientDid,
    doc_sha256: input.docSha256,
    delegation_digest: input.delegationDigest,
    approved_at: approvedAt,
  };
  const payload = canonicalJsonBytes(body);
  const kid = `${approvedByDid}#root`;
  const sigBytes = input.signFn
    ? await input.signFn(payload, kid)
    : input.principalPrivateJwk
      ? await signEs256CoseSign1(payload, input.principalPrivateJwk, kid)
      : (() => {
          throw new Error('Either principalPrivateJwk or signFn must be provided');
        })();
  return {
    ...body,
    proof: base64UrlEncodeBytes(sigBytes),
  };
}

export async function verifyApprovalAttestation(
  attestation: ApprovalAttestation,
  expected: {
    principalDid: string;
    recipientDid: string;
    docSha256?: string;
    delegationDigest: string;
    nowSec?: number;
    maxAgeSec?: number;
  },
): Promise<{ valid: boolean; reason?: string }> {
  if (!attestation || typeof attestation !== 'object') return { valid: false, reason: 'missing_approval' };
  if (attestation.schema !== 'sorane.delivery.approval.v1') {
    return { valid: false, reason: 'invalid_approval_schema' };
  }
  if (attestation.approved_by_did !== expected.principalDid) {
    return { valid: false, reason: 'approval_principal_mismatch' };
  }
  if (attestation.recipient_did !== expected.recipientDid) {
    return { valid: false, reason: 'approval_recipient_mismatch' };
  }
  if (attestation.delegation_digest !== expected.delegationDigest) {
    return { valid: false, reason: 'approval_delegation_mismatch' };
  }
  if (!HEX_SHA256_RE.test(attestation.doc_sha256)) {
    return { valid: false, reason: 'invalid_approval_doc_sha256' };
  }
  if (!expected.docSha256) {
    return { valid: false, reason: 'missing_expected_doc_sha256' };
  }
  if (attestation.doc_sha256 !== expected.docSha256) {
    return { valid: false, reason: 'approval_doc_sha256_mismatch' };
  }
  if (typeof attestation.approved_at !== 'number' || !Number.isFinite(attestation.approved_at) || attestation.approved_at <= 0) {
    return { valid: false, reason: 'invalid_approval_timestamp' };
  }
  const nowSec = expected.nowSec ?? Math.floor(Date.now() / 1000);
  const maxAgeSec = expected.maxAgeSec ?? 86_400;
  if (attestation.approved_at > nowSec + 300) {
    return { valid: false, reason: 'approval_timestamp_in_future' };
  }
  if (nowSec - attestation.approved_at > maxAgeSec) {
    return { valid: false, reason: 'approval_expired' };
  }
  try {
    const pubJwk = publicJwkFromDidJwk(attestation.approved_by_did);
    const { proof, ...body } = attestation;
    const expectedPayload = canonicalJsonBytes(body);
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(proof), pubJwk);
    if (
      verified.payload.byteLength !== expectedPayload.byteLength
      || verified.payload.some((b, i) => b !== expectedPayload[i])
    ) {
      return { valid: false, reason: 'approval_payload_mismatch' };
    }
    return { valid: true };
  } catch (err) {
    return { valid: false, reason: err instanceof Error ? err.message : 'approval_sig_failed' };
  }
}

export async function computeAuditEntryHash(entry: OrgOpenAuditEntryV2): Promise<string> {
  return sha256HexBytes(canonicalJsonBytes(entry));
}

export async function createAuditEntryV2(input: {
  seq: number;
  prevEntryHash?: string;
  action: OrgOpenAuditAction;
  envelopeId?: string;
  docId?: string;
  recipientDid: string;
  openedByPrivateJwk?: DelegationSigningPrivateJwk;
  openedByPublicJwk: P256PublicJwk | DeliveryPublicJwk;
  signFn?: CoseSign1PayloadSigner;
  openedByKid: string;
  onBehalfOfDid: string;
  actorType: ActorType;
  delegationDigest?: string;
  taskId?: string;
  detail?: string;
  openedAt?: number;
}): Promise<OrgOpenAuditEntryV2> {
  if (!Number.isInteger(input.seq) || input.seq < 1) {
    throw new Error('Audit entry seq must be an integer >= 1');
  }
  const prevHash = input.prevEntryHash ?? GENESIS_AUDIT_HASH;
  if (!HEX_SHA256_RE.test(prevHash)) {
    throw new Error('Audit prev_entry_hash must be a 64-char lowercase hex SHA-256');
  }
  const openedByDid = didJwkFromPublicJwk(input.openedByPublicJwk);
  const openedAt = input.openedAt ?? Math.floor(Date.now() / 1000);
  const body: Omit<OrgOpenAuditEntryV2, 'proof'> = {
    schema: 'sorane.delivery.audit.v2',
    seq: input.seq,
    prev_entry_hash: prevHash,
    action: input.action,
    ...(input.envelopeId !== undefined ? { envelope_id: input.envelopeId } : {}),
    ...(input.docId !== undefined ? { doc_id: input.docId } : {}),
    recipient_did: input.recipientDid,
    opened_by_did: openedByDid,
    opened_by_kid: input.openedByKid,
    on_behalf_of_did: input.onBehalfOfDid,
    actor_type: input.actorType,
    ...(input.delegationDigest !== undefined ? { delegation_digest: input.delegationDigest } : {}),
    ...(input.taskId !== undefined ? { task_id: input.taskId } : {}),
    ...(input.detail !== undefined ? { detail: input.detail } : {}),
    opened_at: openedAt,
  };
  const payload = canonicalJsonBytes(body);
  const sigBytes = input.signFn
    ? await input.signFn(payload, input.openedByKid)
    : input.openedByPrivateJwk
      ? await signEs256CoseSign1(payload, input.openedByPrivateJwk, input.openedByKid)
      : (() => {
          throw new Error('Either openedByPrivateJwk or signFn must be provided');
        })();
  return {
    ...body,
    proof: base64UrlEncodeBytes(sigBytes),
  };
}

export async function verifyAuditEntryV2(entry: OrgOpenAuditEntryV2): Promise<boolean> {
  if (!entry || entry.schema !== 'sorane.delivery.audit.v2') return false;
  if (!Number.isInteger(entry.seq) || entry.seq < 1) return false;
  if (!HEX_SHA256_RE.test(entry.prev_entry_hash)) return false;
  try {
    const pubJwk = publicJwkFromDidJwk(entry.opened_by_did);
    const { proof, ...body } = entry;
    const expectedPayload = canonicalJsonBytes(body);
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(proof), pubJwk);
    return (
      verified.payload.byteLength === expectedPayload.byteLength
      && verified.payload.every((b, i) => b === expectedPayload[i])
    );
  } catch {
    return false;
  }
}

export async function verifyAuditChainV2(
  entries: readonly OrgOpenAuditEntryV2[],
  genesisHash = GENESIS_AUDIT_HASH,
): Promise<{ valid: boolean; failedIndex?: number; reason?: string; headHash: string }> {
  let expectedPrev = genesisHash;
  let expectedSeq = 1;
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.seq !== expectedSeq) {
      return { valid: false, failedIndex: i, reason: 'seq_gap_or_mismatch', headHash: expectedPrev };
    }
    if (entry.prev_entry_hash !== expectedPrev) {
      return { valid: false, failedIndex: i, reason: 'prev_entry_hash_mismatch', headHash: expectedPrev };
    }
    const sigOk = await verifyAuditEntryV2(entry);
    if (!sigOk) {
      return { valid: false, failedIndex: i, reason: 'invalid_entry_signature', headHash: expectedPrev };
    }
    expectedPrev = await computeAuditEntryHash(entry);
    expectedSeq += 1;
  }
  return { valid: true, headHash: expectedPrev };
}

export async function verifyDelegatedActorForEnvelope(params: {
  senderDid: string;
  recipientDid: string;
  recipientAliases?: readonly string[];
  sign1Kid: string;
  subkey: ManifestSigningKey;
  payload: unknown;
  docSha256?: string;
  envelopeBytesLen?: number;
  blobSizeBytes?: number;
  senderManifest: EndpointManifest;
  recipientSubmissionPolicy?: SubmissionPolicy;
  requiredAction?: DelegationScope;
  nowSec: number;
  nowMs?: number;
}): Promise<VerifiedActor> {
  const payloadObj = (params.payload && typeof params.payload === 'object'
    ? (params.payload as Record<string, unknown>)
    : null);
  const act = payloadObj?.act as ActorClaim | undefined;
  const subkeyActorType: ActorType = params.subkey.actor_type ?? 'principal';

  // If this is a regular principal operational subkey without an ActorClaim, treat as principal.
  if (subkeyActorType === 'principal' && !act) {
    return {
      kind: 'principal',
      principalDid: params.senderDid,
      signingKeyId: params.subkey.id,
    };
  }

  // Enforce recipient submission_policy on delegated AI agents.
  if (params.recipientSubmissionPolicy?.allow_delegated_agents === false) {
    throw new Error('Recipient submission_policy disallows delegated AI agent submissions');
  }
  const payloadKind = typeof payloadObj?.kind === 'string' && payloadObj.kind.trim()
    ? payloadObj.kind.trim()
    : undefined;
  if (
    params.recipientSubmissionPolicy?.blocked_agent_payload_kinds
    && params.recipientSubmissionPolicy.blocked_agent_payload_kinds.length > 0
  ) {
    if (!payloadKind) {
      throw new Error('Delegated agent payload missing required kind under blocked_agent_payload_kinds policy');
    }
    if (params.recipientSubmissionPolicy.blocked_agent_payload_kinds.includes(payloadKind)) {
      throw new Error(`Payload kind "${payloadKind}" is blocked for delegated agents by recipient policy`);
    }
  }

  // Delegated agent subkeys MUST include a valid ActorClaim and AgentDelegationCredential.
  if (!act || typeof act !== 'object') {
    throw new Error(`Delegated agent subkey ${params.subkey.id} requires payload.act ActorClaim`);
  }
  if (act.on_behalf_of !== params.senderDid) {
    throw new Error(`ActorClaim on_behalf_of mismatch: expected ${params.senderDid}, got ${act.on_behalf_of}`);
  }
  if (params.subkey.actor_did && act.actor_did !== params.subkey.actor_did) {
    throw new Error(`ActorClaim actor_did mismatch: expected ${params.subkey.actor_did}, got ${act.actor_did}`);
  }
  if (act.signing_key_id !== params.subkey.id && `${params.senderDid}${act.signing_key_id}` !== params.sign1Kid) {
    throw new Error(`ActorClaim signing_key_id mismatch: ${act.signing_key_id}`);
  }
  if (!act.delegation_vc) {
    throw new Error('ActorClaim must include delegation_vc for end-to-end verification');
  }

  const verifiedDelegation = await verifyAgentDelegationCredential(act.delegation_vc, {
    nowMs: params.nowMs ?? params.nowSec * 1000,
    expectedPrincipalDid: params.senderDid,
    expectedActorDid: act.actor_did,
    expectedSigningKeyId: params.subkey.id,
  });
  if (!verifiedDelegation.valid) {
    throw new Error(`Invalid AgentDelegationCredential: ${verifiedDelegation.reason ?? 'unknown'}`);
  }
  if (verifiedDelegation.digest !== act.delegation_digest) {
    throw new Error('ActorClaim delegation_digest mismatch');
  }
  if (
    act.delegation_vc.credentialSubject.min_manifest_seq !== undefined
    && params.senderManifest.seq < act.delegation_vc.credentialSubject.min_manifest_seq
  ) {
    throw new Error('Sender manifest seq is older than delegation min_manifest_seq');
  }

  const effectiveScopes = computeEffectiveScopes(params.subkey.scopes, verifiedDelegation.scopes);
  const actionScope: DelegationScope = params.requiredAction ?? 'envelope:send';
  if (!effectiveScopes.includes(actionScope)) {
    throw new Error(`Delegated agent lacks required scope: ${actionScope}`);
  }

  if (
    !matchesAllowedRecipient(
      params.recipientDid,
      params.recipientAliases ?? [],
      verifiedDelegation.constraints?.allowed_recipients,
    )
  ) {
    throw new Error(`Recipient ${params.recipientDid} is not permitted by AgentDelegationCredential constraints`);
  }

  if (
    verifiedDelegation.constraints?.allowed_payload_kinds
    && verifiedDelegation.constraints.allowed_payload_kinds.length > 0
  ) {
    if (!payloadKind || !verifiedDelegation.constraints.allowed_payload_kinds.includes(payloadKind)) {
      throw new Error(`Payload kind "${String(payloadKind)}" is not permitted by AgentDelegationCredential constraints`);
    }
  }

  if (
    verifiedDelegation.constraints?.max_envelope_bytes !== undefined
    && params.envelopeBytesLen !== undefined
    && params.envelopeBytesLen > verifiedDelegation.constraints.max_envelope_bytes
  ) {
    throw new Error(
      `Envelope size ${params.envelopeBytesLen} exceeds delegated max_envelope_bytes (${verifiedDelegation.constraints.max_envelope_bytes})`,
    );
  }
  if (
    verifiedDelegation.constraints?.max_blob_bytes !== undefined
    && params.blobSizeBytes !== undefined
    && params.blobSizeBytes > verifiedDelegation.constraints.max_blob_bytes
  ) {
    throw new Error(
      `Blob size ${params.blobSizeBytes} exceeds delegated max_blob_bytes (${verifiedDelegation.constraints.max_blob_bytes})`,
    );
  }

  const requiresApproval = Boolean(
    params.recipientSubmissionPolicy?.require_human_countersign_for_agents
    || verifiedDelegation.constraints?.require_human_countersign_for?.includes(actionScope),
  );

  let humanApproved = false;
  if (act.human_approval) {
    const approvalCheck = await verifyApprovalAttestation(act.human_approval, {
      principalDid: params.senderDid,
      recipientDid: params.recipientDid,
      docSha256: params.docSha256,
      delegationDigest: verifiedDelegation.digest,
      nowSec: params.nowSec,
    });
    if (!approvalCheck.valid) {
      throw new Error(`Invalid human ApprovalAttestation: ${approvalCheck.reason ?? 'unknown'}`);
    }
    humanApproved = true;
  }

  if (requiresApproval && !humanApproved) {
    throw new Error(`Human ApprovalAttestation countersignature required for ${actionScope}`);
  }

  return {
    kind: 'delegated_agent',
    principalDid: params.senderDid,
    actorDid: verifiedDelegation.actorDid,
    actorType: verifiedDelegation.actorType,
    agentLabel: verifiedDelegation.agentLabel,
    signingKeyId: params.subkey.id,
    delegationDigest: verifiedDelegation.digest,
    effectiveScopes,
    humanApproved,
    ...(act.runtime ? { runtime: act.runtime } : {}),
  };
}
