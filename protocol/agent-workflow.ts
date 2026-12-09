// SPDX-License-Identifier: MIT OR Apache-2.0
// Profile E Phase 4: Principal-side Agent Delegation Management & HITL Approval
// workflow helpers shared between the Web PWA (Passkey-protected) and Node tests.
// Runtime-neutral: compatible with Browsers, Node.js 26, and Workers.

import {
  computeDelegationDigest,
  isDelegationScope,
  issueAgentDelegationCredential,
  issueApprovalAttestation,
  type AgentDelegationCredential,
  type ApprovalAttestation,
  type DelegationConstraints,
  type DelegationScope,
} from './agent-delegation.js';
import {
  createSignedManifest,
  publicJwkFromDidJwk,
  SIGNING_ALG_ES256,
  type EndpointManifest,
  type ManifestEncryptionKey,
  type ManifestSigningKey,
  type P256Jwk,
  type P256PublicJwk,
  type RelayEndpoint,
} from './delivery-envelope.js';

const HEX_SHA256_RE = /^[a-f0-9]{64}$/;

export interface PrincipalIdentityLike {
  did: string;
  signing: {
    privateJwk: P256Jwk;
    publicJwk: P256PublicJwk;
  };
  encryption: {
    id: string;
    alg: string;
    publicJwk: ManifestEncryptionKey['publicKeyJwk'];
  };
  manifest: EndpointManifest;
  relayUrl?: string;
}

export interface DelegatedAgentSummary {
  id: string;
  actorDid: string;
  agentLabel: string;
  scopes: DelegationScope[];
  expiresAt?: number;
  expired: boolean;
}

export interface AgentApprovalRequest {
  kind: 'agent.approval.request';
  request_id: string;
  draft_id?: string;
  agent_did: string;
  agent_label?: string;
  recipient_did: string;
  recipient_label?: string;
  doc_sha256: string;
  delegation_digest: string;
  summary?: string;
  requested_at: number;
  reply_to_did?: string;
}

export interface AgentApprovalResponsePayload {
  kind: 'agent.approval.response';
  request_id: string;
  draft_id?: string;
  approved: boolean;
  attestation: ApprovalAttestation;
}

function sanitizeAgentKeyId(label: string, existingIds: Set<string>): string {
  const slug = label
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32) || 'agent';
  let candidate = `#agent-${slug}`;
  let idx = 2;
  while (existingIds.has(candidate)) {
    candidate = `#agent-${slug}-${idx++}`;
  }
  return candidate;
}

export function listDelegatedAgents(
  manifest: EndpointManifest | null | undefined,
  nowSec = Math.floor(Date.now() / 1000),
): DelegatedAgentSummary[] {
  if (!manifest || !Array.isArray(manifest.signing_keys)) return [];
  const out: DelegatedAgentSummary[] = [];
  for (const sk of manifest.signing_keys) {
    if (sk.actor_type !== 'ai_agent' && sk.actor_type !== 'service_bot') continue;
    out.push({
      id: sk.id,
      actorDid: sk.actor_did || '',
      agentLabel: sk.agent_label || sk.id,
      scopes: Array.isArray(sk.scopes) ? sk.scopes.filter(isDelegationScope) : [],
      expiresAt: sk.expires_at,
      expired: typeof sk.expires_at === 'number' && sk.expires_at <= nowSec,
    });
  }
  return out;
}

export async function grantAgentDelegationInManifest(params: {
  identity: PrincipalIdentityLike;
  agentDid: string;
  agentLabel: string;
  scopes: DelegationScope[];
  ttlHours: number;
  requireHumanCountersignFor?: DelegationScope[];
  allowedRecipients?: string[];
  allowedPayloadKinds?: string[];
  allowedOid4vpClaims?: string[];
  signingKeyId?: string;
  agentEncryptionKey?: ManifestEncryptionKey;
  nowMs?: number;
}): Promise<{
  manifest: EndpointManifest;
  delegationVc: AgentDelegationCredential;
  delegationDigest: string;
  signingKeyId: string;
}> {
  const agentDid = params.agentDid.trim();
  const agentLabel = params.agentLabel.trim();
  if (!agentDid.startsWith('did:jwk:')) {
    throw new Error('エージェント DID は did:jwk: 形式で指定してください');
  }
  if (!agentLabel || agentLabel.length > 128) {
    throw new Error('エージェント名は 1〜128 文字で指定してください');
  }
  const scopes = Array.from(new Set(params.scopes.filter(isDelegationScope)));
  if (scopes.length === 0) {
    throw new Error('少なくとも 1 つの権限スコープを選択してください');
  }
  const ttlHours = Number(params.ttlHours);
  if (!Number.isFinite(ttlHours) || ttlHours <= 0 || ttlHours > 24 * 365) {
    throw new Error('有効期限 (時間) は 1〜8760 の範囲で指定してください');
  }

  const agentPubJwk = publicJwkFromDidJwk(agentDid);
  let agentAlg: ManifestSigningKey['alg'];
  const rawAlg = (agentPubJwk as { alg?: string }).alg;
  if (agentPubJwk.kty === 'EC' && agentPubJwk.crv === 'P-256') {
    agentAlg = SIGNING_ALG_ES256;
  } else if (
    agentPubJwk.kty === 'AKP'
    && (rawAlg === 'ML-DSA-65'
      || rawAlg === 'ML-DSA-87'
      || rawAlg === 'FN-DSA-512'
      || rawAlg === 'SLH-DSA-SHA2-128f'
      || rawAlg === 'SLH-DSA-SHAKE-128f'
      || rawAlg === 'SLH-DSA-SHA2-256f'
      || rawAlg === 'SLH-DSA-SHAKE-256f')
  ) {
    agentAlg = rawAlg;
  } else {
    throw new Error('未対応の署名鍵アルゴリズムのエージェント DID です (ES256 / ML-DSA-65 / ML-DSA-87 / FN-DSA-512 / SLH-DSA に対応)');
  }

  const nowMs = params.nowMs ?? Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const validUntilMs = nowMs + Math.round(ttlHours * 3600 * 1000);
  const expiresAtSec = Math.floor(validUntilMs / 1000);

  const prevManifest = params.identity.manifest;
  const nextSeq = (prevManifest?.seq ?? 0) + 1;
  const existingSigning = Array.isArray(prevManifest?.signing_keys)
    ? prevManifest.signing_keys.filter((sk) => sk.actor_did !== agentDid)
    : [];
  const existingIds = new Set(existingSigning.map((sk) => sk.id));
  const signingKeyId = params.signingKeyId || sanitizeAgentKeyId(agentLabel, existingIds);

  const newSigningKey: ManifestSigningKey = {
    id: signingKeyId,
    alg: agentAlg,
    publicKeyJwk: agentPubJwk,
    expires_at: expiresAtSec,
    actor_type: 'ai_agent',
    actor_did: agentDid,
    agent_label: agentLabel,
    scopes,
  };

  const baseEncKeys: ManifestEncryptionKey[] = Array.isArray(prevManifest?.encryption_keys) && prevManifest.encryption_keys.length > 0
    ? [...prevManifest.encryption_keys]
    : [{
        id: params.identity.encryption.id,
        alg: params.identity.encryption.alg,
        publicKeyJwk: params.identity.encryption.publicJwk,
      }];

  const encryptionKeys = params.agentEncryptionKey
    ? [
        ...baseEncKeys.filter((ek) => ek.id !== params.agentEncryptionKey!.id),
        {
          ...params.agentEncryptionKey,
          role: 'agent_delegate' as const,
          holder_label: params.agentEncryptionKey.holder_label || agentLabel,
        },
      ]
    : baseEncKeys;

  const relays: RelayEndpoint[] = Array.isArray(prevManifest?.relays) && prevManifest.relays.length > 0
    ? prevManifest.relays
    : [{ priority: 1, url: params.identity.relayUrl || 'https://send.sorane.dev', provider: 'cloudflare' }];

  const manifest = await createSignedManifest({
    rootPrivateJwk: params.identity.signing.privateJwk,
    rootPublicJwk: params.identity.signing.publicJwk,
    encryptionKeys,
    signingKeys: [...existingSigning, newSigningKey],
    relays,
    seq: nextSeq,
    ttlSeconds: Math.max(86_400 * 30, Math.round(ttlHours * 3600) + 3600),
    submissionPolicy: prevManifest?.submission_policy,
  });

  const constraints: DelegationConstraints = {};
  if (params.requireHumanCountersignFor && params.requireHumanCountersignFor.length > 0) {
    constraints.require_human_countersign_for = Array.from(
      new Set(params.requireHumanCountersignFor.filter(isDelegationScope)),
    );
  }
  if (params.allowedRecipients && params.allowedRecipients.length > 0) {
    const cleaned = params.allowedRecipients.map((s) => s.trim()).filter(Boolean);
    if (cleaned.length > 0) constraints.allowed_recipients = cleaned;
  }
  if (params.allowedPayloadKinds && params.allowedPayloadKinds.length > 0) {
    const cleaned = params.allowedPayloadKinds.map((s) => s.trim()).filter(Boolean);
    if (cleaned.length > 0) constraints.allowed_payload_kinds = cleaned;
  }
  if (params.allowedOid4vpClaims && params.allowedOid4vpClaims.length > 0) {
    const cleaned = params.allowedOid4vpClaims.map((s) => s.trim()).filter(Boolean);
    if (cleaned.length > 0) constraints.allowed_oid4vp_claims = cleaned;
  }

  const delegationVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: params.identity.signing.privateJwk,
    issuerPublicJwk: params.identity.signing.publicJwk,
    validFromMs: nowMs,
    validUntilMs,
    subject: {
      id: agentDid,
      principal_did: params.identity.did,
      signing_key_id: signingKeyId,
      ...(params.agentEncryptionKey ? { encryption_key_id: params.agentEncryptionKey.id } : {}),
      actor_type: 'ai_agent',
      agent_label: agentLabel,
      scopes,
      ...(Object.keys(constraints).length > 0 ? { constraints } : {}),
      min_manifest_seq: nextSeq,
    },
  });
  const delegationDigest = await computeDelegationDigest(delegationVc);

  return { manifest, delegationVc, delegationDigest, signingKeyId };
}

export async function revokeAgentDelegationInManifest(params: {
  identity: PrincipalIdentityLike;
  signingKeyIdOrActorDid: string;
  encryptionKeyId?: string;
}): Promise<{
  manifest: EndpointManifest;
  removedCount: number;
}> {
  const prevManifest = params.identity.manifest;
  const existingSigning = Array.isArray(prevManifest?.signing_keys) ? prevManifest.signing_keys : [];
  const target = params.signingKeyIdOrActorDid.trim();
  const removed = existingSigning.filter((sk) => sk.id === target || sk.actor_did === target);
  if (removed.length === 0) {
    throw new Error('指定されたエージェント鍵が Manifest に見つかりません');
  }
  const removedLabels = new Set(removed.map((sk) => sk.agent_label).filter(Boolean));
  const removedEncIds = new Set<string>(
    removed
      .map((sk) => (sk as ManifestSigningKey & { encryption_key_id?: string }).encryption_key_id)
      .filter((id): id is string => typeof id === 'string' && id.trim().length > 0),
  );
  if (params.encryptionKeyId?.trim()) {
    removedEncIds.add(params.encryptionKeyId.trim());
  }
  const keptSigning = existingSigning.filter((sk) => sk.id !== target && sk.actor_did !== target);

  const existingEnc = Array.isArray(prevManifest?.encryption_keys) ? prevManifest.encryption_keys : [];
  const keptEnc = existingEnc.filter((ek) => {
    if (ek.role !== 'agent_delegate') return true;
    if (removedEncIds.size > 0) {
      return !removedEncIds.has(ek.id);
    }
    return !(ek.holder_label && removedLabels.has(ek.holder_label));
  });

  const nextSeq = (prevManifest?.seq ?? 0) + 1;
  const relays: RelayEndpoint[] = Array.isArray(prevManifest?.relays) && prevManifest.relays.length > 0
    ? prevManifest.relays
    : [{ priority: 1, url: params.identity.relayUrl || 'https://send.sorane.dev', provider: 'cloudflare' }];

  const manifest = await createSignedManifest({
    rootPrivateJwk: params.identity.signing.privateJwk,
    rootPublicJwk: params.identity.signing.publicJwk,
    encryptionKeys: keptEnc.length > 0 ? keptEnc : [{
      id: params.identity.encryption.id,
      alg: params.identity.encryption.alg,
      publicKeyJwk: params.identity.encryption.publicJwk,
    }],
    signingKeys: keptSigning,
    relays,
    seq: nextSeq,
    ttlSeconds: 86_400 * 30,
    submissionPolicy: prevManifest?.submission_policy,
  });

  return { manifest, removedCount: removed.length };
}

export function parseApprovalRequestPayload(
  raw: unknown,
  fallbackSenderDid?: string,
): AgentApprovalRequest | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;
  const isRequestKind = obj.kind === 'agent.approval.request';
  const hasCoreFields =
    typeof obj.recipient_did === 'string' &&
    typeof obj.doc_sha256 === 'string' &&
    typeof obj.delegation_digest === 'string';
  if (!isRequestKind && !hasCoreFields) return null;

  const recipientDid = typeof obj.recipient_did === 'string' ? obj.recipient_did.trim() : '';
  const docSha256 = typeof obj.doc_sha256 === 'string' ? obj.doc_sha256.trim().toLowerCase() : '';
  const delegationDigest =
    typeof obj.delegation_digest === 'string' ? obj.delegation_digest.trim().toLowerCase() : '';
  if (!recipientDid.startsWith('did:jwk:')) return null;
  if (!HEX_SHA256_RE.test(docSha256)) return null;
  if (!HEX_SHA256_RE.test(delegationDigest)) return null;

  const agentDid =
    typeof obj.agent_did === 'string' && obj.agent_did.startsWith('did:jwk:')
      ? obj.agent_did.trim()
      : fallbackSenderDid || '';

  return {
    kind: 'agent.approval.request',
    request_id:
      typeof obj.request_id === 'string' && obj.request_id.trim()
        ? obj.request_id.trim()
        : typeof obj.draft_id === 'string' && obj.draft_id.trim()
          ? obj.draft_id.trim()
          : `req_${docSha256.slice(0, 12)}`,
    draft_id: typeof obj.draft_id === 'string' ? obj.draft_id.trim() : undefined,
    agent_did: agentDid,
    agent_label: typeof obj.agent_label === 'string' ? obj.agent_label.trim() : undefined,
    recipient_did: recipientDid,
    recipient_label:
      typeof obj.recipient_label === 'string' ? obj.recipient_label.trim() : undefined,
    doc_sha256: docSha256,
    delegation_digest: delegationDigest,
    summary: typeof obj.summary === 'string' ? obj.summary.trim() : undefined,
    requested_at:
      typeof obj.requested_at === 'number' && Number.isFinite(obj.requested_at)
        ? obj.requested_at
        : Math.floor(Date.now() / 1000),
    reply_to_did:
      typeof obj.reply_to_did === 'string' && obj.reply_to_did.startsWith('did:jwk:')
        ? obj.reply_to_did.trim()
        : agentDid || undefined,
  };
}

export async function approveAgentRequest(params: {
  identity: PrincipalIdentityLike;
  request: AgentApprovalRequest;
  nowSec?: number;
}): Promise<{
  attestation: ApprovalAttestation;
  responsePayload: AgentApprovalResponsePayload;
}> {
  const attestation = await issueApprovalAttestation({
    principalPrivateJwk: params.identity.signing.privateJwk,
    principalPublicJwk: params.identity.signing.publicJwk,
    recipientDid: params.request.recipient_did,
    docSha256: params.request.doc_sha256,
    delegationDigest: params.request.delegation_digest,
    approvedAt: params.nowSec,
  });
  const responsePayload: AgentApprovalResponsePayload = {
    kind: 'agent.approval.response',
    request_id: params.request.request_id,
    ...(params.request.draft_id ? { draft_id: params.request.draft_id } : {}),
    approved: true,
    attestation,
  };
  return { attestation, responsePayload };
}
