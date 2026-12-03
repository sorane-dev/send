// SPDX-License-Identifier: MIT OR Apache-2.0
// DID Management Model, Pairwise Anti-Spam, Social Graph (2-primitive x 3-axis),
// and Delegation integration.
// Matches:
//   - docs/design/did-management-and-social-graph.md
//   - docs/formal/delivery/DeliverySpec/SocialGraph.lean

import { base64UrlDecode, base64UrlEncode } from './cose-envelope.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  publicJwkFromDidJwk,
  signCoseSign1,
  verifyCoseSign1,
  verifySignedManifest,
  type DeliveryPrivateJwk,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
  type ManifestEncryptionKey,
  type RelayEndpoint,
} from './delivery-envelope.js';
import type { TrustLevel } from './alias-resolver.js';

export type ChannelKind = 'relationship' | 'thread';
export type EstablishmentPrimitive = 'invite' | 'knock';
export type PrivacyTier = 'standard' | 'high';
export type ChannelStatus =
  | 'invited'
  | 'pending_verification'
  | 'active'
  | 'muted'
  | 'archived'
  | 'revoked';

export type KeyScope =
  | { kind: 'personal' }
  | { kind: 'org_duty' }
  | { kind: 'role_restricted'; allowedRoles: string[] };

export type ChannelActor =
  | { kind: 'principal'; did: string }
  | { kind: 'delegate'; principalDid: string; actorDid: string };

export type ChannelRootOp =
  | 'revoke_principal_channel'
  | 'remove_principal_key'
  | 'add_or_remove_delegate_key';

export interface ScopedEncryptionKey extends Omit<ManifestEncryptionKey, 'role'> {
  role?: string;
}

export interface AnchorAttestation {
  anchor_did: string;
  anchor_alias?: string;
  proof: string; // base64url(COSE_Sign1 by anchor_did over canonical invite binding)
}

export interface ChannelInvitation {
  schema: 'sorane.delivery.channel.invite.v1';
  invite_nonce: string;
  inviter_channel_did: string;
  inviter_manifest: EndpointManifest;
  kind: ChannelKind;
  privacy_tier: PrivacyTier;
  expires_at: number; // unix seconds
  max_uses: number;
  requires_verified_anchor: boolean;
  anchor_attestation?: AnchorAttestation;
  requires_endorsement: boolean;
  endorser_channel_id?: string;
  require_oid4vp?: boolean;
  accepted_vc_types?: string[];
  proof: string; // base64url(COSE_Sign1 by inviter_channel_did)
}

export interface ChannelKnockRequest {
  schema: 'sorane.delivery.channel.knock.v1';
  knock_id: string;
  initiator_did: string;
  initiator_channel_did: string;
  initiator_manifest: EndpointManifest;
  target_anchor_did: string;
  is_sensitive: boolean;
  created_at: number; // unix seconds
  delegation_grant?: ChannelDelegationGrant;
  proof: string; // base64url(COSE_Sign1 by initiator_did)
}

export interface ChannelKnockUpgradeResponse {
  schema: 'sorane.delivery.channel.upgrade.v1';
  knock_id: string;
  responder_did: string;
  responder_channel_did: string;
  responder_manifest: EndpointManifest;
  bound_initiator_did: string;
  issued_at: number; // unix seconds
  proof: string; // base64url(COSE_Sign1 by responder_did)
}

export interface ChannelDelegationGrant {
  schema: 'sorane.delivery.channel.delegation.v1';
  principal_did: string;
  actor_did: string;
  allowed_target_anchor: string;
  allow_channel_establish: boolean;
  valid_from: number; // unix seconds
  valid_until: number; // unix seconds
  proof: string; // base64url(COSE_Sign1 by principal_did)
}

export interface InviteTrackingState {
  invite_nonce: string;
  expires_at: number;
  max_uses: number;
  used_count: number;
}

export interface LocalChannelIdentity {
  did: string;
  bucket: string;
  rootPrivateJwk: DeliverySigningPrivateJwk;
  rootPublicJwk: DeliverySigningPublicJwk;
  encPrivateJwk: DeliveryPrivateJwk;
  manifest: EndpointManifest;
}

export interface PeerChannelIdentity {
  did: string;
  bucket: string;
  pinnedManifest: EndpointManifest;
  verifiedAnchorDid?: string;
}

export interface ChannelRecord {
  channel_id: string;
  contact_id: string;
  kind: ChannelKind;
  establishment: EstablishmentPrimitive;
  status: ChannelStatus;
  privacy_tier: PrivacyTier;
  key_scope: KeyScope;
  owner_principal_did?: string;
  my_identity: LocalChannelIdentity;
  peer_identity?: PeerChannelIdentity;
  invite_state?: InviteTrackingState;
  created_at: number; // ms
  updated_at: number; // ms
  revoked_at?: number; // ms
}

export interface ContactRecord {
  contact_id: string;
  display_name: string;
  notes?: string;
  trust_level: TrustLevel;
  public_anchors: Array<{ alias_key?: string; did: string; trust_level: TrustLevel }>;
  created_at: number; // ms
  updated_at: number; // ms
}

export interface ContactVaultSnapshot {
  schema: 'sorane.delivery.contact-vault.v1';
  contacts: ContactRecord[];
  channels: ChannelRecord[];
  updated_at: number; // ms
}

export interface PushBinding {
  bucket: string;
  endpoint: string;
}

const enc = new TextEncoder();

function randomHex(byteLen: number): string {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function canonicalInviteBytes(inv: Omit<ChannelInvitation, 'proof' | 'anchor_attestation'>): Uint8Array {
  return enc.encode(
    JSON.stringify({
      schema: inv.schema,
      invite_nonce: inv.invite_nonce,
      inviter_channel_did: inv.inviter_channel_did,
      inviter_manifest_seq: inv.inviter_manifest.seq,
      inviter_manifest_proof: inv.inviter_manifest.proof,
      kind: inv.kind,
      privacy_tier: inv.privacy_tier,
      expires_at: inv.expires_at,
      max_uses: inv.max_uses,
      requires_verified_anchor: inv.requires_verified_anchor,
      requires_endorsement: inv.requires_endorsement,
      endorser_channel_id: inv.endorser_channel_id ?? null,
      require_oid4vp: inv.require_oid4vp ?? false,
      accepted_vc_types: inv.accepted_vc_types ?? [],
    }),
  );
}

function canonicalAnchorBindingBytes(inv: Omit<ChannelInvitation, 'proof' | 'anchor_attestation'>, anchorDid: string): Uint8Array {
  return enc.encode(
    JSON.stringify({
      schema: 'sorane.delivery.channel.invite.anchor.v1',
      anchor_did: anchorDid,
      invite_nonce: inv.invite_nonce,
      inviter_channel_did: inv.inviter_channel_did,
      expires_at: inv.expires_at,
      max_uses: inv.max_uses,
    }),
  );
}

function canonicalKnockBytes(req: Omit<ChannelKnockRequest, 'proof'>): Uint8Array {
  return enc.encode(
    JSON.stringify({
      schema: req.schema,
      knock_id: req.knock_id,
      initiator_did: req.initiator_did,
      initiator_channel_did: req.initiator_channel_did,
      initiator_manifest_proof: req.initiator_manifest.proof,
      target_anchor_did: req.target_anchor_did,
      is_sensitive: req.is_sensitive,
      created_at: req.created_at,
      delegation_proof: req.delegation_grant?.proof ?? null,
    }),
  );
}

function canonicalKnockUpgradeBytes(resp: Omit<ChannelKnockUpgradeResponse, 'proof'>): Uint8Array {
  return enc.encode(
    JSON.stringify({
      schema: resp.schema,
      knock_id: resp.knock_id,
      responder_did: resp.responder_did,
      responder_channel_did: resp.responder_channel_did,
      responder_manifest_proof: resp.responder_manifest.proof,
      bound_initiator_did: resp.bound_initiator_did,
      issued_at: resp.issued_at,
    }),
  );
}

function canonicalDelegationGrantBytes(grant: Omit<ChannelDelegationGrant, 'proof'>): Uint8Array {
  return enc.encode(
    JSON.stringify({
      schema: grant.schema,
      principal_did: grant.principal_did,
      actor_did: grant.actor_did,
      allowed_target_anchor: grant.allowed_target_anchor,
      allow_channel_establish: grant.allow_channel_establish,
      valid_from: grant.valid_from,
      valid_until: grant.valid_until,
    }),
  );
}

// ============================================================================
// Layer 1 & 2: Invite / Knock Establishment & Orthogonal Guards
// ============================================================================

export async function createChannelInvitation(input: {
  relays: RelayEndpoint[];
  kind?: ChannelKind;
  privacyTier?: PrivacyTier;
  ttlSeconds?: number;
  maxUses?: number;
  nowSec?: number;
  requiresVerifiedAnchor?: boolean;
  anchorSigner?: {
    anchorDid: string;
    anchorPrivateJwk: DeliverySigningPrivateJwk;
    anchorAlias?: string;
  };
  requiresEndorsement?: boolean;
  endorserChannelId?: string;
  requireOid4vp?: boolean;
  acceptedVcTypes?: string[];
  encryptionKeyRoles?: Array<{ id: string; role?: ManifestEncryptionKey['role'] }>;
}): Promise<{ invitation: ChannelInvitation; identity: LocalChannelIdentity }> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const maxUses = Math.max(1, Math.floor(input.maxUses ?? 1));
  const ttlSeconds = Math.max(1, Math.floor(input.ttlSeconds ?? 3600));

  const signKp = await generateSigningKeyPair();
  const encKp = await generateEncryptionKeyPair('#enc-1');
  const did = didJwkFromPublicJwk(signKp.publicJwk);
  const bucket = await keyHashFromDid(did);

  const manifest = await createSignedManifest({
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encryptionKeys: [{ id: encKp.id, alg: encKp.alg, publicKeyJwk: encKp.publicJwk }],
    relays: input.relays,
    seq: 1,
    now: nowSec,
  });

  const base: Omit<ChannelInvitation, 'proof' | 'anchor_attestation'> = {
    schema: 'sorane.delivery.channel.invite.v1',
    invite_nonce: randomHex(16),
    inviter_channel_did: did,
    inviter_manifest: manifest,
    kind: input.kind ?? 'relationship',
    privacy_tier: input.privacyTier ?? 'standard',
    expires_at: nowSec + ttlSeconds,
    max_uses: maxUses,
    requires_verified_anchor: Boolean(input.requiresVerifiedAnchor ?? Boolean(input.anchorSigner)),
    requires_endorsement: Boolean(input.requiresEndorsement ?? Boolean(input.endorserChannelId)),
    ...(input.endorserChannelId ? { endorser_channel_id: input.endorserChannelId } : {}),
    ...(input.requireOid4vp !== undefined ? { require_oid4vp: input.requireOid4vp } : {}),
    ...(input.acceptedVcTypes ? { accepted_vc_types: input.acceptedVcTypes } : {}),
  };

  let anchorAttestation: AnchorAttestation | undefined;
  if (input.anchorSigner) {
    const anchorSig = await signCoseSign1(
      canonicalAnchorBindingBytes(base, input.anchorSigner.anchorDid),
      input.anchorSigner.anchorPrivateJwk,
      { kid: `${input.anchorSigner.anchorDid}#root` },
    );
    anchorAttestation = {
      anchor_did: input.anchorSigner.anchorDid,
      ...(input.anchorSigner.anchorAlias ? { anchor_alias: input.anchorSigner.anchorAlias } : {}),
      proof: base64UrlEncode(anchorSig),
    };
  }

  const inviteSig = await signCoseSign1(canonicalInviteBytes(base), signKp.privateJwk, {
    kid: `${did}#root`,
  });

  const invitation: ChannelInvitation = {
    ...base,
    ...(anchorAttestation ? { anchor_attestation: anchorAttestation } : {}),
    proof: base64UrlEncode(inviteSig),
  };

  const identity: LocalChannelIdentity = {
    did,
    bucket,
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encPrivateJwk: encKp.privateJwk,
    manifest,
  };

  return { invitation, identity };
}

export interface InviteVerificationResult {
  ok: boolean;
  reason?:
    | 'expired'
    | 'max_uses_exceeded'
    | 'invalid_manifest'
    | 'invalid_invite_signature'
    | 'missing_anchor_attestation'
    | 'unverified_anchor_trust'
    | 'invalid_anchor_signature'
    | 'inactive_endorser_channel';
}

export async function verifyChannelInvitation(
  invitation: ChannelInvitation,
  options: {
    nowSec?: number;
    usedCount?: number;
    anchorTrust?: TrustLevel;
    contactGraph?: Pick<ContactGraphStore, 'hasActiveChannel'>;
  } = {},
): Promise<InviteVerificationResult> {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const usedCount = options.usedCount ?? 0;

  // Theorem: invite_expired_rejected
  if (nowSec > invitation.expires_at) {
    return { ok: false, reason: 'expired' };
  }
  // Theorem: invite_bounded_uses / invite_single_use_no_replay
  if (usedCount >= invitation.max_uses) {
    return { ok: false, reason: 'max_uses_exceeded' };
  }

  // Verify inviter manifest & subject_did match
  if (invitation.inviter_manifest.subject_did !== invitation.inviter_channel_did) {
    return { ok: false, reason: 'invalid_manifest' };
  }
  try {
    await verifySignedManifest(invitation.inviter_manifest);
  } catch {
    return { ok: false, reason: 'invalid_manifest' };
  }

  // Verify invitation COSE_Sign1 signature
  const { proof, anchor_attestation, ...base } = invitation;
  try {
    const pubJwk = publicJwkFromDidJwk(invitation.inviter_channel_did);
    const verified = await verifyCoseSign1(base64UrlDecode(proof), pubJwk);
    const expected = canonicalInviteBytes(base);
    if (
      verified.payload.length !== expected.length ||
      verified.payload.some((b, i) => b !== expected[i])
    ) {
      return { ok: false, reason: 'invalid_invite_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_invite_signature' };
  }

  // Theorem: anchor_bound_invite_requires_verified_anchor
  if (invitation.requires_verified_anchor) {
    if (!anchor_attestation) {
      return { ok: false, reason: 'missing_anchor_attestation' };
    }
    const trust = options.anchorTrust ?? 'self_asserted';
    if (trust === 'self_asserted') {
      return { ok: false, reason: 'unverified_anchor_trust' };
    }
    try {
      const anchorPub = publicJwkFromDidJwk(anchor_attestation.anchor_did);
      const verifiedAnchor = await verifyCoseSign1(
        base64UrlDecode(anchor_attestation.proof),
        anchorPub,
      );
      const expectedAnchor = canonicalAnchorBindingBytes(base, anchor_attestation.anchor_did);
      if (
        verifiedAnchor.payload.length !== expectedAnchor.length ||
        verifiedAnchor.payload.some((b, i) => b !== expectedAnchor[i])
      ) {
        return { ok: false, reason: 'invalid_anchor_signature' };
      }
    } catch {
      return { ok: false, reason: 'invalid_anchor_signature' };
    }
  }

  // Theorem: endorsement_requires_active_introducer
  if (invitation.requires_endorsement) {
    if (
      !invitation.endorser_channel_id ||
      !options.contactGraph?.hasActiveChannel(invitation.endorser_channel_id)
    ) {
      return { ok: false, reason: 'inactive_endorser_channel' };
    }
  }

  return { ok: true };
}

export async function createChannelKnockRequest(input: {
  initiatorDid: string;
  initiatorPrivateJwk: DeliverySigningPrivateJwk;
  initiatorChannelIdentity: LocalChannelIdentity;
  targetAnchorDid: string;
  isSensitive?: boolean;
  nowSec?: number;
  delegationGrant?: ChannelDelegationGrant;
}): Promise<ChannelKnockRequest> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const base: Omit<ChannelKnockRequest, 'proof'> = {
    schema: 'sorane.delivery.channel.knock.v1',
    knock_id: randomHex(16),
    initiator_did: input.initiatorDid,
    initiator_channel_did: input.initiatorChannelIdentity.did,
    initiator_manifest: input.initiatorChannelIdentity.manifest,
    target_anchor_did: input.targetAnchorDid,
    is_sensitive: Boolean(input.isSensitive),
    created_at: nowSec,
    ...(input.delegationGrant ? { delegation_grant: input.delegationGrant } : {}),
  };
  const sig = await signCoseSign1(canonicalKnockBytes(base), input.initiatorPrivateJwk, {
    kid: `${input.initiatorDid}#root`,
  });
  return { ...base, proof: base64UrlEncode(sig) };
}

export async function createKnockUpgradeResponse(input: {
  knockId: string;
  responderDid: string;
  responderPrivateJwk: DeliverySigningPrivateJwk;
  responderChannelIdentity: LocalChannelIdentity;
  boundInitiatorDid: string;
  nowSec?: number;
}): Promise<ChannelKnockUpgradeResponse> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const base: Omit<ChannelKnockUpgradeResponse, 'proof'> = {
    schema: 'sorane.delivery.channel.upgrade.v1',
    knock_id: input.knockId,
    responder_did: input.responderDid,
    responder_channel_did: input.responderChannelIdentity.did,
    responder_manifest: input.responderChannelIdentity.manifest,
    bound_initiator_did: input.boundInitiatorDid,
    issued_at: nowSec,
  };
  const sig = await signCoseSign1(canonicalKnockUpgradeBytes(base), input.responderPrivateJwk, {
    kid: `${input.responderDid}#root`,
  });
  return { ...base, proof: base64UrlEncode(sig) };
}

export async function verifyKnockUpgrade(
  req: ChannelKnockRequest,
  resp: ChannelKnockUpgradeResponse,
  options: {
    targetTrust: TrustLevel;
    policyPassed: boolean;
    nowSec?: number;
  },
): Promise<{ ok: boolean; reason?: string }> {
  if (!options.policyPassed) {
    return { ok: false, reason: 'submission_policy_rejected' };
  }
  // Theorem: sensitive_knock_rejects_self_asserted_target
  if (req.is_sensitive && options.targetTrust === 'self_asserted') {
    return { ok: false, reason: 'sensitive_knock_unverified_target' };
  }
  // Theorem: knock_upgrade_binds_session_and_peer
  if (req.knock_id !== resp.knock_id) {
    return { ok: false, reason: 'knock_id_mismatch' };
  }
  if (req.initiator_did !== resp.bound_initiator_did) {
    return { ok: false, reason: 'initiator_did_mismatch' };
  }

  // Verify initiator COSE_Sign1 signature
  try {
    const { proof, ...reqBase } = req;
    const initPub = publicJwkFromDidJwk(req.initiator_did);
    const verifiedInit = await verifyCoseSign1(base64UrlDecode(proof), initPub);
    const expectedInit = canonicalKnockBytes(reqBase);
    if (
      verifiedInit.payload.length !== expectedInit.length ||
      verifiedInit.payload.some((b, i) => b !== expectedInit[i])
    ) {
      return { ok: false, reason: 'invalid_initiator_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_initiator_signature' };
  }

  // Verify responder COSE_Sign1 signature
  try {
    const { proof, ...respBase } = resp;
    const respPub = publicJwkFromDidJwk(resp.responder_did);
    const verifiedResp = await verifyCoseSign1(base64UrlDecode(proof), respPub);
    const expectedResp = canonicalKnockUpgradeBytes(respBase);
    if (
      verifiedResp.payload.length !== expectedResp.length ||
      verifiedResp.payload.some((b, i) => b !== expectedResp[i])
    ) {
      return { ok: false, reason: 'invalid_responder_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_responder_signature' };
  }

  // If proxy-initiated, verify delegation grant (Layer 4)
  if (req.delegation_grant) {
    const delCheck = await verifyChannelDelegationGrant(
      req.delegation_grant,
      req.initiator_did,
      req.target_anchor_did,
      options.nowSec ?? Math.floor(Date.now() / 1000),
    );
    if (!delCheck.ok) {
      return { ok: false, reason: `delegation_${delCheck.reason}` };
    }
  }

  return { ok: true };
}

/** Theorem: endorsement_no_trust_escalation */
export function trustFromEndorsementOnly(_introducerTrust: TrustLevel): TrustLevel {
  return 'self_asserted';
}

/** Theorem: role_restricted_thread_excludes_other_roles / principal_only_notification_excludes_delegate */
export function selectScopedWrapKeys<T extends ScopedEncryptionKey>(
  scope: KeyScope,
  keys: readonly T[],
): T[] {
  return keys.filter((k) => {
    if (k.status === 'retiring') return false;
    if (scope.kind !== 'role_restricted') return true;
    return typeof k.role === 'string' && scope.allowedRoles.includes(k.role);
  });
}

/** Theorem: removed_delegate_excluded_from_future_wraps */
export function retireDelegateKey<T extends ScopedEncryptionKey>(
  keys: readonly T[],
  delegateKid: string,
): T[] {
  return keys.map((k) => (k.id === delegateKid ? { ...k, status: 'retiring' as const } : k));
}

/** Theorem: high_privacy_tier_no_shared_push_endpoint */
export function canRegisterPushSubscription(
  existing: readonly PushBinding[],
  channel: Pick<ChannelRecord, 'privacy_tier' | 'my_identity'>,
  endpoint: string,
): boolean {
  if (channel.privacy_tier === 'standard') return true;
  return !existing.some(
    (b) => b.endpoint === endpoint && b.bucket !== channel.my_identity.bucket,
  );
}

// ============================================================================
// Layer 4: Delegation x Social Graph Helpers
// ============================================================================

export async function createChannelDelegationGrant(input: {
  principalDid: string;
  principalPrivateJwk: DeliverySigningPrivateJwk;
  actorDid: string;
  allowedTargetAnchor: string;
  allowChannelEstablish: boolean;
  validFrom: number;
  validUntil: number;
}): Promise<ChannelDelegationGrant> {
  const base: Omit<ChannelDelegationGrant, 'proof'> = {
    schema: 'sorane.delivery.channel.delegation.v1',
    principal_did: input.principalDid,
    actor_did: input.actorDid,
    allowed_target_anchor: input.allowedTargetAnchor,
    allow_channel_establish: input.allowChannelEstablish,
    valid_from: input.validFrom,
    valid_until: input.validUntil,
  };
  const sig = await signCoseSign1(canonicalDelegationGrantBytes(base), input.principalPrivateJwk, {
    kid: `${input.principalDid}#root`,
  });
  return { ...base, proof: base64UrlEncode(sig) };
}

/** Theorem: proxy_establish_requires_target_and_scope */
export async function verifyChannelDelegationGrant(
  grant: ChannelDelegationGrant,
  actorDid: string,
  targetAnchorDid: string,
  nowSec: number = Math.floor(Date.now() / 1000),
): Promise<{ ok: boolean; reason?: string }> {
  if (!grant.allow_channel_establish) {
    return { ok: false, reason: 'scope_missing' };
  }
  if (grant.actor_did !== actorDid) {
    return { ok: false, reason: 'actor_mismatch' };
  }
  if (grant.allowed_target_anchor !== targetAnchorDid) {
    return { ok: false, reason: 'target_anchor_mismatch' };
  }
  if (nowSec < grant.valid_from || nowSec >= grant.valid_until) {
    return { ok: false, reason: 'outside_validity_window' };
  }
  try {
    const { proof, ...base } = grant;
    const principalPub = publicJwkFromDidJwk(grant.principal_did);
    const verified = await verifyCoseSign1(base64UrlDecode(proof), principalPub);
    const expected = canonicalDelegationGrantBytes(base);
    if (
      verified.payload.length !== expected.length ||
      verified.payload.some((b, i) => b !== expected[i])
    ) {
      return { ok: false, reason: 'invalid_principal_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_principal_signature' };
  }
  return { ok: true };
}

/** Theorem: delegate_cannot_perform_channel_root_op */
export function authorizeChannelRootOp(actor: ChannelActor, _op: ChannelRootOp): boolean {
  return actor.kind === 'principal';
}

// ============================================================================
// Layer 3: Contact / Channel Graph State Machine & Multi-Device Sync Lattice
// ============================================================================

const CHANNEL_STATUS_RANK: Record<ChannelStatus, number> = {
  invited: 0,
  pending_verification: 1,
  active: 2,
  muted: 3,
  archived: 4,
  revoked: 5,
};

export function channelStatusRank(status: ChannelStatus): number {
  return CHANNEL_STATUS_RANK[status];
}

/** Join-Semilattice for multi-device ContactVault sync (Revocation Wins). */
export function channelStatusJoin(a: ChannelStatus, b: ChannelStatus): ChannelStatus {
  return CHANNEL_STATUS_RANK[b] > CHANNEL_STATUS_RANK[a] ? b : a;
}

/** Theorem: terminated_channel_rejects_delivery */
export function canAcceptDelivery(channel: Pick<ChannelRecord, 'status'>): boolean {
  return channel.status === 'active' || channel.status === 'muted';
}

export interface ContactGraphStore {
  upsertContact(contact: ContactRecord): void;
  getContact(contactId: string): ContactRecord | null;
  listContacts(): ContactRecord[];
  addChannel(channel: ChannelRecord): void;
  getChannel(channelId: string): ChannelRecord | null;
  listChannels(filter?: { contactId?: string; activeOnly?: boolean }): ChannelRecord[];
  hasActiveChannel(channelId: string): boolean;
  consumeInviteUse(channelId: string, nowSec?: number): { ok: boolean; reason?: string };
  revokeChannel(
    channelId: string,
    actor: ChannelActor,
    nowMs?: number,
  ): { ok: boolean; reason?: string };
  archiveChannel(channelId: string, nowMs?: number): { ok: boolean; reason?: string };
  exportSnapshot(nowMs?: number): ContactVaultSnapshot;
  mergeSnapshot(remote: ContactVaultSnapshot): void;
}

const DEFAULT_CONTACT_GRAPH_STORAGE_KEY = 'sorane.delivery.contactGraph.v1';

export function createContactGraphStore(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
  storageKey = DEFAULT_CONTACT_GRAPH_STORAGE_KEY,
): ContactGraphStore {
  const targetStorage =
    storage === undefined
      ? typeof localStorage !== 'undefined'
        ? localStorage
        : null
      : storage;

  const contacts = new Map<string, ContactRecord>();
  const channels = new Map<string, ChannelRecord>();

  if (targetStorage) {
    try {
      const raw = targetStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as ContactVaultSnapshot;
        if (parsed?.schema === 'sorane.delivery.contact-vault.v1') {
          for (const c of parsed.contacts ?? []) {
            if (c?.contact_id) contacts.set(c.contact_id, c);
          }
          for (const ch of parsed.channels ?? []) {
            if (ch?.channel_id) channels.set(ch.channel_id, ch);
          }
        }
      }
    } catch {
      // Ignore corrupt storage entries
    }
  }

  const persist = (): void => {
    if (!targetStorage) return;
    try {
      const snap: ContactVaultSnapshot = {
        schema: 'sorane.delivery.contact-vault.v1',
        contacts: Array.from(contacts.values()),
        channels: Array.from(channels.values()),
        updated_at: Date.now(),
      };
      targetStorage.setItem(storageKey, JSON.stringify(snap));
    } catch {
      // Ignore storage quota errors
    }
  };

  return {
    upsertContact(contact) {
      contacts.set(contact.contact_id, contact);
      persist();
    },
    getContact(contactId) {
      return contacts.get(contactId) ?? null;
    },
    listContacts() {
      return Array.from(contacts.values()).sort((a, b) => b.updated_at - a.updated_at);
    },
    addChannel(channel) {
      // Enforce pairwise bucket disjointness across distinct active channels
      for (const existing of channels.values()) {
        if (
          existing.channel_id !== channel.channel_id &&
          existing.my_identity.bucket === channel.my_identity.bucket &&
          canAcceptDelivery(existing) &&
          canAcceptDelivery(channel)
        ) {
          throw new Error(
            `Pairwise bucket ${channel.my_identity.bucket} is already bound to active channel ${existing.channel_id}`,
          );
        }
      }
      channels.set(channel.channel_id, channel);
      persist();
    },
    getChannel(channelId) {
      return channels.get(channelId) ?? null;
    },
    listChannels(filter = {}) {
      let list = Array.from(channels.values());
      if (filter.contactId) {
        list = list.filter((c) => c.contact_id === filter.contactId);
      }
      if (filter.activeOnly) {
        list = list.filter((c) => canAcceptDelivery(c));
      }
      return list.sort((a, b) => b.updated_at - a.updated_at);
    },
    hasActiveChannel(channelId) {
      const ch = channels.get(channelId);
      return Boolean(ch && ch.status === 'active');
    },
    consumeInviteUse(channelId, nowSec = Math.floor(Date.now() / 1000)) {
      const ch = channels.get(channelId);
      if (!ch || !ch.invite_state) return { ok: false, reason: 'missing_invite' };
      if (nowSec > ch.invite_state.expires_at) return { ok: false, reason: 'expired' };
      if (ch.invite_state.used_count >= ch.invite_state.max_uses) {
        return { ok: false, reason: 'max_uses_exceeded' };
      }
      ch.invite_state.used_count += 1;
      if (ch.status === 'invited') {
        ch.status = 'active';
      }
      ch.updated_at = nowSec * 1000;
      persist();
      return { ok: true };
    },
    revokeChannel(channelId, actor, nowMs = Date.now()) {
      const ch = channels.get(channelId);
      if (!ch) return { ok: false, reason: 'not_found' };
      if (!authorizeChannelRootOp(actor, 'revoke_principal_channel')) {
        return { ok: false, reason: 'delegate_forbidden_root_op' };
      }
      ch.status = 'revoked';
      ch.revoked_at = nowMs;
      ch.updated_at = nowMs;
      persist();
      return { ok: true };
    },
    archiveChannel(channelId, nowMs = Date.now()) {
      const ch = channels.get(channelId);
      if (!ch) return { ok: false, reason: 'not_found' };
      // Monotonic: archived cannot overwrite revoked
      ch.status = channelStatusJoin(ch.status, 'archived');
      ch.updated_at = nowMs;
      persist();
      return { ok: true };
    },
    exportSnapshot(nowMs = Date.now()) {
      return {
        schema: 'sorane.delivery.contact-vault.v1',
        contacts: Array.from(contacts.values()),
        channels: Array.from(channels.values()),
        updated_at: nowMs,
      };
    },
    mergeSnapshot(remote) {
      for (const rc of remote.contacts) {
        const local = contacts.get(rc.contact_id);
        if (!local || rc.updated_at > local.updated_at) {
          contacts.set(rc.contact_id, rc);
        }
      }
      for (const rch of remote.channels) {
        const local = channels.get(rch.channel_id);
        if (!local) {
          channels.set(rch.channel_id, rch);
        } else {
          // Theorem: channel_sync_revocation_wins & Join-Semilattice convergence
          const mergedStatus = channelStatusJoin(local.status, rch.status);
          const mergedInvite =
            local.invite_state && rch.invite_state
              ? {
                  ...local.invite_state,
                  used_count: Math.max(local.invite_state.used_count, rch.invite_state.used_count),
                }
              : local.invite_state ?? rch.invite_state;
          const newer = rch.updated_at > local.updated_at ? rch : local;
          channels.set(rch.channel_id, {
            ...newer,
            status: mergedStatus,
            invite_state: mergedInvite,
            updated_at: Math.max(local.updated_at, rch.updated_at),
            revoked_at:
              mergedStatus === 'revoked'
                ? local.revoked_at ?? rch.revoked_at ?? Math.max(local.updated_at, rch.updated_at)
                : undefined,
          });
        }
      }
      persist();
    },
  };
}
