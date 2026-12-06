// SPDX-License-Identifier: MIT OR Apache-2.0
// DID Management Model, Pairwise Anti-Spam, Social Graph (2-primitive x 3-axis),
// and unified Profile E Delegation integration.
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
import {
  verifyAgentDelegationCredential,
  type AgentDelegationCredential,
} from './agent-delegation.js';
import type { TrustLevel } from './alias-resolver.js';

export type ChannelKind = 'relationship' | 'thread';
export type EstablishmentPrimitive = 'invite' | 'knock';
export type PrivacyTier = 'standard' | 'high';

/** Monotonic 5-state lifecycle (muted is tracked orthogonally via LWW MuteState). */
export type ChannelStatus =
  | 'invited'
  | 'pending_verification'
  | 'active'
  | 'archived'
  | 'revoked';

export interface MuteState {
  muted: boolean;
  updated_at: number; // ms
}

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

export interface EndorsementAttestation {
  endorser_channel_id: string;
  endorser_did: string;
  proof: string; // base64url(COSE_Sign1 by endorser_did over canonical endorsement binding)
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
  endorsement?: EndorsementAttestation;
  require_oid4vp?: boolean;
  accepted_vc_types?: string[];
  proof: string; // base64url(COSE_Sign1 by inviter_channel_did)
}

export interface ChannelInviteUpgradeResponse {
  schema: 'sorane.delivery.channel.invite-upgrade.v1';
  invite_nonce: string;
  inviter_channel_did: string;
  upgraded_channel_did: string;
  upgraded_manifest: EndpointManifest;
  bound_responder_did: string;
  issued_at: number; // unix seconds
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
  delegation_vc?: AgentDelegationCredential;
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
  encPrivateJwks?: Record<string, DeliveryPrivateJwk>;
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
  mute?: MuteState;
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

function sortJsonValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortJsonValue);
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const v = (value as Record<string, unknown>)[key];
      if (v !== undefined) {
        out[key] = sortJsonValue(v);
      }
    }
    return out;
  }
  return value;
}

function canonicalJsonBytes(value: Record<string, unknown>): Uint8Array {
  return enc.encode(JSON.stringify(sortJsonValue(value)));
}

function canonicalInviteBytes(
  inv: Omit<ChannelInvitation, 'proof' | 'anchor_attestation' | 'endorsement'>,
): Uint8Array {
  return canonicalJsonBytes({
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
    require_oid4vp: inv.require_oid4vp ?? false,
    accepted_vc_types: inv.accepted_vc_types ?? [],
  });
}

function canonicalAnchorBindingBytes(
  inv: Omit<ChannelInvitation, 'proof' | 'anchor_attestation' | 'endorsement'>,
  anchorDid: string,
): Uint8Array {
  return canonicalJsonBytes({
    schema: 'sorane.delivery.channel.invite.anchor.v1',
    anchor_did: anchorDid,
    invite_nonce: inv.invite_nonce,
    inviter_channel_did: inv.inviter_channel_did,
    expires_at: inv.expires_at,
    max_uses: inv.max_uses,
  });
}

function canonicalEndorsementBindingBytes(
  inv: Omit<ChannelInvitation, 'proof' | 'anchor_attestation' | 'endorsement'>,
  endorserChannelId: string,
  endorserDid: string,
): Uint8Array {
  return canonicalJsonBytes({
    schema: 'sorane.delivery.channel.invite.endorsement.v1',
    endorser_channel_id: endorserChannelId,
    endorser_did: endorserDid,
    invite_nonce: inv.invite_nonce,
    inviter_channel_did: inv.inviter_channel_did,
    expires_at: inv.expires_at,
  });
}

function canonicalInviteUpgradeBytes(resp: Omit<ChannelInviteUpgradeResponse, 'proof'>): Uint8Array {
  return canonicalJsonBytes({
    schema: resp.schema,
    invite_nonce: resp.invite_nonce,
    inviter_channel_did: resp.inviter_channel_did,
    upgraded_channel_did: resp.upgraded_channel_did,
    upgraded_manifest_proof: resp.upgraded_manifest.proof,
    bound_responder_did: resp.bound_responder_did,
    issued_at: resp.issued_at,
  });
}

function canonicalKnockBytes(req: Omit<ChannelKnockRequest, 'proof'>): Uint8Array {
  return canonicalJsonBytes({
    schema: req.schema,
    knock_id: req.knock_id,
    initiator_did: req.initiator_did,
    initiator_channel_did: req.initiator_channel_did,
    initiator_manifest_proof: req.initiator_manifest.proof,
    target_anchor_did: req.target_anchor_did,
    is_sensitive: req.is_sensitive,
    created_at: req.created_at,
    delegation_proof: req.delegation_vc?.proof.proofValue ?? null,
  });
}

function canonicalKnockUpgradeBytes(resp: Omit<ChannelKnockUpgradeResponse, 'proof'>): Uint8Array {
  return canonicalJsonBytes({
    schema: resp.schema,
    knock_id: resp.knock_id,
    responder_did: resp.responder_did,
    responder_channel_did: resp.responder_channel_did,
    responder_manifest_proof: resp.responder_manifest.proof,
    bound_initiator_did: resp.bound_initiator_did,
    issued_at: resp.issued_at,
  });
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
  endorserSigner?: {
    endorserChannelId: string;
    endorserDid: string;
    endorserPrivateJwk: DeliverySigningPrivateJwk;
  };
  requireOid4vp?: boolean;
  acceptedVcTypes?: string[];
  encryptionKeyRoles?: Array<{ id: string; role?: ManifestEncryptionKey['role'] }>;
}): Promise<{ invitation: ChannelInvitation; identity: LocalChannelIdentity }> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const maxUses = Math.max(1, Math.floor(input.maxUses ?? 1));
  const ttlSeconds = Math.max(1, Math.floor(input.ttlSeconds ?? 3600));

  const signKp = await generateSigningKeyPair();
  const roleSpecs =
    input.encryptionKeyRoles && input.encryptionKeyRoles.length > 0
      ? input.encryptionKeyRoles
      : [{ id: '#enc-1' as string, role: undefined as ManifestEncryptionKey['role'] | undefined }];

  const manifestEncKeys: ManifestEncryptionKey[] = [];
  const encPrivateJwks: Record<string, DeliveryPrivateJwk> = {};
  let primaryEncPrivateJwk: DeliveryPrivateJwk | undefined;

  for (const spec of roleSpecs) {
    const encKp = await generateEncryptionKeyPair(spec.id);
    if (!primaryEncPrivateJwk) primaryEncPrivateJwk = encKp.privateJwk;
    encPrivateJwks[encKp.id] = encKp.privateJwk;
    manifestEncKeys.push({
      id: encKp.id,
      alg: encKp.alg,
      ...(spec.role ? { role: spec.role } : {}),
      publicKeyJwk: encKp.publicJwk,
    });
  }

  const did = didJwkFromPublicJwk(signKp.publicJwk);
  const bucket = await keyHashFromDid(did);

  const manifest = await createSignedManifest({
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encryptionKeys: manifestEncKeys,
    relays: input.relays,
    seq: 1,
    now: nowSec,
  });

  const base: Omit<ChannelInvitation, 'proof' | 'anchor_attestation' | 'endorsement'> = {
    schema: 'sorane.delivery.channel.invite.v1',
    invite_nonce: randomHex(16),
    inviter_channel_did: did,
    inviter_manifest: manifest,
    kind: input.kind ?? 'relationship',
    privacy_tier: input.privacyTier ?? 'standard',
    expires_at: nowSec + ttlSeconds,
    max_uses: maxUses,
    requires_verified_anchor: Boolean(input.requiresVerifiedAnchor ?? Boolean(input.anchorSigner)),
    requires_endorsement: Boolean(input.requiresEndorsement ?? Boolean(input.endorserSigner)),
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

  let endorsement: EndorsementAttestation | undefined;
  if (input.endorserSigner) {
    const endorseSig = await signCoseSign1(
      canonicalEndorsementBindingBytes(
        base,
        input.endorserSigner.endorserChannelId,
        input.endorserSigner.endorserDid,
      ),
      input.endorserSigner.endorserPrivateJwk,
      { kid: `${input.endorserSigner.endorserDid}#root` },
    );
    endorsement = {
      endorser_channel_id: input.endorserSigner.endorserChannelId,
      endorser_did: input.endorserSigner.endorserDid,
      proof: base64UrlEncode(endorseSig),
    };
  }

  const inviteSig = await signCoseSign1(canonicalInviteBytes(base), signKp.privateJwk, {
    kid: `${did}#root`,
  });

  const invitation: ChannelInvitation = {
    ...base,
    ...(anchorAttestation ? { anchor_attestation: anchorAttestation } : {}),
    ...(endorsement ? { endorsement } : {}),
    proof: base64UrlEncode(inviteSig),
  };

  const identity: LocalChannelIdentity = {
    did,
    bucket,
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encPrivateJwk: primaryEncPrivateJwk!,
    encPrivateJwks,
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
    | 'missing_endorsement'
    | 'inactive_endorser_channel'
    | 'endorser_did_mismatch'
    | 'invalid_endorsement_signature';
}

export async function verifyChannelInvitation(
  invitation: ChannelInvitation,
  options: {
    nowSec?: number;
    usedCount?: number;
    anchorTrust?: TrustLevel;
    requireVerifiedAnchor?: boolean;
    requireEndorsement?: boolean;
    contactGraph?: Pick<ContactGraphStore, 'getChannel' | 'hasActiveChannel'>;
  } = {},
): Promise<InviteVerificationResult> {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const usedCount = options.usedCount ?? 0;

  // Theorem: invite_expired_rejected
  if (!Number.isSafeInteger(invitation.expires_at) || nowSec > invitation.expires_at) {
    return { ok: false, reason: 'expired' };
  }
  // Theorem: invite_bounded_uses / invite_single_use_no_replay
  if (!Number.isSafeInteger(invitation.max_uses) || invitation.max_uses < 1 || usedCount >= invitation.max_uses) {
    return { ok: false, reason: 'max_uses_exceeded' };
  }

  // Verify inviter manifest & subject_did match at nowSec
  if (invitation.inviter_manifest.subject_did !== invitation.inviter_channel_did) {
    return { ok: false, reason: 'invalid_manifest' };
  }
  try {
    await verifySignedManifest(invitation.inviter_manifest, nowSec);
  } catch {
    return { ok: false, reason: 'invalid_manifest' };
  }

  // Verify invitation COSE_Sign1 signature
  const { proof, anchor_attestation, endorsement, ...base } = invitation;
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
  // Always verify anchor_attestation if present so forged attestations cannot ride on requires_verified_anchor: false.
  const anchorRequired = Boolean(invitation.requires_verified_anchor || options.requireVerifiedAnchor);
  if (anchorRequired || anchor_attestation !== undefined) {
    if (!anchor_attestation) {
      return { ok: false, reason: 'missing_anchor_attestation' };
    }
    if (anchorRequired) {
      const trust = options.anchorTrust ?? 'self_asserted';
      if (trust === 'self_asserted') {
        return { ok: false, reason: 'unverified_anchor_trust' };
      }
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

  // Theorems: endorsement_requires_active_introducer & endorsement_requires_valid_signature
  // Always verify endorsement if present so forged endorsements cannot ride on requires_endorsement: false.
  const endorsementRequired = Boolean(invitation.requires_endorsement || options.requireEndorsement);
  if (endorsementRequired || endorsement !== undefined) {
    if (!endorsement) {
      return { ok: false, reason: 'missing_endorsement' };
    }
    if (endorsementRequired || options.contactGraph) {
      const ch = options.contactGraph?.getChannel(endorsement.endorser_channel_id);
      if (!ch || ch.status !== 'active') {
        return { ok: false, reason: 'inactive_endorser_channel' };
      }
      if (!ch.peer_identity || ch.peer_identity.did !== endorsement.endorser_did) {
        return { ok: false, reason: 'endorser_did_mismatch' };
      }
    }
    try {
      const endorserPub = publicJwkFromDidJwk(endorsement.endorser_did);
      const verifiedEndorse = await verifyCoseSign1(
        base64UrlDecode(endorsement.proof),
        endorserPub,
      );
      const expectedEndorse = canonicalEndorsementBindingBytes(
        base,
        endorsement.endorser_channel_id,
        endorsement.endorser_did,
      );
      if (
        verifiedEndorse.payload.length !== expectedEndorse.length ||
        verifiedEndorse.payload.some((b, i) => b !== expectedEndorse[i])
      ) {
        return { ok: false, reason: 'invalid_endorsement_signature' };
      }
    } catch {
      return { ok: false, reason: 'invalid_endorsement_signature' };
    }
  }

  return { ok: true };
}

/**
 * Multi-use Invite (max_uses > 1, e.g. shelter/event QR) Pairwise Upgrade:
 * upgrades a rendezvous invitation response onto a dedicated per-responder Pairwise channel.
 */
export async function createMultiUseInviteUpgrade(input: {
  invitation: ChannelInvitation;
  inviterRendezvousIdentity: LocalChannelIdentity;
  upgradedChannelIdentity: LocalChannelIdentity;
  boundResponderDid: string;
  nowSec?: number;
}): Promise<ChannelInviteUpgradeResponse> {
  const nowSec = input.nowSec ?? Math.floor(Date.now() / 1000);
  const base: Omit<ChannelInviteUpgradeResponse, 'proof'> = {
    schema: 'sorane.delivery.channel.invite-upgrade.v1',
    invite_nonce: input.invitation.invite_nonce,
    inviter_channel_did: input.inviterRendezvousIdentity.did,
    upgraded_channel_did: input.upgradedChannelIdentity.did,
    upgraded_manifest: input.upgradedChannelIdentity.manifest,
    bound_responder_did: input.boundResponderDid,
    issued_at: nowSec,
  };
  const sig = await signCoseSign1(
    canonicalInviteUpgradeBytes(base),
    input.inviterRendezvousIdentity.rootPrivateJwk,
    { kid: `${input.inviterRendezvousIdentity.did}#root` },
  );
  return { ...base, proof: base64UrlEncode(sig) };
}

/** Theorem: multi_use_invite_upgrades_to_distinct_channel */
export async function verifyMultiUseInviteUpgrade(
  invitation: ChannelInvitation,
  upgrade: ChannelInviteUpgradeResponse,
  expectedResponderDid: string,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ ok: boolean; reason?: string }> {
  if (upgrade.invite_nonce !== invitation.invite_nonce) {
    return { ok: false, reason: 'invite_nonce_mismatch' };
  }
  if (upgrade.inviter_channel_did !== invitation.inviter_channel_did) {
    return { ok: false, reason: 'inviter_channel_did_mismatch' };
  }
  if (upgrade.upgraded_channel_did === invitation.inviter_channel_did) {
    return { ok: false, reason: 'upgraded_channel_not_distinct' };
  }
  if (upgrade.bound_responder_did !== expectedResponderDid) {
    return { ok: false, reason: 'bound_responder_did_mismatch' };
  }
  if (upgrade.upgraded_manifest.subject_did !== upgrade.upgraded_channel_did) {
    return { ok: false, reason: 'invalid_upgraded_manifest' };
  }
  try {
    await verifySignedManifest(upgrade.upgraded_manifest, nowSec);
  } catch {
    return { ok: false, reason: 'invalid_upgraded_manifest' };
  }
  try {
    const { proof, ...base } = upgrade;
    const inviterPub = publicJwkFromDidJwk(invitation.inviter_channel_did);
    const verified = await verifyCoseSign1(base64UrlDecode(proof), inviterPub);
    const expected = canonicalInviteUpgradeBytes(base);
    if (
      verified.payload.length !== expected.length ||
      verified.payload.some((b, i) => b !== expected[i])
    ) {
      return { ok: false, reason: 'invalid_inviter_signature' };
    }
  } catch {
    return { ok: false, reason: 'invalid_inviter_signature' };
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
  delegationVc?: AgentDelegationCredential;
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
    ...(input.delegationVc ? { delegation_vc: input.delegationVc } : {}),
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
    principalManifest?: EndpointManifest;
  },
): Promise<{ ok: boolean; reason?: string }> {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (!options.policyPassed) {
    return { ok: false, reason: 'submission_policy_rejected' };
  }
  // Theorem: sensitive_knock_rejects_self_asserted_target
  if (req.is_sensitive && options.targetTrust === 'self_asserted') {
    return { ok: false, reason: 'sensitive_knock_unverified_target' };
  }
  // Theorem: knock_upgrade_binds_responder_to_target_anchor (MITM prevention)
  if (resp.responder_did !== req.target_anchor_did) {
    return { ok: false, reason: 'responder_did_mismatch' };
  }
  // Theorem: knock_upgrade_binds_session_and_peer
  if (req.knock_id !== resp.knock_id) {
    return { ok: false, reason: 'knock_id_mismatch' };
  }
  if (req.initiator_did !== resp.bound_initiator_did) {
    return { ok: false, reason: 'initiator_did_mismatch' };
  }

  // Verify both channel manifests and subject_did bindings
  if (req.initiator_manifest.subject_did !== req.initiator_channel_did) {
    return { ok: false, reason: 'invalid_initiator_manifest' };
  }
  try {
    await verifySignedManifest(req.initiator_manifest, nowSec);
  } catch {
    return { ok: false, reason: 'invalid_initiator_manifest' };
  }

  if (resp.responder_manifest.subject_did !== resp.responder_channel_did) {
    return { ok: false, reason: 'invalid_responder_manifest' };
  }
  try {
    await verifySignedManifest(resp.responder_manifest, nowSec);
  } catch {
    return { ok: false, reason: 'invalid_responder_manifest' };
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

  // If proxy-initiated, verify unified Profile E AgentDelegationCredential (Layer 4)
  if (req.delegation_vc) {
    const delCheck = await verifyProxyChannelDelegation(
      req.delegation_vc,
      req.initiator_did,
      req.target_anchor_did,
      req.initiator_manifest,
      nowSec,
      options.principalManifest,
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
// Layer 4: Unified Profile E Delegation x Social Graph Helpers
// ============================================================================

/**
 * Theorem: proxy_establish_requires_target_and_scope
 * Verifies a Profile E `AgentDelegationCredential` for proxy-initiated channel establishment:
 * - Valid Principal signature, validity window, and actor DID match
 * - Includes `channel:establish` scope
 * - Explicitly restricts `constraints.allowed_target_anchors` to include `targetAnchorDid`
 * - Binds at least one active `role: "principal"` encryption key in `initiatorManifest`
 */
export async function verifyProxyChannelDelegation(
  vc: AgentDelegationCredential,
  actorDid: string,
  targetAnchorDid: string,
  initiatorManifest: EndpointManifest,
  nowSec = Math.floor(Date.now() / 1000),
  principalManifest?: EndpointManifest,
): Promise<{ ok: boolean; reason?: string; principalDid?: string }> {
  const verified = await verifyAgentDelegationCredential(vc, {
    nowMs: nowSec * 1000,
    expectedActorDid: actorDid,
  });
  if (!verified.valid) {
    return { ok: false, reason: verified.reason ?? 'invalid_delegation_vc' };
  }
  if (!verified.scopes.includes('channel:establish')) {
    return { ok: false, reason: 'channel_establish_scope_missing' };
  }
  const allowedAnchors = verified.constraints?.allowed_target_anchors;
  if (!allowedAnchors || allowedAnchors.length === 0 || !allowedAnchors.includes(targetAnchorDid)) {
    return { ok: false, reason: 'target_anchor_mismatch' };
  }
  const activePrincipalKeys = initiatorManifest.encryption_keys.filter(
    (k) => k.status !== 'retiring' && k.role === 'principal',
  );
  if (activePrincipalKeys.length === 0) {
    return { ok: false, reason: 'principal_encryption_key_missing' };
  }
  if (!principalManifest) {
    return { ok: false, reason: 'missing_principal_manifest' };
  }
  if (principalManifest.subject_did !== verified.principalDid) {
    return { ok: false, reason: 'principal_manifest_did_mismatch' };
  }
  try {
    await verifySignedManifest(principalManifest, nowSec);
  } catch {
    return { ok: false, reason: 'invalid_principal_manifest' };
  }
  const principalKeyFingerprints = new Set(
    principalManifest.encryption_keys
      .filter((k) => k.status !== 'retiring')
      .map((k) => JSON.stringify(sortJsonValue(k.publicKeyJwk))),
  );
  const boundToPrincipal = activePrincipalKeys.some((k) =>
    principalKeyFingerprints.has(JSON.stringify(sortJsonValue(k.publicKeyJwk))),
  );
  if (!boundToPrincipal) {
    return { ok: false, reason: 'principal_encryption_key_unbound' };
  }
  return { ok: true, principalDid: verified.principalDid };
}

/** Theorem: delegate_cannot_perform_channel_root_op */
export function authorizeChannelRootOp(actor: ChannelActor, _op: ChannelRootOp): boolean {
  return actor.kind === 'principal';
}

// ============================================================================
// Layer 3: Contact / Channel Graph State Machine, 5-State Lattice & LWW Mute
// ============================================================================

const CHANNEL_STATUS_RANK: Record<ChannelStatus, number> = {
  invited: 0,
  pending_verification: 1,
  active: 2,
  archived: 3,
  revoked: 4,
};

export function channelStatusRank(status: ChannelStatus): number {
  return CHANNEL_STATUS_RANK[status];
}

/** Join-Semilattice for multi-device ContactVault lifecycle sync (Revocation Wins). */
export function channelStatusJoin(a: ChannelStatus, b: ChannelStatus): ChannelStatus {
  return CHANNEL_STATUS_RANK[b] > CHANNEL_STATUS_RANK[a] ? b : a;
}

/** Orthogonal LWW merge for reversible mute toggle (Theorem: mute_toggle_reversible_on_active). */
export function muteJoin(a?: MuteState, b?: MuteState): MuteState | undefined {
  if (!a) return b;
  if (!b) return a;
  return b.updated_at > a.updated_at ? b : a;
}

/** Theorem: terminated_channel_rejects_delivery */
export function canAcceptDelivery(channel: Pick<ChannelRecord, 'status'>): boolean {
  return channel.status === 'active';
}

export interface ContactGraphStore {
  upsertContact(contact: ContactRecord): void;
  getContact(contactId: string): ContactRecord | null;
  listContacts(): ContactRecord[];
  addChannel(channel: ChannelRecord): void;
  getChannel(channelId: string): ChannelRecord | null;
  listChannels(filter?: { contactId?: string; activeOnly?: boolean }): ChannelRecord[];
  hasActiveChannel(channelId: string): boolean;
  setChannelMuted(channelId: string, muted: boolean, nowMs?: number): { ok: boolean; reason?: string };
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

/**
 * Creates a Contact / Channel graph store. Defaults to memory-only (`storage = null`) so channel
 * private keys are never silently written in plaintext to `localStorage`; pass an encrypted
 * storage adapter when persistence is needed.
 */
export function createContactGraphStore(
  storage: Pick<Storage, 'getItem' | 'setItem'> | null = null,
  storageKey = DEFAULT_CONTACT_GRAPH_STORAGE_KEY,
): ContactGraphStore {
  const targetStorage = storage;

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

  const assertActiveBucketDisjoint = (candidate: ChannelRecord): void => {
    if (!canAcceptDelivery(candidate)) return;
    for (const existing of channels.values()) {
      if (
        existing.channel_id !== candidate.channel_id &&
        existing.my_identity.bucket === candidate.my_identity.bucket &&
        canAcceptDelivery(existing)
      ) {
        throw new Error(
          `Pairwise bucket ${candidate.my_identity.bucket} is already bound to active channel ${existing.channel_id}`,
        );
      }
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
      assertActiveBucketDisjoint(channel);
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
    setChannelMuted(channelId, muted, nowMs = Date.now()) {
      const ch = channels.get(channelId);
      if (!ch) return { ok: false, reason: 'not_found' };
      if (!canAcceptDelivery(ch)) return { ok: false, reason: 'channel_not_active' };
      ch.mute = { muted, updated_at: nowMs };
      ch.updated_at = Math.max(ch.updated_at, nowMs);
      persist();
      return { ok: true };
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
          assertActiveBucketDisjoint(rch);
          channels.set(rch.channel_id, rch);
        } else {
          // Theorem: channel_sync_revocation_wins & Join-Semilattice convergence
          const mergedStatus = channelStatusJoin(local.status, rch.status);
          const mergedMute = muteJoin(local.mute, rch.mute);
          const mergedInvite =
            local.invite_state && rch.invite_state
              ? {
                  ...local.invite_state,
                  used_count: Math.max(local.invite_state.used_count, rch.invite_state.used_count),
                }
              : local.invite_state ?? rch.invite_state;
          const newer = rch.updated_at > local.updated_at ? rch : local;
          const merged: ChannelRecord = {
            ...newer,
            status: mergedStatus,
            ...(mergedMute ? { mute: mergedMute } : {}),
            invite_state: mergedInvite,
            updated_at: Math.max(local.updated_at, rch.updated_at),
            revoked_at:
              mergedStatus === 'revoked'
                ? local.revoked_at ?? rch.revoked_at ?? Math.max(local.updated_at, rch.updated_at)
                : undefined,
          };
          assertActiveBucketDisjoint(merged);
          channels.set(rch.channel_id, merged);
        }
      }
      persist();
    },
  };
}
