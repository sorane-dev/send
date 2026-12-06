import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import { issueAgentDelegationCredential } from '../protocol/agent-delegation.js';
import {
  authorizeChannelRootOp,
  canAcceptDelivery,
  canRegisterPushSubscription,
  channelStatusJoin,
  createChannelInvitation,
  createChannelKnockRequest,
  createContactGraphStore,
  createKnockUpgradeResponse,
  createMultiUseInviteUpgrade,
  muteJoin,
  retireDelegateKey,
  selectScopedWrapKeys,
  trustFromEndorsementOnly,
  verifyChannelInvitation,
  verifyKnockUpgrade,
  verifyMultiUseInviteUpgrade,
  verifyProxyChannelDelegation,
} from '../protocol/social-graph.js';

const RELAYS = [
  { priority: 1, url: 'https://send.sorane.dev/api/delivery/v1', provider: 'cloudflare' },
];

function createMemoryStorage() {
  const map = new Map();
  return {
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
  };
}

test('Layer 1 & 2: Invite single-use, multi-use Pairwise upgrade (shelter QR), expiry, and Anchor-bound My Number collection', async () => {
  const nowSec = 1_800_000_000;

  // 1) In-person QR single-use invite (max_uses = 1)
  const { invitation: qrInv } = await createChannelInvitation({
    relays: RELAYS,
    kind: 'relationship',
    maxUses: 1,
    ttlSeconds: 600,
    nowSec,
  });

  assert.equal((await verifyChannelInvitation(qrInv, { nowSec: nowSec + 10, usedCount: 0 })).ok, true);
  // Single-use replay rejected
  const replay = await verifyChannelInvitation(qrInv, { nowSec: nowSec + 10, usedCount: 1 });
  assert.equal(replay.ok, false);
  assert.equal(replay.reason, 'max_uses_exceeded');
  // Expired rejected
  const expired = await verifyChannelInvitation(qrInv, { nowSec: nowSec + 601, usedCount: 0 });
  assert.equal(expired.ok, false);
  assert.equal(expired.reason, 'expired');

  // Forged anchor_attestation or endorsement cannot bypass verification via requires_*: false
  const forgedAnchorRes = await verifyChannelInvitation({
    ...qrInv,
    requires_verified_anchor: false,
    anchor_attestation: {
      anchor_did: qrInv.inviter_channel_did,
      anchor_alias: 'corp:jp:0000000000000',
      proof: 'AAAA',
    },
  }, { nowSec: nowSec + 10, usedCount: 0 });
  assert.equal(forgedAnchorRes.ok, false);
  assert.equal(forgedAnchorRes.reason, 'invalid_anchor_signature');

  const forgedEndorseRes = await verifyChannelInvitation({
    ...qrInv,
    requires_endorsement: false,
    endorsement: {
      endorser_channel_id: 'ch_fake',
      endorser_did: qrInv.inviter_channel_did,
      proof: 'AAAA',
    },
  }, { nowSec: nowSec + 10, usedCount: 0 });
  assert.equal(forgedEndorseRes.ok, false);
  assert.equal(forgedEndorseRes.reason, 'invalid_endorsement_signature');

  // Verifier-side policy flags enforce anchor/endorsement even when invitation sets requires_*: false
  const policyAnchorRes = await verifyChannelInvitation(qrInv, {
    nowSec: nowSec + 10,
    usedCount: 0,
    requireVerifiedAnchor: true,
  });
  assert.equal(policyAnchorRes.ok, false);
  assert.equal(policyAnchorRes.reason, 'missing_anchor_attestation');

  const policyEndorseRes = await verifyChannelInvitation(qrInv, {
    nowSec: nowSec + 10,
    usedCount: 0,
    requireEndorsement: true,
  });
  assert.equal(policyEndorseRes.ok, false);
  assert.equal(policyEndorseRes.reason, 'missing_endorsement');

  // Non-finite expires_at / max_uses fail closed
  const nanExpRes = await verifyChannelInvitation({ ...qrInv, expires_at: Number.NaN }, { nowSec: nowSec + 10 });
  assert.equal(nanExpRes.ok, false);
  assert.equal(nanExpRes.reason, 'expired');
  const nanUsesRes = await verifyChannelInvitation({ ...qrInv, max_uses: Number.NaN }, { nowSec: nowSec + 10 });
  assert.equal(nanUsesRes.ok, false);
  assert.equal(nanUsesRes.reason, 'max_uses_exceeded');

  // 2) Shelter / Event board multi-use QR (max_uses = 50) + per-responder Pairwise upgrade
  const { invitation: shelterInv, identity: shelterRendezvousId } = await createChannelInvitation({
    relays: RELAYS,
    kind: 'thread',
    maxUses: 50,
    ttlSeconds: 86400,
    nowSec,
  });
  assert.equal((await verifyChannelInvitation(shelterInv, { nowSec, usedCount: 49 })).ok, true);
  assert.equal((await verifyChannelInvitation(shelterInv, { nowSec, usedCount: 50 })).ok, false);

  const responderKp = await generateSigningKeyPair();
  const responderDid = didJwkFromPublicJwk(responderKp.publicJwk);
  const { identity: perResponderChannel } = await createChannelInvitation({ relays: RELAYS, nowSec });

  // Upgrading onto the same rendezvous DID must fail (no shared bucket across N responders)
  const badSameChannel = await createMultiUseInviteUpgrade({
    invitation: shelterInv,
    inviterRendezvousIdentity: shelterRendezvousId,
    upgradedChannelIdentity: shelterRendezvousId,
    boundResponderDid: responderDid,
    nowSec,
  });
  const badSameRes = await verifyMultiUseInviteUpgrade(shelterInv, badSameChannel, responderDid, nowSec);
  assert.equal(badSameRes.ok, false);
  assert.equal(badSameRes.reason, 'upgraded_channel_not_distinct');

  // Upgrading onto a distinct per-responder Pairwise channel succeeds
  const goodUpgrade = await createMultiUseInviteUpgrade({
    invitation: shelterInv,
    inviterRendezvousIdentity: shelterRendezvousId,
    upgradedChannelIdentity: perResponderChannel,
    boundResponderDid: responderDid,
    nowSec,
  });
  assert.equal(
    (await verifyMultiUseInviteUpgrade(shelterInv, goodUpgrade, responderDid, nowSec)).ok,
    true,
  );

  // 3) Org-initiated My Number collection (Anchor-bound Invite + role="pii_officer" key)
  const orgAnchorKp = await generateSigningKeyPair();
  const orgAnchorDid = didJwkFromPublicJwk(orgAnchorKp.publicJwk);
  const { invitation: myNumberInv } = await createChannelInvitation({
    relays: RELAYS,
    kind: 'thread',
    maxUses: 1,
    ttlSeconds: 3600,
    nowSec,
    requiresVerifiedAnchor: true,
    anchorSigner: {
      anchorDid: orgAnchorDid,
      anchorPrivateJwk: orgAnchorKp.privateJwk,
      anchorAlias: 'corp:jp:8000012010038',
    },
    encryptionKeyRoles: [{ id: '#pii-1', role: 'pii_officer' }],
    requireOid4vp: true,
    acceptedVcTypes: ['urn:jp:digital:mynumber-identity'],
  });

  // Verify encryptionKeyRoles was wired into the signed manifest
  assert.equal(myNumberInv.inviter_manifest.encryption_keys.length, 1);
  assert.equal(myNumberInv.inviter_manifest.encryption_keys[0].role, 'pii_officer');

  // Unverified (self_asserted) anchor trust is rejected (anti-phishing)
  const unverifiedAnchor = await verifyChannelInvitation(myNumberInv, {
    nowSec,
    anchorTrust: 'self_asserted',
  });
  assert.equal(unverifiedAnchor.ok, false);
  assert.equal(unverifiedAnchor.reason, 'unverified_anchor_trust');

  // Verified anchor trust (vc_attested / idp_verified) succeeds
  const verifiedAnchor = await verifyChannelInvitation(myNumberInv, {
    nowSec,
    anchorTrust: 'vc_attested',
  });
  assert.equal(verifiedAnchor.ok, true);

  // Tampered invite_nonce breaks anchor COSE_Sign1 binding
  const tampered = { ...myNumberInv, invite_nonce: '00'.repeat(16) };
  const tamperedCheck = await verifyChannelInvitation(tampered, {
    nowSec,
    anchorTrust: 'vc_attested',
  });
  assert.equal(tamperedCheck.ok, false);
});

test('Layer 2: Endorsement requires active introducer channel, valid COSE signature, and never escalates trust', async () => {
  const nowSec = 1_800_000_000;
  const graph = createContactGraphStore(createMemoryStorage());

  const { identity: myChanId } = await createChannelInvitation({ relays: RELAYS, nowSec });
  const { identity: carolChanId } = await createChannelInvitation({ relays: RELAYS, nowSec });
  const attackerKp = await generateSigningKeyPair();
  const attackerDid = didJwkFromPublicJwk(attackerKp.publicJwk);

  graph.addChannel({
    channel_id: 'ch-carol',
    contact_id: 'contact-carol',
    kind: 'relationship',
    establishment: 'invite',
    status: 'active',
    privacy_tier: 'standard',
    key_scope: { kind: 'personal' },
    my_identity: myChanId,
    peer_identity: {
      did: carolChanId.did,
      bucket: carolChanId.bucket,
      pinnedManifest: carolChanId.manifest,
    },
    created_at: nowSec * 1000,
    updated_at: nowSec * 1000,
  });

  // Valid endorsement signed by Carol's active channel key succeeds
  const { invitation: endorsedInv } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    requiresEndorsement: true,
    endorserSigner: {
      endorserChannelId: 'ch-carol',
      endorserDid: carolChanId.did,
      endorserPrivateJwk: carolChanId.rootPrivateJwk,
    },
  });
  assert.equal(
    (await verifyChannelInvitation(endorsedInv, { nowSec, contactGraph: graph })).ok,
    true,
  );

  // Forged endorsement naming 'ch-carol' but signed by attacker DID is rejected
  const { invitation: spoofedInv } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    requiresEndorsement: true,
    endorserSigner: {
      endorserChannelId: 'ch-carol',
      endorserDid: attackerDid,
      endorserPrivateJwk: attackerKp.privateJwk,
    },
  });
  const spoofedRes = await verifyChannelInvitation(spoofedInv, { nowSec, contactGraph: graph });
  assert.equal(spoofedRes.ok, false);
  assert.equal(spoofedRes.reason, 'endorser_did_mismatch');

  // Tampered endorsement proof bytes are rejected
  const badSigInv = {
    ...endorsedInv,
    endorsement: { ...endorsedInv.endorsement, proof: 'AAAA' },
  };
  const badSigRes = await verifyChannelInvitation(badSigInv, { nowSec, contactGraph: graph });
  assert.equal(badSigRes.ok, false);
  assert.equal(badSigRes.reason, 'invalid_endorsement_signature');

  // Trust ceiling: endorsement alone never escalates to vc_attested
  assert.equal(trustFromEndorsementOnly('vc_attested'), 'self_asserted');
  assert.notEqual(trustFromEndorsementOnly('vc_attested'), 'vc_attested');

  // Revoking introducer channel immediately rejects endorsement
  const rev = graph.revokeChannel('ch-carol', { kind: 'principal', did: myChanId.did });
  assert.equal(rev.ok, true);
  const afterRevoke = await verifyChannelInvitation(endorsedInv, { nowSec, contactGraph: graph });
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.reason, 'inactive_endorser_channel');
});

test('Layer 1 & 4: Knock-to-Pairwise upgrade, MITM responder_did binding, and unified Profile E Proxy Delegation', async () => {
  const nowSec = 1_800_000_000;
  const principalKp = await generateSigningKeyPair();
  const principalDid = didJwkFromPublicJwk(principalKp.publicJwk);
  const taxAdvisorKp = await generateSigningKeyPair();
  const taxAdvisorDid = didJwkFromPublicJwk(taxAdvisorKp.publicJwk);
  const ntaKp = await generateSigningKeyPair();
  const ntaAnchorDid = didJwkFromPublicJwk(ntaKp.publicJwk);
  const otherAgencyKp = await generateSigningKeyPair();
  const otherAgencyDid = didJwkFromPublicJwk(otherAgencyKp.publicJwk);

  // Proxy channel identity WITH both principal and delegate encryption keys
  const { identity: advisorChanWithPrincipal } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    encryptionKeyRoles: [
      { id: '#principal', role: 'principal' },
      { id: '#delegate', role: 'delegate' },
    ],
  });
  // Proxy channel identity MISSING role="principal" key (must be rejected!)
  const { identity: advisorChanNoPrincipal } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    encryptionKeyRoles: [{ id: '#delegate', role: 'delegate' }],
  });
  const { identity: ntaThreadId } = await createChannelInvitation({ relays: RELAYS, nowSec });

  // Principal issues unified Profile E AgentDelegationCredential with channel:establish & allowed_target_anchors
  const delegationVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principalKp.privateJwk,
    issuerPublicJwk: principalKp.publicJwk,
    subject: {
      id: taxAdvisorDid,
      principal_did: principalDid,
      signing_key_id: '#delegate-tax-advisor',
      actor_type: 'ai_agent',
      agent_label: 'Certified Tax Advisor Proxy',
      scopes: ['channel:establish', 'envelope:send'],
      constraints: {
        allowed_target_anchors: [ntaAnchorDid],
      },
    },
    validFromMs: (nowSec - 60) * 1000,
    validUntilMs: (nowSec + 3600) * 1000,
  });

  const principalEncKey = advisorChanWithPrincipal.manifest.encryption_keys.find(
    (k) => k.role === 'principal',
  );
  const principalManifest = await createSignedManifest({
    rootPrivateJwk: principalKp.privateJwk,
    rootPublicJwk: principalKp.publicJwk,
    seq: 1,
    nowMs: nowSec * 1000,
    relays: RELAYS,
    encryptionKeys: [
      { id: '#principal', alg: principalEncKey.alg, role: 'principal', publicKeyJwk: principalEncKey.publicKeyJwk },
    ],
  });

  // Omitting principalManifest must fail closed so rogue agents cannot spoof role="principal"
  const missingPrincipalMan = await verifyProxyChannelDelegation(
    delegationVc,
    taxAdvisorDid,
    ntaAnchorDid,
    advisorChanWithPrincipal.manifest,
    nowSec,
  );
  assert.equal(missingPrincipalMan.ok, false);
  assert.equal(missingPrincipalMan.reason, 'missing_principal_manifest');

  // Valid unified Profile E delegation passes when bound to principalManifest
  assert.equal(
    (
      await verifyProxyChannelDelegation(
        delegationVc,
        taxAdvisorDid,
        ntaAnchorDid,
        advisorChanWithPrincipal.manifest,
        nowSec,
        principalManifest,
      )
    ).ok,
    true,
  );
  // Missing principal encryption key in channel manifest is rejected
  const noPrincipalKey = await verifyProxyChannelDelegation(
    delegationVc,
    taxAdvisorDid,
    ntaAnchorDid,
    advisorChanNoPrincipal.manifest,
    nowSec,
    principalManifest,
  );
  assert.equal(noPrincipalKey.ok, false);
  assert.equal(noPrincipalKey.reason, 'principal_encryption_key_missing');

  // Wrong target agency rejected (no unauthorized channel creation)
  const wrongTarget = await verifyProxyChannelDelegation(
    delegationVc,
    taxAdvisorDid,
    otherAgencyDid,
    advisorChanWithPrincipal.manifest,
    nowSec,
    principalManifest,
  );
  assert.equal(wrongTarget.ok, false);
  assert.equal(wrongTarget.reason, 'target_anchor_mismatch');

  // Expired delegation rejected
  const expiredDelegation = await verifyProxyChannelDelegation(
    delegationVc,
    taxAdvisorDid,
    ntaAnchorDid,
    advisorChanWithPrincipal.manifest,
    nowSec + 3600,
    principalManifest,
  );
  assert.equal(expiredDelegation.ok, false);

  // Tax advisor knocks NTA with unified Profile E delegation VC
  const knockReq = await createChannelKnockRequest({
    initiatorDid: taxAdvisorDid,
    initiatorPrivateJwk: taxAdvisorKp.privateJwk,
    initiatorChannelIdentity: advisorChanWithPrincipal,
    targetAnchorDid: ntaAnchorDid,
    isSensitive: true,
    nowSec,
    delegationVc,
  });

  const upgradeResp = await createKnockUpgradeResponse({
    knockId: knockReq.knock_id,
    responderDid: ntaAnchorDid,
    responderPrivateJwk: ntaKp.privateJwk,
    responderChannelIdentity: ntaThreadId,
    boundInitiatorDid: taxAdvisorDid,
    nowSec,
  });

  // MITM attack: another DID responds to NTA-targeted knock -> rejected!
  const mitmResp = await createKnockUpgradeResponse({
    knockId: knockReq.knock_id,
    responderDid: otherAgencyDid,
    responderPrivateJwk: otherAgencyKp.privateJwk,
    responderChannelIdentity: ntaThreadId,
    boundInitiatorDid: taxAdvisorDid,
    nowSec,
  });
  const mitmCheck = await verifyKnockUpgrade(knockReq, mitmResp, {
    targetTrust: 'vc_attested',
    policyPassed: true,
    nowSec,
  });
  assert.equal(mitmCheck.ok, false);
  assert.equal(mitmCheck.reason, 'responder_did_mismatch');

  // Sensitive knock against self_asserted target rejected
  const selfTarget = await verifyKnockUpgrade(knockReq, upgradeResp, {
    targetTrust: 'self_asserted',
    policyPassed: true,
    nowSec,
  });
  assert.equal(selfTarget.ok, false);
  assert.equal(selfTarget.reason, 'sensitive_knock_unverified_target');

  // Mismatched knock_id (session hijacking) rejected
  const hijackedResp = await createKnockUpgradeResponse({
    knockId: 'ff'.repeat(16),
    responderDid: ntaAnchorDid,
    responderPrivateJwk: ntaKp.privateJwk,
    responderChannelIdentity: ntaThreadId,
    boundInitiatorDid: taxAdvisorDid,
    nowSec,
  });
  const hijackCheck = await verifyKnockUpgrade(knockReq, hijackedResp, {
    targetTrust: 'vc_attested',
    policyPassed: true,
    nowSec,
  });
  assert.equal(hijackCheck.ok, false);
  assert.equal(hijackCheck.reason, 'knock_id_mismatch');

  // Proxy knock upgrade without principalManifest is rejected
  const missingPrincipalUpgrade = await verifyKnockUpgrade(knockReq, upgradeResp, {
    targetTrust: 'vc_attested',
    policyPassed: true,
    nowSec,
  });
  assert.equal(missingPrincipalUpgrade.ok, false);
  assert.equal(missingPrincipalUpgrade.reason, 'delegation_missing_principal_manifest');

  // Valid verified proxy knock + upgrade succeeds
  const validUpgrade = await verifyKnockUpgrade(knockReq, upgradeResp, {
    targetTrust: 'vc_attested',
    policyPassed: true,
    nowSec,
    principalManifest,
  });
  assert.equal(validUpgrade.ok, true);
});

test('Layer 2 & 4: Role-restricted key scoping (My Number PII officer & Principal-only notices) + delegate retirement', async () => {
  const kGeneral = await generateEncryptionKeyPair('#general');
  const kPii = await generateEncryptionKeyPair('#pii-1');
  const kPrincipal = await generateEncryptionKeyPair('#principal');
  const kDelegate = await generateEncryptionKeyPair('#delegate-old');

  const orgKeys = [
    { id: kGeneral.id, alg: kGeneral.alg, role: 'duty_officer', publicKeyJwk: kGeneral.publicJwk },
    { id: kPii.id, alg: kPii.alg, role: 'pii_officer', publicKeyJwk: kPii.publicJwk },
  ];

  // My Number collection: general intake key is excluded
  const piiWrapped = selectScopedWrapKeys(
    { kind: 'role_restricted', allowedRoles: ['pii_officer'] },
    orgKeys,
  );
  assert.deepEqual(piiWrapped.map((k) => k.id), ['#pii-1']);

  const channelKeys = [
    { id: kPrincipal.id, alg: kPrincipal.alg, role: 'principal', publicKeyJwk: kPrincipal.publicJwk },
    { id: kDelegate.id, alg: kDelegate.alg, role: 'delegate', publicKeyJwk: kDelegate.publicJwk },
  ];

  // Routine clarifications wrap to both principal and delegate
  const routine = selectScopedWrapKeys(
    { kind: 'role_restricted', allowedRoles: ['principal', 'delegate'] },
    channelKeys,
  );
  assert.deepEqual(routine.map((k) => k.id), ['#principal', '#delegate-old']);

  // Critical notice (principal-only) excludes delegate
  const principalOnly = selectScopedWrapKeys(
    { kind: 'role_restricted', allowedRoles: ['principal'] },
    channelKeys,
  );
  assert.deepEqual(principalOnly.map((k) => k.id), ['#principal']);

  // Retiring old delegate immediately excludes it from future wraps while keeping principal active
  const afterRetire = retireDelegateKey(channelKeys, '#delegate-old');
  const futureWraps = selectScopedWrapKeys(
    { kind: 'role_restricted', allowedRoles: ['principal', 'delegate'] },
    afterRetire,
  );
  assert.deepEqual(futureWraps.map((k) => k.id), ['#principal']);
});

test('Layer 2 & 3 & 4: Push privacy tier isolation, blast-radius revocation, reversible LWW mute, and Revocation-Wins sync', async () => {
  const nowMs = 1_800_000_000_000;
  const { identity: idA } = await createChannelInvitation({ relays: RELAYS });
  const { identity: idB } = await createChannelInvitation({ relays: RELAYS });

  const dev1 = createContactGraphStore(createMemoryStorage());
  const dev2 = createContactGraphStore(createMemoryStorage());

  const chA = {
    channel_id: 'ch-a',
    contact_id: 'c-alice',
    kind: 'relationship',
    establishment: 'invite',
    status: 'active',
    privacy_tier: 'standard',
    key_scope: { kind: 'personal' },
    my_identity: idA,
    created_at: nowMs,
    updated_at: nowMs,
  };
  const chB = {
    channel_id: 'ch-b',
    contact_id: 'c-whistle',
    kind: 'thread',
    establishment: 'knock',
    status: 'active',
    privacy_tier: 'high',
    key_scope: { kind: 'role_restricted', allowedRoles: ['counselor'] },
    my_identity: idB,
    created_at: nowMs,
    updated_at: nowMs,
  };

  dev1.addChannel(chA);
  dev1.addChannel(chB);
  dev2.mergeSnapshot(dev1.exportSnapshot(nowMs));

  // Disjoint pairwise buckets enforced for active channels
  assert.throws(() => {
    dev1.addChannel({ ...chB, channel_id: 'ch-dup', my_identity: idA });
  });

  // High privacy tier forbids sharing a Push endpoint with another bucket
  const pushBindings = [{ bucket: idA.bucket, endpoint: 'https://push.example/sub/1' }];
  assert.equal(canRegisterPushSubscription(pushBindings, chA, 'https://push.example/sub/1'), true);
  assert.equal(canRegisterPushSubscription(pushBindings, chB, 'https://push.example/sub/1'), false);
  assert.equal(canRegisterPushSubscription(pushBindings, chB, 'https://push.example/sub/unique'), true);

  // Reversible LWW mute toggle across devices (unmuting beats older mute while channel remains active)
  assert.equal(dev1.setChannelMuted('ch-a', true, nowMs + 100).ok, true);
  dev2.mergeSnapshot(dev1.exportSnapshot(nowMs + 100));
  assert.equal(dev2.getChannel('ch-a')?.mute?.muted, true);
  assert.equal(dev2.getChannel('ch-a')?.status, 'active');

  assert.equal(dev2.setChannelMuted('ch-a', false, nowMs + 200).ok, true);
  dev1.mergeSnapshot(dev2.exportSnapshot(nowMs + 200));
  assert.equal(dev1.getChannel('ch-a')?.mute?.muted, false);
  assert.equal(muteJoin({ muted: true, updated_at: 10 }, { muted: false, updated_at: 20 })?.muted, false);

  // Delegate cannot perform root-only channel revocation
  assert.equal(
    authorizeChannelRootOp({ kind: 'delegate', principalDid: idA.did, actorDid: idB.did }, 'revoke_principal_channel'),
    false,
  );
  const forbidden = dev1.revokeChannel(
    'ch-a',
    { kind: 'delegate', principalDid: idA.did, actorDid: idB.did },
    nowMs + 500,
  );
  assert.equal(forbidden.ok, false);
  assert.equal(forbidden.reason, 'delegate_forbidden_root_op');

  // Principal revokes ch-a on dev1; ch-b remains active (localized blast radius)
  const okRevoke = dev1.revokeChannel('ch-a', { kind: 'principal', did: idA.did }, nowMs + 1000);
  assert.equal(okRevoke.ok, true);
  assert.equal(canAcceptDelivery(dev1.getChannel('ch-a')), false);
  assert.equal(canAcceptDelivery(dev1.getChannel('ch-b')), true);

  // Even if offline dev2 has a newer timestamp 'active' ch-a, Revocation Wins on sync!
  const staleActiveSnap = dev2.exportSnapshot(nowMs + 5000);
  staleActiveSnap.channels = staleActiveSnap.channels.map((c) =>
    c.channel_id === 'ch-a' ? { ...c, status: 'active', updated_at: nowMs + 9999 } : c,
  );
  dev1.mergeSnapshot(staleActiveSnap);
  assert.equal(dev1.getChannel('ch-a')?.status, 'revoked');

  // Symmetric merge onto dev2 converges to identical revoked state
  dev2.mergeSnapshot(dev1.exportSnapshot(nowMs + 6000));
  assert.equal(dev2.getChannel('ch-a')?.status, 'revoked');
  assert.equal(dev2.getChannel('ch-b')?.status, 'active');

  // Semilattice laws check
  const statuses = ['invited', 'pending_verification', 'active', 'archived', 'revoked'];
  for (const a of statuses) {
    assert.equal(channelStatusJoin(a, a), a);
    assert.equal(channelStatusJoin(a, 'revoked'), 'revoked');
    for (const b of statuses) {
      assert.equal(channelStatusJoin(a, b), channelStatusJoin(b, a));
    }
  }
});

test('P1 hardening: endorsement requires bound peer_identity, mergeSnapshot rejects bucket collision, proxy verifies principalManifest', async () => {
  const nowSec = 1_800_000_000;
  const nowMs = nowSec * 1000;

  // 1. Default storage is memory-only (never touches globalThis.localStorage unless explicitly passed)
  const memGraph = createContactGraphStore();
  const { identity: id1 } = await createChannelInvitation({ relays: RELAYS, nowSec });
  const { identity: id2 } = await createChannelInvitation({ relays: RELAYS, nowSec });

  // Endorsement against a channel with NO peer_identity bound MUST fail (cannot spoof introducer DID)
  memGraph.addChannel({
    channel_id: 'ch-unbound',
    contact_id: 'c-unbound',
    kind: 'relationship',
    establishment: 'invite',
    status: 'active',
    privacy_tier: 'standard',
    key_scope: { kind: 'personal' },
    my_identity: id1,
    created_at: nowMs,
    updated_at: nowMs,
  });
  const { invitation: unboundEndorsed } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    requiresEndorsement: true,
    endorserSigner: {
      endorserChannelId: 'ch-unbound',
      endorserDid: id2.did,
      endorserPrivateJwk: id2.rootPrivateJwk,
    },
  });
  const unboundRes = await verifyChannelInvitation(unboundEndorsed, { nowSec, contactGraph: memGraph });
  assert.equal(unboundRes.ok, false);
  assert.equal(unboundRes.reason, 'endorser_did_mismatch');

  // 2. mergeSnapshot MUST reject a snapshot introducing an active bucket collision
  const collideSnap = memGraph.exportSnapshot(nowMs + 10);
  collideSnap.channels.push({
    channel_id: 'ch-colliding',
    contact_id: 'c-colliding',
    kind: 'relationship',
    establishment: 'invite',
    status: 'active',
    privacy_tier: 'standard',
    key_scope: { kind: 'personal' },
    my_identity: id1, // same active bucket as ch-unbound!
    created_at: nowMs + 10,
    updated_at: nowMs + 10,
  });
  assert.throws(() => memGraph.mergeSnapshot(collideSnap), /already bound to active channel/i);

  // 3. verifyProxyChannelDelegation with principalManifest rejects mismatching principal encryption key
  const principalKp = await generateSigningKeyPair();
  const principalDid = didJwkFromPublicJwk(principalKp.publicJwk);
  const delegateKp = await generateSigningKeyPair();
  const delegateDid = didJwkFromPublicJwk(delegateKp.publicJwk);
  const anchorKp = await generateSigningKeyPair();
  const anchorDid = didJwkFromPublicJwk(anchorKp.publicJwk);

  const principalEnc = await generateEncryptionKeyPair('#principal-real');
  const realPrincipalManifest = await createSignedManifest({
    rootPrivateJwk: principalKp.privateJwk,
    rootPublicJwk: principalKp.publicJwk,
    encryptionKeys: [{ id: principalEnc.id, alg: principalEnc.alg, role: 'principal', publicKeyJwk: principalEnc.publicJwk }],
    relays: RELAYS,
    seq: 1,
    nowMs,
  });
  const { identity: fakeDelegateChan } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    encryptionKeyRoles: [
      { id: '#fake-principal', role: 'principal' },
      { id: '#delegate', role: 'delegate' },
    ],
  });
  const delegationVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principalKp.privateJwk,
    issuerPublicJwk: principalKp.publicJwk,
    subject: {
      id: delegateDid,
      principal_did: principalDid,
      signing_key_id: '#delegate-key',
      actor_type: 'ai_agent',
      agent_label: 'Proxy Agent',
      scopes: ['channel:establish', 'envelope:send'],
      constraints: { allowed_target_anchors: [anchorDid] },
    },
    validFromMs: (nowSec - 60) * 1000,
    validUntilMs: (nowSec + 3600) * 1000,
  });

  const spoofedKeyCheck = await verifyProxyChannelDelegation(
    delegationVc,
    delegateDid,
    anchorDid,
    fakeDelegateChan.manifest,
    nowSec,
    realPrincipalManifest,
  );
  assert.equal(spoofedKeyCheck.ok, false);
  assert.equal(spoofedKeyCheck.reason, 'principal_encryption_key_unbound');
});

