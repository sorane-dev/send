import test from 'node:test';
import assert from 'node:assert/strict';

import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import {
  authorizeChannelRootOp,
  canAcceptDelivery,
  canRegisterPushSubscription,
  channelStatusJoin,
  createChannelDelegationGrant,
  createChannelInvitation,
  createChannelKnockRequest,
  createContactGraphStore,
  createKnockUpgradeResponse,
  retireDelegateKey,
  selectScopedWrapKeys,
  trustFromEndorsementOnly,
  verifyChannelDelegationGrant,
  verifyChannelInvitation,
  verifyKnockUpgrade,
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

test('Layer 1 & 2: Invite single-use, multi-use (shelter QR), expiry, and Anchor-bound My Number collection', async () => {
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

  // 2) Shelter / Event board multi-use QR (max_uses = 50)
  const { invitation: shelterInv } = await createChannelInvitation({
    relays: RELAYS,
    kind: 'thread',
    maxUses: 50,
    ttlSeconds: 86400,
    nowSec,
  });
  assert.equal((await verifyChannelInvitation(shelterInv, { nowSec, usedCount: 49 })).ok, true);
  assert.equal((await verifyChannelInvitation(shelterInv, { nowSec, usedCount: 50 })).ok, false);

  // 3) Org-initiated My Number collection (Anchor-bound Invite)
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
    requireOid4vp: true,
    acceptedVcTypes: ['urn:jp:digital:mynumber-identity'],
  });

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

test('Layer 2: Endorsement requires active introducer channel and never escalates trust', async () => {
  const nowSec = 1_800_000_000;
  const graph = createContactGraphStore(createMemoryStorage());

  const { identity: introducerId } = await createChannelInvitation({ relays: RELAYS, nowSec });
  graph.addChannel({
    channel_id: 'ch-carol',
    contact_id: 'contact-carol',
    kind: 'relationship',
    establishment: 'invite',
    status: 'active',
    privacy_tier: 'standard',
    key_scope: { kind: 'personal' },
    my_identity: introducerId,
    created_at: nowSec * 1000,
    updated_at: nowSec * 1000,
  });

  const { invitation: endorsedInv } = await createChannelInvitation({
    relays: RELAYS,
    nowSec,
    requiresEndorsement: true,
    endorserChannelId: 'ch-carol',
  });

  assert.equal(
    (await verifyChannelInvitation(endorsedInv, { nowSec, contactGraph: graph })).ok,
    true,
  );

  // Trust ceiling: endorsement alone never escalates to vc_attested
  assert.equal(trustFromEndorsementOnly('vc_attested'), 'self_asserted');
  assert.notEqual(trustFromEndorsementOnly('vc_attested'), 'vc_attested');

  // Revoking introducer channel immediately rejects endorsement
  const rev = graph.revokeChannel('ch-carol', { kind: 'principal', did: introducerId.did });
  assert.equal(rev.ok, true);
  const afterRevoke = await verifyChannelInvitation(endorsedInv, { nowSec, contactGraph: graph });
  assert.equal(afterRevoke.ok, false);
  assert.equal(afterRevoke.reason, 'inactive_endorser_channel');
});

test('Layer 1 & 4: Knock-to-Pairwise upgrade, sensitive anti-phishing, and Proxy Delegation filing', async () => {
  const nowSec = 1_800_000_000;
  const principalKp = await generateSigningKeyPair();
  const principalDid = didJwkFromPublicJwk(principalKp.publicJwk);
  const taxAdvisorKp = await generateSigningKeyPair();
  const taxAdvisorDid = didJwkFromPublicJwk(taxAdvisorKp.publicJwk);
  const ntaKp = await generateSigningKeyPair();
  const ntaAnchorDid = didJwkFromPublicJwk(ntaKp.publicJwk);
  const otherAgencyKp = await generateSigningKeyPair();
  const otherAgencyDid = didJwkFromPublicJwk(otherAgencyKp.publicJwk);

  const { identity: advisorChanId } = await createChannelInvitation({ relays: RELAYS, nowSec });
  const { identity: ntaThreadId } = await createChannelInvitation({ relays: RELAYS, nowSec });

  // Principal grants tax advisor scoped proxy channel establishment for NTA only
  const grant = await createChannelDelegationGrant({
    principalDid,
    principalPrivateJwk: principalKp.privateJwk,
    actorDid: taxAdvisorDid,
    allowedTargetAnchor: ntaAnchorDid,
    allowChannelEstablish: true,
    validFrom: nowSec - 60,
    validUntil: nowSec + 3600,
  });

  assert.equal(
    (await verifyChannelDelegationGrant(grant, taxAdvisorDid, ntaAnchorDid, nowSec)).ok,
    true,
  );
  // Wrong target agency rejected (no unauthorized channel creation)
  const wrongTarget = await verifyChannelDelegationGrant(grant, taxAdvisorDid, otherAgencyDid, nowSec);
  assert.equal(wrongTarget.ok, false);
  assert.equal(wrongTarget.reason, 'target_anchor_mismatch');
  // Expired grant rejected
  const expiredGrant = await verifyChannelDelegationGrant(grant, taxAdvisorDid, ntaAnchorDid, nowSec + 3600);
  assert.equal(expiredGrant.ok, false);
  assert.equal(expiredGrant.reason, 'outside_validity_window');

  // Tax advisor knocks NTA with delegation grant
  const knockReq = await createChannelKnockRequest({
    initiatorDid: taxAdvisorDid,
    initiatorPrivateJwk: taxAdvisorKp.privateJwk,
    initiatorChannelIdentity: advisorChanId,
    targetAnchorDid: ntaAnchorDid,
    isSensitive: true,
    nowSec,
    delegationGrant: grant,
  });

  const upgradeResp = await createKnockUpgradeResponse({
    knockId: knockReq.knock_id,
    responderDid: ntaAnchorDid,
    responderPrivateJwk: ntaKp.privateJwk,
    responderChannelIdentity: ntaThreadId,
    boundInitiatorDid: taxAdvisorDid,
    nowSec,
  });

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

  // Valid verified proxy knock + upgrade succeeds
  const validUpgrade = await verifyKnockUpgrade(knockReq, upgradeResp, {
    targetTrust: 'vc_attested',
    policyPassed: true,
    nowSec,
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

test('Layer 2 & 3 & 4: Push privacy tier isolation, blast-radius revocation, delegate root-op guard, and Revocation-Wins sync', async () => {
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

  // Delegate cannot perform root-only channel revocation
  assert.equal(
    authorizeChannelRootOp({ kind: 'delegate', principalDid: idA.did, actorDid: idB.did }, 'revoke_principal_channel'),
    false,
  );
  const delRevoke = dev1.revokeChannel('ch-a', {
    kind: 'delegate',
    principalDid: idA.did,
    actorDid: idB.did,
  });
  assert.equal(delRevoke.ok, false);
  assert.equal(delRevoke.reason, 'delegate_forbidden_root_op');

  // Principal revokes ch-a: ch-a stops accepting delivery, ch-b remains active (blast radius isolated)
  const okRevoke = dev1.revokeChannel('ch-a', { kind: 'principal', did: idA.did }, nowMs + 1000);
  assert.equal(okRevoke.ok, true);
  assert.equal(canAcceptDelivery(dev1.getChannel('ch-a')), false);
  assert.equal(canAcceptDelivery(dev1.getChannel('ch-b')), true);

  // Multi-device sync: dev2 has stale `active` with newer timestamp, merge MUST preserve `revoked` (Revocation Wins)
  const staleRemote = dev2.exportSnapshot(nowMs + 5000);
  staleRemote.channels = staleRemote.channels.map((c) =>
    c.channel_id === 'ch-a' ? { ...c, status: 'active', updated_at: nowMs + 5000 } : c,
  );
  dev1.mergeSnapshot(staleRemote);
  assert.equal(dev1.getChannel('ch-a')?.status, 'revoked');

  // Lattice properties check across all statuses
  const statuses = ['invited', 'pending_verification', 'active', 'muted', 'archived', 'revoked'];
  for (const a of statuses) {
    assert.equal(channelStatusJoin(a, a), a);
    assert.equal(channelStatusJoin(a, 'revoked'), 'revoked');
    assert.equal(channelStatusJoin('revoked', a), 'revoked');
    for (const b of statuses) {
      assert.equal(channelStatusJoin(a, b), channelStatusJoin(b, a));
      for (const c of statuses) {
        assert.equal(
          channelStatusJoin(channelStatusJoin(a, b), c),
          channelStatusJoin(a, channelStatusJoin(b, c)),
        );
      }
    }
  }
});
