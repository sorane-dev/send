// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import {
  createEvacueeRosterTemplate,
  createSignedRosterEvent,
  materializeRosterEntries,
} from '../protocol/roster.js';
import {
  buildRosterDeltaPayload,
  extractMergeSource,
  mergeVaultRosters,
  ROSTER_DELTA_SCHEMA,
} from '../dist/app/roster-merge.js';

test('mergeVaultRosters losslessly merges concurrent multi-device events and is idempotent', async () => {
  const owner = await generateSigningKeyPair();
  const roster = createEvacueeRosterTemplate({
    title: '第一小学校 避難所台帳',
    ownerAnchorDid: owner.did,
  });

  const sharedCreate = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_shared',
    actorSigning: owner,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '共通 太郎', shelter_type: '避難所内' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });

  // Terminal A adds evacuee A and records supply round 1 on shared evacuee
  const termAEvac = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_term_a',
    actorSigning: owner,
    hlc: 2000,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '正門 太郎', shelter_type: '避難所内' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });
  const termACheckin = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_shared',
    actorSigning: owner,
    hlc: 2100,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: 'chk_a_1',
        kind: 'supply:食料・水 1回目',
        recorded_at: 2100,
        actor_did: owner.did,
      },
    },
  });

  // Terminal B concurrently adds evacuee B and records supply round 2 on shared evacuee
  const termBEvac = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_term_b',
    actorSigning: owner,
    hlc: 2050,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '配給 花子', shelter_type: '在宅避難' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });
  const termBCheckin = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_shared',
    actorSigning: owner,
    hlc: 2200,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: 'chk_b_2',
        kind: 'supply:毛布・寝具',
        recorded_at: 2200,
        actor_did: owner.did,
      },
    },
  });

  const localRosters = {
    [roster.roster_id]: {
      roster,
      events: [sharedCreate, termAEvac, termACheckin],
      offlineInvite: 'sorane-spot:local',
    },
  };
  const incomingDelta = buildRosterDeltaPayload(owner.did, {
    roster,
    events: [sharedCreate, termBEvac, termBCheckin],
    onlineForm: { id: 'form-123', formSha256: 'abc', publishedAt: 3000 },
  });

  // Delta payload must never contain private key material
  assert.equal(incomingDelta.schema, ROSTER_DELTA_SCHEMA);
  assert.equal(JSON.stringify(incomingDelta).includes('privateJwk'), false);
  const extracted = extractMergeSource(incomingDelta);
  assert.equal(extracted.kind, 'delta');
  assert.equal(extracted.ownerDid, owner.did);

  const first = await mergeVaultRosters(localRosters, extracted.rosters, {
    allowedSignerDids: [owner.did],
  });
  assert.equal(first.summary.mergedRosters, 1);
  assert.equal(first.summary.addedEvents, 2);
  assert.equal(first.summary.duplicateEvents, 1);
  assert.equal(first.summary.rejectedEvents, 0);
  assert.equal(first.rosters[roster.roster_id].onlineForm?.id, 'form-123');
  assert.equal(first.rosters[roster.roster_id].offlineInvite, 'sorane-spot:local');

  const entries = materializeRosterEntries(roster, first.rosters[roster.roster_id].events);
  const names = entries.map((e) => e.general_values.full_name).sort();
  assert.deepEqual(names, ['共通 太郎', '正門 太郎', '配給 花子']);
  const sharedEntry = entries.find((e) => e.entry_id === 'ent_shared');
  assert.equal(sharedEntry?.checkins.length, 2);

  // Idempotent re-merge
  const second = await mergeVaultRosters(first.rosters, extracted.rosters, {
    allowedSignerDids: [owner.did],
  });
  assert.equal(second.summary.addedEvents, 0);
  assert.equal(second.summary.duplicateEvents, 3);
  assert.equal(second.rosters[roster.roster_id].events.length, 5);
});

test('mergeVaultRosters fails closed on tampered, foreign-signed, or cross-roster events', async () => {
  const owner = await generateSigningKeyPair();
  const attacker = await generateSigningKeyPair();

  const rosterA = createEvacueeRosterTemplate({
    title: '受付 A',
    ownerAnchorDid: owner.did,
  });
  const rosterB = createEvacueeRosterTemplate({
    title: '受付 B',
    ownerAnchorDid: owner.did,
  });
  const foreignRoster = createEvacueeRosterTemplate({
    title: '別運営者の受付',
    ownerAnchorDid: attacker.did,
  });

  const validEv = await createSignedRosterEvent({
    rosterId: rosterA.roster_id,
    entryId: 'ent_valid',
    actorSigning: owner,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '正当 太郎' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });
  const tamperedEv = {
    ...validEv,
    event_id: 'ev_tampered',
    body: {
      ...validEv.body,
      general_values: { full_name: '改ざん 太郎' },
    },
  };
  const foreignSignedEv = await createSignedRosterEvent({
    rosterId: rosterA.roster_id,
    entryId: 'ent_foreign',
    actorSigning: attacker,
    hlc: 1200,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '別鍵 太郎' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });
  const crossRosterEv = await createSignedRosterEvent({
    rosterId: rosterB.roster_id,
    entryId: 'ent_cross',
    actorSigning: owner,
    hlc: 1300,
    body: {
      kind: 'entry.created',
      general_values: { full_name: '別台帳 太郎' },
      trust_level: 'staff_verified',
      initial_status: 'active',
    },
  });

  const { rosters, summary } = await mergeVaultRosters(
    { [rosterA.roster_id]: { roster: rosterA, events: [] } },
    {
      [rosterA.roster_id]: {
        roster: rosterA,
        events: [validEv, tamperedEv, foreignSignedEv, crossRosterEv],
      },
      [foreignRoster.roster_id]: {
        roster: foreignRoster,
        events: [],
      },
    },
    { allowedSignerDids: [owner.did] },
  );

  assert.equal(summary.addedEvents, 1);
  assert.equal(summary.rejectedEvents, 3);
  assert.equal(summary.rejectedRosters, 1);
  assert.equal(rosters[foreignRoster.roster_id], undefined);
  assert.equal(rosters[rosterA.roster_id].events.length, 1);
  assert.equal(rosters[rosterA.roster_id].events[0].event_id, validEv.event_id);
});
