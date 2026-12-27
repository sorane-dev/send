// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import {
  buildShelterRecipientManifest,
  checkSupplyRoundDuplicate,
  createEvacueePassToken,
  createRelayEnvelopeRosterSyncAdapter,
  createSignedRosterEvent,
  EVACUEE_PASS_PREFIX,
  exportEncryptedRosterEventsBundle,
  filterForSafetyInquiry,
  formatRosterCsv,
  generateShelterSituationReport,
  HQ_ESCROW_ROLE,
  importAnyRosterEventsBundle,
  importEncryptedRosterEventsBundle,
  materializeRosterEntries,
  mergeRosterEvents,
  openRestrictedRosterFields,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  sealRestrictedRosterFields,
  verifyEvacueePassToken,
} from '../protocol/roster.js';
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  spotRowV2ToRosterCreatedEvent,
} from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

function makeInMemoryFetch(store, baseUrl = 'https://shelter.example.jp/api/delivery/v1') {
  return async (input, init = {}) => {
    const req = new Request(String(input), init);
    return dispatchDeliveryRelay(req, store, {
      relayPublicUrl: baseUrl,
      nowMs: () => Date.now(),
    });
  };
}

test('Shelter BCP Step 1: HQ escrow recovery, external medical_officer role isolation, and encrypted offline bundle (.sroster.cose)', async () => {
  const md = await readFile(new URL('../docs/templates/shelter-evacuee-bcp.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: 'did:jwk:placeholder',
    relayUrl: 'https://shelter.example.jp/api/delivery/v1',
  });

  // Lane A (general reception), External Medical Officer, and HQ Disaster Recovery Escrow
  const laneASigning = await generateSigningKeyPair();
  const laneAEnc = await generateEncryptionKeyPair('#lane-a-enc', 'X-Wing');
  const medicalEnc = await generateEncryptionKeyPair('#med-ext', 'X-Wing');
  const hqEscrowEnc = await generateEncryptionKeyPair('#hq-escrow', 'X-Wing');
  const laneADid = didJwkFromPublicJwk(laneASigning.publicJwk);

  const roster = {
    ...compiled.roster,
    owner_anchor_did: laneADid,
  };

  const shelterManifest = await buildShelterRecipientManifest({
    rootSigning: laneASigning,
    generalKey: { id: laneAEnc.id, alg: laneAEnc.alg, publicKeyJwk: laneAEnc.publicJwk },
    roleKeys: [
      { id: medicalEnc.id, alg: medicalEnc.alg, publicKeyJwk: medicalEnc.publicJwk, role: 'medical_officer' },
    ],
    hqEscrowKey: { id: hqEscrowEnc.id, alg: hqEscrowEnc.alg, publicKeyJwk: hqEscrowEnc.publicJwk },
    relays: [{ provider: 'custom', url: 'https://shelter.example.jp/api/delivery/v1' }],
    seq: 2,
  });

  const signedForm = await createSignedSpotFormV2(
    {
      ...compiled.spotFormV2,
      rosterId: roster.roster_id,
      receiverDid: laneADid,
      relay: 'https://shelter.example.jp/api/delivery/v1',
    },
    laneASigning,
  );

  // Resident with DV protection + restricted medical note submits via Spot v2
  const prepared = await prepareSpotResponseV2(
    { form: signedForm.form, formSha256: signedForm.formSha256, manifest: shelterManifest },
    {
      full_name: '防災 花子',
      shelter_type: '避難所内',
      household_size: 2,
      consent_safety_disclosure: SAFETY_DISCLOSURE_PROTECTED,
      needs_assistance: true,
      assistance_categories: ['要介護'],
      medical_notes: 'インスリン毎日接種・ペニシリンアレルギー',
    },
  );

  const collected = await collectSpotRosterV2(
    { form: signedForm.form, formSha256: signedForm.formSha256, manifest: shelterManifest },
    { signing: laneASigning, encryption: laneAEnc.privateJwk },
    [prepared.envelope],
    { offlineOnly: true },
  );
  assert.equal(collected.rows.length, 1);
  const row = collected.rows[0];
  assert.equal(row.generalValues.full_name, '防災 花子');
  assert.ok(row.restrictedEnvelopes.medical_officer);

  // 1. General reception staff CANNOT decrypt medical_officer restricted envelope
  await assert.rejects(
    () => openRestrictedRosterFields({
      envelope: row.restrictedEnvelopes.medical_officer,
      recipientPrivateJwk: laneAEnc.privateJwk,
      recipientDid: laneADid,
      expectedRosterId: roster.roster_id,
      expectedEntryId: row.entryId,
    }),
  );

  // 2. External medical officer CAN decrypt medical_notes
  const medOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes.medical_officer,
    recipientPrivateJwk: medicalEnc.privateJwk,
    recipientDid: laneADid,
    expectedRosterId: roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(medOpened.values.medical_notes, 'インスリン毎日接種・ペニシリンアレルギー');

  // 3. HQ Escrow CAN decrypt restricted medical_notes during disaster recovery
  const hqMedOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes.medical_officer,
    recipientPrivateJwk: hqEscrowEnc.privateJwk,
    recipientDid: laneADid,
    expectedRosterId: roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(hqMedOpened.values.medical_notes, 'インスリン毎日接種・ペニシリンアレルギー');

  // 4. Create signed roster event and export ENCRYPTED offline sync bundle (.sroster.cose)
  const createdEv = await spotRowV2ToRosterCreatedEvent(roster, row, laneASigning);
  const encryptedBundle = await exportEncryptedRosterEventsBundle({
    rosterId: roster.roster_id,
    events: [createdEv],
    senderSigning: laneASigning,
    recipientManifest: shelterManifest,
    allowedRoles: ['general', HQ_ESCROW_ROLE],
  });
  assert.ok(encryptedBundle.startsWith('sdd1:'));
  assert.ok(!encryptedBundle.includes('防災 花子'), 'Encrypted bundle must not expose plaintext PII');
  assert.ok(!encryptedBundle.includes('インスリン'), 'Encrypted bundle must not expose medical notes');

  // 5. Simulate Lane A tablet loss: HQ Escrow recovers full roster solely from .sroster.cose
  const hqRecovered = await importEncryptedRosterEventsBundle(encryptedBundle, {
    expectedRosterId: roster.roster_id,
    recipientPrivateJwk: hqEscrowEnc.privateJwk,
    recipientDid: laneADid,
  });
  assert.equal(hqRecovered.accepted.length, 1);
  assert.equal(hqRecovered.rejected, 0);

  // Auto-detect helper works for encrypted bundles as well
  const autoRecovered = await importAnyRosterEventsBundle(encryptedBundle, {
    expectedRosterId: roster.roster_id,
    recipientPrivateJwk: hqEscrowEnc.privateJwk,
    recipientDid: laneADid,
  });
  assert.equal(autoRecovered.encrypted, true);
  assert.equal(autoRecovered.accepted.length, 1);

  // 6. DV safety disclosure guard & masked CSV & PII-free HQ report
  const pendingEntries = materializeRosterEntries(roster, hqRecovered.accepted);
  assert.equal(generateShelterSituationReport(roster, pendingEntries).estimated_headcount, 0);
  const approveEv = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: row.entryId,
    actorSigning: laneASigning,
    body: { kind: 'entry.status_changed', status: 'active' },
  });
  const entries = materializeRosterEntries(roster, mergeRosterEvents(hqRecovered.accepted, [approveEv]));
  const safetyAllowed = filterForSafetyInquiry(entries);
  assert.equal(safetyAllowed.length, 0, 'DV-protected evacuee must be excluded from safety inquiry list');
  const maskedCsv = formatRosterCsv(roster, entries, { applyMask: true });
  assert.ok(!maskedCsv.includes('インスリン'), 'Masked CSV must never contain restricted medical notes');
  const hqReport = generateShelterSituationReport(roster, entries);
  assert.equal(hqReport.estimated_headcount, 2);
  assert.equal(hqReport.restricted_medical_records_count, 1);
  assert.ok(!JSON.stringify(hqReport).includes('防災 花子'), 'HQ report must be strictly PII-free');
});

test('Shelter BCP Step 1: multi-peer relay sync across Lane A -> Lane B + HQ, PII-free EVAC1 paper QR, and household supply duplicate guard', async () => {
  const store = createMemoryDeliveryRelayStore();
  const baseUrl = 'https://shelter.example.jp/api/delivery/v1';
  const fetchImpl = makeInMemoryFetch(store, baseUrl);

  const laneASigning = await generateSigningKeyPair();
  const laneAEnc = await generateEncryptionKeyPair('#lane-a', 'X-Wing');
  const laneBSigning = await generateSigningKeyPair();
  const laneBEnc = await generateEncryptionKeyPair('#lane-b', 'X-Wing');
  const hqSigning = await generateSigningKeyPair();
  const hqEnc = await generateEncryptionKeyPair('#hq', 'X-Wing');

  const laneADid = didJwkFromPublicJwk(laneASigning.publicJwk);
  const laneBDid = didJwkFromPublicJwk(laneBSigning.publicJwk);
  const hqDid = didJwkFromPublicJwk(hqSigning.publicJwk);

  const relays = [{ provider: 'custom', url: baseUrl }];
  const laneAManifest = await buildShelterRecipientManifest({
    rootSigning: laneASigning,
    generalKey: { id: laneAEnc.id, alg: laneAEnc.alg, publicKeyJwk: laneAEnc.publicJwk },
    hqEscrowKey: { id: hqEnc.id, alg: hqEnc.alg, publicKeyJwk: hqEnc.publicJwk },
    relays,
  });
  const laneBManifest = await buildShelterRecipientManifest({
    rootSigning: laneBSigning,
    generalKey: { id: laneBEnc.id, alg: laneBEnc.alg, publicKeyJwk: laneBEnc.publicJwk },
    relays,
  });
  const hqManifest = await buildShelterRecipientManifest({
    rootSigning: hqSigning,
    generalKey: { id: hqEnc.id, alg: hqEnc.alg, publicKeyJwk: hqEnc.publicJwk },
    relays,
  });

  // Publish manifests on local shelter relay
  for (const m of [laneAManifest, laneBManifest, hqManifest]) {
    const kh = await keyHashFromDid(m.subject_did);
    const res = await fetchImpl(`${baseUrl}/manifests/${kh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(m),
    });
    assert.equal(res.status, 200);
  }

  const md = await readFile(new URL('../docs/templates/shelter-evacuee-bcp.procedure.md', import.meta.url), 'utf8');
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: laneADid,
    relayUrl: baseUrl,
  });
  const roster = compiled.roster;

  // Lane A proxy-registers a 2-person elderly household (HH-042)
  const evHead = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_head',
    actorSigning: laneASigning,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      household_id: 'HH-042',
      proxy_by: { staff_did: laneADid, relation: '受付スタッフ代理登録' },
      general_values: {
        full_name: '空音 太郎',
        shelter_type: '避難所内',
        household_size: 2,
        consent_safety_disclosure: SAFETY_DISCLOSURE_ALLOW,
      },
    },
  });
  const evSpouse = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_spouse',
    actorSigning: laneASigning,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      household_id: 'HH-042',
      proxy_by: { staff_did: laneADid, relation: '受付スタッフ代理登録' },
      general_values: {
        full_name: '空音 次子',
        shelter_type: '避難所内',
        consent_safety_disclosure: SAFETY_DISCLOSURE_ALLOW,
      },
    },
  });

  // Generate PII-free EVAC1 paper passes for both family members
  const passHead = await createEvacueePassToken({
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_head',
    issuerSigning: laneASigning,
    receiptCode: 'A-0042',
  });
  const passSpouse = await createEvacueePassToken({
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_spouse',
    issuerSigning: laneASigning,
    receiptCode: 'A-0043',
  });
  assert.ok(passHead.token.startsWith(EVACUEE_PASS_PREFIX));
  assert.ok(!JSON.stringify(passHead.payload).includes('空音'), 'EVAC1 payload must contain zero PII');

  // Verify tampered / wrong roster / untrusted issuer passes fail closed
  const attackerSigning = await generateSigningKeyPair();
  const forgedPass = await createEvacueePassToken({
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_head',
    issuerSigning: attackerSigning,
  });
  await assert.rejects(() => verifyEvacueePassToken(forgedPass.token, {
    expectedRosterId: roster.roster_id,
    allowedIssuerDids: [laneADid, laneBDid],
  }));
  await assert.rejects(() => verifyEvacueePassToken(passHead.token, {
    expectedRosterId: 'other-roster',
    allowedIssuerDids: [laneADid],
  }));

  // Lane A fans out events to Lane B and HQ via multi-peer relay sync
  const laneAAdapter = createRelayEnvelopeRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: laneASigning,
    syncRecipientManifest: laneAManifest,
    peerManifests: [laneBManifest, hqManifest],
    syncRecipientKeys: { signing: laneASigning, encryption: laneAEnc.privateJwk },
    fetchImpl,
  });
  const pushRes = await laneAAdapter.pushEvents([evHead, evSpouse]);
  assert.equal(pushRes.pushed, 2);
  assert.equal(pushRes.errors.length, 0);

  // Lane B pulls synced events from its own inbox
  const laneBAdapter = createRelayEnvelopeRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: laneBSigning,
    syncRecipientManifest: laneBManifest,
    syncRecipientKeys: { signing: laneBSigning, encryption: laneBEnc.privateJwk },
    allowedActorDids: [laneADid, laneBDid],
    fetchImpl,
  });
  const laneBPulled = await laneBAdapter.pullEvents();
  assert.equal(laneBPulled.events.length, 2);

  // HQ also receives the synced events independently
  const hqAdapter = createRelayEnvelopeRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: hqSigning,
    syncRecipientManifest: hqManifest,
    syncRecipientKeys: { signing: hqSigning, encryption: hqEnc.privateJwk },
    fetchImpl,
  });
  const hqPulled = await hqAdapter.pullEvents();
  assert.equal(hqPulled.events.length, 2);

  // Lane B scans head of household's EVAC1 paper pass for water distribution
  const verifiedHead = await verifyEvacueePassToken(passHead.token, {
    expectedRosterId: roster.roster_id,
    allowedIssuerDids: [laneADid, laneBDid, hqDid],
  });
  assert.equal(verifiedHead.entryId, 'ent_hh42_head');
  assert.equal(verifiedHead.receiptCode, 'A-0042');

  let laneBEvents = laneBPulled.events;
  let entriesB = materializeRosterEntries(roster, laneBEvents);
  const headEntry = entriesB.find((e) => e.entry_id === verifiedHead.entryId);
  assert.ok(headEntry);
  assert.equal(checkSupplyRoundDuplicate(headEntry, entriesB, 'supply:day1-water').duplicate, false);

  // Record first supply check-in
  const checkinEv = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: headEntry.entry_id,
    actorSigning: laneBSigning,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: 'chk_water_1',
        kind: 'supply:day1-water',
        recorded_at: Date.now(),
        note: 'EVAC1:A-0042',
      },
    },
  });
  laneBEvents = mergeRosterEvents(laneBEvents, [checkinEv]);
  entriesB = materializeRosterEntries(roster, laneBEvents);

  // Re-scanning head is blocked (scope: entry)
  const headAgain = entriesB.find((e) => e.entry_id === 'ent_hh42_head');
  const dupSelf = checkSupplyRoundDuplicate(headAgain, entriesB, 'supply:day1-water');
  assert.equal(dupSelf.duplicate, true);
  assert.equal(dupSelf.scope, 'entry');

  // Scanning spouse's EVAC1 pass is ALSO blocked at household scope (HH-042)
  const verifiedSpouse = await verifyEvacueePassToken(passSpouse.token, {
    expectedRosterId: roster.roster_id,
    allowedIssuerDids: [laneADid, laneBDid],
  });
  const spouseEntry = entriesB.find((e) => e.entry_id === verifiedSpouse.entryId);
  const dupHousehold = checkSupplyRoundDuplicate(spouseEntry, entriesB, 'supply:day1-water');
  assert.equal(dupHousehold.duplicate, true);
  assert.equal(dupHousehold.scope, 'household');
  assert.equal(dupHousehold.matchedEntryId, 'ent_hh42_head');

  // Safety inquiry list includes consenting evacuees
  assert.equal(filterForSafetyInquiry(entriesB).length, 2);

  // Manual restricted sealing with includeHqEscrow: true works independently
  const manualMedical = await sealRestrictedRosterFields({
    senderPrivateJwk: laneASigning.privateJwk,
    senderPublicJwk: laneASigning.publicJwk,
    recipientManifest: laneAManifest,
    rosterId: roster.roster_id,
    entryId: 'ent_hh42_head',
    allowedRoles: [HQ_ESCROW_ROLE],
    includeHqEscrow: true,
    values: { medical_notes: '血圧薬' },
  });
  const openedByHq = await openRestrictedRosterFields({
    envelope: manualMedical,
    recipientPrivateJwk: hqEnc.privateJwk,
    recipientDid: laneADid,
    expectedRosterId: roster.roster_id,
    expectedEntryId: 'ent_hh42_head',
  });
  assert.equal(openedByHq.values.medical_notes, '血圧薬');
});
