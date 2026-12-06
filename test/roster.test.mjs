// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  computeDedupDigests,
  createAttendeeRosterTemplate,
  createEmployeeRosterTemplate,
  createEvacueeRosterTemplate,
  createRelayEnvelopeRosterSyncAdapter,
  createS3SnapshotRosterSyncAdapter,
  createSignedRosterEvent,
  exportRosterEventsBundle,
  filterForSafetyInquiry,
  findDuplicateCandidates,
  formatRosterCsv,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  importRosterEventsBundle,
  listCredentialsRequiringRevocation,
  materializeRosterEntries,
  mergeRosterEvents,
  openRestrictedRosterFields,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_DENY,
  SAFETY_DISCLOSURE_PROTECTED,
  summarizeRoster,
  verifySignedRosterEvent,
} from '../protocol/roster.js';
import {
  collectSpotRosterV2,
  createSpotInvitationV2,
  inspectSpotInvitationUnverified,
  loadSpotFormV2,
  prepareSpotResponseV2,
  spotFormV2FromRoster,
  spotResponseToQr,
  spotRowV2ToRosterCreatedEvent,
  submitSpotResponseV2,
} from '../protocol/spot-intake.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

test('masked CSV omits a field with an unrecognized policy from an older roster', () => {
  const roster = { fields: [{ id: 'note', label: '試験欄', sensitivity: 'general', export_mask: 'omti' }] };
  const entries = [{ entry_id: 'synthetic', status: 'pending', trust_level: 'self_asserted', general_values: { note: '試験用の合成文字列' } }];
  const masked = formatRosterCsv(roster, entries);
  assert.doesNotMatch(masked, /試験欄|試験用の合成文字列/);
});

test('Spot v2 + RosterCore: role_restricted column encryption, bidirectional reply, dedup, CRDT, and masked export', async () => {
  const relay = 'https://spot.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store);

  const organizer = await generateSigningKeyPair();
  const generalKey = await generateEncryptionKeyPair('#general', 'X-Wing');
  const medicalKey = await generateEncryptionKeyPair('#medical', 'X-Wing');

  const manifest = await createSignedManifest({
    rootPrivateJwk: organizer.privateJwk,
    rootPublicJwk: organizer.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: generalKey.id, alg: generalKey.alg, publicKeyJwk: generalKey.publicJwk, role: 'general' },
      { id: medicalKey.id, alg: medicalKey.alg, publicKeyJwk: medicalKey.publicJwk, role: 'medical_officer' },
    ],
    relays: [{ url: relay, provider: 'custom', priority: 1 }],
  });
  const pubRes = await relayFetch(`${relay}/manifests/${await keyHashFromDid(organizer.did)}`, {
    method: 'PUT',
    body: JSON.stringify(manifest),
  });
  assert.equal(pubRes.status, 200);

  const roster = createEvacueeRosterTemplate({
    title: '第一小学校 避難所名簿',
    ownerAnchorDid: organizer.did,
  });

  // Inline QR invitation
  const formDef = spotFormV2FromRoster(roster, relay);
  const inv = await createSpotInvitationV2(formDef, organizer);
  assert.equal(inv.mode, 'inline');
  assert.ok(inv.invitation.startsWith('sorane-spot:'));

  const openForm = await loadSpotFormV2(inv.invitation, organizer.did, relayFetch);
  assert.equal(openForm.form.rosterId, roster.roster_id);

  // Evacuee submits with general + restricted medical notes + bidirectional replyTarget + OID4VP attested field
  const evacueeReply = await generateSigningKeyPair();
  const prepared = await prepareSpotResponseV2(
    openForm,
    {
      full_name: '山田 太郎',
      kana: 'ヤマダ タロウ',
      birth_date: '1985-04-12',
      household_size: 3,
      contact_phone: '090-1234-5678',
      needs_assistance: true,
      medical_notes: '=SUM(A1:A2) インスリン常備・そばアレルギー',
    },
    {
      replyTarget: { did: evacueeReply.did },
      householdId: 'hh-001',
      proxyBy: { relation: '家族代表' },
      vcAttestedFields: ['full_name', 'birth_date'],
    },
  );
  assert.ok(prepared.envelope.startsWith('sdd1:'));

  // Submit online + collect offline/online without duplicate
  const submitRes = await submitSpotResponseV2(openForm, prepared.envelope, relayFetch);
  assert.equal(submitRes.succeeded.length, 1);

  const collected = await collectSpotRosterV2(
    openForm,
    { signing: organizer, encryption: generalKey.privateJwk },
    prepared.fitsSingleQr ? [spotResponseToQr(prepared.envelope)] : [prepared.envelope],
    { fetchImpl: relayFetch },
  );
  assert.equal(collected.rejected, 0);
  assert.equal(collected.rows.length, 1);
  const row = collected.rows[0];
  assert.equal(row.trustLevel, 'self_asserted');
  assert.deepEqual(row.vcAttestedFields, []);
  assert.equal(row.householdId, 'hh-001');
  assert.equal(row.replyTarget?.did, evacueeReply.did);
  assert.equal(row.generalValues.full_name, '山田 太郎');
  assert.equal(row.generalValues.needs_assistance, true);
  assert.ok(row.restrictedEnvelopes.medical_officer);

  // Role isolation check: general staff key MUST NOT decrypt medical_officer column
  await assert.rejects(
    openRestrictedRosterFields({
      envelope: row.restrictedEnvelopes.medical_officer,
      recipientPrivateJwk: generalKey.privateJwk,
      recipientDid: organizer.did,
      expectedRosterId: roster.roster_id,
      expectedEntryId: row.entryId,
    }),
  );

  // Medical officer key CAN decrypt restricted column and produces audit metadata
  const openedMed = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes.medical_officer,
    recipientPrivateJwk: medicalKey.privateJwk,
    recipientDid: organizer.did,
    expectedRosterId: roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.deepEqual(openedMed.allowedRoles, ['medical_officer']);
  assert.equal(openedMed.values.medical_notes, '=SUM(A1:A2) インスリン常備・そばアレルギー');
  assert.equal(openedMed.audit.entry_id, row.entryId);

  // Bridge into RosterCore CRDT
  const evCreated = await spotRowV2ToRosterCreatedEvent(roster, row, organizer, {
    initialStatus: 'active',
    hlc: 1000,
  });
  assert.equal(await verifySignedRosterEvent(evCreated, { expectedRosterId: roster.roster_id }), true);
  assert.equal(evCreated.body.trust_level, 'self_asserted');

  // Duplicate detection with normalized full-width/space variation
  const dupDigests = await computeDedupDigests(roster.dedup_salt, roster.fields, {
    full_name: '　山田　太郎 ',
    birth_date: '1985-04-12',
  });
  const entries = materializeRosterEntries(roster, [evCreated]);
  const dupMatches = findDuplicateCandidates(entries, dupDigests);
  assert.equal(dupMatches.length, 1);
  assert.equal(dupMatches[0].entry.entry_id, row.entryId);
  assert.ok(dupMatches[0].score >= 12);

  // PII-free AI summary
  const summary = summarizeRoster(roster, entries);
  assert.equal(summary.total_entries, 1);
  assert.equal(summary.active_entries, 1);
  assert.equal(summary.distinct_households, 1);
  assert.equal(summary.entries_with_restricted_data, 1);
  assert.equal(summary.entries_with_reply_target, 1);
  assert.equal(JSON.stringify(summary).includes('山田'), false);
  assert.equal(JSON.stringify(summary).includes('インスリン'), false);

  // Masked CSV omits restricted column and partially masks phone/birth_date
  const csv = formatRosterCsv(roster, entries);
  assert.ok(csv.includes('"山田 太郎"'));
  assert.ok(!csv.includes('インスリン'));
  assert.ok(!csv.includes('090-1234-5678'));
  assert.ok(csv.includes('"0***********8"'));
});

test('Spot v2 hybrid reference QR pins form SHA-256 and rejects tampered remote forms', async () => {
  const relay = 'https://spot.example/api/delivery/v1';
  const formUrl = 'https://forms.example/evacuee-v2.txt';
  const store = createMemoryDeliveryRelayStore();
  const organizer = await generateSigningKeyPair();
  const encKey = await generateEncryptionKeyPair('#spot', 'X-Wing');
  const manifest = await createSignedManifest({
    rootPrivateJwk: organizer.privateJwk,
    rootPublicJwk: organizer.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: encKey.id, alg: encKey.alg, publicKeyJwk: encKey.publicJwk }],
    relays: [{ url: relay, provider: 'custom', priority: 1 }],
  });
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store);
  await relayFetch(`${relay}/manifests/${await keyHashFromDid(organizer.did)}`, {
    method: 'PUT',
    body: JSON.stringify(manifest),
  });

  const roster = createAttendeeRosterTemplate({ title: '大規模カンファレンス参加者名簿', ownerAnchorDid: organizer.did });
  const invRef = await createSpotInvitationV2(
    spotFormV2FromRoster(roster, relay),
    organizer,
    { formUrl, forceReference: true },
  );
  assert.equal(invRef.mode, 'reference');
  assert.ok(invRef.invitation.startsWith('sorane-spot-ref:'));

  let servedFormToken = invRef.signedFormToken;
  const hybridFetch = async (url, init) => {
    if (String(url) === formUrl) {
      return new Response(servedFormToken, { status: 200, headers: { 'content-type': 'text/plain' } });
    }
    return relayFetch(url, init);
  };

  const loaded = await loadSpotFormV2(invRef.invitation, organizer.did, hybridFetch);
  assert.equal(loaded.formSha256, invRef.formSha256);

  // Tamper served form with another valid form signed by the same organizer -> digest mismatch MUST fail
  const otherInv = await createSpotInvitationV2(
    spotFormV2FromRoster({ ...roster, title: '改ざんされた名簿' }, relay),
    organizer,
  );
  servedFormToken = otherInv.signedFormToken;
  await assert.rejects(loadSpotFormV2(invRef.invitation, organizer.did, hybridFetch), /digest mismatch/i);
});

test('RosterCore CRDT: Removal Wins, auto-revocation tracking, and Option E Relay Envelope + Offline Bundle sync', async () => {
  const relay = 'https://sync.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store);

  const staffA = await generateSigningKeyPair();
  const staffB = await generateSigningKeyPair();
  const syncChannel = await generateSigningKeyPair();
  const syncEnc = await generateEncryptionKeyPair('#sync', 'X-Wing');

  const syncManifest = await createSignedManifest({
    rootPrivateJwk: syncChannel.privateJwk,
    rootPublicJwk: syncChannel.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: syncEnc.id, alg: syncEnc.alg, publicKeyJwk: syncEnc.publicJwk }],
    relays: [{ url: relay, provider: 'custom', priority: 1 }],
  });
  await relayFetch(`${relay}/manifests/${await keyHashFromDid(syncChannel.did)}`, {
    method: 'PUT',
    body: JSON.stringify(syncManifest),
  });

  const roster = createEmployeeRosterTemplate({ title: '全社社員名簿', ownerAnchorDid: staffA.did });

  const e1 = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-1',
    actorSigning: staffA,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      general_values: { employee_no: 'E001', full_name: '佐藤 花子', department: '開発部' },
    },
  });
  const e2 = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-1',
    actorSigning: staffA,
    hlc: 2000,
    body: {
      kind: 'entry.credential_issued',
      credential: {
        credential_id: 'cred-emp-1',
        template_id: 'employee-id-v1',
        format: 'mso_mdoc',
        issued_at: 2000,
        status_list_index: 42,
      },
    },
  });
  // Staff B marks checked_out (retired) -> triggers auto-revocation
  const e3 = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-1',
    actorSigning: staffB,
    hlc: 3000,
    body: { kind: 'entry.status_changed', status: 'checked_out', reason: '退職' },
  });

  // Push from Staff A via Option E Stage 1 (Relay Envelope Sync Adapter)
  const adapterA = createRelayEnvelopeRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: staffA,
    syncRecipientManifest: syncManifest,
    fetchImpl: relayFetch,
  });
  const pushed = await adapterA.pushEvents([e1, e2]);
  assert.equal(pushed.pushed, 2);

  // Pull on Staff B, merge with local e3
  const adapterB = createRelayEnvelopeRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: staffB,
    syncRecipientManifest: syncManifest,
    syncRecipientKeys: { signing: syncChannel, encryption: syncEnc.privateJwk },
    allowedActorDids: [staffA.did, staffB.did],
    fetchImpl: relayFetch,
  });
  const pulled = await adapterB.pullEvents();
  assert.equal(pulled.rejected, 0);
  assert.equal(pulled.events.length, 2);

  const mergedAB = mergeRosterEvents(pulled.events, [e3]);
  const mergedBA = mergeRosterEvents([e3], pulled.events);
  assert.deepEqual(mergedAB, mergedBA); // Commutative

  const entries = materializeRosterEntries(roster, mergedAB);
  assert.equal(entries.length, 1);
  assert.equal(entries[0].status, 'checked_out');

  // Auto-revocation detects active employee mdoc needing revocation
  const due = listCredentialsRequiringRevocation(roster, entries);
  assert.equal(due.length, 1);
  assert.equal(due[0].credential.credential_id, 'cred-emp-1');

  // Removal Wins: once removed, a later active event MUST NOT revive the entry
  const eRemove = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-1',
    actorSigning: staffA,
    hlc: 4000,
    body: { kind: 'entry.removed', reason: '保持期限満了' },
  });
  const eStaleActive = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'emp-1',
    actorSigning: staffB,
    hlc: 5000,
    body: { kind: 'entry.status_changed', status: 'active' },
  });
  const afterRemove = materializeRosterEntries(roster, mergeRosterEvents(mergedAB, [eRemove, eStaleActive]));
  assert.equal(afterRemove[0].status, 'removed');

  // Offline bundle export/import verifies signatures and rejects tampered event
  const bundle = exportRosterEventsBundle(roster.roster_id, [e1, e2, e3]);
  const parsed = JSON.parse(bundle);
  parsed.events.push({ ...e1, event_id: 'forged', hlc: 9999 });
  const imported = await importRosterEventsBundle(JSON.stringify(parsed), {
    expectedRosterId: roster.roster_id,
    allowedActorDids: [staffA.did, staffB.did],
  });
  assert.equal(imported.accepted.length, 3);
  assert.equal(imported.rejected, 1);
});

test('Option E Stage 2: Hybrid S3 Snapshot RosterSyncAdapter offloads large snapshots via Claim Check Blob and merges cleanly', async () => {
  const relay = 'https://s3sync.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, { blobStore });

  const staffA = await generateSigningKeyPair();
  const staffB = await generateSigningKeyPair();
  const syncChannel = await generateSigningKeyPair();
  const syncEnc = await generateEncryptionKeyPair('#sync', 'X-Wing');
  const syncManifest = await createSignedManifest({
    rootPrivateJwk: syncChannel.privateJwk,
    rootPublicJwk: syncChannel.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: syncEnc.id, alg: syncEnc.alg, publicKeyJwk: syncEnc.publicJwk }],
    relays: [{ url: relay, provider: 'custom', priority: 1 }],
  });
  await relayFetch(`${relay}/manifests/${await keyHashFromDid(syncChannel.did)}`, {
    method: 'PUT',
    body: JSON.stringify(syncManifest),
  });

  const roster = createEmployeeRosterTemplate({ title: '大規模社員名簿（S3 同期）', ownerAnchorDid: staffA.did });
  const events = [];
  for (let i = 1; i <= 5; i++) {
    events.push(await createSignedRosterEvent({
      rosterId: roster.roster_id,
      entryId: `emp-${i}`,
      actorSigning: staffA,
      hlc: 1000 * i,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { employee_no: `E00${i}`, full_name: `社員 ${i}`, department: '技術部' },
      },
    }));
  }

  // Force Blob Claim-Check offload by setting inlineThresholdBytes: 64
  const adapterA = createS3SnapshotRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: staffA,
    syncRecipientManifest: syncManifest,
    inlineThresholdBytes: 64,
    fetchImpl: relayFetch,
  });
  const snapRes = await adapterA.pushSnapshot(events);
  assert.equal(snapRes.pushed, 5);
  assert.equal(snapRes.tier, 'presign_single');
  assert.ok(snapRes.blobRef?.blob_id);

  // Late-joining Staff B pulls the Blob snapshot, decrypts AEAD, verifies hashes & event signatures
  const adapterB = createS3SnapshotRosterSyncAdapter({
    rosterId: roster.roster_id,
    senderSigning: staffB,
    syncRecipientManifest: syncManifest,
    syncRecipientKeys: { signing: syncChannel, encryption: syncEnc.privateJwk },
    allowedActorDids: [staffA.did, staffB.did],
    fetchImpl: relayFetch,
  });
  const pulled = await adapterB.pullEvents();
  assert.equal(pulled.rejected, 0);
  assert.equal(pulled.events.length, 5);
  const entries = materializeRosterEntries(roster, pulled.events);
  assert.equal(entries.length, 5);
  assert.equal(entries[4].general_values.employee_no, 'E005');
});

test('Shelter field operations: safety inquiry consent filter (DV protected fail-closed), supply round guard, HQ periodic report, and one-scan invite preview', async () => {
  const organizer = await generateSigningKeyPair();
  const roster = createEvacueeRosterTemplate({
    title: '第三小学校 避難所名簿',
    ownerAnchorDid: organizer.did,
  });

  // One-scan invitation preview extracts receiverDid + short human fingerprint
  const inv = await createSpotInvitationV2(
    spotFormV2FromRoster(roster, 'https://spot.example/api/delivery/v1'),
    organizer,
  );
  assert.equal(inv.mode, 'inline');
  const preview = await inspectSpotInvitationUnverified(inv.invitation);
  assert.equal(preview.receiverDid, organizer.did);
  assert.equal(preview.title, '第三小学校 避難所名簿');
  assert.match(preview.keyHashShort, /^[0-9A-F]{8}-[0-9A-F]{8}$/);

  const evAllow = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-allow',
    actorSigning: organizer,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      household_id: 'hh-A',
      general_values: {
        full_name: '公開 同意花子',
        shelter_type: '避難所内',
        household_size: 3,
        consent_safety_disclosure: SAFETY_DISCLOSURE_ALLOW,
        needs_assistance: true,
        assistance_categories: ['乳幼児', '食物アレルギー'],
      },
    },
  });
  const evProtected = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-protected',
    actorSigning: organizer,
    hlc: 2000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      household_id: 'hh-B',
      general_values: {
        full_name: '支援措置 秘密太郎',
        shelter_type: '車中泊',
        household_size: 2,
        consent_safety_disclosure: SAFETY_DISCLOSURE_PROTECTED,
      },
    },
  });
  const evDeny = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-deny',
    actorSigning: organizer,
    hlc: 3000,
    body: {
      kind: 'entry.created',
      trust_level: 'self_asserted',
      status: 'active',
      general_values: {
        full_name: '非公開 次郎',
        shelter_type: '在宅避難',
        consent_safety_disclosure: SAFETY_DISCLOSURE_DENY,
      },
    },
  });
  const evSupply = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'evac-allow',
    actorSigning: organizer,
    hlc: 4000,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: 'chk-meal-1',
        kind: 'supply:配給1回目',
        recorded_at: 4000,
        actor_did: organizer.did,
      },
    },
  });

  const entries = materializeRosterEntries(roster, [evAllow, evProtected, evDeny, evSupply]);

  // Safety inquiry filter MUST fail-closed and return ONLY explicit consent
  const publicSafe = filterForSafetyInquiry(entries);
  assert.equal(publicSafe.length, 1);
  assert.equal(publicSafe[0].entry_id, 'evac-allow');

  // Supply round double-distribution guard
  assert.equal(hasReceivedSupplyRound(entries[0], 'supply:配給1回目'), true);
  assert.equal(hasReceivedSupplyRound(entries[0], 'supply:配給2回目'), false);

  // PII-free Disaster HQ Periodic Situation Report
  const hq = generateShelterSituationReport(roster, entries);
  assert.equal(hq.active_entries, 3);
  assert.equal(hq.active_households, 2);
  assert.equal(hq.estimated_headcount, 6); // 3 + 2 + 1
  assert.equal(hq.by_shelter_type['避難所内'], 1);
  assert.equal(hq.by_shelter_type['車中泊'], 1);
  assert.equal(hq.by_shelter_type['在宅避難'], 1);
  assert.equal(hq.by_assistance_category['乳幼児'], 1);
  assert.equal(hq.by_assistance_category['食物アレルギー'], 1);
  assert.equal(hq.by_safety_disclosure[SAFETY_DISCLOSURE_PROTECTED], 1);
  assert.equal(hq.by_supply_round['supply:配給1回目'], 1);
  assert.equal(JSON.stringify(hq).includes('支援措置 秘密太郎'), false);
  assert.equal(JSON.stringify(hq).includes('公開 同意花子'), false);
});
