// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { ackInboxEnvelopes } from '../protocol/delivery-client.js';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  collectSpotRoster, createSpotInvitation, formatSpotRosterCsv, loadSpotForm,
  prepareSpotResponse, SPOT_QR_MAX_BYTES, spotResponseFromQr, spotResponseToQr, submitSpotResponse,
} from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

test('Spot accepts a response offline and after retrying online without duplicating the roster', async () => {
  const relay = 'https://spot.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store);
  const signing = await generateSigningKeyPair();
  const untrusted = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair('#spot', 'X-Wing');
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk, rootPublicJwk: signing.publicJwk, seq: 1,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ url: relay, provider: 'custom', priority: 1 }],
  });
  const published = await relayFetch(`${relay}/manifests/${await keyHashFromDid(signing.did)}`, {
    method: 'PUT', body: JSON.stringify(manifest),
  });
  assert.equal(published.status, 200, await published.text());

  const definition = {
    id: 'sample-roster', title: '避難所の受付', relay,
    fields: [{ id: 'name', label: '氏名', required: true }, { id: 'note', label: '備考', required: false }],
  };
  const { invitation } = await createSpotInvitation(definition, signing);
  let networkCalls = 0;
  const noNetwork = () => { networkCalls++; throw new Error('Unexpected network request'); };
  await assert.rejects(loadSpotForm(invitation, untrusted.did, noNetwork), /signature/i);
  const openForm = await loadSpotForm(invitation, signing.did, relayFetch);
  await assert.rejects(prepareSpotResponse(openForm, { name: ' ', note: '' }), /Invalid Spot answer/);
  await assert.rejects(prepareSpotResponse(openForm, { name: 'サンプル', unknown: '' }), /Unknown Spot field/);
  await assert.rejects(prepareSpotResponse(openForm, { name: 'あ'.repeat(700) }), /size limit/);
  await assert.rejects(prepareSpotResponse(openForm, { name: randomBytes(1300).toString('base64') }), /single-QR capacity/);
  const answers = { name: 'サンプル', note: '=1+2,"備考"\n2人' };
  const response = await prepareSpotResponse(openForm, answers);
  const compactQr = spotResponseToQr(response);
  assert.equal(spotResponseFromQr(compactQr), response);
  assert.ok(response.length <= SPOT_QR_MAX_BYTES);
  const keys = { signing, encryption: encryption.privateJwk };
  const offlineOnly = { offlineOnly: true, fetchImpl: noNetwork };
  const offline = await collectSpotRoster(openForm, keys, [compactQr, response, 'sdd1:bad'], offlineOnly);
  assert.equal(networkCalls, 0);
  assert.equal(offline.rows.length, 1);
  assert.deepEqual(offline.rows[0].answers, answers);
  assert.equal(offline.rejected, 1);
  assert.deepEqual(offline.relayEnvelopeIds, []);

  const updated = await createSpotInvitation({ ...definition, title: '更新した帳票' }, signing);
  const updatedForm = await loadSpotForm(updated.invitation, signing.did, relayFetch);
  const mismatched = await collectSpotRoster(updatedForm, keys, [response], offlineOnly);
  assert.equal(mismatched.rejected, 1);
  assert.deepEqual(mismatched.rows, []);
  for (let retry = 0; retry < 2; retry++) {
    const submitted = await submitSpotResponse(openForm, response, relayFetch);
    assert.equal(submitted.succeeded.length, 1, JSON.stringify(submitted.failed));
  }
  const collected = await collectSpotRoster(openForm, keys, [response], { fetchImpl: relayFetch });
  assert.deepEqual(collected.rows, offline.rows);
  assert.deepEqual(collected.relayErrors, []);
  const [id] = collected.relayEnvelopeIds;
  assert.equal(id, offline.rows[0].envelopeId);
  assert.equal(formatSpotRosterCsv(openForm.form, collected.rows),
    `"envelope_id","氏名","備考"\r\n"${id}","サンプル","'=1+2,""備考""\n2人"\r\n`);

  const ack = await ackInboxEnvelopes(manifest.relays, signing.privateJwk, signing.publicJwk, [id], {
    fetchImpl: relayFetch,
  });
  assert.equal(ack.removed, 1);
  const empty = await collectSpotRoster(openForm, keys, [], { fetchImpl: relayFetch });
  assert.deepEqual(empty.rows, []);
  assert.deepEqual(empty.relayErrors, []);
});

test('Spot QR uses canonical Base45 and rejects truncated and overflowing groups', () => {
  assert.equal(spotResponseToQr('sdd1:QUI'), 'SPOT1:BB8');
  assert.equal(spotResponseToQr('sdd1:QQ'), 'SPOT1:K1');
  for (const value of ['SPOT1:', 'SPOT1:A', 'SPOT1:::','SPOT1::::', 'SPOT1:ab', 'SPOT1:' + 'A'.repeat(4296)]) {
    assert.throws(() => spotResponseFromQr(value), /Invalid Spot response QR/);
  }
});

test('Spot COSE_Encrypt0 envelope supports X-Wing PQC KEM with AAD context binding and wrong-key rejection', async () => {
  const {
    generateRecipientKeyPair,
    generateXWingRecipientKeyPair,
    openSpotEnvelope,
    sealSpotEnvelope,
  } = await import('../protocol/cose-envelope.js');

  const xwingKp = await generateXWingRecipientKeyPair('#spot-xwing-1');
  const otherXwing = await generateXWingRecipientKeyPair('#spot-xwing-2');
  const p256Kp = await generateRecipientKeyPair('#spot-p256-1');
  const ctx = { tenantId: 'city-a', formId: 'shelter-2026', version: '1' };
  const payload = { name: '避難 太郎', household: 3 };

  const sealed = await sealSpotEnvelope(xwingKp.publicJwk, ctx, payload);
  assert.ok(sealed.envelope.startsWith('spot1:'));
  const opened = await openSpotEnvelope(sealed.envelope, xwingKp.privateJwk, ctx);
  assert.equal(opened.kid, '#spot-xwing-1');
  assert.equal(opened.envelopeId, sealed.envelopeId);
  assert.deepEqual(opened.payload, payload);

  // Wrong X-Wing key, P-256 key, and tampered context AAD must all fail
  await assert.rejects(() => openSpotEnvelope(sealed.envelope, otherXwing.privateJwk, ctx));
  await assert.rejects(() => openSpotEnvelope(sealed.envelope, p256Kp.privateJwk, ctx), /not an X-Wing AKP key/);
  await assert.rejects(() => openSpotEnvelope(sealed.envelope, xwingKp.privateJwk, { ...ctx, formId: 'tampered' }));
});
