// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { ackInboxEnvelopes } from '../protocol/delivery-client.js';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  collectSpotRoster, createSpotInvitation, formatSpotRosterCsv, loadSpotForm,
  prepareSpotResponse, submitSpotResponse,
} from '../protocol/spot-intake.js';

const out = process.argv[2];
if (!out) throw new Error('Usage: node examples/spot-roster.mjs OUTPUT_DIR [LOCAL_RELAY_ORIGIN]');
const relay = 'https://spot.example/api/delivery/v1';
const local = new URL(process.argv[3] ?? 'http://127.0.0.1:8080');
if (!['localhost', '127.0.0.1', '[::1]'].includes(local.hostname)) throw new Error('Use a local test relay');
const localFetch = (input, init) => {
  const url = new URL(input);
  assert.equal(url.origin, new URL(relay).origin);
  return fetch(new URL(url.pathname + url.search, local), { ...init, redirect: 'error' });
};

const signing = await generateSigningKeyPair();
const encryption = await generateEncryptionKeyPair('#spot', 'X-Wing');
const keys = { signing, encryption: encryption.privateJwk };
const manifest = await createSignedManifest({
  rootPrivateJwk: signing.privateJwk, rootPublicJwk: signing.publicJwk, seq: 1,
  encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
  relays: [{ url: relay, provider: 'custom', priority: 1 }],
});
const publication = await localFetch(`${relay}/manifests/${await keyHashFromDid(signing.did)}`, {
  method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(manifest),
});
assert.equal(publication.status, 200, await publication.text());

const { invitation } = await createSpotInvitation({
  id: 'sample-roster', title: '避難所の受付（サンプル）', relay,
  fields: [
    { id: 'name', label: '氏名', required: true },
    { id: 'note', label: '備考', required: false },
  ],
}, signing);
const form = await loadSpotForm(invitation, signing.did, localFetch);
const response = await prepareSpotResponse(form, { name: 'サンプル太郎', note: '受付、"午前"\n2人' });
const callWhileOffline = () => { throw new Error('Network used during offline collection'); };
const offline = await collectSpotRoster(form, keys, [response], { offlineOnly: true, fetchImpl: callWhileOffline });
assert.equal(offline.rows.length, 1);

const submitted = await submitSpotResponse(form, response, localFetch);
assert.equal(submitted.succeeded.length, 1, JSON.stringify(submitted.failed));
const collected = await collectSpotRoster(form, keys, [response], { fetchImpl: localFetch });
assert.deepEqual(collected.rows, offline.rows);
assert.deepEqual(collected.relayEnvelopeIds, [offline.rows[0].envelopeId]);
assert.deepEqual(collected.relayErrors, []);
assert.equal(collected.rejected, 0);

await Promise.all([
  writeFile(join(out, 'invitation.txt'), invitation, { flag: 'wx', mode: 0o600 }),
  writeFile(join(out, 'response.txt'), response, { flag: 'wx', mode: 0o600 }),
  writeFile(join(out, 'roster.csv'), formatSpotRosterCsv(form.form, collected.rows), { flag: 'wx', mode: 0o600 }),
]);
const ack = await ackInboxEnvelopes(manifest.relays, signing.privateJwk, signing.publicJwk, collected.relayEnvelopeIds, {
  fetchImpl: localFetch,
});
assert.equal(ack.removed, 1);
console.log(`Saved one roster row. Invitation: ${invitation.length} bytes. Response: ${response.length} bytes.`);
