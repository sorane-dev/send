// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair,
  keyHashFromDid, openDeliveryEnvelope, sealDeliveryEnvelope, verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  ackInboxEnvelopes, collectInboxFromRelays, deliverEnvelopeToRelays,
} from '../protocol/delivery-client.js';

const base = (process.argv[2] ?? 'http://localhost:8080/api/delivery/v1').replace(/\/+$/, '');
const sender = await generateSigningKeyPair();
const recipient = await generateSigningKeyPair();
const encryption = await generateEncryptionKeyPair('#enc-1');
const keyHash = await keyHashFromDid(recipient.did);
const manifest = await createSignedManifest({
  rootPrivateJwk: recipient.privateJwk,
  rootPublicJwk: recipient.publicJwk,
  seq: 1,
  encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
  relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
});

const url = `${base}/manifests/${keyHash}`;
const published = await fetch(url, {
  method: 'PUT',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(manifest),
});
assert.equal(published.status, 200, await published.text());
const lookup = await fetch(url);
assert.equal(lookup.status, 200);
const destination = await verifySignedManifest(await lookup.json());
assert.equal(destination.subject_did, recipient.did);
console.log('宛先の署名付き Manifest を確認しました。');

const document = { title: '配信サンプル', text: 'これは合成データです。' };
const sealed = await sealDeliveryEnvelope({
  senderPrivateJwk: sender.privateJwk,
  senderPublicJwk: sender.publicJwk,
  recipientManifest: destination,
  docId: randomUUID(),
  contentType: 'application/json',
  payload: document,
});
const delivered = await deliverEnvelopeToRelays(destination, sealed);
assert.equal(delivered.succeeded.length, 1, JSON.stringify(delivered.failed));

const { items } = await collectInboxFromRelays(destination.relays, recipient.privateJwk, recipient.publicJwk);
const item = items.find((entry) => entry.envelope_id === sealed.envelopeId);
assert.ok(item, 'Inbox does not contain the submitted envelope');
const decoded = await openDeliveryEnvelope(item.envelope, {
  recipientPrivateJwk: encryption.privateJwk,
  recipientDid: recipient.did,
});
assert.deepEqual(decoded.payload, document);
console.log('暗号化した文書を受信し、復号しました。');

const ack = await ackInboxEnvelopes(destination.relays, recipient.privateJwk, recipient.publicJwk, [item.envelope_id]);
assert.equal(ack.removed, 1);
console.log('リレーに受領を通知しました。');
