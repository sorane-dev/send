// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair,
  ENCRYPTION_ALG_ECDH_P256, keyHashFromDid, openDeliveryEnvelope, sealDeliveryEnvelope, verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

test('PQC intake binds the signed policy and rejects classical fallback before delivery', async () => {
  const recipient = await generateSigningKeyPair();
  const sender = await generateSigningKeyPair();
  const classic = await generateEncryptionKeyPair('#classical', ENCRYPTION_ALG_ECDH_P256);
  const hybrid = await generateEncryptionKeyPair('#pq');
  const base = 'https://relay.example/api/delivery/v1';
  const bucket = await keyHashFromDid(recipient.did);
  const store = createMemoryDeliveryRelayStore();
  const policy = { require_pqc_encryption: true };
  const classicalKey = { id: classic.id, alg: classic.alg, publicKeyJwk: classic.publicJwk };
  const hybridKey = { id: hybrid.id, alg: hybrid.alg, publicKeyJwk: hybrid.publicJwk };
  const manifest = (seq, encryptionKeys, submissionPolicy) => createSignedManifest({
    rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk,
    seq, encryptionKeys, submissionPolicy,
    relays: [{ url: base, provider: 'cloudflare', priority: 1 }],
  });
  const seal = (recipientManifest, requirePqcEncryption = false) => sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk, senderPublicJwk: sender.publicJwk, recipientManifest,
    docId: 'synthetic', contentType: 'application/json', payload: { example: true }, requirePqcEncryption,
  });
  const oldManifest = await manifest(1, [classicalKey]);
  const classicalEnvelope = await seal(oldManifest);
  await assert.rejects(seal(oldManifest, true), /pqc_encryption_required/);
  await assert.rejects(seal(await manifest(2, [classicalKey], policy)), /pqc_encryption_required/);
  await assert.rejects(
    seal(await manifest(2, [classicalKey, { ...hybridKey, status: 'retiring' }], policy)),
    /pqc_encryption_required/,
  );
  const activeManifest = await manifest(2, [classicalKey, hybridKey], policy);
  await assert.rejects(
    verifySignedManifest({ ...activeManifest, submission_policy: { require_pqc_encryption: false } }),
    /Manifest payload mismatch/,
  );
  const publish = await dispatchDeliveryRelay(new Request(`${base}/manifests/${bucket}`, {
    method: 'PUT', headers: { 'content-type': 'application/json' }, body: JSON.stringify(activeManifest),
  }), store);
  assert.equal(publish.status, 200);
  const post = (sealed, accept = 'application/json') => dispatchDeliveryRelay(new Request(`${base}/submit`, {
    method: 'POST', headers: { 'content-type': 'application/json', accept },
    body: JSON.stringify({
      recipient_bucket: bucket, items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  }), store);
  const rejected = await post(classicalEnvelope);
  assert.equal(rejected.status, 403);
  assert.equal((await rejected.json()).error, 'pqc_encryption_required');
  const problem = await post(classicalEnvelope, 'application/problem+json');
  assert.equal(problem.headers.get('content-type'), 'application/problem+json');
  assert.equal((await problem.json()).status, 403);

  await assert.rejects(openDeliveryEnvelope(classicalEnvelope.envelope, {
    recipientPrivateJwk: classic.privateJwk, recipientDid: recipient.did, recipientSubmissionPolicy: policy,
  }), /pqc_encryption_required/);
  const sealed = await seal(activeManifest);
  assert.equal(sealed.selectedSuite.kem, 'X-Wing');
  assert.ok((await post(sealed)).ok);
  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: hybrid.privateJwk, recipientDid: recipient.did, recipientSubmissionPolicy: policy,
  });
  assert.deepEqual(opened.payload, { example: true });
});
