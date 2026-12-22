// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import test from 'node:test';
import { issueAgentDelegationCredential } from '../protocol/agent-delegation.js';
import { buildChallengeHeaders, exchangeDelegatedAuthSession } from '../protocol/delivery-client.js';
import { createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid } from '../protocol/delivery-envelope.js';
import { createMemoryDeliveryRelayStore, createMemoryReceiptStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

async function register(base, call, signing, options = {}) {
  const enc = await generateEncryptionKeyPair();
  const bucket = await keyHashFromDid(signing.did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare', priority: 1 }],
    seq: 1,
    ...options,
  });
  const response = await call(`${base}/manifests/${bucket}`, {
    method: 'PUT',
    body: JSON.stringify(manifest),
  });
  assert.equal(response.status, 200);
  return bucket;
}

function submitBinary(call, base, bucket, bytes, headers = {}) {
  return call(`${base}/submit`, {
    method: 'POST',
    headers: { 'content-type': 'application/cose', 'x-delivery-recipient-bucket': bucket, ...headers },
    body: bytes,
  });
}

test('Intake minimum trust and one-time work are enforced on durable and ephemeral requests', async () => {
  const base = 'https://relay.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const receiptStore = createMemoryReceiptStore();
  const call = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, { receiptStore });
  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const target = await register(base, call, recipient, {
    submissionPolicy: { min_trust_level: 'idp_verified', pow_difficulty: 4 },
  });
  const auth = () => buildChallengeHeaders(sender.privateJwk, sender.publicJwk, base, call);
  const bytes = Uint8Array.of(1, 2, 3);
  const unverified = await submitBinary(call, base, target, bytes, await auth());
  assert.equal((await unverified.json()).error, 'insufficient_sender_trust');
  const alias = 'google:email:sender@example.jp';
  await store.bindAlias({
    alias_key: alias, did: sender.did, key_hash: await keyHashFromDid(sender.did),
    trust_level: 'idp_verified', display_name: 'Sender', attestation: { kind: 'oidc', verification_version: 2, verified_at: 1 },
    updated_at: 1,
  });
  const verified = async () => ({ ...await auth(), 'x-delivery-sender-alias': alias });
  const ephemeral = await call(`${base}/inbox/ephemeral`, {
    method: 'POST', headers: { 'x-delivery-recipient-bucket': target, ...await verified() }, body: bytes,
  });
  assert.equal((await ephemeral.json()).error, 'proof_of_work_required');

  const challenge = await call(`${base}/challenge?recipient_bucket=${target}&purpose=pow`);
  const { nonce } = await challenge.json();
  let counter = 0;
  while (!createHash('sha256').update(
    `sorane.delivery.pow.v1:${target}:POST:/api/delivery/v1/submit:${nonce}:${counter.toString(16)}`,
  ).digest('hex').startsWith('0')) counter++;
  const work = { 'x-delivery-pow': `${nonce}:${counter.toString(16)}` };
  const allowed = await submitBinary(call, base, target, bytes, { ...await verified(), ...work });
  assert.equal(allowed.status, 200);
  const replay = await submitBinary(call, base, target, bytes, { ...await verified(), ...work });
  assert.equal((await replay.json()).error, 'invalid_proof_of_work');
});

async function checkReceiptReplay(call, base, receiptStore) {
  const first = await generateSigningKeyPair();
  const second = await generateSigningKeyPair();
  const firstBucket = await keyHashFromDid(first.did);
  const secondBucket = await keyHashFromDid(second.did);
  const bytes = Uint8Array.of(26, 51, 81);
  const id = createHash('sha256').update(bytes).digest('hex');
  for (const bucket of [firstBucket, secondBucket]) {
    const response = await submitBinary(call, base, bucket, bytes);
    const data = await response.json();
    assert.equal(response.status, 200);
    assert.equal(data.submission_receipt.credentialSubject.recipient_bucket, bucket);
  }
  if (receiptStore) assert.equal((await receiptStore.getReceipts(id, secondBucket)).recipient_bucket, secondBucket);
  const ack = async () => {
    const response = await call(`${base}/inbox/ack`, {
      method: 'POST',
      headers: await buildChallengeHeaders(first.privateJwk, first.publicJwk, base, call),
      body: JSON.stringify({ envelope_ids: [id] }),
    });
    assert.equal(response.status, 200);
    return response.json();
  };
  const accepted = await ack();
  const replay = await ack();
  assert.equal(accepted.removed, 1);
  assert.equal(replay.removed, 0);
  assert.deepEqual(replay.delivery_receipts, accepted.delivery_receipts);
  assert.equal(accepted.delivery_receipts[0].credentialSubject.recipient_bucket, firstBucket);
}

test('Receipts are scoped to the recipient and replay returns the same ACK evidence', async () => {
  const base = 'https://relay.example/api/delivery/v1';
  const store = createMemoryDeliveryRelayStore();
  const receiptStore = createMemoryReceiptStore();
  const call = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, { receiptStore });
  await checkReceiptReplay(call, base, receiptStore);
});

test('Local Worker restores delegated scopes from Durable Object storage and keeps distinct receipts', {
  skip: !process.env.SEND_TEST_WORKER_URL,
}, async () => {
  const localWorker = new URL(process.env.SEND_TEST_WORKER_URL);
  assert.ok(['localhost', '127.0.0.1', '[::1]'].includes(localWorker.hostname));
  const base = `${localWorker.origin}/api/delivery/v1`;
  const principal = await generateSigningKeyPair();
  const agent = await generateSigningKeyPair();
  const bucket = await register(base, fetch, principal, {
    signingKeys: [{
      id: '#agent', alg: 'ES256', publicKeyJwk: agent.publicJwk,
      actor_did: agent.did, actor_type: 'ai_agent', scopes: ['inbox:read'],
    }],
  });
  const now = Date.now();
  const delegationVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk, issuerPublicJwk: principal.publicJwk,
    validFromMs: now - 1000, validUntilMs: now + 120000,
    subject: { id: agent.did, principal_did: principal.did, signing_key_id: '#agent',
      actor_type: 'ai_agent', agent_label: 'Audit test', scopes: ['inbox:read'] },
  });
  const session = await exchangeDelegatedAuthSession({
    relayBaseUrl: base, principalDid: principal.did, agentPrivateJwk: agent.privateJwk,
    agentPublicJwk: agent.publicJwk, signingKeyId: '#agent', delegationVc,
  });
  const headers = { authorization: `Bearer ${session.token}` };
  assert.equal((await fetch(`${base}/inbox`, { headers })).status, 200);
  const denied = await fetch(`${base}/inbox/ack`, {
    method: 'POST', headers, body: JSON.stringify({ envelope_ids: [] }),
  });
  assert.equal((await denied.json()).error, 'insufficient_delegation_scope');

  const stream = await fetch(`${base}/inbox/stream`, { headers, signal: AbortSignal.timeout(12_000) });
  assert.equal(stream.status, 200);
  const streamReader = stream.body.getReader();
  assert.equal((await streamReader.read()).done, false);
  await register(base, fetch, principal, { seq: 2 });
  assert.equal((await fetch(`${base}/inbox`, { headers })).status, 401);
  assert.equal((await streamReader.read()).done, true);
  await checkReceiptReplay(fetch, base);

  // Free keys and anonymous traffic share the unverified capacity.
  for (let i = 0; i < 2; i++) {
    const items = Array.from({ length: 32 }, (_, n) => {
      const data = Buffer.from([33, i, n]);
      return { envelope_id: createHash('sha256').update(data).digest('hex'), envelope: `sdd1:${data.toString('base64url')}` };
    });
    const result = await fetch(`${base}/submit`, { method: 'POST', body: JSON.stringify({ recipient_bucket: bucket, items }) });
    assert.equal(result.status, 200);
  }
  const full = await submitBinary(fetch, base, bucket, Uint8Array.of(53, 67, 123));
  assert.equal((await full.json()).error, 'inbox_quota_exceeded');
});
