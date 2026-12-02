// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  createDeliveryThread,
  getDeliveryThread,
  listDeliveryThreads,
  postDeliveryThreadMessage,
} from '../protocol/delivery-client.js';
import {
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

function createRelayFetch(store, threadStore, getNowMs) {
  return async (input, init) => {
    const req = new Request(input, init);
    const res = await dispatchDeliveryRelay(req, store, {
      threadStore,
      nowMs: getNowMs,
    });
    return res ?? new Response(null, { status: 404 });
  };
}

test('delivery threads support bidirectional messages, human handoff invitation, access control, and acceptance', async () => {
  const store = createMemoryDeliveryRelayStore();
  const threadStore = createMemoryDeliveryThreadStore();
  let nowMs = 1_700_000_000_000;
  const fetchImpl = createRelayFetch(store, threadStore, () => nowMs);
  const relayBase = 'https://relay.example/api/delivery/v1';

  const senderKeys = await generateSigningKeyPair();
  const recipientKeys = await generateSigningKeyPair();
  const supportKeys = await generateSigningKeyPair();
  const outsiderKeys = await generateSigningKeyPair();

  const senderAuth = { rootPrivateJwk: senderKeys.privateJwk, rootPublicJwk: senderKeys.publicJwk };
  const recipientAuth = { rootPrivateJwk: recipientKeys.privateJwk, rootPublicJwk: recipientKeys.publicJwk };
  const supportAuth = { rootPrivateJwk: supportKeys.privateJwk, rootPublicJwk: supportKeys.publicJwk };
  const outsiderAuth = { rootPrivateJwk: outsiderKeys.privateJwk, rootPublicJwk: outsiderKeys.publicJwk };

  const senderBucket = await keyHashFromDid(didJwkFromPublicJwk(senderKeys.publicJwk));
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(recipientKeys.publicJwk));
  const supportBucket = await keyHashFromDid(didJwkFromPublicJwk(supportKeys.publicJwk));

  // 1. Origin school creates thread with initial encrypted submission.
  const created = await createDeliveryThread(
    relayBase,
    senderAuth,
    {
      threadId: 'thr_school_01',
      procedure: 'school-record-transfer',
      participants: [senderBucket, recipientBucket],
      messageId: 'msg_0001',
      envelope: 'encrypted-submission-v1',
    },
    { fetchImpl },
  );
  assert.equal(created.status, 'submitted');

  // 2. Destination school posts clarification_request.
  nowMs += 1000;
  const clar = await postDeliveryThreadMessage(
    relayBase,
    recipientAuth,
    {
      threadId: 'thr_school_01',
      messageId: 'msg_0002',
      kind: 'clarification_request',
      envelope: 'encrypted-clarification-card',
    },
    { fetchImpl },
  );
  assert.equal(clar.thread.status, 'needs_clarification');

  // 3. Outsider is forbidden from reading the thread.
  nowMs += 1000;
  await assert.rejects(
    () => getDeliveryThread(relayBase, outsiderAuth, 'thr_school_01', { fetchImpl }),
    /403/,
  );

  // 4. Destination school escalates via handoff, inviting human support bucket.
  nowMs += 1000;
  const handoff = await postDeliveryThreadMessage(
    relayBase,
    recipientAuth,
    {
      threadId: 'thr_school_01',
      messageId: 'msg_0003',
      kind: 'handoff',
      inviteBucket: supportBucket,
      envelope: 'encrypted-handoff-context',
    },
    { fetchImpl },
  );
  assert.equal(handoff.thread.status, 'escalated');
  assert.ok(handoff.thread.participants.includes(supportBucket));

  // 5. Human support lists escalated queue and reads full thread messages.
  nowMs += 1000;
  const queue = await listDeliveryThreads(relayBase, supportAuth, {
    status: 'escalated',
    fetchImpl,
  });
  assert.equal(queue.length, 1);
  assert.equal(queue[0].thread_id, 'thr_school_01');

  nowMs += 1000;
  const full = await getDeliveryThread(relayBase, supportAuth, 'thr_school_01', { fetchImpl });
  assert.equal(full.items.length, 3);

  // 6. Origin school resubmits and destination school accepts.
  nowMs += 1000;
  const resub = await postDeliveryThreadMessage(
    relayBase,
    senderAuth,
    {
      threadId: 'thr_school_01',
      messageId: 'msg_0004',
      kind: 'submission',
      envelope: 'encrypted-resubmission-v2',
    },
    { fetchImpl },
  );
  assert.equal(resub.thread.status, 'resubmitted');

  nowMs += 1000;
  const accept = await postDeliveryThreadMessage(
    relayBase,
    recipientAuth,
    {
      threadId: 'thr_school_01',
      messageId: 'msg_0005',
      kind: 'acceptance',
      envelope: 'encrypted-acceptance-receipt',
    },
    { fetchImpl },
  );
  assert.equal(accept.thread.status, 'accepted');
});


test('deliveryRelayOptionsFromEnv forwards threadStore when provided', () => {
  const threadStore = createMemoryDeliveryThreadStore();
  const options = deliveryRelayOptionsFromEnv({}, { threadStore });
  assert.equal(options.threadStore, threadStore);
});
