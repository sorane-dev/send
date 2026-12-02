// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryDeliveryThreadStore, handleDeliveryThreadRoutes } from '../worker/delivery-threads.js';

const A = 'a'.repeat(64);
const B = 'b'.repeat(64);

function thread(id) {
  return { thread_id: id, procedure: 'p', participants: [A, B], status: 'submitted', created_at: 0, updated_at: 0 };
}
function message(threadId, id, envelope = 'x', sender = A) {
  return { message_id: id, thread_id: threadId, sender_bucket: sender, kind: 'submission', envelope, created_at: 1 };
}

test('the memory thread store refuses new threads past its thread ceiling', async () => {
  const store = createMemoryDeliveryThreadStore({ maxThreads: 2 });
  assert.equal(await store.createThread(thread('t-01')), 'created');
  assert.equal(await store.createThread(thread('t-02')), 'created');
  assert.equal(await store.createThread(thread('t-03')), 'full');
  assert.equal(await store.createThread(thread('t-01')), 'duplicate');
});

test('the memory thread store caps messages per thread and stored envelope size, but replays still succeed', async () => {
  const store = createMemoryDeliveryThreadStore({ maxMessagesPerThread: 2, maxEnvelopeChars: 10 });
  await store.createThread(thread('t-01'), message('t-01', 'm-01', 'xxxx'));
  const second = await store.appendMessage({ message: message('t-01', 'm-02', 'yyyy'), nextStatus: 'submitted' });
  assert.equal(second.ok, true);
  const third = await store.appendMessage({ message: message('t-01', 'm-03', 'z'), nextStatus: 'submitted' });
  assert.deepEqual(third, { ok: false, reason: 'full' });
  const replay = await store.appendMessage({ message: message('t-01', 'm-02', 'yyyy'), nextStatus: 'submitted' });
  assert.equal(replay.ok && replay.duplicate, true);

  await store.createThread(thread('t-02'));
  const tooBig = await store.appendMessage({ message: message('t-02', 'm-01', 'zzz'), nextStatus: 'submitted' });
  assert.deepEqual(tooBig, { ok: false, reason: 'full' });
  assert.equal(await store.createThread(thread('t-03'), message('t-03', 'm-01', 'zzz')), 'full');
});

test('thread creation rejects more than 16 participants', async () => {
  const participants = Array.from({ length: 16 }, (_, i) => i.toString(16).padStart(64, '0'));
  const request = new Request('https://relay.example/api/delivery/v1/threads', {
    method: 'POST',
    body: JSON.stringify({ thread_id: 't-01', procedure: 'p', participants }),
  });
  const res = await handleDeliveryThreadRoutes(
    request,
    new URL(request.url),
    async () => ({ ok: true, did: 'did:jwk:x', bucket: 'f'.repeat(64) }),
    createMemoryDeliveryThreadStore(),
    0,
    (body, status = 200) => Response.json(body, { status }),
  );
  assert.equal(res.status, 400);
  assert.equal((await res.json()).error, 'too_many_participants');
});
