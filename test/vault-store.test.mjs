// SPDX-License-Identifier: MIT OR Apache-2.0
import 'fake-indexeddb/auto';
import assert from 'node:assert/strict';
import test from 'node:test';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import { createSignedRosterEvent, verifySignedRosterEvent } from '../protocol/roster.js';
import { unlockVaultSession, wrapVaultWithPrfSecret } from '../protocol/findability.js';
import { captureVault, commitVault, readVault, restoreVaultRecords } from '../dist/app/vault-store.js';
import { inspectVault } from './fixtures/vault.mjs';

async function newSession() {
  const secret = crypto.getRandomValues(new Uint8Array(32));
  const envelope = await wrapVaultWithPrfSecret(secret, '{}');
  return { secret, session: await unlockVaultSession(envelope, secret) };
}

test('vault records are bound to their id, key, and binary record context', async () => {
  const { session } = await newSession();
  const plaintext = new TextEncoder().encode('試験用添付ファイル');
  const record = await session.sealRecord('first', plaintext);
  assert.deepEqual(await session.openRecord('first', record), plaintext);
  await assert.rejects(session.openRecord('second', record));
  await assert.rejects((await newSession()).session.openRecord('first', record));
  const root = await session.seal('{"identity":{}}');
  await assert.rejects(session.openRecord('first', {
    iv: Buffer.from(root.iv, 'base64url'), ciphertext: Buffer.from(root.ciphertext, 'base64url'),
  }));
  new Uint8Array(record.ciphertext)[0] ^= 1;
  await assert.rejects(session.openRecord('first', record));
});

test('atomic IndexedDB revisions without Web Locks, signed event compaction and key replacement', async () => {
  Object.defineProperty(globalThis, 'navigator', { value: {}, configurable: true });
  Object.defineProperty(globalThis, 'localStorage', {
    value: { getItem: () => null, removeItem() {} }, configurable: true,
  });
  const { session, secret } = await newSession();
  const event = await createSignedRosterEvent({
    rosterId: 'roster', entryId: 'entry', actorSigning: await generateSigningKeyPair(),
    body: { kind: 'entry.created', general_values: { note: 'private content'.repeat(1400) } },
  });
  const payload = { rosters: { roster: { events: [event] } } };
  const invalid = structuredClone(payload);
  invalid.rosters.roster.events[0].body.general_values.note = 'changed';
  await assert.rejects(commitVault(captureVault(invalid, session), session, null), /署名/);
  assert.equal((await readVault()).raw, null);

  const race = await Promise.allSettled(['a', 'b'].map(name =>
    commitVault(captureVault({ ...payload, name }, session), session, null)));
  assert.equal(race.filter(r => r.status === 'fulfilled').length, 1);
  assert.match(race.find(r => r.status === 'rejected').reason.message, /別のタブ/);
  const first = (await readVault()).raw;
  const initial = await inspectVault({ action: 'stats' });
  assert.equal(initial.keys.length, 2);
  assert.doesNotMatch(first, /private content|entry\.created/);
  const reopened = await unlockVaultSession(JSON.parse(first), secret);
  const compact = await reopened.open();
  assert.doesNotMatch(compact, /private content|entry\.created/);
  const restored = JSON.parse(compact);
  await restoreVaultRecords(restored, reopened, first);
  assert.deepEqual(restored.rosters, payload.rosters);
  assert.ok(await verifySignedRosterEvent(restored.rosters.roster.events[0]));

  const next = await newSession();
  const second = await commitVault(captureVault(restored, next.session), next.session, first);
  const replaced = await inspectVault({ action: 'stats' });
  assert.equal(replaced.keys.length, 2);
  assert.notDeepEqual(replaced.keys, initial.keys);
  await assert.rejects(commitVault(captureVault({ rosters: {} }, reopened), reopened, first), /別のタブ/);
  const latest = await unlockVaultSession(JSON.parse(second), next.secret);
  const after = JSON.parse(await latest.open());
  await restoreVaultRecords(after, latest, second);
  assert.deepEqual(after, restored);
});
