// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import test from 'node:test';
import { createMemoryDeliveryRelayStore, deliveryRelayOptionsFromEnv, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { SSF_PUSH_PATH } from '../worker/shared-signals.js';

const origin = 'https://send.example';
const issuer = 'https://idp.example';
const subject = 'pairwise-subject';
const disabled = 'https://schemas.openid.net/secevent/risc/event-type/account-disabled';
const enabled = 'https://schemas.openid.net/secevent/risc/event-type/account-enabled';
const now = 1_800_000_000;

test('signed Shared Signals affect only aliases backed by the exact issuer and subject', async () => {
  const store = createMemoryDeliveryRelayStore();
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const key = await crypto.subtle.exportKey('jwk', keys.publicKey);
  const config = { issuer, audience: 'send', jwks: { keys: [{ ...key, kid: 'issuer-key', use: 'sig' }] } };
  const options = { ...deliveryRelayOptionsFromEnv({ DELIVERY_SSF_RECEIVER: JSON.stringify(config) }), nowMs: () => now * 1000 };
  const accountSubject = 'oidc:sub:example:pairwise';
  for (const [alias, iss, sub] of [
    [accountSubject, issuer, subject],
    ['corp:jp:8000012010038', issuer, subject],
    ['google:hd:other.example', 'https://other-idp.example', subject],
    ['google:hd:another.example', issuer, 'another-subject'],
  ]) {
    await store.bindAlias({
      alias_key: alias, did: 'did:example:alice', key_hash: '0'.repeat(64),
      trust_level: 'idp_verified', display_name: 'Example organization', oidc_subject: sub,
      attestation: { kind: 'oidc', issuer: iss, subject: alias, verification_version: 2, verified_at: now * 1000 }, updated_at: now * 1000,
    });
  }
  await store.bindAccount({
    subject: accountSubject, provider: 'oidc', host: 'idp.example', username: 'alice',
    display_name: 'Alice', did: 'did:example:alice', key_hash: '0'.repeat(64), updated_at: now * 1000,
  });
  const lookupAccount = () => dispatchDeliveryRelay(new Request(
    `${origin}/api/delivery/v1/accounts?subject=${encodeURIComponent(accountSubject)}`,
  ), store, options);
  const resolve = (alias = 'corp:jp:8000012010038') => dispatchDeliveryRelay(
    new Request(`${origin}/api/delivery/v1/aliases/resolve?alias=${encodeURIComponent(alias)}`), store, options,
  );
  async function token(eventType, claims = {}, header = {}) {
    const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const input = encode({ alg: 'ES256', typ: 'secevent+jwt', kid: 'issuer-key', ...header }) + '.' + encode({
      iss: issuer, aud: ['send'], iat: now, jti: randomUUID(),
      sub_id: { format: 'iss_sub', iss: issuer, sub: subject }, events: { [eventType]: {} }, ...claims,
    });
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, Buffer.from(input));
    return `${input}.${Buffer.from(signature).toString('base64url')}`;
  }
  const push = (body, opts = options) => dispatchDeliveryRelay(new Request(origin + SSF_PUSH_PATH, {
    method: 'POST', headers: { 'content-type': 'application/secevent+jwt' }, body,
  }), store, opts);

  assert.equal((await lookupAccount()).status, 200);
  const stopped = await token(disabled);
  assert.equal((await push(stopped, {})).status, 404);
  const wrongAudience = await push(await token(disabled, { aud: 'another-receiver' }));
  assert.equal(wrongAudience.status, 400);
  assert.equal(wrongAudience.headers.get('content-language'), 'en');
  const error = await wrongAudience.json();
  assert.equal(error.err, 'invalid_audience');
  assert.ok(error.description);
  assert.equal((await push(await token(disabled, { iss: 'https://other-idp.example' }))).status, 400);
  assert.equal((await push(await token(disabled, {}, { typ: 'JWT' }))).status, 400);
  assert.equal((await push(await token(disabled, { sub_id: { format: 'iss_sub', iss: 'https://other-idp.example', sub: subject } }))).status, 400);
  assert.equal((await push(stopped.split('.').slice(0, 2).join('.') + '.AA')).status, 400);
  assert.equal((await push(await token('https://schemas.openid.net/secevent/caep/event-type/session-revoked'))).status, 202);
  assert.equal((await resolve()).status, 200);

  const accepted = await push(stopped);
  assert.equal(accepted.status, 202);
  assert.equal(await accepted.text(), '');
  assert.equal((await push(stopped)).status, 202);
  assert.equal((await resolve()).status, 404);
  assert.equal((await resolve(accountSubject)).status, 404);
  assert.equal((await lookupAccount()).status, 404);
  assert.equal((await resolve('google:hd:other.example')).status, 200);
  assert.equal((await resolve('google:hd:another.example')).status, 200);
  assert.equal((await push(await token(enabled, { iat: now - 1 }))).status, 202);
  assert.equal((await push(await token(enabled))).status, 202);
  assert.equal((await resolve()).status, 404, 'Disable wins when timestamps tie');
  assert.equal((await push(await token(enabled, { iat: now + 1 }))).status, 202);
  assert.equal((await push(stopped)).status, 202);
  assert.equal((await lookupAccount()).status, 200);
  const restored = await (await resolve()).json();
  assert.equal(restored.trust_level, 'idp_verified');
  assert.equal(Object.hasOwn(restored, 'oidc_subject'), false);

  const verification = 'https://schemas.openid.net/secevent/ssf/event-type/verification';
  const verifiedStream = {
    ...options, ssfReceiver: deliveryRelayOptionsFromEnv({ DELIVERY_SSF_RECEIVER: JSON.stringify({
      ...config, stream_id: 'stream-a', verification_state: 'challenge-a',
    }) }).ssfReceiver,
  };
  async function verify(id, state) {
    return push(await token(verification, {
      sub_id: { format: 'opaque', id }, events: { [verification]: { state } },
    }), verifiedStream);
  }
  assert.equal((await verify('stream-a')).status, 202, 'Transmitter-initiated verification');
  assert.equal((await verify('stream-a', 'challenge-a')).status, 202);
  const wrongState = await verify('stream-a', 'challenge-b');
  assert.equal(wrongState.status, 400);
  assert.equal((await wrongState.json()).err, 'invalid_state');
  assert.equal((await verify('stream-b', 'challenge-a')).status, 400);
});

test('KVS retains the newest account signal per issuer, disable wins ties', async () => {
  const { createKvRelayBundle, createMemoryKvBackend } = await import('../worker/kvs-store.js');
  const kv = createMemoryKvBackend();
  for (const [issuedAt, disabled] of [[10, true], [9, false], [10, false], [11, false]]) {
    const signals = createKvRelayBundle(kv).store.oidcAccountSignals;
    await signals.recordOidcAccountSignal(issuer, subject, { issuedAt, disabled });
    assert.equal((await signals.getOidcAccountSignal(issuer, subject)).disabled, issuedAt !== 11);
    assert.equal(await signals.getOidcAccountSignal('other', subject), undefined);
  }
});
