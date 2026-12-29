// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes, randomUUID, createHash } from 'node:crypto';
import { resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { pathToFileURL } from 'node:url';
import { createTestHarness } from 'wrangler';
import { SSF_PUSH_PATH } from '../../worker/shared-signals.js';
import { connectSsfTransmitter } from './streams.mjs';

const [monbanDir] = process.argv.slice(2);
assert.ok(monbanDir, 'Supply a monban checkout with its dependencies installed');
const monban = (path) => import(pathToFileURL(resolve(monbanDir, path)));
const { NodeStore } = await monban('src/adapters/node-store.ts');
const { handleRequest } = await monban('src/index.ts');
const { bridgeAuditToSsf } = await monban('src/core/ssf-audit-bridge.ts');
const { recordUserSectorLink } = await monban('src/core/user-sector-links.ts');
const { pairwiseSubject } = await monban('src/core/oidc.ts');
const { setSsrfAllowInternalHosts } = await monban('src/core/ssrf.ts');

const issuer = 'https://monban.example.test';
const clientId = 'send-ssf-workerd';
const clientSecret = randomBytes(32).toString('base64url');
const redirectUri = 'https://send.example.test/api/delivery/v1/oauth/oidc/callback';
const keyPair = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const original = await keyPair();
const rotated = await keyPair();
const exportJwk = async (key) => JSON.stringify(await crypto.subtle.exportKey('jwk', key));
const env = {
  PUBLIC_ISSUER: issuer, RP_ID: 'monban.example.test', RP_NAME: 'Monban test',
  ORIGINS: issuer, DEFAULT_CLIENT_ID: clientId, DEFAULT_REDIRECT_URI: redirectUri,
  ENABLE_SSF: 'true',
  OIDC_SIGNING_JWK: await exportJwk(original.privateKey),
  OIDC_SIGNING_JWK_PREV: await exportJwk(rotated.publicKey),
};

const store = new NodeStore(':memory:');
await store.migrate();
await store.upsertClient({
  clientId, clientName: 'Send SSF test', redirectUris: [redirectUri], postLogoutRedirectUris: [],
  sectorIdentifier: null, clientSecret: createHash('sha256').update(clientSecret).digest('base64url'),
  jwksUri: null, createdAt: Date.now(), allowedScopes: 'openid ssf.read ssf.manage',
  grantTypes: 'client_credentials', tokenEndpointAuthMethod: 'client_secret_basic',
});
const user = await store.createUser({ displayName: 'Send SSF test user', labels: [] });
const client = await store.getClient(clientId);
await recordUserSectorLink(store, env, user.id, client);
const subject = await pairwiseSubject(client, await store.getOrCreateSubjectSecret(user.id));
const alias = 'oidc:sub:' + Buffer.from(issuer).toString('base64url') + ':' + Buffer.from(subject).toString('base64url');
const transmitter = await connectSsfTransmitter({
  issuer, audience: clientId, credentials: { clientId, clientSecret, tokenEndpoint: issuer + '/token' },
}, (url, init) => handleRequest(new Request(url, init), env, store));

const jwks = await transmitter.keys();
assert.equal(jwks.keys.length, 2, 'The transmitter publishes an overlap JWKS');
const [oldKid, newKid] = jwks.keys.map(({ kid }) => kid);
assert.notEqual(oldKid, newKid);
const accepted = [];
let hold = false;
let pending;
let relay;
const push = (body) => relay.fetch(SSF_PUSH_PATH, {
  method: 'POST', headers: { 'content-type': 'application/secevent+jwt' }, body,
});
const receiverUrl = 'https://send.example.test' + SSF_PUSH_PATH;
const originalFetch = globalThis.fetch;
// Route only the fixture's receiver URL to the local Workerd test harness.
globalThis.fetch = async (url, init) => {
  assert.equal(String(url), receiverUrl, 'Unexpected outbound request from the monban fixture');
  assert.equal(init.method, 'POST');
  assert.equal(new Headers(init.headers).get('content-type'), 'application/secevent+jwt');
  if (hold) {
    pending = init.body;
    return new Response(null, { status: 202 });
  }
  const result = await push(init.body);
  accepted.push(result.status);
  return result;
};
setSsrfAllowInternalHosts(true);
try {
  const stream = await transmitter.create(receiverUrl);
  const verificationState = randomUUID();
  relay = createTestHarness({ workers: [{
    configPath: 'wrangler.jsonc',
    vars: { DELIVERY_SSF_RECEIVER: JSON.stringify({
      issuer, audience: clientId, jwks, stream_id: stream.stream_id, verification_state: verificationState,
    }) },
  }] });
  await relay.listen();

  const { DELIVERY_RELAY } = await relay.getWorker().getEnv();
  // Seed the same durable records that a verified legacy OIDC account creates.
  const did = 'did:example:send-ssf-test';
  const keyHash = '0'.repeat(64);
  const updatedAt = Date.now();
  await DELIVERY_RELAY.getByName('alias:' + alias).bindDeliveryAlias({
    alias_key: alias, did, key_hash: keyHash, trust_level: 'idp_verified',
    display_name: user.displayName, oidc_subject: subject, updated_at: updatedAt,
    attestation: { kind: 'oidc', issuer, subject: alias, verification_version: 2, verified_at: updatedAt },
  });
  await DELIVERY_RELAY.getByName('account:' + alias).bindDeliveryAccount({
    subject: alias, provider: 'oidc', host: 'monban.example.test', username: user.id,
    display_name: user.displayName, did, key_hash: keyHash, updated_at: updatedAt,
  });

  const expectDirectoryStatus = async (status) => {
    for (const route of ['aliases/resolve?alias=', 'accounts?subject=']) {
      const response = await relay.fetch('/api/delivery/v1/' + route + encodeURIComponent(alias));
      assert.equal(response.status, status, route);
      await response.body?.cancel();
    }
  };
  const emit = (event) => bridgeAuditToSsf('admin.user.' + event, { userId: user.id }, env, store);

  await transmitter.verify(stream.stream_id, verificationState);
  assert.deepEqual(accepted, [202]);
  await expectDirectoryStatus(200);
  await emit('disable');
  assert.deepEqual(accepted, [202, 202]);
  await expectDirectoryStatus(404);

  hold = true;
  await emit('disable');
  hold = false;
  assert.ok(pending, 'Captured the original transmitter event for delayed delivery');
  const issuedAt = JSON.parse(Buffer.from(pending.split('.')[1], 'base64url')).iat;
  assert.equal(JSON.parse(Buffer.from(pending.split('.')[0], 'base64url')).kid, oldKid);
  await delay(Math.max(0, (issuedAt + 1) * 1000 - Date.now()));
  env.OIDC_SIGNING_JWK = await exportJwk(rotated.privateKey);
  env.OIDC_SIGNING_JWK_PREV = await exportJwk(original.publicKey);
  assert.deepEqual((await transmitter.keys()).keys.map(({ kid }) => kid), [newKid, oldKid]);
  await emit('enable');
  assert.deepEqual(accepted, [202, 202, 202]);
  await expectDirectoryStatus(200);

  const latePush = await push(pending);
  assert.equal(latePush.status, 202);
  await latePush.body?.cancel();
  await expectDirectoryStatus(200);
  await transmitter.remove(stream.stream_id);
  console.log('monban → Send Workerd: verification, disable, enable with the rotated key, and delayed old SET passed.');
} finally {
  globalThis.fetch = originalFetch;
  setSsrfAllowInternalHosts(false);
  await relay?.close();
}
