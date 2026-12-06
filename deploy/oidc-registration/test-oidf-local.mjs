// SPDX-License-Identifier: MIT OR Apache-2.0
// Run the OIDF Basic RP plan with a synthetic Send identity and a local OIDF suite.
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { buildChallengeHeaders } from '../../protocol/delivery-client.js';
import { createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid } from '../../protocol/delivery-envelope.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { OIDC_REGISTRATION_PATH } from '../../worker/oidc-registration.js';

const suite = new URL(process.env.LOCAL_OIDF_SUITE ?? 'https://localhost.emobix.co.uk:8443');
const origin = 'https://send-rp.localhost';
const relay = `${origin}/api/delivery/v1`;
const redirectUri = `${origin}${OIDC_REGISTRATION_PATH}/callback`;
const clientId = 'send-oidc-registration';
const clientSecret = randomBytes(24).toString('base64url');
const cookieKey = randomBytes(32).toString('base64url');
const positive = new Set([
  'oidcc-client-test',
  'oidcc-client-test-kid-absent-single-jwks',
  'oidcc-client-test-idtoken-sig-rs256',
  'oidcc-client-test-scope-userinfo-claims',
  'oidcc-client-test-client-secret-basic',
]);

async function suiteFetch(input, init) {
  const target = new URL(input, suite);
  assert.equal(target.origin, suite.origin, 'The test driver only contacts the local OIDF server');
  return fetch(target, { signal: AbortSignal.timeout(8_000), ...init, redirect: 'manual' });
}

async function api(path, params = {}, body) {
  const url = new URL(path, suite);
  url.search = new URLSearchParams(params);
  const response = await suiteFetch(url, body ? {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  } : { method: path === '/api/runner' ? 'POST' : 'GET' });
  assert.ok(response.ok, `${path} HTTP ${response.status}`);
  return response.json();
}

async function waitFor(read, ready, limitMs) {
  const deadline = Date.now() + limitMs;
  do {
    const value = await read();
    if (ready(value)) return value;
    await delay(200);
  } while (Date.now() < deadline);
  throw new Error('OIDF module timed out');
}

const version = await api('/api/server');
const plan = await api('/api/plan', {
  planName: 'oidcc-client-basic-certification-test-plan',
  variant: JSON.stringify({ client_registration: 'static_client', request_type: 'plain_http_request' }),
}, {
  alias: `send-rp-${randomBytes(5).toString('hex')}`,
  description: 'Local synthetic Send OIDC registration',
  client: { client_id: clientId, client_secret: clientSecret, redirect_uri: redirectUri },
  waitTimeoutSeconds: 5,
});
console.log(JSON.stringify({ suite: version.version, revision: version.revision, plan: plan.id }));

const signing = await generateSigningKeyPair();
const encryption = await generateEncryptionKeyPair();
const manifest = await createSignedManifest({
  rootPrivateJwk: signing.privateJwk, rootPublicJwk: signing.publicJwk, seq: 1,
  encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
  relays: [{ url: relay, priority: 1, provider: 'cloudflare' }],
});
const keyHash = await keyHashFromDid(manifest.subject_did);
let failed = false;
for (const { testModule: name } of plan.modules) {
  if (process.argv[2] && name !== process.argv[2]) continue;
  const { id } = await api('/api/runner', { test: name, plan: plan.id });
  try {
    await waitFor(() => api(`/api/info/${id}`), (run) => run.status === 'WAITING', 25_000);
    const { exposed } = await api(`/api/runner/${id}`);
    const store = createMemoryDeliveryRelayStore();
    const options = {
      oidcRegistration: { issuer: exposed.issuer, provider: 'oidc', clientId, clientSecret, cookieKey, redirectUri, signingAlgorithm: 'RS256' },
      fetchImpl: suiteFetch,
    };
    const send = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, options);
    const auth = () => buildChallengeHeaders(signing.privateJwk, signing.publicJwk, relay, send);
    const published = await send(`${relay}/manifests/${keyHash}`, {
      method: 'PUT', headers: { 'content-type': 'application/json', ...await auth() },
      body: JSON.stringify(manifest),
    });
    assert.ok(published.ok, `Manifest publication HTTP ${published.status}`);
    const start = await send(`${origin}${OIDC_REGISTRATION_PATH}/start`, {
      method: 'POST', headers: { 'content-type': 'application/json', origin, ...await auth() }, body: '{}',
    });
    assert.ok(start.ok, `Start HTTP ${start.status}`);
    const { authorization_url: authorizationUrl } = await start.json();
    const authorization = await suiteFetch(authorizationUrl);
    assert.ok([302, 303].includes(authorization.status), 'OP redirected to Send');
    const callbackUrl = new URL(authorization.headers.get('location'));
    assert.equal(`${callbackUrl.origin}${callbackUrl.pathname}`, redirectUri);
    const callback = await send(callbackUrl, { headers: { cookie: start.headers.get('set-cookie').split(';', 1)[0] } });
    const result = new URL(callback.headers.get('location'), origin);
    const params = new URLSearchParams(result.hash.slice(1));
    const outcome = params.get('oidc_registration');
    const run = await waitFor(() => api(`/api/info/${id}`),
      (entry) => ['FINISHED', 'INTERRUPTED'].includes(entry.status), 30_000);
    console.log(JSON.stringify({ module: name, id, status: run.status, result: run.result, outcome }));
    if (positive.has(name)) {
      assert.equal(outcome, 'bound');
      const binding = await store.getAliasBinding(params.get('alias'));
      assert.equal(binding?.did, manifest.subject_did);
    } else {
      assert.equal(outcome, 'verification_failed');
    }
    const unsigned = name === 'oidcc-client-test-idtoken-sig-none';
    assert.equal(run.status, 'FINISHED');
    assert.ok(run.result === 'PASSED' || (unsigned && run.result === 'SKIPPED'));

  } catch (error) {
    failed = true;
    console.error(JSON.stringify({ module: name, id, error: error.message }));
  }
}
if (process.argv[2]) assert.ok(plan.modules.some(({ testModule }) => testModule === process.argv[2]), 'Unknown OIDF module');
if (failed) process.exitCode = 1;
