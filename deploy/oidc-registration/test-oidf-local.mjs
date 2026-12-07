// SPDX-License-Identifier: MIT OR Apache-2.0
// Run OIDF relying-party plans with a synthetic Send identity and a local OIDF suite.
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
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
const { values: { profile, 'id-token-alg': signingAlgorithm }, positionals: [onlyModule, ...extraArgs] } = parseArgs({
  options: {
    profile: { type: 'string', default: 'basic' },
    'id-token-alg': { type: 'string', default: 'RS256' },
  },
  allowPositionals: true,
});
assert.ok(['basic', 'config', 'private-key-jwt'].includes(profile), 'Unknown OIDC RP profile');
assert.equal(extraArgs.length, 0, 'Specify at most one module name');
const privateJwt = profile === 'private-key-jwt';
assert.ok(signingAlgorithm === 'RS256' || (privateJwt && signingAlgorithm === 'ES256'),
  'Use RS256 for Basic and Configuration. The private_key_jwt Core cases also support ES256.');
const assertionKey = privateJwt ? generateKeyPairSync('ec', { namedCurve: 'prime256v1' }) : undefined;
const assertionKeyMetadata = { alg: 'ES256', use: 'sig', kid: 'send-local-client' };
const clientAuthentication = assertionKey ? {
  clientAuthMethod: 'private_key_jwt',
  clientSigningJwk: { ...assertionKey.privateKey.export({ format: 'jwk' }), ...assertionKeyMetadata },
} : { clientSecret };
const discovery = 'oidcc-client-test-discovery-openid-config';
const issuerMismatch = 'oidcc-client-test-discovery-issuer-mismatch';
const jwksDiscovery = 'oidcc-client-test-discovery-jwks-uri-keys';
const keyRotation = 'oidcc-client-test-signing-key-rotation';
const keyRotationBeforeSigning = 'oidcc-client-test-signing-key-rotation-just-before-signing';
const missingAudience = 'oidcc-client-test-missing-aud';
const userinfoBearerHeader = 'oidcc-client-test-userinfo-bearer-header';
const invalidEs256Signature = 'oidcc-client-test-invalid-sig-es256';
const positive = new Set([
  'oidcc-client-test',
  'oidcc-client-test-kid-absent-single-jwks',
  'oidcc-client-test-idtoken-sig-rs256',
  'oidcc-client-test-scope-userinfo-claims',
  'oidcc-client-test-client-secret-basic',
  keyRotation,
  keyRotationBeforeSigning,
  userinfoBearerHeader,
]);
const privateJwtRs256Modules = new Set([
  ...[...positive].filter((name) => name !== 'oidcc-client-test-client-secret-basic'),
  discovery, jwksDiscovery, issuerMismatch, missingAudience,
  'oidcc-client-test-invalid-iss', 'oidcc-client-test-missing-sub', 'oidcc-client-test-invalid-aud',
  'oidcc-client-test-missing-iat', 'oidcc-client-test-kid-absent-multiple-jwks', 'oidcc-client-test-invalid-sig-rs256',
  'oidcc-client-test-userinfo-invalid-sub', 'oidcc-client-test-nonce-invalid',
]);
const privateJwtEs256Modules = new Set([
  'oidcc-client-test', invalidEs256Signature, missingAudience, userinfoBearerHeader,
  discovery, jwksDiscovery, issuerMismatch, keyRotationBeforeSigning, keyRotation,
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
  planName: privateJwt ? 'oidcc-client-test-plan' : `oidcc-client-${profile}-certification-test-plan`,
  variant: JSON.stringify({
    client_registration: 'static_client', request_type: 'plain_http_request',
    ...(profile === 'config' ? { client_auth_type: 'client_secret_basic' } : {}),
    ...(privateJwt ? { client_auth_type: 'private_key_jwt', response_type: 'code', response_mode: 'default' } : {}),
  }),
}, {
  alias: `send-rp-${randomBytes(5).toString('hex')}`,
  description: 'Local synthetic Send OIDC registration',
  client: { client_id: clientId, redirect_uri: redirectUri, ...(assertionKey ? {
    id_token_signed_response_alg: signingAlgorithm,
    jwks: { keys: [{ ...assertionKey.publicKey.export({ format: 'jwk' }), ...assertionKeyMetadata }] },
  } : { client_secret: clientSecret }) },
  waitTimeoutSeconds: 5,
});
console.log(JSON.stringify({ suite: version.version, revision: version.revision, profile, signingAlgorithm, plan: plan.id }));
const selectedCoreModules = signingAlgorithm === 'ES256' ? privateJwtEs256Modules : privateJwtRs256Modules;
const modules = privateJwt ? plan.modules.filter(({ testModule }) => selectedCoreModules.has(testModule)) : plan.modules;
if (privateJwt) assert.equal(modules.length, selectedCoreModules.size, 'The Core RP plan is missing selected modules');
if (onlyModule) assert.ok(modules.some(({ testModule }) => testModule === onlyModule), 'Unknown OIDF module');

const signing = await generateSigningKeyPair();
const encryption = await generateEncryptionKeyPair();
const manifest = await createSignedManifest({
  rootPrivateJwk: signing.privateJwk, rootPublicJwk: signing.publicJwk, seq: 1,
  encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
  relays: [{ url: relay, priority: 1, provider: 'cloudflare' }],
});
const keyHash = await keyHashFromDid(manifest.subject_did);
let failed = false;
for (const { testModule: name } of modules) {
  if (onlyModule && name !== onlyModule) continue;
  const { id } = await api('/api/runner', { test: name, plan: plan.id });
  try {
    await waitFor(() => api(`/api/info/${id}`), (run) => run.status === 'WAITING', 25_000);
    const { exposed } = await api(`/api/runner/${id}`);
    const store = createMemoryDeliveryRelayStore();
    let reachedUserInfo = false;
    let fetchedJwks = false;
    const issuerBase = exposed.issuer.replace(/\/$/, '');
    const options = {
      oidcRegistration: { issuer: exposed.issuer, provider: 'oidc', clientId, ...clientAuthentication,
        cookieKey, redirectUri, signingAlgorithm },
      async fetchImpl(input, init) {
        if (name === jwksDiscovery && String(input) === `${issuerBase}/userinfo`) {
          // The suite finishes at the JWKS response and cannot serve UserInfo afterwards.
          reachedUserInfo = true;
          throw new Error('Suite stopped after serving the discovered JWKS');
        }
        const response = await suiteFetch(input, init);
        if (String(input) === `${issuerBase}/jwks` && response.ok) fetchedJwks = true;
        return response;
      },
    };
    const send = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, options);
    const auth = () => buildChallengeHeaders(signing.privateJwk, signing.publicJwk, relay, send);
    const published = await send(`${relay}/manifests/${keyHash}`, {
      method: 'PUT', headers: { 'content-type': 'application/json', ...await auth() },
      body: JSON.stringify(manifest),
    });
    assert.ok(published.ok, `Manifest publication HTTP ${published.status}`);
    const outcomes = [];
    const attempts = name === keyRotation ? 2 : 1;
    for (let attempt = 0; attempt < attempts; attempt++) {
      const start = await send(`${origin}${OIDC_REGISTRATION_PATH}/start`, {
        method: 'POST', headers: { 'content-type': 'application/json', origin, ...await auth() }, body: '{}',
      });
      if (name === issuerMismatch) {
        assert.equal(start.status, 502);
        assert.equal(start.headers.get('set-cookie'), null);
        assert.deepEqual(await start.json(), { error: 'oidc_discovery_failed' });
        outcomes.push('discovery_rejected');
        break;
      }
      assert.ok(start.ok, `Start HTTP ${start.status}`);
      const { authorization_url: authorizationUrl } = await start.json();
      assert.equal(new URL(authorizationUrl).origin, suite.origin);
      if (name === discovery) {
        outcomes.push('discovered');
        break;
      }
      const authorization = await suiteFetch(authorizationUrl);
      assert.ok([302, 303].includes(authorization.status), 'OP redirected to Send');
      const callbackUrl = new URL(authorization.headers.get('location'));
      assert.equal(`${callbackUrl.origin}${callbackUrl.pathname}`, redirectUri);
      const callback = await send(callbackUrl, { headers: { cookie: start.headers.get('set-cookie').split(';', 1)[0] } });
      const result = new URL(callback.headers.get('location'), origin);
      const params = new URLSearchParams(result.hash.slice(1));
      const outcome = params.get('oidc_registration');
      if (name === jwksDiscovery) {
        // Send reaches UserInfo only after successfully validating the ID Token.
        assert.ok(reachedUserInfo, 'Discovered JWKS verified the ID Token');
        assert.equal(outcome, 'verification_failed');
        assert.equal(params.has('alias'), false);
        outcomes.push('verified_before_userinfo');
      } else if (positive.has(name)) {
        assert.equal(outcome, 'bound');
        const binding = await store.getAliasBinding(params.get('alias'));
        assert.equal(binding?.did, manifest.subject_did);
        outcomes.push(outcome);
      } else {
        assert.equal(outcome, 'verification_failed');
        assert.equal(params.has('alias'), false);
        if (name === invalidEs256Signature) {
          // An algorithm mismatch could also return verification_failed, before looking up a key.
          assert.ok(fetchedJwks, 'The ES256 token reached signing-key lookup');
        }
        outcomes.push(outcome);
      }
    }
    const run = await waitFor(() => api(`/api/info/${id}`),
      (entry) => ['FINISHED', 'INTERRUPTED'].includes(entry.status), 30_000);
    console.log(JSON.stringify({ module: name, id, status: run.status, result: run.result, outcomes }));
    const unsigned = name === 'oidcc-client-test-idtoken-sig-none';
    assert.equal(run.status, 'FINISHED');
    assert.ok(run.result === 'PASSED' || (unsigned && run.result === 'SKIPPED'));
  } catch (error) {
    failed = true;
    console.error(JSON.stringify({ module: name, id, error: error.message }));
  }
}
if (failed) process.exitCode = 1;
