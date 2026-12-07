// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import test from 'node:test';
import { buildChallengeHeaders } from '../protocol/delivery-client.js';
import { createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid } from '../protocol/delivery-envelope.js';
import { createMemoryDeliveryRelayStore, deliveryRelayOptionsFromEnv, dispatchDeliveryRelay } from '../worker/delivery-relay.js';

const origin = 'https://relay.example';
const base = `${origin}/api/delivery/v1`;
const oidc = `${base}/oauth/oidc`;
const issuer = 'https://accounts.google.com';
const subject = 'idp-opaque-id';
const clientId = 'send-registration';
const clientSecret = 'test-only-client-secret';
const time = 1_800_000_000_000;

async function fixture({ privateJwt = false, responseIssuerSupported = true } = {}) {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const signingKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await crypto.subtle.exportKey('jwk', signingKey.publicKey);
  const assertionKey = privateJwt
    ? await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']) : undefined;
  const assertions = new Set();
  const store = createMemoryDeliveryRelayStore();
  const options = deliveryRelayOptionsFromEnv({
    DELIVERY_OIDC_REGISTRATION: JSON.stringify({ issuer, provider: 'google', client_id: clientId,
      redirect_uri: `${oidc}/callback`, id_token_alg: 'ES256',
      ...(assertionKey && { token_endpoint_auth_method: 'private_key_jwt', scope: 'openid email' }) }),
    ...(assertionKey ? { DELIVERY_OIDC_CLIENT_SIGNING_JWK: JSON.stringify({
      ...await crypto.subtle.exportKey('jwk', assertionKey.privateKey), kid: 'send-client-key',
    }) } : { DELIVERY_OIDC_CLIENT_SECRET: clientSecret }),
    DELIVERY_OIDC_COOKIE_KEY: randomBytes(32).toString('base64url'),
  });
  let now = time;
  let exchanges = 0;
  let authorize;
  let alterClaims = (claims) => claims;
  let userinfoSub = subject;
  const metadata = {
    issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`,
    jwks_uri: `${issuer}/jwks`, userinfo_endpoint: `${issuer}/userinfo`,
    code_challenge_methods_supported: ['S256'], authorization_response_iss_parameter_supported: responseIssuerSupported,
    ...(assertionKey && { token_endpoint_auth_methods_supported: ['private_key_jwt'] }),
  };
  options.nowMs = () => now;
  options.fetchImpl = async (url, init) => {
    assert.equal(init.redirect, 'manual');
    if (url === `${issuer}/.well-known/openid-configuration`) return Response.json(metadata);
    if (url === metadata.jwks_uri) return Response.json({ keys: [{ ...jwk, kid: 'test-key' }] });
    if (url === metadata.userinfo_endpoint) {
      assert.equal(init.headers.authorization, 'Bearer fixture-token');
      return Response.json({ sub: userinfoSub });
    }
    assert.equal(url, metadata.token_endpoint);
    exchanges++;
    if (assertionKey) {
      assert.equal(init.headers.authorization, undefined);
      assert.equal(init.body.get('client_id'), clientId);
      assert.equal(init.body.get('client_assertion_type'), 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer');
      const [header, claims, signature] = init.body.get('client_assertion').split('.');
      const decode = (part) => JSON.parse(Buffer.from(part, 'base64url').toString());
      assert.deepEqual(decode(header), { alg: 'ES256', typ: 'JWT', kid: 'send-client-key' });
      const { jti, ...fields } = decode(claims);
      assert.deepEqual(fields, { iss: clientId, sub: clientId, aud: metadata.token_endpoint,
        iat: now / 1000, exp: now / 1000 + 60 });
      assert.equal(typeof jti, 'string');
      assert.ok(jti && !assertions.has(jti));
      assert.ok(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, assertionKey.publicKey,
        Buffer.from(signature, 'base64url'), new TextEncoder().encode(`${header}.${claims}`)));
      assertions.add(jti);
    } else {
      assert.equal(init.headers.authorization, `Basic ${btoa(`${clientId}:${clientSecret}`)}`);
    }
    assert.equal(init.body.get('redirect_uri'), `${oidc}/callback`);
    assert.equal(init.body.get('grant_type'), 'authorization_code');
    const challenge = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(init.body.get('code_verifier')));
    assert.equal(Buffer.from(challenge).toString('base64url'), authorize.searchParams.get('code_challenge'));
    const claimed = alterClaims({
      sub: subject, aud: clientId, iss: issuer, exp: now / 1000 + 180, iat: now / 1000,
      email: 'person@example.jp', email_verified: true, hd: 'example.jp', nonce: authorize.searchParams.get('nonce'),
    });
    const part = (object) => Buffer.from(JSON.stringify(object)).toString('base64url');
    const input = `${part({ alg: 'ES256', kid: 'test-key' })}.${part(claimed)}`;
    const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signingKey.privateKey, new TextEncoder().encode(input));
    return Response.json({
      id_token: `${input}.${Buffer.from(signature).toString('base64url')}`,
      access_token: 'fixture-token', token_type: 'Bearer',
    });
  };
  const send = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, options);
  const auth = () => buildChallengeHeaders(signing.privateJwk, signing.publicJwk, base, send);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk, rootPublicJwk: signing.publicJwk, seq: 1,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
  });
  const keyHash = await keyHashFromDid(manifest.subject_did);
  assert.ok((await send(`${base}/manifests/${keyHash}`, {
    method: 'PUT', headers: { ...await auth(), 'content-type': 'application/json' }, body: JSON.stringify(manifest),
  })).ok);
  return {
    send, store, options, keyHash, manifest,
    tokenClaims: (fn) => { alterClaims = fn; },
    setUserinfoSub: (value) => { userinfoSub = value; },
    advance: (ms) => { now += ms; },
    exchanges: () => exchanges,
    async start(alias) {
      const started = await send(`${oidc}/start`, {
        method: 'POST', headers: { ...await auth(), 'content-type': 'application/json', origin },
        body: JSON.stringify(alias ? { alias_key: alias } : {}),
      });
      assert.equal(started.status, 200);
      const cookie = started.headers.get('set-cookie');
      assert.match(cookie, /^__Host-.*; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=300$/);
      authorize = new URL((await started.json()).authorization_url);
      assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');
      assert.equal(authorize.searchParams.get('client_id'), clientId);
      assert.equal(authorize.searchParams.get('scope'), assertionKey ? 'openid email' : 'openid email profile');
      const callback = new URL(`${oidc}/callback`);
      callback.search = new URLSearchParams({ state: authorize.searchParams.get('state'), iss: issuer, code: 'fixture-code' });
      return { callback, cookie: cookie.split(';', 1)[0] };
    },
  };
}

function result(response) {
  assert.equal(response.status, 303);
  assert.equal(response.headers.get('cache-control'), 'no-store');
  assert.match(response.headers.get('set-cookie'), /Max-Age=0$/);
  return new URLSearchParams(new URL(response.headers.get('location'), origin).hash.slice(1)).get('oidc_registration');
}

test('OIDC callback binds the intended DID and alias once, and keeps the IdP subject private', async () => {
  const f = await fixture();
  const alias = 'google:email:person@example.jp';
  const { callback, cookie } = await f.start(alias);
  assert.equal((await f.send(callback)).status, 401);
  const finish = () => f.send(callback, { headers: { cookie } });
  const responses = await Promise.all([finish(), finish()]);
  assert.deepEqual(responses.map((res) => res.status).sort(), [303, 401]);
  assert.equal(result(responses.find((res) => res.status === 303)), 'bound');
  assert.equal(f.exchanges(), 1);
  const bound = await f.store.getAliasBinding(alias);
  assert.equal(bound.did, f.manifest.subject_did);
  assert.equal(bound.oidc_subject, subject);
  const resolved = await f.send(`${base}/aliases/resolve?alias=${alias}`).then((res) => res.json());
  assert.equal(resolved.trust_level, 'idp_verified');
  assert.equal(resolved.oidc_subject, undefined);
});

test('OIDC callback signs a fresh ES256 client assertion for each token exchange', async () => {
  const f = await fixture({ privateJwt: true });
  for (const attempt of [1, 2]) {
    const { callback, cookie } = await f.start();
    assert.equal(result(await f.send(callback, { headers: { cookie } })), 'bound');
    assert.equal(f.exchanges(), attempt);
  }
});

test('OIDC callback validates the issuer on both successful and error responses', async () => {
  const f = await fixture();
  for (const canceled of [false, true]) {
    for (const issuers of [[], ['https://other-idp.example'], [issuer, issuer]]) {
      const { callback, cookie } = await f.start();
      callback.searchParams.delete('iss');
      for (const value of issuers) callback.searchParams.append('iss', value);
      if (canceled) {
        callback.searchParams.delete('code');
        callback.searchParams.set('error', 'access_denied');
      }
      assert.equal(result(await f.send(callback, { headers: { cookie } })), 'verification_failed');
    }
  }

  const mixedResponse = await f.start();
  mixedResponse.callback.searchParams.set('error', 'access_denied');
  assert.equal(result(await f.send(mixedResponse.callback, { headers: { cookie: mixedResponse.cookie } })),
    'verification_failed');
  assert.equal(f.exchanges(), 0);
  assert.equal(await f.store.getAliasBinding('google:email:person@example.jp'), null);
});

test('OIDC callback accepts cancellation from the configured provider', async () => {
  for (const responseIssuerSupported of [true, false]) {
    const f = await fixture({ responseIssuerSupported });
    const { callback, cookie } = await f.start();
    if (!responseIssuerSupported) callback.searchParams.delete('iss');
    callback.searchParams.delete('code');
    callback.searchParams.set('error', 'access_denied');
    assert.equal(result(await f.send(callback, { headers: { cookie } })), 'canceled');
    assert.equal(f.exchanges(), 0);
  }
});

test('OIDC registration requires organization authority as well as an exact verified alias', async () => {
  const f = await fixture();
  async function bind(alias) {
    const { callback, cookie } = await f.start(alias);
    return result(await f.send(callback, { headers: { cookie } }));
  }
  assert.equal(await bind('google:email:other@example.jp'), 'alias_mismatch');
  assert.equal(await bind('google:hd:example.jp'), 'organization_authorization_required');
  f.options.oidcOrganizationAliasOwners = new Map([
    ['google:hd:example.jp', new Map([[issuer, new Set([subject])]])],
  ]);
  assert.equal(await bind('google:hd:other.jp'), 'alias_mismatch');
  assert.equal(await bind('google:hd:example.jp'), 'bound');
});

test('organization alias publishing requires an AuthZEN permit for every delegated update', async () => {
  const f = await fixture();
  const alias = 'google:hd:example.jp';
  const endpoint = 'https://policy.example/access/v1/evaluation';
  const authzenEnv = {
    DELIVERY_OIDC_ALIAS_AUTHZEN: JSON.stringify({ endpoint, issuer, aliases: [alias] }),
    DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN: 'fixture-pep-key',
  };
  f.options.oidcAliasAuthzen = deliveryRelayOptionsFromEnv(authzenEnv).oidcAliasAuthzen;
  f.options.oidcOrganizationAliasOwners = new Map([[alias, new Map([[issuer, new Set([subject])]])]]);
  const oidcFetch = f.options.fetchImpl;
  const evaluations = [];
  let evaluate = () => Response.json({ decision: false });
  f.options.fetchImpl = (url, init) => {
    if (String(url) !== endpoint) return oidcFetch(url, init);
    assert.equal(init.redirect, 'manual');
    assert.equal(init.headers.authorization, 'Bearer fixture-pep-key');
    assert.ok(init.signal instanceof AbortSignal);
    evaluations.push(JSON.parse(init.body));
    return evaluate(init);
  };
  const bind = async (requested = alias) => {
    const { callback, cookie } = await f.start(requested);
    return result(await f.send(callback, { headers: { cookie } }));
  };

  assert.equal(await bind('google:hd:another.example'), 'alias_mismatch');
  assert.equal(evaluations.length, 0);
  assert.equal(await bind(), 'organization_authorization_required');
  assert.equal(await f.store.getAliasBinding(alias), null);
  assert.deepEqual(evaluations[0], {
    subject: { type: 'oidc-user', id: subject, properties: { issuer } },
    action: { name: 'publish' },
    resource: { type: 'send-organization-alias', id: alias },
  });
  evaluate = () => Response.json({ decision: 'true' });
  assert.equal(await bind(), 'organization_authorization_unavailable');
  evaluate = () => new Response('{"decision":true}', { headers: { 'content-type': 'text/plain' } });
  assert.equal(await bind(), 'organization_authorization_unavailable');
  evaluate = ({ signal }) => new Promise((_, reject) => signal.addEventListener('abort', () => reject(signal.reason), { once: true }));
  assert.equal(await bind(), 'organization_authorization_unavailable');
  assert.equal(await f.store.getAliasBinding(alias), null);

  evaluate = () => Response.json({ decision: true });
  assert.equal(await bind(), 'bound');
  const existing = await f.store.getAliasBinding(alias);
  f.advance(1000);
  evaluate = () => new Response(null, { status: 302, headers: { location: 'https://other.example' } });
  assert.equal(await bind(), 'organization_authorization_unavailable');
  assert.deepEqual(await f.store.getAliasBinding(alias), existing);
  f.options.oidcAliasAuthzen = deliveryRelayOptionsFromEnv({ ...authzenEnv, DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN: undefined }).oidcAliasAuthzen;
  assert.equal(await bind(), 'organization_authorization_unavailable');
  assert.equal(await bind('google:email:person@example.jp'), 'bound');
});

test('OIDC registration rejects expired transactions, invalid ID Tokens and mismatched UserInfo', async () => {
  const f = await fixture();
  const expired = await f.start();
  f.advance(5 * 60_000);
  assert.equal((await f.send(expired.callback, { headers: { cookie: expired.cookie } })).status, 401);
  assert.equal(f.exchanges(), 0);

  f.tokenClaims((claims) => ({ ...claims, nonce: 'incorrect' }));
  const invalid = await f.start();
  assert.equal(result(await f.send(invalid.callback, { headers: { cookie: invalid.cookie } })), 'verification_failed');

  f.tokenClaims((claims) => claims);
  f.setUserinfoSub('somebody-else');
  const mismatched = await f.start();
  assert.equal(result(await f.send(mismatched.callback, { headers: { cookie: mismatched.cookie } })), 'verification_failed');
  assert.equal(await f.store.getAliasBinding('google:email:person@example.jp'), null);
});
