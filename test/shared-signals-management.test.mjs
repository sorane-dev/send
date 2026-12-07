// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { connectSsfTransmitter } from '../deploy/shared-signals/streams.mjs';

test('SSF management scopes its tokens and renews a rejected token once', async () => {
  const issuer = 'https://transmitter.example';
  const tokenEndpoint = 'https://authorization.example/token';
  const requestedScopes = [];
  const verificationTokens = [];
  const fetcher = async (url, options) => {
    const request = new Request(url, options);
    const authorization = request.headers.get('authorization');
    assert.equal(request.redirect, 'manual');
    if (request.url === tokenEndpoint) {
      assert.match(authorization, /^Basic /);
      assert.equal(atob(authorization.slice(6)), 'send%3Acli:secret+value');
      const form = new URLSearchParams(await request.text());
      assert.equal(form.get('grant_type'), 'client_credentials');
      requestedScopes.push(form.get('scope'));
      return Response.json({ token_type: 'Bearer', access_token: `token-${requestedScopes.length}`,
        expires_in: 120, scope: form.get('scope') });
    }
    switch (new URL(request.url).pathname) {
      case '/.well-known/ssf-configuration':
        assert.equal(authorization, null);
        return Response.json({ issuer, jwks_uri: `${issuer}/jwks`,
          configuration_endpoint: `${issuer}/streams`, verification_endpoint: `${issuer}/verify` });
      case '/jwks':
        assert.equal(authorization, null);
        return Response.json({ keys: [] });
      case '/streams':
        assert.equal(authorization, 'Bearer token-1');
        return Response.json({ iss: issuer, aud: ['send'], stream_id: 'current-stream' });
      case '/verify': {
        verificationTokens.push(authorization);
        assert.deepEqual(await request.json(), { stream_id: 'current-stream', state: 'expected-state' });
        if (authorization === 'Bearer token-2') {
          return new Response(null, { status: 401, headers: { 'www-authenticate': 'Bearer error="invalid_token"' } });
        }
        return new Response(null, { status: 204 });
      }
      default: assert.fail(`Unexpected URL ${request.url}`);
    }
  };
  const stream = await connectSsfTransmitter({ issuer, audience: 'send',
    credentials: { tokenEndpoint, clientId: 'send:cli', clientSecret: 'secret value' } }, fetcher);
  await stream.keys();
  await stream.verify('current-stream', 'expected-state');
  await stream.verify('current-stream', 'expected-state');
  assert.deepEqual(requestedScopes, ['ssf.read', 'ssf.manage', 'ssf.manage']);
  assert.deepEqual(verificationTokens, ['Bearer token-2', 'Bearer token-3', 'Bearer token-3']);
});
