// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { createMcpHttpHandler } from '../mcp/http.js';
import { listenLoopback } from '../mcp/fetch-listener.js';

test('HTTP MCP authenticates the resource and mirrors protocol fields before dispatch', async (t) => {
  const directory = await mkdtemp(join(tmpdir(), 'send-mcp-http-'));
  const profiles = join(directory, 'profiles');
  const sandbox = join(directory, 'sandbox');
  await Promise.all([mkdir(profiles), mkdir(sandbox)]);
  const resource = 'https://send.example/mcp';
  const issuer = 'https://identity.example';
  let introspections = 0;
  const handler = createMcpHttpHandler({
    resource,
    authorizationServer: issuer,
    introspectionEndpoint: `${issuer}/oauth/introspect`,
    introspectionClientId: 'send-resource',
    introspectionClientSecret: 'test:secret',
    baseDir: profiles,
    grants: [{ subject: 'org-agent', clientId: 'app', profile: 'test-profile', fileRoot: sandbox }],
    fetchImpl: async (url, init) => {
      introspections++;
      assert.equal(String(url), `${issuer}/oauth/introspect`);
      assert.equal(init.redirect, 'error');
      assert.equal(Buffer.from(init.headers.authorization.slice(6), 'base64').toString(), 'send-resource:test%3Asecret');
      const token = init.body.get('token');
      return Response.json({
        active: token !== 'inactive',
        iss: issuer,
        aud: [token === 'wrong-resource' ? 'https://other.example/mcp' : resource],
        sub: 'org-agent', client_id: token === 'wrong-client' ? 'unregistered' : 'app',
        scope: token === 'wrong-scope' ? 'other:read' : 'send:mcp',
        exp: Math.floor(Date.now() / 1000) + (token === 'expired' ? -1 : 60),
      });
    },
  });
  const { server, origin } = await listenLoopback(async () => handler);
  t.after(async () => {
    const closed = once(server, 'close');
    server.close();
    await closed;
    await rm(directory, { recursive: true, force: true });
  });

  const version = '2026-07-28';
  const response = (token, { method = 'server/discover', params = {}, headers = {} } = {}) => fetch(`${origin}/mcp`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json', accept: 'application/json, text/event-stream',
      'mcp-protocol-version': version, 'mcp-method': method,
      ...(token ? { authorization: `Bearer ${token}` } : {}), ...headers,
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: {
      _meta: { 'io.modelcontextprotocol/protocolVersion': version }, ...params,
    } }),
  });
  const unauth = await response();
  assert.equal(unauth.status, 401);
  assert.match(unauth.headers.get('www-authenticate'), /resource_metadata="https:\/\/send.example\/\.well-known\/oauth-protected-resource\/mcp"/);
  assert.equal(introspections, 0);
  const metadata = await (await fetch(`${origin}/.well-known/oauth-protected-resource/mcp`)).json();
  assert.deepEqual(metadata.authorization_servers, [issuer]);
  assert.equal(metadata.resource, resource);
  for (const token of ['inactive', 'wrong-resource', 'expired']) {
    assert.equal((await response(token)).status, 401);
  }
  for (const token of ['wrong-client', 'wrong-scope']) {
    assert.equal((await response(token)).status, 403);
  }
  assert.equal((await response('good', { headers: { origin: 'https://other.example' } })).status, 403);
  const mismatched = await response('good', { headers: { 'mcp-method': 'tools/list' } });
  assert.equal(mismatched.status, 400);
  assert.equal((await mismatched.json()).error.code, -32020);
  const named = await response('good', { method: 'resources/read', params: { uri: 'send://audit/recent' } });
  assert.equal(named.status, 400);
  assert.equal((await named.json()).error.code, -32020);
  const ok = await response('good');
  assert.equal(ok.status, 200);
  const result = (await ok.json()).result;
  assert.equal(result.resultType, 'complete');
  assert.deepEqual(result.supportedVersions, [version]);
});
