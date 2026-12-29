// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:https';
import { Readable } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { parseArgs } from 'node:util';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { parseSsfReceiverConfig, SSF_PUSH_PATH } from '../../worker/shared-signals.js';
import { connectSsfTransmitter } from './streams.mjs';

const { values, positionals: [certPath, keyPath] } = parseArgs({
  allowPositionals: true,
  options: { module: { type: 'string', multiple: true, default: [] }, auth: { type: 'string', default: 'static' } },
});
assert.ok(certPath && keyPath, 'Supply the local receiver TLS certificate and key paths');
assert.ok(['static', 'dynamic'].includes(values.auth), 'Auth mode must be static or dynamic');
const dynamic = values.auth === 'dynamic';
const suite = new URL(process.env.LOCAL_OIDF_SUITE ?? 'https://localhost.emobix.co.uk:8443');
const pushUrl = new URL(SSF_PUSH_PATH, process.env.LOCAL_SSF_RECEIVER ?? 'https://host.docker.internal:8795');
const audience = `send-ssf-${randomBytes(6).toString('hex')}`;
const CAEP_EVENTS = ['session-revoked', 'credential-change', 'device-compliance-change']
  .map((event) => `https://schemas.openid.net/secevent/caep/event-type/${event}`);

async function suiteFetch(path, init) {
  const url = new URL(path, suite);
  assert.equal(url.origin, suite.origin, 'Only the local suite may receive test requests');
  return fetch(url, { signal: AbortSignal.timeout(8000), ...init, redirect: 'manual' });
}

async function api(path, method = 'GET', params = {}, body) {
  const url = new URL(path, suite);
  url.search = new URLSearchParams(params);
  const response = await suiteFetch(url, { method, ...(body ? {
    headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  } : {}) });
  assert.ok(response.ok, `${path} HTTP ${response.status}`);
  return response.json();
}

async function waitFor(read, ready, limitMs = 35_000) {
  const end = Date.now() + limitMs;
  do {
    const value = await read();
    if (ready(value)) return value;
    await delay(200);
  } while (Date.now() < end);
  throw new Error('Timed out waiting for Shared Signals');
}

let moduleReceiver;
const server = createServer({ cert: await readFile(certPath), key: await readFile(keyPath) }, async (request, response) => {
  const fixture = moduleReceiver;
  if (!fixture || request.method !== 'POST' || request.url !== SSF_PUSH_PATH) {
    response.writeHead(404).end();
    return;
  }
  try {
    const result = await dispatchDeliveryRelay(new Request(pushUrl, {
      method: 'POST', headers: request.headers, body: Readable.toWeb(request), duplex: 'half',
    }), fixture.store, { ssfReceiver: fixture.config });
    const body = await result.text();
    fixture.statuses.push(result.status);
    response.writeHead(result.status, Object.fromEntries(result.headers)).end(body);
  } catch (error) {
    console.error('SSF push handler failed:', error.message);
    response.writeHead(500).end();
  }
});
await new Promise((resolve, reject) => server.listen(Number(pushUrl.port || 443), process.env.LOCAL_SSF_LISTEN_HOST ?? '127.0.0.1', resolve).once('error', reject));

try {
  const version = await api('/api/server');
  const plan = await api('/api/plan', 'POST', {
    planName: 'openid-ssf-receiver-caep-test-plan',
    variant: JSON.stringify({ ssf_delivery_mode: 'push', ssf_auth_mode: values.auth, client_auth_type: 'client_secret_basic' }),
  }, {
    alias: audience, description: 'Send Shared Signals Receiver isolated push test',
    ...(dynamic && { client: { client_id: audience, client_secret: randomBytes(32).toString('base64url') } }),
    ssf: { stream: { audience }, subjects: { valid: [
      { format: 'email', email: 'test@example.test' },
      { format: 'iss_sub', iss: 'https://idp.example.test', sub: 'synthetic-ssf-subject' },
    ] } },
  });
  console.log(JSON.stringify({ suite: version.version, revision: version.revision, plan: plan.id, auth: values.auth }));
  for (const name of values.module) assert.ok(plan.modules.some(({ testModule }) => name === testModule), `Unknown module ${name}`);

  for (const { testModule: name } of plan.modules) {
    if (values.module.length && !values.module.includes(name)) continue;
    const { id } = await api('/api/runner', 'POST', { test: name, plan: plan.id });
    const fixture = { store: createMemoryDeliveryRelayStore(), statuses: [], config: undefined };
    moduleReceiver = fixture;
    let transmitter;
    let streamId;
    try {
      await waitFor(() => api(`/api/info/${id}`), (run) => run.status === 'WAITING');
      const { exposed } = await waitFor(() => api(`/api/runner/${id}`), (run) => run.exposed?.ssf_configuration_url);
      transmitter = await connectSsfTransmitter({
        issuer: exposed.ssf_issuer, metadataUrl: exposed.ssf_configuration_url,
        audience,
        ...(dynamic ? { credentials: {
          tokenEndpoint: exposed.ssf_token_endpoint, clientId: exposed.ssf_client_id, clientSecret: exposed.ssf_client_secret,
        } } : { token: exposed.ssf_tx_access_token }),
      }, suiteFetch);
      const jwks = await transmitter.keys();
      if (name.endsWith('-stream-issuer-mismatch')) {
        await assert.rejects(transmitter.create(pushUrl.href, CAEP_EVENTS), /SSF stream issuer mismatch/);
      } else {
        ({ stream_id: streamId } = await transmitter.create(pushUrl.href, CAEP_EVENTS));
        const state = randomBytes(24).toString('base64url');
        fixture.config = parseSsfReceiverConfig(JSON.stringify({
          issuer: transmitter.issuer, audience, jwks, stream_id: streamId, verification_state: state,
        }));
        assert.ok(fixture.config);

        if (name.endsWith('-caep-interop')) await transmitter.status(streamId);
        if (!name.endsWith('-create-delete') && !name.endsWith('-unsolicited-stream-verification')) {
          await transmitter.verify(streamId, state);
        }
        if (name.endsWith('-wrong-state') || name.endsWith('-wrong-subject')) {
          await waitFor(() => fixture.statuses.includes(400), Boolean);
          await transmitter.verify(streamId, state);
        }
        if (!name.endsWith('-create-delete')) {
          await waitFor(() => fixture.statuses.includes(202), Boolean);
          if (name.endsWith('-access-token-expiry')) {
            await waitFor(() => fixture.statuses.filter((status) => status === 202).length >= 2, Boolean);
          }
          // Keep the stream open while later queued events and retry deliveries arrive.
          if (/supported-events|invalid-set-rejection|queued-events|redelivered-set|caep-interop/.test(name)) {
            await delay(name.endsWith('-caep-interop') ? 18_000 : 9000);
          }
        }
        await transmitter.remove(streamId);
        streamId = undefined;
      }
      const result = await waitFor(() => api(`/api/info/${id}`), (run) => ['FINISHED', 'INTERRUPTED'].includes(run.status));
      console.log(JSON.stringify({ module: name, id, status: result.status, result: result.result, pushes: fixture.statuses }));
      if (result.status !== 'FINISHED' || result.result !== 'PASSED') process.exitCode = 1;
    } catch (error) {
      console.error(JSON.stringify({ module: name, id, error: error.message, pushes: fixture.statuses }));
      process.exitCode = 1;
    } finally {
      if (streamId) await transmitter.remove(streamId).catch(() => {});
      moduleReceiver = undefined;
    }
  }
} finally {
  server.closeAllConnections();
  await new Promise((resolve) => server.close(resolve));
}
