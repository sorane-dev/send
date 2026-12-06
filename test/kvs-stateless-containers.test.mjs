// SPDX-License-Identifier: MIT OR Apache-2.0
// Conformance, immutable container, and cross-runtime (Node <-> Rust) Firestore REST KVS tests.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import test from 'node:test';

import {
  deliverEnvelopeToRelays,
} from '../protocol/delivery-client.js';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  signCoseSign1,
} from '../protocol/delivery-envelope.js';
import { base64UrlEncodeBytes, keyHashFromDid } from '../protocol/delivery-verify.js';
import { generateRelaySigningKey } from '../worker/delivery-relay.js';
import { deliveryApiRateLimitScope } from '../worker/api-rate-limit.js';
import { createFirestoreRestKvBackend, encodeFirestoreDocId } from '../worker/firestore-kv.js';
import { createMemoryKvBackend } from '../worker/kvs-store.js';
import { startContainerServer } from '../deploy/container/server.mjs';

async function signChallengeResponse(privateJwk, nonce, bucket) {
  const bytes = await signCoseSign1(new TextEncoder().encode(`${nonce}:${bucket}`), privateJwk);
  return base64UrlEncodeBytes(bytes);
}

/**
 * Minimal in-process Firestore REST API v1 emulator supporting GET, beginTransaction,
 * batchGet, commit (with optimistic conflict detection), rollback, and runQuery.
 */
async function startMockFirestoreServer() {
  const docs = new Map(); // full doc name -> { fields, version }
  const txs = new Map(); // txId -> Map<docName, observedVersion>
  let txSeq = 0;

  const readJson = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const path = decodeURIComponent(url.pathname);
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };

    try {
      if (req.method === 'POST' && path.endsWith(':beginTransaction')) {
        const id = Buffer.from(`tx-${++txSeq}`).toString('base64');
        txs.set(id, new Map());
        return send(200, { transaction: id });
      }
      if (req.method === 'POST' && path.endsWith(':rollback')) {
        const body = await readJson(req);
        txs.delete(body.transaction);
        return send(200, {});
      }
      if (req.method === 'POST' && path.endsWith(':batchGet')) {
        const body = await readJson(req);
        const observed = body.transaction ? txs.get(body.transaction) : null;
        const out = (body.documents ?? []).map((name) => {
          const entry = docs.get(name);
          if (observed) observed.set(name, entry ? entry.version : 0);
          if (!entry) return { missing: name };
          return { found: { name, fields: structuredClone(entry.fields) } };
        });
        return send(200, out);
      }
      if (req.method === 'POST' && path.endsWith(':commit')) {
        const body = await readJson(req);
        const observed = body.transaction ? txs.get(body.transaction) : null;
        if (observed) {
          for (const [name, seenVer] of observed.entries()) {
            const curVer = docs.get(name)?.version ?? 0;
            if (curVer !== seenVer) {
              txs.delete(body.transaction);
              return send(409, { error: { code: 409, status: 'ABORTED', message: 'Transaction conflict' } });
            }
          }
        }
        for (const w of body.writes ?? []) {
          if (w.update) {
            const cur = docs.get(w.update.name);
            docs.set(w.update.name, {
              fields: structuredClone(w.update.fields ?? {}),
              version: (cur?.version ?? 0) + 1,
            });
          } else if (w.delete) {
            docs.delete(w.delete);
          }
        }
        if (body.transaction) txs.delete(body.transaction);
        return send(200, { writeResults: [] });
      }
      if (req.method === 'POST' && path.endsWith(':runQuery')) {
        const body = await readJson(req);
        const sq = body.structuredQuery ?? {};
        const collectionId = sq.from?.[0]?.collectionId ?? 'sdd_kv';
        const where = sq.where;
        const filters = where?.compositeFilter?.filters ?? (where?.fieldFilter ? [where] : []);
        const matches = (fields) => {
          for (const f of filters) {
            const ff = f.fieldFilter;
            if (!ff) continue;
            const fieldName = ff.field?.fieldPath;
            const actual = fields?.[fieldName]?.stringValue;
            const expected = ff.value?.stringValue;
            if (typeof actual !== 'string' || typeof expected !== 'string') return false;
            if (ff.op === 'EQUAL' && actual !== expected) return false;
            if (ff.op === 'GREATER_THAN_OR_EQUAL' && actual < expected) return false;
            if (ff.op === 'GREATER_THAN' && actual <= expected) return false;
            if (ff.op === 'LESS_THAN_OR_EQUAL' && actual > expected) return false;
          }
          return true;
        };
        const suffix = `/documents/${collectionId}/`;
        let rows = [];
        for (const [name, entry] of docs.entries()) {
          if (!name.includes(suffix)) continue;
          if (matches(entry.fields)) {
            rows.push({ name, fields: structuredClone(entry.fields) });
          }
        }
        const order = sq.orderBy?.[0];
        if (order?.field?.fieldPath) {
          const field = order.field.fieldPath;
          const desc = order.direction === 'DESCENDING';
          rows.sort((a, b) => {
            const av = a.fields?.[field]?.stringValue ?? '';
            const bv = b.fields?.[field]?.stringValue ?? '';
            if (av === bv) return 0;
            const cmp = av < bv ? -1 : 1;
            return desc ? -cmp : cmp;
          });
        }
        if (typeof sq.limit === 'number') rows = rows.slice(0, sq.limit);
        return send(200, rows.length ? rows.map((document) => ({ document })) : [{}]);
      }
      if (req.method === 'GET' && path.startsWith('/v1/')) {
        const name = path.slice('/v1/'.length);
        const entry = docs.get(name);
        if (!entry) return send(404, { error: { code: 404, status: 'NOT_FOUND' } });
        return send(200, { name, fields: structuredClone(entry.fields) });
      }
      return send(404, { error: 'unhandled_mock_firestore_route', method: req.method, path });
    } catch (err) {
      return send(500, { error: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    server,
    docs,
    emulatorHost: `127.0.0.1:${port}`,
    apiBaseUrl: `http://127.0.0.1:${port}/v1`,
    close: () => new Promise((r) => server.close(r)),
  };
}

/** Minimal S3-compatible mock server (path-style `/<bucket>/<key>`). */
async function startMockS3Server() {
  const objects = new Map();
  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const key = decodeURIComponent(url.pathname).replace(/^\/+/, '');
    if (req.method === 'PUT') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      objects.set(key, Buffer.concat(chunks));
      res.writeHead(200, { etag: '"mock-etag"' });
      res.end();
      return;
    }
    if (req.method === 'GET') {
      const val = objects.get(key);
      if (!val) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200, { 'content-type': 'application/octet-stream' });
      res.end(val);
      return;
    }
    if (req.method === 'DELETE') {
      const existed = objects.delete(key);
      res.writeHead(existed ? 204 : 404);
      res.end();
      return;
    }
    res.writeHead(405);
    res.end();
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    server,
    objects,
    config: {
      endpoint: `http://127.0.0.1:${port}`,
      region: 'auto',
      bucket: 'test-bucket',
      accessKeyId: 'test-ak',
      secretAccessKey: 'test-sk',
      forcePathStyle: true,
    },
    close: () => new Promise((r) => server.close(r)),
  };
}

async function runKvBackendConformance(name, kv) {
  // 1. putIfAbsent + read-time TTL expiry overwrite
  assert.equal(await kv.putIfAbsent('k1', '_', 'v1', 1000, 2000), true, `${name}: putIfAbsent new`);
  assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 1500, 3000), false, `${name}: putIfAbsent conflict`);
  assert.equal((await kv.get('k1', '_', 1500))?.value, 'v1', `${name}: get live`);
  assert.equal(await kv.get('k1', '_', 2000), null, `${name}: read-time TTL expiry`);
  assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 2000, 5000), true, `${name}: overwrite expired`);

  // 2. compareAndSwap
  const cur = await kv.get('k1', '_', 2500);
  assert.equal(cur?.rev, 1);
  assert.equal(await kv.compareAndSwap('k1', '_', 99, 'bad', 2500), false, `${name}: stale rev rejected`);
  assert.equal(await kv.compareAndSwap('k1', '_', 1, 'v3', 2500, 6000), true, `${name}: CAS update`);
  assert.equal((await kv.get('k1', '_', 2500))?.rev, 2);

  // 3. Concurrent getAndDelete (at-most-once challenge consumption)
  assert.equal(await kv.putIfAbsent('chal#race', '_', '{"ok":true}', 1000, 9000), true);
  const race = await Promise.all([
    kv.getAndDelete('chal#race', '_', 1500),
    kv.getAndDelete('chal#race', '_', 1500),
    kv.getAndDelete('chal#race', '_', 1500),
  ]);
  assert.equal(race.filter(Boolean).length, 1, `${name}: getAndDelete must succeed at most once`);

  // 4. queryRange + read-time TTL filtering
  await kv.putIfAbsent('part#1', '0001#a', 'a', 1000, 9000);
  await kv.putIfAbsent('part#1', '0002#b', 'b', 1000, 1500); // expires at 1500
  await kv.putIfAbsent('part#1', '0003#c', 'c', 1000, 9000);
  const liveRows = await kv.queryRange('part#1', { gteSk: '0001#', ascending: true, limit: 10 }, 2000);
  assert.deepEqual(liveRows.map((r) => r.sk), ['0001#a', '0003#c'], `${name}: range filters expired`);
  const afterA = await kv.queryRange('part#1', { gtSk: '0001#a', ascending: true, limit: 10 }, 2000);
  assert.deepEqual(afterA.map((r) => r.sk), ['0003#c'], `${name}: gtSk cursor`);

  // 5. atomicAddBounded
  const a1 = await kv.atomicAddBounded('cnt#1', '_', 60, 0, 100, 1000);
  assert.deepEqual(a1, { ok: true, value: 60 });
  const a2 = await kv.atomicAddBounded('cnt#1', '_', 50, 0, 100, 1000);
  assert.deepEqual(a2, { ok: false });
  const a3 = await kv.atomicAddBounded('cnt#1', '_', -20, 0, 100, 1000);
  assert.deepEqual(a3, { ok: true, value: 40 });
}

test('KvBackend conformance passes on MemoryKvBackend and FirestoreRestKvBackend', async () => {
  await runKvBackendConformance('memory', createMemoryKvBackend());

  const fs = await startMockFirestoreServer();
  try {
    const kv = createFirestoreRestKvBackend({
      projectId: 'test-project',
      apiBaseUrl: fs.apiBaseUrl,
      getAccessToken: async () => 'owner',
    });
    await runKvBackendConformance('firestore-rest', kv);

    // Verify deterministic doc ID encoding handles long keys safely
    const longId = await encodeFirestoreDocId('p'.repeat(400), 's'.repeat(400));
    assert.ok(longId.includes('.'));
    assert.ok(longId.length < 200);
  } finally {
    await fs.close();
  }
});

test('Node and Worker rate-limit scopes cover mutating APIs before body parsing', async () => {
  assert.equal(deliveryApiRateLimitScope('GET', '/api/delivery/v1/challenge'), 'challenge');
  assert.equal(deliveryApiRateLimitScope('GET', '/api/delivery/v1/attestation'), 'attestation');
  assert.equal(deliveryApiRateLimitScope('GET', '/api/delivery/v1/aliases/resolve'), 'resolve');
  assert.equal(deliveryApiRateLimitScope('POST', '/api/delivery/v1/submit'), 'submit');
  assert.equal(deliveryApiRateLimitScope('POST', '/api/delivery/v1/oauth/github/exchange'), 'oauth');
  assert.equal(deliveryApiRateLimitScope('PUT', '/api/delivery/v1/manifests/test'), 'write');
  assert.equal(deliveryApiRateLimitScope('POST', '/api/delivery/v1/auth/session'), 'write');
  assert.equal(deliveryApiRateLimitScope('OPTIONS', '/api/delivery/v1/manifests/test'), undefined);
  assert.equal(deliveryApiRateLimitScope('GET', '/api/delivery/v1/manifests/test'), undefined);

  const server = startContainerServer({
    port: 0,
    storageBackend: 'memory',
    rateLimitPerMin: 1,
    trustProxy: true,
    env: {},
  });
  try {
    await new Promise((resolve) => server.once('listening', resolve));
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    const malformedWrite = (forwardedFor = 'attacker-controlled') => fetch(`${baseUrl}/api/delivery/v1/manifests/${'a'.repeat(64)}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/json',
        'x-forwarded-for': forwardedFor,
      },
      body: '{',
    });
    assert.equal((await malformedWrite()).status, 400);
    const limited = await malformedWrite();
    assert.equal(limited.status, 429);
    assert.equal(limited.headers.get('retry-after'), '60');
    assert.equal((await malformedWrite('203.0.113.91')).status, 400);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test('Node immutable KVS container (Firestore + S3) supports cross-instance sessions, Claim Check offload, CC envelopes, rate limit, and maintenance endpoint', async () => {
  assert.throws(
    () => startContainerServer({ port: 0, env: { RELAY_PUBLIC_URL: 'https://user@example.com/api/delivery/v1' } }),
    /RELAY_PUBLIC_URL must be HTTPS/,
  );
  const fs = await startMockFirestoreServer();
  const s3 = await startMockS3Server();
  const fixedRelayKey = await generateRelaySigningKey();

  const commonOpts = {
    port: 0,
    storageBackend: 'firestore',
    firestoreOptions: {
      projectId: 'sorane-gcp-test',
      apiBaseUrl: fs.apiBaseUrl,
      getAccessToken: async () => 'owner',
    },
    s3Presign: s3.config,
    inlineEnvelopeMaxBytes: 128, // Force Claim Check offload to S3 for normal COSE envelopes
    maintenanceAuthToken: 'maint-secret-token',
    rateLimitPerMin: 20,
    trustProxy: true,
    env: {
      RELAY_SIGNING_KEY_JWK: JSON.stringify(fixedRelayKey.privateJwk),
    },
  };

  // Start TWO independent immutable container instances sharing the same Firestore + S3
  const serverA = startContainerServer(commonOpts);
  const serverB = startContainerServer(commonOpts);
  await Promise.all([
    new Promise((r) => serverA.once('listening', r)),
    new Promise((r) => serverB.once('listening', r)),
  ]);
  const urlA = `http://127.0.0.1:${serverA.address().port}`;
  const urlB = `http://127.0.0.1:${serverB.address().port}`;

  try {
    // 1. /healthz reports immutable firestore mode
    const health = await (await fetch(`${urlA}/healthz`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.storage, 'firestore');
    assert.equal(health.immutable, true);

    // 2. Consistent receipt-issuer DID across replicas
    const issuerA = await (await fetch(`${urlA}/api/delivery/v1/receipt-issuer`)).json();
    const issuerB = await (await fetch(`${urlB}/api/delivery/v1/receipt-issuer`)).json();
    assert.equal(issuerA.issuer, fixedRelayKey.did);
    assert.equal(issuerB.issuer, fixedRelayKey.did);

    // 3. Maintenance endpoint auth enforcement
    assert.equal((await fetch(`${urlA}/internal/maintenance/storage`, { method: 'POST' })).status, 401);
    const maintOk = await fetch(`${urlA}/internal/maintenance/storage`, {
      method: 'POST',
      headers: { authorization: 'Bearer maint-secret-token' },
    });
    assert.equal(maintOk.status, 200);
    assert.equal((await maintOk.json()).ok, true);

    // 4. Register manifest on instance A, obtain session on A, use session on instance B!
    const sender = await generateSigningKeyPair();
    const recipient = await generateSigningKeyPair();
    const recipEnc = await generateEncryptionKeyPair('#enc-1');
    const recipBucket = await keyHashFromDid(recipient.did);
    const manifest = await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
      relays: [{ priority: 1, url: `${urlA}/api/delivery/v1`, provider: 'gcp' }],
    });
    const putMan = await fetch(`${urlA}/api/delivery/v1/manifests/${recipBucket}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
    });
    assert.equal(putMan.status, 200);

    // Issue challenge on A, exchange for session token on A
    const chRes = await (await fetch(`${urlA}/api/delivery/v1/challenge?recipient_bucket=${recipBucket}`)).json();
    const sig = await signChallengeResponse(recipient.privateJwk, chRes.nonce, recipBucket);
    const sessRes = await fetch(`${urlA}/api/delivery/v1/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ did: recipient.did, nonce: chRes.nonce, sig }),
    });
    assert.equal(sessRes.status, 200);
    const { token } = await sessRes.json();
    assert.ok(token.startsWith('sdd_sess_'));

    // Submit sealed envelope to A (exceeds 128B inline threshold -> Claim Check offload to S3!)
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'kvs-doc-1',
      contentType: 'text/plain',
      payload: { text: 'Immutable KVS Claim Check payload '.repeat(12) },
    });
    const submitRes = await fetch(`${urlA}/api/delivery/v1/submit`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-forwarded-host': 'attacker.example',
        'x-forwarded-proto': 'https',
      },
      body: JSON.stringify({
        recipient_bucket: recipBucket,
        items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
      }),
    });
    assert.equal(submitRes.status, 200);
    const submitJson = await submitRes.json();
    assert.equal(
      submitJson.submission_receipt.credentialSubject.relay_url,
      `${urlA}/api/delivery/v1`,
      'Forwarded host headers must not poison signed relay URLs',
    );

    // Verify Claim Check object exists in mock S3
    const expectedS3Key = `test-bucket/envelopes/${recipBucket}/${sealed.envelopeId}`;
    assert.ok(s3.objects.has(expectedS3Key), 'Envelope > 128B should be offloaded to ObjectStore');

    // Read inbox from INSTANCE B using the session token issued by INSTANCE A!
    const inboxRes = await fetch(`${urlB}/api/delivery/v1/inbox`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(inboxRes.status, 200);
    const inboxJson = await inboxRes.json();
    assert.equal(inboxJson.items.length, 1);
    const opened = await openDeliveryEnvelope(inboxJson.items[0].envelope, {
      recipientPrivateJwk: recipEnc.privateJwk,
      recipientDid: recipient.did,
    });
    assert.equal(opened.payload.text, 'Immutable KVS Claim Check payload '.repeat(12));

    // ACK on INSTANCE B removes both KVS entries and S3 offloaded object
    const ackRes = await fetch(`${urlB}/api/delivery/v1/inbox/ack`, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ envelope_ids: [sealed.envelopeId] }),
    });
    assert.equal(ackRes.status, 200);
    assert.equal(s3.objects.has(expectedS3Key), false, 'Offloaded envelope must be deleted on ACK');

    // 5. Fallback direct blob PUT on A -> GET on B -> DELETE on B (via S3 ObjectStore)
    const blobBytes = new TextEncoder().encode('encrypted-blob-bytes-via-object-store');
    const blobId = createHash('sha256').update(blobBytes).digest('hex');
    const putBlob = await fetch(`${urlA}/api/delivery/v1/blobs/${blobId}`, {
      method: 'PUT',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/octet-stream' },
      body: blobBytes,
    });
    assert.equal(putBlob.status, 201);
    const getBlob = await fetch(`${urlB}/api/delivery/v1/blobs/${blobId}`, {
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(getBlob.status, 200);
    assert.deepEqual(new Uint8Array(await getBlob.arrayBuffer()), blobBytes);
    const delBlob = await fetch(`${urlB}/api/delivery/v1/blobs/${blobId}`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` },
    });
    assert.equal(delBlob.status, 200);
    assert.equal((await fetch(`${urlA}/api/delivery/v1/blobs/${blobId}`, {
      headers: { authorization: `Bearer ${token}` },
    })).status, 404);
  } finally {
    await new Promise((r) => serverA.close(r));
    await new Promise((r) => serverB.close(r));
    await s3.close();
    await fs.close();
  }
});

test('Node <-> Rust cross-runtime interoperability over shared Firestore REST KVS + S3 + Rust TEE attestation', async (t) => {
  const rustBin = resolve('target/debug/send-relay-bin');
  if (!existsSync(rustBin)) {
    t.skip('send-relay-bin not built yet (build with `cargo build -p send-relay-bin`)');
    return;
  }

  const fs = await startMockFirestoreServer();
  const s3 = await startMockS3Server();

  // Start Node container (without RELAY_SIGNING_KEY_JWK so it initializes sys#receipt_signing_key in Firestore)
  const nodeServer = startContainerServer({
    port: 0,
    storageBackend: 'firestore',
    firestoreOptions: {
      projectId: 'sorane-interop',
      apiBaseUrl: fs.apiBaseUrl,
      getAccessToken: async () => 'owner',
    },
    s3Presign: s3.config,
    inlineEnvelopeMaxBytes: 128,
  });
  await new Promise((r) => nodeServer.once('listening', r));
  const nodeUrl = `http://127.0.0.1:${nodeServer.address().port}`;

  // Fetch Node's persisted receipt-issuer DID first so sys#receipt_signing_key is written to Firestore
  const nodeIssuer = (await (await fetch(`${nodeUrl}/api/delivery/v1/receipt-issuer`)).json()).issuer;

  // Pick a free ephemeral port for Rust relay
  const probe = createServer();
  await new Promise((r) => probe.listen(0, '127.0.0.1', r));
  const rustPort = probe.address().port;
  await new Promise((r) => probe.close(r));

  const rustProc = spawn(rustBin, [], {
    env: {
      ...process.env,
      PORT: String(rustPort),
      STORAGE_BACKEND: 'firestore',
      FIRESTORE_PROJECT_ID: 'sorane-interop',
      FIRESTORE_EMULATOR_HOST: fs.emulatorHost,
      S3_ENDPOINT: s3.config.endpoint,
      S3_BUCKET: s3.config.bucket,
      S3_ACCESS_KEY_ID: s3.config.accessKeyId,
      S3_SECRET_ACCESS_KEY: s3.config.secretAccessKey,
      S3_REGION: s3.config.region,
      S3_FORCE_PATH_STYLE: 'true',
      KVS_INLINE_ENVELOPE_MAX_BYTES: '128',
      MAINTENANCE_AUTH_TOKEN: 'rust-maint-token',
      TEE_ATTESTATION_MODE: 'mock',
      TEE_IMAGE_DIGEST: 'sha256:deadbeefcafebabe',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const rustUrl = `http://127.0.0.1:${rustPort}`;

  try {
    // Wait for Rust relay /healthz
    let healthy = false;
    for (let i = 0; i < 40; i++) {
      try {
        const r = await fetch(`${rustUrl}/healthz`);
        if (r.ok) {
          const h = await r.json();
          assert.equal(h.storage, 'firestore');
          assert.equal(h.immutable, true);
          healthy = true;
          break;
        }
      } catch {
        // retry
      }
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(healthy, 'Rust relay failed to become healthy');

    // 1. Rust loaded the exact same signing key that Node initialized in Firestore!
    const rustIssuer = (await (await fetch(`${rustUrl}/api/delivery/v1/receipt-issuer`)).json()).issuer;
    assert.equal(rustIssuer, nodeIssuer, 'Node and Rust must share the same persisted receipt-issuer DID');

    // 2. Verify Rust TEE attestation binds relay_issuer_did and caller nonce
    const attNonce = 'attest-nonce-123456';
    const attRes = await fetch(`${rustUrl}/api/delivery/v1/attestation?nonce=${attNonce}`);
    assert.equal(attRes.status, 200);
    const att = await attRes.json();
    const expectedReportData = createHash('sha256')
      .update(`sorane.relay.attestation.v1:${rustIssuer}:${attNonce}`)
      .digest('hex');
    assert.equal(att.report_data_hex, expectedReportData);
    assert.equal(att.image_digest, 'sha256:deadbeefcafebabe');

    // 3. Register manifest + submit Claim Check envelope on NODE -> collect & ACK from RUST!
    const sender = await generateSigningKeyPair();
    const recipient = await generateSigningKeyPair();
    const recipEnc = await generateEncryptionKeyPair('#enc-interop');
    const recipBucket = await keyHashFromDid(recipient.did);
    const manifest = await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
      relays: [{ priority: 1, url: `${nodeUrl}/api/delivery/v1`, provider: 'node-gcp' }],
    });
    assert.equal(
      (await fetch(`${nodeUrl}/api/delivery/v1/manifests/${recipBucket}`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(manifest),
      })).status,
      200,
    );
    // Rust sees the manifest written by Node
    const rustManRes = await fetch(`${rustUrl}/api/delivery/v1/manifests/${recipBucket}`);
    assert.equal(rustManRes.status, 200);
    assert.equal((await rustManRes.json()).seq, 1);

    // Challenge issued by Node -> session created on Node -> consumed by Rust!
    const ch = await (await fetch(`${nodeUrl}/api/delivery/v1/challenge?recipient_bucket=${recipBucket}`)).json();
    const sig = await signChallengeResponse(recipient.privateJwk, ch.nonce, recipBucket);
    const sess = await (await fetch(`${nodeUrl}/api/delivery/v1/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ did: recipient.did, nonce: ch.nonce, sig }),
    })).json();
    assert.ok(sess.token.startsWith('sdd_sess_'));

    // Deliver large Claim Check envelope via Node
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'node-to-rust-doc',
      contentType: 'text/plain',
      payload: { text: 'Cross-runtime Node -> Firestore -> Rust Claim Check! '.repeat(10) },
    });
    await deliverEnvelopeToRelays(manifest, sealed);

    // Collect via Rust relay using Node-issued session token!
    const rustInbox = await fetch(`${rustUrl}/api/delivery/v1/inbox`, {
      headers: { authorization: `Bearer ${sess.token}` },
    });
    assert.equal(rustInbox.status, 200);
    const rustInboxJson = await rustInbox.json();
    assert.equal(rustInboxJson.items.length, 1);
    const opened = await openDeliveryEnvelope(rustInboxJson.items[0].envelope, {
      recipientPrivateJwk: recipEnc.privateJwk,
      recipientDid: recipient.did,
    });
    assert.equal(opened.payload.text, 'Cross-runtime Node -> Firestore -> Rust Claim Check! '.repeat(10));

    // Create thread on Node -> read & append message on Rust!
    const createThr = await fetch(`${nodeUrl}/api/delivery/v1/threads`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: 'thr_interop_01',
        procedure: 'gov-application',
        participants: [recipBucket],
        message_id: 'msg_0001',
        envelope: 'sdd1:initial',
      }),
    });
    assert.equal(createThr.status, 201);

    const rustThrGet = await fetch(`${rustUrl}/api/delivery/v1/threads?thread_id=thr_interop_01`, {
      headers: { authorization: `Bearer ${sess.token}` },
    });
    assert.equal(rustThrGet.status, 200);
    const rustThrJson = await rustThrGet.json();
    assert.equal(rustThrJson.thread.thread_id, 'thr_interop_01');
    assert.equal(rustThrJson.items.length, 1);

    const rustAppend = await fetch(`${rustUrl}/api/delivery/v1/threads/message`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: 'thr_interop_01',
        message_id: 'msg_0002',
        kind: 'acceptance',
        envelope: 'sdd1:accepted',
      }),
    });
    assert.equal(rustAppend.status, 201);
    assert.equal((await rustAppend.json()).thread.status, 'accepted');

    // Node sees the thread status updated by Rust via participant reverse index
    const nodeList = await (await fetch(`${nodeUrl}/api/delivery/v1/threads/list?status=accepted`, {
      headers: { authorization: `Bearer ${sess.token}` },
    })).json();
    assert.equal(nodeList.items.length, 1);
    assert.equal(nodeList.items[0].thread_id, 'thr_interop_01');

    // Verify graceful shutdown on SIGTERM
    const exitCode = await new Promise((resolveExit) => {
      rustProc.once('exit', (code) => resolveExit(code));
      rustProc.kill('SIGTERM');
    });
    assert.equal(exitCode, 0, 'Rust relay should exit cleanly on SIGTERM');
  } finally {
    if (!rustProc.killed) rustProc.kill('SIGKILL');
    await new Promise((r) => nodeServer.close(r));
    await s3.close();
    await fs.close();
  }
});
