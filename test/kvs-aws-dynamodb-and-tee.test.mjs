// SPDX-License-Identifier: MIT OR Apache-2.0
// Phase 2 tests: Zero-dep AWS DynamoDB SigV4 KvBackend (Node & Rust byte-compatible),
// Node <-> Rust DynamoDB + S3 interop, and Rust Confidential Space OIDC + Cloud KMS key unwrap.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { resolve } from 'node:path';
import test from 'node:test';

import { deliverEnvelopeToRelays } from '../protocol/delivery-client.js';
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
import { createDynamoDbKvBackend } from '../worker/dynamodb-kv.js';
import { startContainerServer } from '../deploy/container/server.mjs';

async function signChallengeResponse(privateJwk, nonce, bucket) {
  const bytes = await signCoseSign1(new TextEncoder().encode(`${nonce}:${bucket}`), privateJwk);
  return base64UrlEncodeBytes(bytes);
}

/**
 * Minimal in-process Amazon DynamoDB JSON 1.0 mock server supporting:
 * GetItem, PutItem (with ConditionExpression), UpdateItem (SET / REMOVE + ConditionExpression),
 * DeleteItem (ReturnValues: ALL_OLD + ConditionExpression), and Query (KeyConditionExpression,
 * ScanIndexForward, Limit + ExclusiveStartKey pagination). Also validates AWS SigV4 headers.
 */
async function startMockDynamoDbServer() {
  const tables = new Map(); // tableName -> Map<pk, Map<sk, item>>
  let seenSessionToken = false;
  const getTable = (name) => {
    let t = tables.get(name);
    if (!t) {
      t = new Map();
      tables.set(name, t);
    }
    return t;
  };
  const readJson = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
  };

  const server = createServer(async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/x-amz-json-1.0' });
      res.end(JSON.stringify(body));
    };
    try {
      const auth = String(req.headers.authorization ?? '');
      if (!auth.startsWith('AWS4-HMAC-SHA256 ') || !auth.includes('/dynamodb/aws4_request')) {
        return send(403, { __type: 'UnrecognizedClientException', message: 'Missing/invalid SigV4' });
      }
      if (req.headers['x-amz-security-token']) {
        seenSessionToken = true;
      }
      const target = String(req.headers['x-amz-target'] ?? '');
      const action = target.replace(/^DynamoDB_20120810\./, '');
      const body = await readJson(req);
      const table = getTable(body.TableName ?? 'sdd_kv');

      if (action === 'GetItem') {
        const pk = body.Key?.pk?.S;
        const sk = body.Key?.sk?.S;
        const item = table.get(pk)?.get(sk);
        return send(200, item ? { Item: structuredClone(item) } : {});
      }

      if (action === 'PutItem') {
        const item = body.Item;
        const pk = item?.pk?.S;
        const sk = item?.sk?.S;
        let part = table.get(pk);
        const existing = part?.get(sk);
        const cond = String(body.ConditionExpression ?? '');
        if (cond.includes('attribute_not_exists(pk)')) {
          const nowMs = Number(body.ExpressionAttributeValues?.[':now']?.N ?? 0);
          const existingExp = existing?.expires_at_ms?.N !== undefined
            ? Number(existing.expires_at_ms.N)
            : undefined;
          const isExpired = existingExp !== undefined && existingExp <= nowMs;
          if (existing && !isExpired) {
            return send(400, {
              __type: 'com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException',
              message: 'The conditional request failed',
            });
          }
        }
        if (!part) {
          part = new Map();
          table.set(pk, part);
        }
        part.set(sk, structuredClone(item));
        return send(200, {});
      }

      if (action === 'UpdateItem') {
        const pk = body.Key?.pk?.S;
        const sk = body.Key?.sk?.S;
        const part = table.get(pk);
        const existing = part?.get(sk);
        const cond = String(body.ConditionExpression ?? '');
        const vals = body.ExpressionAttributeValues ?? {};
        if (cond.includes('rev = :exp')) {
          const expRev = Number(vals[':exp']?.N);
          const nowMs = Number(vals[':now']?.N ?? 0);
          const curRev = existing?.rev?.N !== undefined ? Number(existing.rev.N) : undefined;
          const curExp = existing?.expires_at_ms?.N !== undefined ? Number(existing.expires_at_ms.N) : undefined;
          const live = existing && (curExp === undefined || curExp > nowMs);
          if (!live || curRev !== expRev) {
            return send(400, {
              __type: 'com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException',
              message: 'The conditional request failed',
            });
          }
        }
        const next = structuredClone(existing);
        next.val = structuredClone(vals[':val']);
        next.rev = structuredClone(vals[':next_rev']);
        const expr = String(body.UpdateExpression ?? '');
        if (expr.includes('REMOVE expires_at_ms')) {
          delete next.expires_at_ms;
          delete next.ttl;
        } else {
          if (vals[':exp_ms']) next.expires_at_ms = structuredClone(vals[':exp_ms']);
          if (vals[':ttl']) next.ttl = structuredClone(vals[':ttl']);
        }
        part.set(sk, next);
        return send(200, {});
      }

      if (action === 'DeleteItem') {
        const pk = body.Key?.pk?.S;
        const sk = body.Key?.sk?.S;
        const part = table.get(pk);
        const existing = part?.get(sk);
        const cond = String(body.ConditionExpression ?? '');
        if (cond.includes('rev = :exp')) {
          const expRev = Number(body.ExpressionAttributeValues?.[':exp']?.N);
          const curRev = existing?.rev?.N !== undefined ? Number(existing.rev.N) : undefined;
          if (!existing || curRev !== expRev) {
            return send(400, {
              __type: 'com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException',
              message: 'The conditional request failed',
            });
          }
        }
        if (existing) {
          part.delete(sk);
          if (part.size === 0) table.delete(pk);
        }
        if (body.ReturnValues === 'ALL_OLD' && existing) {
          return send(200, { Attributes: structuredClone(existing) });
        }
        return send(200, {});
      }

      if (action === 'Query') {
        const vals = body.ExpressionAttributeValues ?? {};
        const pk = vals[':pk']?.S;
        const part = table.get(pk);
        let rows = part ? [...part.values()].map((i) => structuredClone(i)) : [];
        const kce = String(body.KeyConditionExpression ?? '');
        if (kce.includes('BETWEEN :gte AND :lte')) {
          const gte = vals[':gte'].S;
          const lte = vals[':lte'].S;
          rows = rows.filter((i) => i.sk.S >= gte && i.sk.S <= lte);
        } else if (kce.includes('sk >= :gte')) {
          const gte = vals[':gte'].S;
          rows = rows.filter((i) => i.sk.S >= gte);
        } else if (kce.includes('sk > :gt')) {
          const gt = vals[':gt'].S;
          rows = rows.filter((i) => i.sk.S > gt);
        } else if (kce.includes('sk <= :lte')) {
          const lte = vals[':lte'].S;
          rows = rows.filter((i) => i.sk.S <= lte);
        }
        const ascending = body.ScanIndexForward !== false;
        rows.sort((a, b) => {
          const cmp = a.sk.S < b.sk.S ? -1 : a.sk.S > b.sk.S ? 1 : 0;
          return ascending ? cmp : -cmp;
        });
        if (body.ExclusiveStartKey?.sk?.S !== undefined) {
          const startSk = body.ExclusiveStartKey.sk.S;
          const idx = rows.findIndex((i) => i.sk.S === startSk);
          if (idx >= 0) rows = rows.slice(idx + 1);
        }
        const limit = typeof body.Limit === 'number' ? body.Limit : rows.length;
        const page = rows.slice(0, limit);
        const last = rows.length > limit ? page[page.length - 1] : undefined;
        return send(200, {
          Items: page,
          ...(last ? { LastEvaluatedKey: { pk: last.pk, sk: last.sk } } : {}),
        });
      }

      return send(400, { __type: 'UnknownOperationException', message: `Unknown action ${action}` });
    } catch (err) {
      return send(500, { message: err instanceof Error ? err.message : String(err) });
    }
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    endpoint: `http://127.0.0.1:${port}`,
    hasSeenSessionToken: () => seenSessionToken,
    close: () => new Promise((r) => server.close(r)),
  };
}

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
    objects,
    config: {
      endpoint: `http://127.0.0.1:${port}`,
      region: 'ap-northeast-1',
      bucket: 'aws-test-bucket',
      accessKeyId: 'AKIATEST',
      secretAccessKey: 'SECRETKEYTEST',
      forcePathStyle: true,
    },
    close: () => new Promise((r) => server.close(r)),
  };
}

/**
 * Mock Google Confidential Space OIDC token endpoint + GCP STS + Cloud KMS :decrypt server.
 */
async function startMockConfidentialSpaceAndKms(wrappedKeyPlaintext) {
  const expectedCiphertext = Buffer.from(`kms-wrapped:${wrappedKeyPlaintext}`, 'utf8').toString('base64');
  let kmsDecryptCalls = 0;
  let stsExchangeCalls = 0;

  const readJson = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
  };

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const send = (status, body, contentType = 'application/json') => {
      res.writeHead(status, { 'content-type': contentType });
      res.end(typeof body === 'string' ? body : JSON.stringify(body));
    };
    const body = await readJson(req);

    if (req.method === 'POST' && url.pathname === '/tee/v1/token') {
      const header = base64UrlEncodeBytes(Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })));
      const claims = base64UrlEncodeBytes(
        Buffer.from(
          JSON.stringify({
            iss: 'https://confidentialcomputing.googleapis.com',
            aud: body.audience,
            eat_nonce: body.nonces ?? [],
            swname: 'CONFIDENTIAL_SPACE',
            dbgstat: 'disabled',
          }),
        ),
      );
      return send(200, `${header}.${claims}.mock_sig`, 'text/plain');
    }

    if (req.method === 'POST' && url.pathname === '/sts/v1/token') {
      stsExchangeCalls++;
      if (body.grantType !== 'urn:ietf:params:oauth:grant-type:token-exchange' || !body.subjectToken) {
        return send(400, { error: 'invalid_request' });
      }
      return send(200, {
        access_token: 'ya29.tee-wif-attested-token',
        issued_token_type: 'urn:ietf:params:oauth:token-type:access_token',
        token_type: 'Bearer',
        expires_in: 3600,
      });
    }

    if (req.method === 'POST' && url.pathname.endsWith(':decrypt')) {
      kmsDecryptCalls++;
      if (req.headers.authorization !== 'Bearer ya29.tee-wif-attested-token') {
        return send(403, { error: { code: 403, message: 'Missing WIF attested token' } });
      }
      if (body.ciphertext !== expectedCiphertext) {
        return send(400, { error: { code: 400, message: 'Ciphertext mismatch' } });
      }
      return send(200, {
        plaintext: Buffer.from(wrappedKeyPlaintext, 'utf8').toString('base64'),
      });
    }

    return send(404, { error: 'not_found', path: url.pathname });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  return {
    teeTokenEndpoint: `${base}/tee/v1/token`,
    stsEndpoint: `${base}/sts/v1/token`,
    kmsApiBase: `${base}/kms/v1`,
    expectedCiphertext,
    stats: () => ({ kmsDecryptCalls, stsExchangeCalls }),
    close: () => new Promise((r) => server.close(r)),
  };
}

test('DynamoDB zero-dep SigV4 KvBackend passes full conformance suite', async () => {
  const ddb = await startMockDynamoDbServer();
  try {
    const kv = createDynamoDbKvBackend({
      tableName: 'sdd_kv',
      region: 'ap-northeast-1',
      endpoint: ddb.endpoint,
      credentials: {
        accessKeyId: 'AKIAEXAMPLE',
        secretAccessKey: 'SECRETEXAMPLE',
        sessionToken: 'SESSIONTOKENEXAMPLE',
      },
    });

    // 1. putIfAbsent + read-time TTL expiry overwrite
    assert.equal(await kv.putIfAbsent('k1', '_', 'v1', 1000, 2000), true);
    assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 1500, 3000), false);
    assert.equal((await kv.get('k1', '_', 1500))?.value, 'v1');
    assert.equal(await kv.get('k1', '_', 2000), null);
    assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 2000, 5000), true);
    assert.equal(ddb.hasSeenSessionToken(), true, 'x-amz-security-token must be signed & sent');

    // 2. compareAndSwap + removing TTL
    const cur = await kv.get('k1', '_', 2500);
    assert.equal(cur?.rev, 1);
    assert.equal(await kv.compareAndSwap('k1', '_', 99, 'bad', 2500), false);
    assert.equal(await kv.compareAndSwap('k1', '_', 1, 'v3', 2500), true);
    assert.equal((await kv.get('k1', '_', 999_999))?.value, 'v3', 'TTL removed on CAS without expiresAtMs');

    // 3. Atomic getAndDelete race (single DeleteItem ReturnValues=ALL_OLD)
    assert.equal(await kv.putIfAbsent('chal#race', '_', '{"ok":true}', 1000, 9000), true);
    const race = await Promise.all([
      kv.getAndDelete('chal#race', '_', 1500),
      kv.getAndDelete('chal#race', '_', 1500),
      kv.getAndDelete('chal#race', '_', 1500),
    ]);
    assert.equal(race.filter(Boolean).length, 1);

    // 4. queryRange (ascending, descending, BETWEEN, gtSk+lteSk, read-time TTL filter)
    await kv.putIfAbsent('part#1', '0001#a', 'a', 1000, 9000);
    await kv.putIfAbsent('part#1', '0002#b', 'b', 1000, 1500); // expired at 2000
    await kv.putIfAbsent('part#1', '0003#c', 'c', 1000, 9000);
    await kv.putIfAbsent('part#1', '0004#d', 'd', 1000, 9000);

    const asc = await kv.queryRange('part#1', { gteSk: '0001#a', lteSk: '0003#z', ascending: true, limit: 10 }, 2000);
    assert.deepEqual(asc.map((i) => i.value), ['a', 'c']);

    const gtLte = await kv.queryRange('part#1', { gtSk: '0001#a', lteSk: '0003#c', ascending: true, limit: 10 }, 2000);
    assert.deepEqual(gtLte.map((i) => i.value), ['c']);

    const desc = await kv.queryRange('part#1', { ascending: false, limit: 2 }, 2000);
    assert.deepEqual(desc.map((i) => i.value), ['d', 'c']);

    // 5. atomicAddBounded + expiry reset
    assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: true, value: 1 });
    assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: true, value: 2 });
    assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: false });
    assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 6000, 9000), { ok: true, value: 1 });

    // 6. deleteIfRev
    assert.equal(await kv.putIfAbsent('del#1', '_', 'x', 1000), true);
    assert.equal(await kv.deleteIfRev('del#1', '_', 99), false);
    assert.equal(await kv.deleteIfRev('del#1', '_', 1), true);
    assert.equal(await kv.get('del#1', '_', 1000), null);
  } finally {
    await ddb.close();
  }
});

test('Node <-> Rust interoperability over shared DynamoDB + S3, plus Rust Confidential Space OIDC & Cloud KMS unwrap', async (t) => {
  const binPath = resolve('target/debug/send-relay-bin');
  if (!existsSync(binPath)) {
    t.skip(`Rust binary not built at ${binPath}; run cargo build -p send-relay-bin`);
    return;
  }

  const ddb = await startMockDynamoDbServer();
  const s3 = await startMockS3Server();
  const relayKey = await generateRelaySigningKey();
  const relayKeyJson = JSON.stringify(relayKey.privateJwk);
  const teeMock = await startMockConfidentialSpaceAndKms(relayKeyJson);

  let nodeServer = null;
  let rustProc = null;

  try {
    // Start Node container backed by DynamoDB + S3
    nodeServer = startContainerServer({
      port: 0,
      storageBackend: 'dynamodb',
      env: {
        STORAGE_BACKEND: 'dynamodb',
        DYNAMODB_TABLE: 'sdd_kv',
        DYNAMODB_REGION: 'ap-northeast-1',
        DYNAMODB_ENDPOINT: ddb.endpoint,
        AWS_ACCESS_KEY_ID: 'AKIATEST',
        AWS_SECRET_ACCESS_KEY: 'SECRETKEYTEST',
        AWS_SESSION_TOKEN: 'SESSIONTEST',
        RELAY_SIGNING_KEY_JWK: relayKeyJson,
        KVS_INLINE_ENVELOPE_MAX_BYTES: '128',
      },
      s3Presign: s3.config,
    });
    await new Promise((r) => nodeServer.once('listening', r));
    const nodeUrl = `http://127.0.0.1:${nodeServer.address().port}`;
    const nodeHz = await (await fetch(`${nodeUrl}/healthz`)).json();
    assert.equal(nodeHz.storage, 'dynamodb');
    assert.equal(nodeHz.immutable, true);

    // Pick ephemeral port for Rust relay
    const probe = createServer();
    await new Promise((r) => probe.listen(0, '127.0.0.1', r));
    const rustPort = probe.address().port;
    await new Promise((r) => probe.close(r));
    const rustUrl = `http://127.0.0.1:${rustPort}`;

    // Spawn Rust relay backed by SAME DynamoDB + S3, with Confidential Space OIDC + Cloud KMS unwrap
    rustProc = spawn(binPath, [], {
    env: {
      ...process.env,
      PORT: String(rustPort),
      RELAY_PUBLIC_URL: `${rustUrl}/api/delivery/v1`,
      STORAGE_BACKEND: 'dynamodb',
      DYNAMODB_TABLE: 'sdd_kv',
      DYNAMODB_REGION: 'ap-northeast-1',
      DYNAMODB_ENDPOINT: ddb.endpoint,
      AWS_ACCESS_KEY_ID: 'AKIATEST',
      AWS_SECRET_ACCESS_KEY: 'SECRETKEYTEST',
      AWS_SESSION_TOKEN: 'SESSIONTEST',
      S3_ENDPOINT: s3.config.endpoint,
      S3_REGION: s3.config.region,
      S3_BUCKET: s3.config.bucket,
      S3_ACCESS_KEY_ID: s3.config.accessKeyId,
      S3_SECRET_ACCESS_KEY: s3.config.secretAccessKey,
      S3_FORCE_PATH_STYLE: 'true',
      KVS_INLINE_ENVELOPE_MAX_BYTES: '128',
      TEE_ATTESTATION_MODE: 'confidential-space',
      TEE_ATTESTATION_ENDPOINT: teeMock.teeTokenEndpoint,
      TEE_ATTESTATION_AUDIENCE: 'https://send.sorane.dev/attest',
      TEE_PLATFORM: 'amd_sev_snp',
      TEE_IMAGE_DIGEST: 'sha256:abcdef0123456789',
      TEE_KEY_PROVIDER: 'gcp-kms',
      TEE_WIF_AUDIENCE: '//iam.googleapis.com/projects/123/locations/global/workloadIdentityPools/p/providers/cs',
      TEE_KMS_KEY_RESOURCE: 'projects/demo/locations/global/keyRings/send/cryptoKeys/relay-key',
      TEE_STS_ENDPOINT: teeMock.stsEndpoint,
      TEE_KMS_API_BASE: teeMock.kmsApiBase,
      RELAY_SIGNING_KEY_CIPHERTEXT_B64: teeMock.expectedCiphertext,
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });

    let healthy = false;
    for (let i = 0; i < 60; i++) {
      try {
        const hz = await fetch(`${rustUrl}/healthz`);
        if (hz.ok) {
          const json = await hz.json();
          assert.equal(json.storage, 'dynamodb');
          assert.equal(json.immutable, true);
          healthy = true;
          break;
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(healthy, true, 'Rust DynamoDB+TEE relay did not become healthy');

    // 1. Verify Cloud KMS attestation-gated key unwrapping produced identical issuer DID
    const nodeIssuer = await (await fetch(`${nodeUrl}/api/delivery/v1/receipt-issuer`)).json();
    const rustIssuer = await (await fetch(`${rustUrl}/api/delivery/v1/receipt-issuer`)).json();
    assert.equal(rustIssuer.issuer, relayKey.did);
    assert.equal(rustIssuer.issuer, nodeIssuer.issuer);
    assert.equal(teeMock.stats().stsExchangeCalls, 1);
    assert.equal(teeMock.stats().kmsDecryptCalls, 1);

    // 2. Verify Confidential Space OIDC attestation report binds issuer DID + caller nonce
    const attNonce = 'cs_nonce_2026_12_03';
    const attRes = await fetch(`${rustUrl}/api/delivery/v1/attestation?nonce=${attNonce}`);
    assert.equal(attRes.status, 200);
    const att = await attRes.json();
    assert.equal(att.platform, 'amd_sev_snp');
    assert.equal(att.image_digest, 'sha256:abcdef0123456789');
    const expectedReportData = createHash('sha256')
      .update(`sorane.relay.attestation.v1:${rustIssuer.issuer}:${attNonce}`)
      .digest('hex');
    assert.equal(att.report_data_hex, expectedReportData);
    const decodedJwt = Buffer.from(att.quote_b64u, 'base64url').toString('utf8');
    const jwtClaims = JSON.parse(Buffer.from(decodedJwt.split('.')[1], 'base64url').toString('utf8'));
    assert.deepEqual(jwtClaims.eat_nonce, [expectedReportData]);
    assert.equal(jwtClaims.dbgstat, 'disabled');

    // 3. Cross-runtime Node <-> Rust over shared DynamoDB + S3
    const recipient = await generateSigningKeyPair();
    const recipEnc = await generateEncryptionKeyPair();
    const recipBucket = await keyHashFromDid(recipient.did);
    const sender = await generateSigningKeyPair();

    const manifest = await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
      relays: [{ priority: 1, url: `${nodeUrl}/api/delivery/v1`, provider: 'node-aws' }],
    });
    const putMan = await fetch(`${nodeUrl}/api/delivery/v1/manifests/${recipBucket}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
    });
    assert.equal(putMan.status, 200);

    const rustMan = await fetch(`${rustUrl}/api/delivery/v1/manifests/${recipBucket}`);
    assert.equal(rustMan.status, 200);
    assert.equal((await rustMan.json()).seq, 1);

    // Session on Node -> authenticated on Rust
    const ch = await (await fetch(`${nodeUrl}/api/delivery/v1/challenge?recipient_bucket=${recipBucket}`)).json();
    const sig = await signChallengeResponse(recipient.privateJwk, ch.nonce, recipBucket);
    const sess = await (
      await fetch(`${nodeUrl}/api/delivery/v1/auth/session`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ did: recipient.did, nonce: ch.nonce, sig }),
      })
    ).json();
    assert.ok(sess.token.startsWith('sdd_sess_'));

    // Claim Check envelope submitted to Node -> offloaded to S3 -> read & decrypted via Rust
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'doc-ddb-interop',
      contentType: 'text/plain',
      payload: {
        text: 'Cross-runtime Node -> DynamoDB -> S3 -> Rust! '.repeat(10),
      },
    });
    await deliverEnvelopeToRelays(manifest, sealed);
    assert.ok([...s3.objects.keys()].some((k) => k.includes('envelopes/')));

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
    assert.equal(opened.payload.text, 'Cross-runtime Node -> DynamoDB -> S3 -> Rust! '.repeat(10));

    // Threads created on Node -> appended on Rust -> listed on Node
    const createThr = await fetch(`${nodeUrl}/api/delivery/v1/threads`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: 'thr_ddb_01',
        procedure: 'tax-filing',
        participants: [recipBucket],
        message_id: 'msg_1',
        envelope: 'sdd1:init',
      }),
    });
    assert.equal(createThr.status, 201);

    const rustAppend = await fetch(`${rustUrl}/api/delivery/v1/threads/message`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: 'thr_ddb_01',
        message_id: 'msg_2',
        kind: 'acceptance',
        envelope: 'sdd1:ok',
      }),
    });
    assert.equal(rustAppend.status, 201);
    assert.equal((await rustAppend.json()).thread.status, 'accepted');

    const nodeList = await (
      await fetch(`${nodeUrl}/api/delivery/v1/threads/list?status=accepted`, {
        headers: { authorization: `Bearer ${sess.token}` },
      })
    ).json();
    assert.equal(nodeList.items.length, 1);
    assert.equal(nodeList.items[0].thread_id, 'thr_ddb_01');

    // Clean SIGTERM exit
    const exitCode = await new Promise((resolveExit) => {
      rustProc.once('exit', (code) => resolveExit(code));
      rustProc.kill('SIGTERM');
    });
    assert.equal(exitCode, 0);
  } finally {
    if (rustProc && !rustProc.killed) rustProc.kill('SIGKILL');
    if (nodeServer) await new Promise((r) => nodeServer.close(r));
    await teeMock.close();
    await s3.close();
    await ddb.close();
  }
});

test('createAwsMetadataCredentialsProvider supports ECS container credentials, EC2 IMDSv2, caching, and error paths', async () => {
  const { createAwsMetadataCredentialsProvider } = await import('../worker/dynamodb-kv.js');

  // 1. ECS Container Credentials (relative URI + auth token + caching)
  let ecsCalls = 0;
  const ecsProvider = createAwsMetadataCredentialsProvider(
    {
      AWS_CONTAINER_CREDENTIALS_RELATIVE_URI: '/v2/credentials/test-guid',
      AWS_CONTAINER_AUTHORIZATION_TOKEN: 'ecs-secret-token',
    },
    async (url, init) => {
      ecsCalls += 1;
      assert.equal(String(url), 'http://169.254.170.2/v2/credentials/test-guid');
      assert.equal(init?.headers?.authorization, 'ecs-secret-token');
      return new Response(JSON.stringify({
        AccessKeyId: 'ASIAECS1',
        SecretAccessKey: 'SECRET_ECS_1',
        Token: 'TOK_ECS_1',
        Expiration: new Date(Date.now() + 3600_000).toISOString(),
      }), { status: 200 });
    },
  );
  const c1 = await ecsProvider();
  const c2 = await ecsProvider();
  assert.equal(ecsCalls, 1, 'second call should use cached ECS credentials');
  assert.equal(c1.accessKeyId, 'ASIAECS1');
  assert.equal(c2.sessionToken, 'TOK_ECS_1');

  // 2. ECS error paths (HTTP 500 & missing fields)
  const ecsFailHttp = createAwsMetadataCredentialsProvider(
    { AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://127.0.0.1:9999/creds' },
    async () => new Response('err', { status: 500 }),
  );
  await assert.rejects(() => ecsFailHttp(), /fetch failed \(500\)/);

  const ecsFailMissing = createAwsMetadataCredentialsProvider(
    { AWS_CONTAINER_CREDENTIALS_FULL_URI: 'http://127.0.0.1:9999/creds' },
    async () => new Response(JSON.stringify({ AccessKeyId: 'ONLY_ID' }), { status: 200 }),
  );
  await assert.rejects(() => ecsFailMissing(), /missing AccessKeyId\/SecretAccessKey/);

  // 3. EC2 IMDSv2 full flow + caching
  const imdsCalls = [];
  const imdsProvider = createAwsMetadataCredentialsProvider({}, async (url, init) => {
    const u = String(url);
    imdsCalls.push(u);
    if (u.endsWith('/latest/api/token')) {
      assert.equal(init?.method, 'PUT');
      return new Response('imds-token-1', { status: 200 });
    }
    if (u.endsWith('/iam/security-credentials/')) {
      assert.equal(init?.headers?.['x-aws-ec2-metadata-token'], 'imds-token-1');
      return new Response('sorane-relay-role\n', { status: 200 });
    }
    if (u.endsWith('/iam/security-credentials/sorane-relay-role')) {
      return new Response(JSON.stringify({
        AccessKeyId: 'ASIAIMDS1',
        SecretAccessKey: 'SECRET_IMDS_1',
        Token: 'TOK_IMDS_1',
        Expiration: new Date(Date.now() + 3600_000).toISOString(),
      }), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  });
  const ic1 = await imdsProvider();
  const ic2 = await imdsProvider();
  assert.equal(imdsCalls.length, 3);
  assert.equal(ic1.accessKeyId, 'ASIAIMDS1');
  assert.equal(ic2.sessionToken, 'TOK_IMDS_1');

  // 4. IMDSv2 error paths (token 403, role listing 404, empty role, creds 500, missing keys)
  await assert.rejects(
    () => createAwsMetadataCredentialsProvider({}, async () => new Response('', { status: 403 }))(),
    /IMDSv2 token fetch failed/,
  );
  await assert.rejects(
    () => createAwsMetadataCredentialsProvider({}, async (u) => (
      String(u).endsWith('/token') ? new Response('tok', { status: 200 }) : new Response('', { status: 404 })
    ))(),
    /IMDSv2 role listing failed/,
  );
  await assert.rejects(
    () => createAwsMetadataCredentialsProvider({}, async (u) => (
      String(u).endsWith('/token') ? new Response('tok', { status: 200 }) : new Response('   ', { status: 200 })
    ))(),
    /returned no IAM role/,
  );
  await assert.rejects(
    () => createAwsMetadataCredentialsProvider({}, async (u) => {
      if (String(u).endsWith('/token')) return new Response('tok', { status: 200 });
      if (String(u).endsWith('/security-credentials/')) return new Response('r1', { status: 200 });
      return new Response('', { status: 500 });
    })(),
    /IMDSv2 credentials fetch failed/,
  );
  await assert.rejects(
    () => createAwsMetadataCredentialsProvider({}, async (u) => {
      if (String(u).endsWith('/token')) return new Response('tok', { status: 200 });
      if (String(u).endsWith('/security-credentials/')) return new Response('r1', { status: 200 });
      return new Response(JSON.stringify({}), { status: 200 });
    })(),
    /IMDSv2 credentials missing/,
  );
});

