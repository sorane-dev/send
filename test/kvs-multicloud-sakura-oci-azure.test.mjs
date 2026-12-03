// SPDX-License-Identifier: MIT OR Apache-2.0
// Phase 3 Multi-Cloud Tests:
//   - Sakura Cloud / On-Prem: Valkey RESP2 + Lua KvBackend (conformance + Node <-> Rust interop)
//   - OCI: OCI NoSQL Database REST KvBackend + RSA-SHA256 HTTP Signatures (conformance + Node <-> Rust interop)
//   - Azure: Cosmos DB for NoSQL KvBackend + Azure Blob Storage ObjectStore (conformance + Node <-> Rust interop)

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createVerify, generateKeyPairSync } from 'node:crypto';
import { existsSync } from 'node:fs';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createNetServer } from 'node:net';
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
import { createAzureBlobObjectStore } from '../worker/azure-blob-store.js';
import { createCosmosKvBackend, encodeCosmosDocId } from '../worker/cosmos-kv.js';
import { generateRelaySigningKey } from '../worker/delivery-relay.js';
import { createOciNoSqlKvBackend } from '../worker/oci-nosql-kv.js';
import { createValkeyKvBackend } from '../worker/valkey-kv.js';
import { startContainerServer } from '../deploy/container/server.mjs';

async function signChallengeResponse(privateJwk, nonce, bucket) {
  const bytes = await signCoseSign1(new TextEncoder().encode(`${nonce}:${bucket}`), privateJwk);
  return base64UrlEncodeBytes(bytes);
}

async function runKvConformance(name, kv) {
  assert.equal(await kv.putIfAbsent('k1', '_', 'v1', 1000, 2000), true, `${name}: putIfAbsent`);
  assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 1500, 3000), false, `${name}: conflict`);
  assert.equal((await kv.get('k1', '_', 1500))?.value, 'v1', `${name}: get live`);
  assert.equal(await kv.get('k1', '_', 2000), null, `${name}: get expired`);
  assert.equal(await kv.putIfAbsent('k1', '_', 'v2', 2000, 5000), true, `${name}: expired overwrite`);

  assert.equal(await kv.compareAndSwap('k1', '_', 99, 'bad', 2500), false, `${name}: stale rev`);
  assert.equal(await kv.compareAndSwap('k1', '_', 1, 'v3', 2500), true, `${name}: cas update`);
  assert.equal((await kv.get('k1', '_', 999_999))?.rev, 2, `${name}: ttl cleared`);

  assert.equal(await kv.putIfAbsent('chal#race', '_', '{"ok":true}', 1000, 9000), true);
  const race = await Promise.all([
    kv.getAndDelete('chal#race', '_', 1500),
    kv.getAndDelete('chal#race', '_', 1500),
    kv.getAndDelete('chal#race', '_', 1500),
  ]);
  assert.equal(race.filter(Boolean).length, 1, `${name}: getAndDelete at-most-once`);

  await kv.putIfAbsent('part#1', '0001#a', 'a', 1000, 9000);
  await kv.putIfAbsent('part#1', '0002#b', 'b', 1000, 1500);
  await kv.putIfAbsent('part#1', '0003#c', 'c', 1000, 9000);
  await kv.putIfAbsent('part#1', '0004#d', 'd', 1000, 9000);

  const asc = await kv.queryRange('part#1', { gteSk: '0001#a', lteSk: '0003#z', ascending: true, limit: 10 }, 2000);
  assert.deepEqual(asc.map((i) => i.value), ['a', 'c'], `${name}: asc range + ttl filter`);

  const gtLte = await kv.queryRange('part#1', { gtSk: '0001#a', lteSk: '0003#c', ascending: true, limit: 10 }, 2000);
  assert.deepEqual(gtLte.map((i) => i.value), ['c'], `${name}: gtSk + lteSk`);

  const desc = await kv.queryRange('part#1', { ascending: false, limit: 2 }, 2000);
  assert.deepEqual(desc.map((i) => i.value), ['d', 'c'], `${name}: desc limit`);

  assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: true, value: 1 });
  assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: true, value: 2 });
  assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 1000, 5000), { ok: false });
  assert.deepEqual(await kv.atomicAddBounded('cnt#1', '_', 1, 0, 2, 6000, 9000), { ok: true, value: 1 });

  assert.equal(await kv.putIfAbsent('del#1', '_', 'x', 1000), true);
  assert.equal(await kv.deleteIfRev('del#1', '_', 99), false);
  assert.equal(await kv.deleteIfRev('del#1', '_', 1), true);
  assert.equal(await kv.get('del#1', '_', 1000), null);
}

/** Shared Node <-> Rust cross-runtime interop harness for any KVS + ObjectStore pair. */
async function runNodeRustInterop({ storageLabel, nodeEnv, rustEnv, assertOffloaded }) {
  const binPath = resolve('target/debug/send-relay-bin');
  const relayKey = await generateRelaySigningKey();
  const relayKeyJson = JSON.stringify(relayKey.privateJwk);

  let nodeServer = null;
  let rustProc = null;
  try {
    nodeServer = startContainerServer({
      port: 0,
      storageBackend: storageLabel,
      env: {
        ...nodeEnv,
        STORAGE_BACKEND: storageLabel,
        RELAY_SIGNING_KEY_JWK: relayKeyJson,
        KVS_INLINE_ENVELOPE_MAX_BYTES: '128',
      },
    });
    await new Promise((r) => nodeServer.once('listening', r));
    const nodeUrl = `http://127.0.0.1:${nodeServer.address().port}`;
    const nodeHz = await (await fetch(`${nodeUrl}/healthz`)).json();
    assert.equal(nodeHz.storage, storageLabel);
    assert.equal(nodeHz.immutable, true);

    if (!existsSync(binPath)) return;

    const probe = createHttpServer();
    await new Promise((r) => probe.listen(0, '127.0.0.1', r));
    const rustPort = probe.address().port;
    await new Promise((r) => probe.close(r));
    const rustUrl = `http://127.0.0.1:${rustPort}`;

    rustProc = spawn(binPath, [], {
      env: {
        ...process.env,
        ...rustEnv,
        PORT: String(rustPort),
        RELAY_PUBLIC_URL: `${rustUrl}/api/delivery/v1`,
        STORAGE_BACKEND: storageLabel,
        RELAY_SIGNING_KEY_JWK: relayKeyJson,
        KVS_INLINE_ENVELOPE_MAX_BYTES: '128',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    let healthy = false;
    for (let i = 0; i < 60; i++) {
      try {
        const hz = await fetch(`${rustUrl}/healthz`);
        if (hz.ok) {
          const json = await hz.json();
          assert.equal(json.storage, storageLabel);
          assert.equal(json.immutable, true);
          healthy = true;
          break;
        }
      } catch {}
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(healthy, true, `Rust ${storageLabel} relay did not become healthy`);

    const recipient = await generateSigningKeyPair();
    const recipEnc = await generateEncryptionKeyPair();
    const recipBucket = await keyHashFromDid(recipient.did);
    const sender = await generateSigningKeyPair();

    const manifest = await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
      relays: [{ priority: 1, url: `${nodeUrl}/api/delivery/v1`, provider: storageLabel }],
    });
    assert.equal(
      (await fetch(`${nodeUrl}/api/delivery/v1/manifests/${recipBucket}`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(manifest),
      })).status,
      200,
    );
    const rustMan = await fetch(`${rustUrl}/api/delivery/v1/manifests/${recipBucket}`);
    assert.equal(rustMan.status, 200);
    assert.equal((await rustMan.json()).seq, 1);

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

    const textPayload = `Cross-runtime ${storageLabel} Claim Check! `.repeat(10);
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: `doc-${storageLabel}`,
      contentType: 'text/plain',
      payload: { text: textPayload },
    });
    await deliverEnvelopeToRelays(manifest, sealed);
    assertOffloaded();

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
    assert.equal(opened.payload.text, textPayload);

    const createThr = await fetch(`${nodeUrl}/api/delivery/v1/threads`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: `thr_${storageLabel}_01`,
        procedure: 'permit',
        participants: [recipBucket],
        message_id: 'msg_0001',
        envelope: 'sdd1:init',
      }),
    });
    assert.equal(createThr.status, 201);

    const rustAppend = await fetch(`${rustUrl}/api/delivery/v1/threads/message`, {
      method: 'POST',
      headers: { authorization: `Bearer ${sess.token}`, 'content-type': 'application/json' },
      body: JSON.stringify({
        thread_id: `thr_${storageLabel}_01`,
        message_id: 'msg_0002',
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

    const exitCode = await new Promise((resolveExit) => {
      rustProc.once('exit', (code) => resolveExit(code));
      rustProc.kill('SIGTERM');
    });
    assert.equal(exitCode, 0);
  } finally {
    if (rustProc && !rustProc.killed) rustProc.kill('SIGKILL');
    if (nodeServer) await new Promise((r) => nodeServer.close(r));
  }
}

async function startMockS3Server() {
  const objects = new Map();
  const server = createHttpServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const key = decodeURIComponent(url.pathname).replace(/^\/+/, '');
    if (req.method === 'PUT') {
      const chunks = [];
      for await (const c of req) chunks.push(c);
      objects.set(key, Buffer.concat(chunks));
      res.writeHead(200);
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
      objects.delete(key);
      res.writeHead(204);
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
    env: {
      S3_ENDPOINT: `http://127.0.0.1:${port}`,
      S3_REGION: 'jp-north-1',
      S3_BUCKET: 'mc-bucket',
      S3_ACCESS_KEY_ID: 'AK',
      S3_SECRET_ACCESS_KEY: 'SK',
      S3_FORCE_PATH_STYLE: 'true',
    },
    close: () => new Promise((r) => server.close(r)),
  };
}

/** Minimal in-process RESP2 server emulating Valkey Lua scripts (`-- sdd_kv:*`). */
async function startMockValkeyServer() {
  const items = new Map(); // itemKey -> { pk, sk, rev, val, exp }
  const idx = new Map(); // idxKey -> Set<sk>

  const respBulk = (s) => Buffer.concat([Buffer.from(`$${Buffer.byteLength(s)}\r\n`), Buffer.from(s), Buffer.from('\r\n')]);
  const respItem = (r) => Buffer.concat([
    Buffer.from('*5\r\n'),
    respBulk(r.pk),
    respBulk(r.sk),
    respBulk(String(r.rev)),
    respBulk(r.val),
    respBulk(r.exp !== undefined ? String(r.exp) : ''),
  ]);

  const parseCommand = (buf) => {
    if (buf.byteLength === 0 || buf[0] !== 42 /* * */) return null;
    const firstCr = buf.indexOf('\r\n');
    if (firstCr === -1) return null;
    const argc = Number.parseInt(buf.subarray(1, firstCr).toString('utf8'), 10);
    let pos = firstCr + 2;
    const args = [];
    for (let i = 0; i < argc; i++) {
      if (pos >= buf.byteLength || buf[pos] !== 36 /* $ */) return null;
      const cr = buf.indexOf('\r\n', pos);
      if (cr === -1) return null;
      const len = Number.parseInt(buf.subarray(pos + 1, cr).toString('utf8'), 10);
      const start = cr + 2;
      if (buf.byteLength < start + len + 2) return null;
      args.push(buf.subarray(start, start + len).toString('utf8'));
      pos = start + len + 2;
    }
    return { args, nextOffset: pos };
  };

  const handleEval = (args) => {
    const script = args[1];
    const nkeys = Number.parseInt(args[2], 10);
    const keys = args.slice(3, 3 + nkeys);
    const argv = args.slice(3 + nkeys);
    const op = script.split('\n')[0].trim();

    if (op === '-- sdd_kv:get') {
      const now = Number(argv[1]);
      const r = items.get(keys[0]);
      if (!r || (r.exp !== undefined && r.exp <= now)) {
        items.delete(keys[0]);
        idx.get(keys[1])?.delete(argv[0]);
        return Buffer.from('$-1\r\n');
      }
      return respItem(r);
    }
    if (op === '-- sdd_kv:put_if_absent') {
      const now = Number(argv[3]);
      const cur = items.get(keys[0]);
      if (cur && (cur.exp === undefined || cur.exp > now)) return Buffer.from(':0\r\n');
      const exp = argv[4] ? Number(argv[4]) : undefined;
      items.set(keys[0], { pk: argv[0], sk: argv[1], rev: 1, val: argv[2], exp });
      if (!idx.has(keys[1])) idx.set(keys[1], new Set());
      idx.get(keys[1]).add(argv[1]);
      return Buffer.from(':1\r\n');
    }
    if (op === '-- sdd_kv:cas') {
      const expRev = Number(argv[2]);
      const now = Number(argv[4]);
      const cur = items.get(keys[0]);
      const liveRev = cur && (cur.exp === undefined || cur.exp > now) ? cur.rev : null;
      const nextRev = expRev === 0 ? (liveRev === null ? 1 : null) : (liveRev === expRev ? expRev + 1 : null);
      if (nextRev === null) return Buffer.from(':0\r\n');
      const exp = argv[5] ? Number(argv[5]) : undefined;
      items.set(keys[0], { pk: argv[0], sk: argv[1], rev: nextRev, val: argv[3], exp });
      if (!idx.has(keys[1])) idx.set(keys[1], new Set());
      idx.get(keys[1]).add(argv[1]);
      return Buffer.from(':1\r\n');
    }
    if (op === '-- sdd_kv:get_and_delete') {
      const now = Number(argv[1]);
      const cur = items.get(keys[0]);
      items.delete(keys[0]);
      idx.get(keys[1])?.delete(argv[0]);
      if (!cur || (cur.exp !== undefined && cur.exp <= now)) return Buffer.from('$-1\r\n');
      return respItem(cur);
    }
    if (op === '-- sdd_kv:delete') {
      const d = items.delete(keys[0]) ? 1 : 0;
      idx.get(keys[1])?.delete(argv[0]);
      return Buffer.from(`:${d}\r\n`);
    }
    if (op === '-- sdd_kv:delete_if_rev') {
      const cur = items.get(keys[0]);
      if (!cur || cur.rev !== Number(argv[1])) return Buffer.from(':0\r\n');
      items.delete(keys[0]);
      idx.get(keys[1])?.delete(argv[0]);
      return Buffer.from(':1\r\n');
    }
    if (op === '-- sdd_kv:query_range') {
      const itemPrefix = argv[0];
      const minB = argv[1];
      const maxB = argv[2];
      const asc = argv[3] === '1';
      const limit = Number(argv[4]);
      const now = Number(argv[5]);
      let sks = [...(idx.get(keys[0]) ?? [])].filter((sk) => {
        const loOk = minB.startsWith('[') ? sk >= minB.slice(1) : minB.startsWith('(') ? sk > minB.slice(1) : true;
        const hiOk = maxB.startsWith('[') ? sk <= maxB.slice(1) : true;
        return loOk && hiOk;
      });
      sks.sort();
      if (!asc) sks.reverse();
      const out = [];
      for (const sk of sks) {
        const r = items.get(`${itemPrefix}${sk}`);
        if (r && (r.exp === undefined || r.exp > now)) {
          out.push(r);
          if (out.length >= limit) break;
        }
      }
      return Buffer.concat([Buffer.from(`*${out.length}\r\n`), ...out.map(respItem)]);
    }
    if (op === '-- sdd_kv:atomic_add_bounded') {
      const delta = Number(argv[2]);
      const minV = Number(argv[3]);
      const maxV = Number(argv[4]);
      const now = Number(argv[5]);
      const cur = items.get(keys[0]);
      let curRev = 0;
      let curVal = 0;
      if (cur && (cur.exp === undefined || cur.exp > now)) {
        curRev = cur.rev;
        try {
          curVal = JSON.parse(cur.val).value ?? 0;
        } catch {}
      }
      const nextVal = curVal + delta;
      if (nextVal < minV || nextVal > maxV) return Buffer.from('$-1\r\n');
      const exp = argv[6] ? Number(argv[6]) : undefined;
      items.set(keys[0], {
        pk: argv[0],
        sk: argv[1],
        rev: curRev + 1,
        val: JSON.stringify({ value: nextVal }),
        exp,
      });
      if (!idx.has(keys[1])) idx.set(keys[1], new Set());
      idx.get(keys[1]).add(argv[1]);
      return respBulk(String(nextVal));
    }
    return Buffer.from('-ERR unknown lua script\r\n');
  };

  const sockets = new Set();
  const server = createNetServer((socket) => {
    sockets.add(socket);
    let buf = Buffer.alloc(0);
    socket.on('data', (chunk) => {
      buf = buf.byteLength ? Buffer.concat([buf, chunk]) : chunk;
      while (true) {
        const parsed = parseCommand(buf);
        if (!parsed) break;
        buf = buf.subarray(parsed.nextOffset);
        const cmd = parsed.args[0]?.toUpperCase();
        if (cmd === 'AUTH' || cmd === 'SELECT') {
          socket.write('+OK\r\n');
        } else if (cmd === 'EVAL') {
          socket.write(handleEval(parsed.args));
        } else {
          socket.write('-ERR unsupported\r\n');
        }
      }
    });
    socket.on('close', () => sockets.delete(socket));
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    url: `valkey://:sakura-pass@127.0.0.1:${port}/0`,
    close: () => {
      for (const s of sockets) s.destroy();
      return new Promise((r) => server.close(r));
    },
  };
}

/** Mock OCI NoSQL REST API v20190828 server with optional RSA-SHA256 HTTP Signature verification. */
async function startMockOciServer(publicKeyPem = null) {
  const rows = new Map();
  let verSeq = 0;
  let verifiedRsaSignatures = 0;

  const readBody = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return Buffer.concat(chunks).toString('utf8');
  };

  const server = createHttpServer(async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(body));
    };
    const rawBody = await readBody(req);
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');

    if (publicKeyPem) {
      const auth = String(req.headers.authorization ?? '');
      const hdrsMatch = auth.match(/headers="([^"]+)"/);
      const sigMatch = auth.match(/signature="([^"]+)"/);
      assert.ok(hdrsMatch && sigMatch, 'OCI RSA HTTP Signature header missing');
      const signingStr = hdrsMatch[1]
        .split(' ')
        .map((h) => (h === '(request-target)' ? `(request-target): ${req.method.toLowerCase()} ${url.pathname}${url.search}` : `${h}: ${req.headers[h]}`))
        .join('\n');
      const verifier = createVerify('RSA-SHA256');
      verifier.update(signingStr);
      assert.equal(verifier.verify(publicKeyPem, sigMatch[1], 'base64'), true, 'Invalid OCI RSA signature');
      verifiedRsaSignatures++;
    }

    const keysFromQuery = () => {
      let pk = '';
      let sk = '';
      for (const val of url.searchParams.getAll('key')) {
        if (val.startsWith('pk:')) pk = val.slice(3);
        if (val.startsWith('sk:')) sk = val.slice(3);
      }
      return `${pk}\u0000${sk}`;
    };

    if (url.pathname.endsWith('/rows') && req.method === 'GET') {
      const entry = rows.get(keysFromQuery());
      if (!entry) return send(404, { code: 'NotFound' });
      return send(200, { value: structuredClone(entry.value), version: entry.version });
    }
    if (url.pathname.endsWith('/rows') && req.method === 'PUT') {
      const body = JSON.parse(rawBody);
      const val = body.value;
      const k = `${val.pk}\u0000${val.sk}`;
      const existing = rows.get(k);
      if (body.option === 'IF_ABSENT' && existing) return send(200, {});
      if (body.option === 'IF_VERSION' && (!existing || existing.version !== body.matchVersion)) return send(200, {});
      const version = `v${++verSeq}`;
      rows.set(k, { value: structuredClone(val), version });
      return send(200, { version });
    }
    if (url.pathname.endsWith('/rows') && req.method === 'DELETE') {
      const k = keysFromQuery();
      const existing = rows.get(k);
      if (!existing) return send(200, { isSuccess: false });
      const ifMatch = req.headers['if-match'];
      if (ifMatch && existing.version !== ifMatch) return send(200, { isSuccess: false });
      rows.delete(k);
      return send(200, { isSuccess: true });
    }
    if (url.pathname.endsWith('/query') && req.method === 'POST') {
      const body = JSON.parse(rawBody);
      const vars = body.variables ?? {};
      const targetPk = vars.$pk;
      const desc = String(body.statement ?? '').includes('ORDER BY sk DESC');
      let out = [...rows.values()]
        .map((e) => structuredClone(e.value))
        .filter((v) => {
          if (v.pk !== targetPk) return false;
          if (vars.$gte !== undefined && v.sk < vars.$gte) return false;
          if (vars.$gt !== undefined && v.sk <= vars.$gt) return false;
          if (vars.$lte !== undefined && v.sk > vars.$lte) return false;
          return true;
        });
      out.sort((a, b) => {
        const cmp = a.sk < b.sk ? -1 : a.sk > b.sk ? 1 : 0;
        return desc ? -cmp : cmp;
      });
      return send(200, { items: out });
    }
    return send(404, { code: 'NotFound' });
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    endpoint: `http://127.0.0.1:${port}`,
    verifiedRsaSignatures: () => verifiedRsaSignatures,
    close: () => new Promise((r) => server.close(r)),
  };
}

/** Mock Azure Cosmos DB for NoSQL + Azure Blob Storage server. */
async function startMockAzureServers() {
  const docs = new Map(); // `${pk}\0${id}` -> doc
  let etagSeq = 0;
  const blobs = new Map();

  const readBuf = async (req) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    return Buffer.concat(chunks);
  };

  const cosmosServer = createHttpServer(async (req, res) => {
    const send = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(body !== undefined ? JSON.stringify(body) : '');
    };
    const auth = decodeURIComponent(String(req.headers.authorization ?? ''));
    if (!auth.startsWith('type=master&ver=1.0&sig=')) {
      return send(401, { code: 'Unauthorized' });
    }
    const pkArr = JSON.parse(String(req.headers['x-ms-documentdb-partitionkey'] ?? '[]'));
    const pk = pkArr[0] ?? '';
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const raw = (await readBuf(req)).toString('utf8');

    if (req.method === 'POST' && url.pathname.endsWith('/docs')) {
      const body = JSON.parse(raw);
      if (String(req.headers['x-ms-documentdb-isquery'] ?? '').toLowerCase() === 'true') {
        const params = new Map((body.parameters ?? []).map((p) => [p.name, p.value]));
        const desc = String(body.query ?? '').includes('ORDER BY c.sk DESC');
        let list = [...docs.values()]
          .filter((d) => {
            if (d.pk !== pk) return false;
            if (params.has('@gte') && d.sk < params.get('@gte')) return false;
            if (params.has('@gt') && d.sk <= params.get('@gt')) return false;
            if (params.has('@lte') && d.sk > params.get('@lte')) return false;
            return true;
          })
          .map((d) => structuredClone(d));
        list.sort((a, b) => {
          const cmp = a.sk < b.sk ? -1 : a.sk > b.sk ? 1 : 0;
          return desc ? -cmp : cmp;
        });
        return send(200, { Documents: list });
      }
      const key = `${pk}\u0000${body.id}`;
      if (docs.has(key)) return send(409, { code: 'Conflict' });
      const stored = { ...body, _etag: `"etag-${++etagSeq}"` };
      docs.set(key, stored);
      return send(201, stored);
    }

    const docMatch = url.pathname.match(/\/docs\/([^/]+)$/);
    if (docMatch) {
      const id = decodeURIComponent(docMatch[1]);
      const key = `${pk}\u0000${id}`;
      const existing = docs.get(key);
      if (req.method === 'GET') {
        if (!existing) return send(404, { code: 'NotFound' });
        return send(200, structuredClone(existing));
      }
      if (req.method === 'PUT') {
        if (!existing) return send(404, { code: 'NotFound' });
        if (req.headers['if-match'] && existing._etag !== req.headers['if-match']) {
          return send(412, { code: 'PreconditionFailed' });
        }
        const stored = { ...JSON.parse(raw), _etag: `"etag-${++etagSeq}"` };
        docs.set(key, stored);
        return send(200, stored);
      }
      if (req.method === 'DELETE') {
        if (!existing) return send(404, { code: 'NotFound' });
        if (req.headers['if-match'] && existing._etag !== req.headers['if-match']) {
          return send(412, { code: 'PreconditionFailed' });
        }
        docs.delete(key);
        return send(204);
      }
    }
    return send(404, { code: 'NotFound' });
  });

  const blobServer = createHttpServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    const auth = String(req.headers.authorization ?? '');
    const hasSas = url.searchParams.has('sig');
    if (!hasSas && !auth.startsWith('SharedKey azureacct:')) {
      res.writeHead(403);
      res.end();
      return;
    }
    const key = decodeURIComponent(url.pathname).replace(/^\/+/, '');
    if (req.method === 'PUT') {
      assert.equal(req.headers['x-ms-blob-type'], 'BlockBlob');
      blobs.set(key, await readBuf(req));
      res.writeHead(201);
      res.end();
      return;
    }
    if (req.method === 'GET') {
      const val = blobs.get(key);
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
      const ok = blobs.delete(key);
      res.writeHead(ok ? 202 : 404);
      res.end();
      return;
    }
    res.writeHead(405);
    res.end();
  });

  await new Promise((r) => cosmosServer.listen(0, '127.0.0.1', r));
  await new Promise((r) => blobServer.listen(0, '127.0.0.1', r));
  return {
    cosmosEndpoint: `http://127.0.0.1:${cosmosServer.address().port}`,
    blobEndpoint: `http://127.0.0.1:${blobServer.address().port}`,
    blobs,
    close: async () => {
      await new Promise((r) => cosmosServer.close(r));
      await new Promise((r) => blobServer.close(r));
    },
  };
}

test('Cloud #3 (Sakura / On-Prem): Valkey Lua KvBackend conformance and Node <-> Rust interop', async () => {
  const valkey = await startMockValkeyServer();
  const s3 = await startMockS3Server();
  try {
    const kv = createValkeyKvBackend({ url: valkey.url, keyPrefix: 'conf' });
    try {
      await runKvConformance('ValkeyLua', kv);
    } finally {
      kv.close();
    }

    const commonEnv = {
      VALKEY_URL: valkey.url,
      VALKEY_KEY_PREFIX: 'sdd_kv',
      ...s3.env,
    };
    await runNodeRustInterop({
      storageLabel: 'valkey',
      nodeEnv: commonEnv,
      rustEnv: commonEnv,
      assertOffloaded: () => assert.ok([...s3.objects.keys()].some((k) => k.includes('envelopes/'))),
    });
  } finally {
    await s3.close();
    await valkey.close();
  }
});

test('Cloud #4 (OCI): OCI NoSQL REST KvBackend (with RSA-SHA256 HTTP Signatures) and Node <-> Rust interop', async () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const ociSigned = await startMockOciServer(publicKey);
  try {
    const kv = createOciNoSqlKvBackend({
      endpoint: ociSigned.endpoint,
      compartmentId: 'ocid1.compartment.oc1..conf',
      tableName: 'sdd_kv',
      rsaAuth: {
        tenancyOcid: 'ocid1.tenancy.oc1..t',
        userOcid: 'ocid1.user.oc1..u',
        fingerprint: 'aa:bb:cc',
        privateKeyPem: privateKey,
      },
    });
    await runKvConformance('OciNoSqlRsa', kv);
    assert.ok(ociSigned.verifiedRsaSignatures() > 15, 'OCI RSA-SHA256 signatures must be verified on every request');
  } finally {
    await ociSigned.close();
  }

  const oci = await startMockOciServer(null);
  const s3 = await startMockS3Server();
  try {
    const commonEnv = {
      OCI_NOSQL_ENDPOINT: oci.endpoint,
      OCI_COMPARTMENT_ID: 'ocid1.compartment.oc1..interop',
      OCI_NOSQL_TABLE: 'sdd_kv',
      OCI_NOSQL_AUTH_TOKEN: 'oci-bearer-tok',
      ...s3.env,
    };
    await runNodeRustInterop({
      storageLabel: 'oci',
      nodeEnv: commonEnv,
      rustEnv: commonEnv,
      assertOffloaded: () => assert.ok([...s3.objects.keys()].some((k) => k.includes('envelopes/'))),
    });
  } finally {
    await s3.close();
    await oci.close();
  }
});

test('Cloud #5 (Azure): Cosmos DB KvBackend + Azure Blob ObjectStore (SharedKey & SAS) and Node <-> Rust interop', async () => {
  const azure = await startMockAzureServers();
  const masterKey = Buffer.from('0123456789abcdef0123456789abcdef').toString('base64');
  try {
    assert.equal(await encodeCosmosDocId('0001#abc'), Buffer.from('0001#abc').toString('base64url'));

    const kv = createCosmosKvBackend({
      endpoint: azure.cosmosEndpoint,
      databaseId: 'send',
      containerId: 'sdd_kv',
      masterKey,
    });
    await runKvConformance('AzureCosmos', kv);

    // Verify Azure Blob ObjectStore with both SharedKey and SAS token
    const blobShared = createAzureBlobObjectStore({
      endpoint: azure.blobEndpoint,
      container: 'send-blobs',
      accountName: 'azureacct',
      accountKey: masterKey,
    });
    await blobShared.put('test/shared.bin', new Uint8Array([1, 2, 3, 4]));
    assert.deepEqual(await blobShared.get('test/shared.bin'), new Uint8Array([1, 2, 3, 4]));
    await blobShared.delete('test/shared.bin');
    assert.equal(await blobShared.get('test/shared.bin'), null);

    const blobSas = createAzureBlobObjectStore({
      endpoint: azure.blobEndpoint,
      container: 'send-blobs',
      sasToken: 'sv=2023-11-03&sig=mocksas',
    });
    await blobSas.put('test/sas.bin', new Uint8Array([9, 8, 7]));
    assert.deepEqual(await blobSas.get('test/sas.bin'), new Uint8Array([9, 8, 7]));
    await blobSas.delete('test/sas.bin');

    // Cross-runtime Node <-> Rust using Cosmos DB + Azure Blob Storage (zero S3!)
    const azureEnv = {
      COSMOS_ENDPOINT: azure.cosmosEndpoint,
      COSMOS_DATABASE: 'send',
      COSMOS_CONTAINER: 'sdd_kv',
      COSMOS_KEY: masterKey,
      AZURE_STORAGE_ENDPOINT: azure.blobEndpoint,
      AZURE_STORAGE_ACCOUNT: 'azureacct',
      AZURE_STORAGE_ACCOUNT_KEY: masterKey,
      AZURE_STORAGE_CONTAINER: 'send-blobs',
    };
    await runNodeRustInterop({
      storageLabel: 'cosmos',
      nodeEnv: azureEnv,
      rustEnv: azureEnv,
      assertOffloaded: () => assert.ok([...azure.blobs.keys()].some((k) => k.includes('envelopes/'))),
    });
  } finally {
    await azure.close();
  }
});
