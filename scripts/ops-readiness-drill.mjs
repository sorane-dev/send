#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Operational readiness drill & streaming benchmark for soraneSend:
//   1. Concurrent load (parallel PQC submit -> paginated inbox -> decrypt -> ACK)
//   2. Credential rotation & instant revocation Fire Drill (KeySuccessionCert,
//      seq rollback rejection, HNDL X-Wing exclusivity, Profile E seq++ revocation)
//   3. SQLite crash & restart failure recovery (unacked envelope + manifest persistence)
//   4. Streaming chunked-AEAD multipart transfer benchmark (constant-memory local
//      file-backed S3 simulator by default, or live S3/R2 via --s3-endpoint/--s3-bucket)

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, openSync, readSync, rmSync, writeSync, closeSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import {
  createKeySuccessionCert,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  selectRecipientEncryptionAlgorithm,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  ackInboxEnvelopes,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  downloadBlobToWritable,
  exchangeDelegatedAuthSession,
  uploadEncryptedBlobChunksViaMultipart,
} from '../protocol/delivery-client.js';
import {
  grantAgentDelegationInManifest,
  revokeAgentDelegationInManifest,
} from '../protocol/agent-workflow.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryReceiptStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { createSqliteDeliveryRelayStore } from '../deploy/container/server.mjs';

function parseArgs(argv) {
  const opts = {
    concurrency: 32,
    blobMb: 32,
    chunkMb: null,
    s3Endpoint: null,
    s3Bucket: null,
    s3Region: 'auto',
    json: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--concurrency' && argv[i + 1]) opts.concurrency = Math.max(1, Number(argv[++i]));
    else if (arg === '--blob-mb' && argv[i + 1]) opts.blobMb = Math.max(1, Number(argv[++i]));
    else if (arg === '--chunk-mb' && argv[i + 1]) opts.chunkMb = Math.max(1, Number(argv[++i]));
    else if (arg === '--s3-endpoint' && argv[i + 1]) opts.s3Endpoint = argv[++i];
    else if (arg === '--s3-bucket' && argv[i + 1]) opts.s3Bucket = argv[++i];
    else if (arg === '--s3-region' && argv[i + 1]) opts.s3Region = argv[++i];
    else if (arg === '--json') opts.json = true;
  }
  if (!opts.chunkMb) {
    opts.chunkMb = opts.blobMb >= 1024 ? 16 : 4;
  }
  return opts;
}

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

async function publishManifestToRelay(relayBase, manifest, fetchImpl) {
  const kh = await keyHashFromDid(manifest.subject_did);
  const res = await fetchImpl(`${relayBase}/manifests/${kh}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  return res;
}

/**
 * Drill 1: Concurrent PQC delivery, paginated inbox collection, decryption, and ACK.
 */
export async function runConcurrentLoadDrill({ concurrency = 32 } = {}) {
  const store = createMemoryDeliveryRelayStore();
  const receiptStore = createMemoryReceiptStore();
  const relayBase = 'https://drill.sorane.test/api/delivery/v1';
  const relay = { priority: 1, url: relayBase, provider: 'cloudflare' };

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    return dispatchDeliveryRelay(req, store, { receiptStore });
  };

  const sender = await generateSigningKeyPair();
  const recipientSign = await generateSigningKeyPair();
  const recipientEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
  const recipientManifest = await createSignedManifest({
    rootPrivateJwk: recipientSign.privateJwk,
    rootPublicJwk: recipientSign.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipientEnc.id, alg: recipientEnc.alg, publicKeyJwk: recipientEnc.publicJwk }],
    relays: [relay],
  });
  const pubRes = await publishManifestToRelay(relayBase, recipientManifest, fetchImpl);
  assert.equal(pubRes.status, 200, 'Manifest publish must succeed');

  const latencies = [];
  const t0 = performance.now();
  const expectedDocs = new Map();

  await Promise.all(
    Array.from({ length: concurrency }, async (_, idx) => {
      const docId = `drill-load-${idx}`;
      const bodyText = `concurrent-payload-${idx}`;
      expectedDocs.set(docId, bodyText);
      const itemStart = performance.now();
      const sealed = await sealDeliveryEnvelope({
        senderPrivateJwk: sender.privateJwk,
        senderPublicJwk: sender.publicJwk,
        recipientManifest,
        docId,
        contentType: 'application/json',
        payload: { kind: 'document', text: bodyText },
      });
      await deliverEnvelopeToRelays(recipientManifest, sealed, { fetchImpl });
      latencies.push(performance.now() - itemStart);
    }),
  );

  // Drain all inbox pages automatically via cursor pagination
  const inbox = await collectInboxFromRelays(
    [relay],
    recipientSign.privateJwk,
    recipientSign.publicJwk,
    { fetchImpl },
  );
  const collected = inbox.items;

  assert.equal(collected.length, concurrency, `Expected ${concurrency} inbox envelopes, got ${collected.length}`);
  const seenDocIds = new Set();
  const envIds = [];
  for (const item of collected) {
    const opened = await openDeliveryEnvelope(item.envelope, {
      recipientPrivateJwk: recipientEnc.privateJwk,
      recipientDid: recipientSign.did,
    });
    assert.equal(expectedDocs.get(opened.docId), opened.payload?.text);
    assert.equal(seenDocIds.has(opened.docId), false, `Duplicate docId detected: ${opened.docId}`);
    seenDocIds.add(opened.docId);
    envIds.push(item.envelope_id);
  }
  assert.equal(seenDocIds.size, concurrency);

  // ACK all delivered envelopes
  await ackInboxEnvelopes([relay], recipientSign.privateJwk, recipientSign.publicJwk, envIds, { fetchImpl });
  const afterAck = await collectInboxFromRelays(
    [relay],
    recipientSign.privateJwk,
    recipientSign.publicJwk,
    { fetchImpl },
  );
  assert.equal(afterAck.items.length, 0, 'Inbox must be empty after ACKing all envelopes');

  const totalMs = performance.now() - t0;
  latencies.sort((a, b) => a - b);

  return {
    ok: true,
    concurrency,
    delivered: concurrency,
    decrypted: seenDocIds.size,
    acked: envIds.length,
    duplicates: 0,
    totalMs: Number(totalMs.toFixed(1)),
    p50Ms: percentile(latencies, 50),
    p95Ms: percentile(latencies, 95),
    maxMs: percentile(latencies, 100),
    throughputPerSec: Number(((concurrency / totalMs) * 1000).toFixed(1)),
  };
}

/**
 * Drill 2: Credential rotation (KeySuccessionCert), seq rollback defense, HNDL exclusivity,
 * and Profile E delegated key instant revocation via seq++.
 */
export async function runCredentialRotationFireDrill() {
  const store = createMemoryDeliveryRelayStore();
  const relayBase = 'https://drill.sorane.test/api/delivery/v1';
  const relay = { priority: 1, url: relayBase, provider: 'cloudflare' };
  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    return dispatchDeliveryRelay(req, store);
  };

  // 1. Initial classical P-256 identity (K1, seq=1)
  const oldRoot = await generateSigningKeyPair();
  const oldEnc = await generateEncryptionKeyPair('#enc-old', 'ECDH-ES+HKDF-256');
  const manifestSeq1 = await createSignedManifest({
    rootPrivateJwk: oldRoot.privateJwk,
    rootPublicJwk: oldRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk }],
    relays: [relay],
  });
  assert.equal((await publishManifestToRelay(relayBase, manifestSeq1, fetchImpl)).status, 200);

  // 2. Rotate root key K1 -> K2 with bidirectional KeySuccessionCert + PQC X-Wing encryption key (seq=2)
  const newRoot = await generateSigningKeyPair();
  const pqcEnc = await generateEncryptionKeyPair('#enc-pqc', 'X-Wing');
  const succession = await createKeySuccessionCert({
    oldPrivateJwk: oldRoot.privateJwk,
    oldPublicJwk: oldRoot.publicJwk,
    newPrivateJwk: newRoot.privateJwk,
    newPublicJwk: newRoot.publicJwk,
  });
  const manifestSeq2 = await createSignedManifest({
    rootPrivateJwk: newRoot.privateJwk,
    rootPublicJwk: newRoot.publicJwk,
    seq: 2,
    encryptionKeys: [
      { id: pqcEnc.id, alg: pqcEnc.alg, publicKeyJwk: pqcEnc.publicJwk },
      { id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk },
    ],
    successor: succession,
    relays: [relay],
  });
  await verifySignedManifest(manifestSeq2);
  assert.equal((await publishManifestToRelay(relayBase, manifestSeq2, fetchImpl)).status, 200);

  // 3. Seq rollback attempt on new root (seq=1) must fail closed
  const rollbackManifest = await createSignedManifest({
    rootPrivateJwk: newRoot.privateJwk,
    rootPublicJwk: newRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk }],
    relays: [relay],
  });
  const rollbackRes = await publishManifestToRelay(relayBase, rollbackManifest, fetchImpl);
  assert.ok(rollbackRes.status >= 400, `Seq rollback must be rejected, got HTTP ${rollbackRes.status}`);

  // 4. HNDL exclusivity: when X-Wing is present alongside P-256, X-Wing is selected exclusively
  const selectedKem = selectRecipientEncryptionAlgorithm(manifestSeq2, true);
  assert.equal(selectedKem, 'X-Wing');
  const sender = await generateSigningKeyPair();
  const postRotationEnvelope = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifestSeq2,
    docId: 'drill-post-rotation',
    contentType: 'application/json',
    payload: { kind: 'document', text: 'pqc-protected-after-rotation' },
  });
  const openedPostRotation = await openDeliveryEnvelope(postRotationEnvelope.envelope, {
    recipientPrivateJwk: pqcEnc.privateJwk,
    recipientDid: newRoot.did,
  });
  assert.equal(openedPostRotation.payload?.text, 'pqc-protected-after-rotation');

  // 5. Profile E agent delegation grant (seq=3) -> active session -> instant revocation (seq=4) -> session rejected
  const agent = await generateSigningKeyPair();
  const principalIdentity = {
    did: newRoot.did,
    keyHash: await keyHashFromDid(newRoot.did),
    relayUrl: relayBase,
    signing: newRoot,
    encryption: pqcEnc,
    manifest: manifestSeq2,
  };
  const granted = await grantAgentDelegationInManifest({
    identity: principalIdentity,
    agentDid: agent.did,
    agentLabel: 'FireDrillAgent',
    scopes: ['inbox:list', 'envelope:send'],
    ttlHours: 1,
  });
  principalIdentity.manifest = granted.manifest;
  assert.equal((await publishManifestToRelay(relayBase, granted.manifest, fetchImpl)).status, 200);

  const activeSession = await exchangeDelegatedAuthSession({
    principalDid: newRoot.did,
    agentPrivateJwk: agent.privateJwk,
    agentPublicJwk: agent.publicJwk,
    signingKeyId: granted.signingKeyId,
    delegationVc: granted.delegationVc,
    relayBaseUrl: relayBase,
    fetchImpl,
  });
  assert.ok(activeSession.headers.authorization?.startsWith('Bearer '), 'Active delegated agent must obtain session');

  const revoked = await revokeAgentDelegationInManifest({
    identity: principalIdentity,
    signingKeyIdOrActorDid: granted.signingKeyId,
  });
  assert.equal(revoked.removedCount, 1);
  assert.equal((await publishManifestToRelay(relayBase, revoked.manifest, fetchImpl)).status, 200);

  let revokedRejected = false;
  try {
    await exchangeDelegatedAuthSession({
      principalDid: newRoot.did,
      agentPrivateJwk: agent.privateJwk,
      agentPublicJwk: agent.publicJwk,
      signingKeyId: granted.signingKeyId,
      delegationVc: granted.delegationVc,
      relayBaseUrl: relayBase,
      fetchImpl,
    });
  } catch {
    revokedRejected = true;
  }
  assert.equal(revokedRejected, true, 'Revoked delegated key must be rejected immediately after seq++');

  return {
    ok: true,
    keySuccessionVerified: true,
    seqRollbackRejectedStatus: rollbackRes.status,
    hndlSelectedKem: selectedKem,
    delegatedSessionBeforeRevoke: true,
    delegatedSessionRejectedAfterRevoke: revokedRejected,
  };
}

/**
 * Drill 3: SQLite relay crash & restart recovery + idempotent ACK retry.
 */
export async function runSqliteFailureRecoveryDrill() {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-ops-recovery-'));
  const dbPath = join(workDir, 'relay.sqlite');
  const relayBase = 'https://drill-recovery.sorane.test/api/delivery/v1';
  const relay = { priority: 1, url: relayBase, provider: 'custom' };

  let store1 = createSqliteDeliveryRelayStore(dbPath);
  try {
    const fetch1 = async (input, init = {}) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      return dispatchDeliveryRelay(req, store1);
    };

    const sender = await generateSigningKeyPair();
    const recipientSign = await generateSigningKeyPair();
    const recipientEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
    const recipientKh = await keyHashFromDid(recipientSign.did);
    const manifest = await createSignedManifest({
      rootPrivateJwk: recipientSign.privateJwk,
      rootPublicJwk: recipientSign.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipientEnc.id, alg: recipientEnc.alg, publicKeyJwk: recipientEnc.publicJwk }],
      relays: [relay],
    });
    assert.equal((await publishManifestToRelay(relayBase, manifest, fetch1)).status, 200);

    // Submit 5 envelopes before simulated crash (unacked)
    for (let i = 0; i < 5; i++) {
      const env = await sealDeliveryEnvelope({
        senderPrivateJwk: sender.privateJwk,
        senderPublicJwk: sender.publicJwk,
        recipientManifest: manifest,
        docId: `recovery-doc-${i}`,
        contentType: 'application/json',
        payload: { kind: 'document', text: `survived-restart-${i}` },
      });
      await deliverEnvelopeToRelays(manifest, env, { fetchImpl: fetch1 });
    }

    // Simulate process stop / crash and restart from the same SQLite file
    store1.close();
    store1 = null;

    const store2 = createSqliteDeliveryRelayStore(dbPath);
    try {
      const fetch2 = async (input, init = {}) => {
        const req = input instanceof Request ? input : new Request(String(input), init);
        return dispatchDeliveryRelay(req, store2);
      };

      const manifestRes = await fetch2(`${relayBase}/manifests/${recipientKh}`);
      assert.equal(manifestRes.status, 200, 'Manifest must survive SQLite restart');

      const inbox = await collectInboxFromRelays(
        [relay],
        recipientSign.privateJwk,
        recipientSign.publicJwk,
        { fetchImpl: fetch2 },
      );
      assert.equal(inbox.items.length, 5, 'All 5 unacked envelopes must survive SQLite restart');

      const recoveredIds = [];
      for (const item of inbox.items) {
        const opened = await openDeliveryEnvelope(item.envelope, {
          recipientPrivateJwk: recipientEnc.privateJwk,
          recipientDid: recipientSign.did,
        });
        assert.match(String(opened.payload?.text), /^survived-restart-\d+$/);
        recoveredIds.push(item.envelope_id);
      }

      // ACK once, then simulate duplicate retry ACK to verify idempotency
      await ackInboxEnvelopes([relay], recipientSign.privateJwk, recipientSign.publicJwk, recoveredIds, { fetchImpl: fetch2 });
      await ackInboxEnvelopes([relay], recipientSign.privateJwk, recipientSign.publicJwk, recoveredIds, { fetchImpl: fetch2 });

      const afterAck = await collectInboxFromRelays(
        [relay],
        recipientSign.privateJwk,
        recipientSign.publicJwk,
        { fetchImpl: fetch2 },
      );
      assert.equal(afterAck.items.length, 0);

      return {
        ok: true,
        persistedManifestRecovered: true,
        unackedEnvelopesRecovered: recoveredIds.length,
        duplicateAckIdempotent: true,
      };
    } finally {
      store2.close();
    }
  } finally {
    store1?.close();
    rmSync(workDir, { recursive: true, force: true });
  }
}

/**
 * Deterministic constant-memory byte source for streaming multipart benchmarks (scales to 5-10 GiB).
 */
function createDeterministicSource(totalBytes, yieldChunkBytes = 1024 * 1024) {
  const pattern = new Uint8Array(Math.min(yieldChunkBytes, Math.max(1, totalBytes)));
  for (let i = 0; i < pattern.length; i++) pattern[i] = (i * 131 + 17) & 0xff;
  return () => {
    let remaining = totalBytes;
    return new ReadableStream({
      pull(controller) {
        if (remaining <= 0) {
          controller.close();
          return;
        }
        const take = Math.min(remaining, pattern.length);
        controller.enqueue(take === pattern.length ? pattern : pattern.subarray(0, take));
        remaining -= take;
      },
    });
  };
}

async function computeSourceSha256(openStream) {
  const hash = createHash('sha256');
  const reader = openStream().getReader();
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) hash.update(value);
  }
  return hash.digest('hex');
}

/**
 * Drill 4: Constant-memory streaming chunked-AEAD multipart transfer benchmark.
 * Uses a file-backed local S3 simulator by default, or live S3/R2 when --s3-endpoint + --s3-bucket are set.
 */
export async function runStreamingMultipartBenchmark({
  blobMb = 32,
  chunkMb = 4,
  s3Endpoint = null,
  s3Bucket = null,
  s3Region = 'auto',
} = {}) {
  const totalBytes = blobMb * 1024 * 1024;
  const chunkSize = chunkMb * 1024 * 1024;
  const useLiveS3 = Boolean(s3Endpoint && s3Bucket);
  const workDir = useLiveS3 ? null : mkdtempSync(join(tmpdir(), 'sorane-ops-blob-'));

  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const relayBase = 'https://drill-blob.sorane.test/api/delivery/v1';
  const relay = { priority: 1, url: relayBase, provider: 'cloudflare' };

  // File-backed S3 simulator keeps memory O(chunkSize) even for 5-10 GiB runs
  const partFiles = new Map();
  const assembledPath = workDir ? join(workDir, 'assembled.enc') : null;
  let assembledSize = 0;

  const s3Presign = useLiveS3
    ? {
        endpoint: s3Endpoint,
        bucket: s3Bucket,
        region: s3Region,
        accessKeyId: process.env.AWS_ACCESS_KEY_ID || '',
        secretAccessKey: process.env.AWS_SECRET_ACCESS_KEY || '',
      }
    : {
        endpoint: 'https://s3-drill.sorane.test',
        bucket: 'send-drill-blobs',
        region: 'auto',
        accessKeyId: 'AKIA_DRILL',
        secretAccessKey: 'SECRET_DRILL',
      };

  if (useLiveS3 && (!s3Presign.accessKeyId || !s3Presign.secretAccessKey)) {
    throw new Error('Live S3 mode requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY');
  }

  try {
    const fetchImpl = async (input, init = {}) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const u = new URL(req.url);
      if (useLiveS3 && u.origin === new URL(s3Presign.endpoint).origin) {
        return fetch(req);
      }
      if (!useLiveS3 && u.origin === 'https://s3-drill.sorane.test') {
        if (req.method === 'POST' && u.searchParams.has('uploads')) {
          return new Response('<InitiateMultipartUploadResult><UploadId>up-drill</UploadId></InitiateMultipartUploadResult>', { status: 200 });
        }
        if (req.method === 'PUT' && u.searchParams.has('partNumber')) {
          const pn = Number(u.searchParams.get('partNumber'));
          const buf = new Uint8Array(await req.arrayBuffer());
          const partPath = join(workDir, `part-${pn}.bin`);
          const fd = openSync(partPath, 'w');
          try {
            writeSync(fd, buf);
          } finally {
            closeSync(fd);
          }
          partFiles.set(pn, { path: partPath, size: buf.byteLength });
          return new Response('', { status: 200, headers: { etag: `"etag-${pn}"` } });
        }
        if (req.method === 'POST' && u.searchParams.has('uploadId')) {
          const xml = await req.text();
          const partNums = [...xml.matchAll(/<PartNumber>(\d+)<\/PartNumber>/g)].map((m) => Number(m[1]));
          const outFd = openSync(assembledPath, 'w');
          assembledSize = 0;
          const copyBuf = new Uint8Array(1024 * 1024);
          try {
            for (const pn of partNums) {
              const info = partFiles.get(pn);
              assert.ok(info, `Missing part ${pn}`);
              const inFd = openSync(info.path, 'r');
              try {
                let offset = 0;
                while (offset < info.size) {
                  const n = readSync(inFd, copyBuf, 0, Math.min(copyBuf.length, info.size - offset), offset);
                  if (n <= 0) break;
                  writeSync(outFd, copyBuf, 0, n);
                  offset += n;
                  assembledSize += n;
                }
              } finally {
                closeSync(inFd);
              }
              rmSync(info.path, { force: true });
            }
          } finally {
            closeSync(outFd);
          }
          return new Response('<CompleteMultipartUploadResult/>', { status: 200 });
        }
        if (req.method === 'GET') {
          const rangeHeader = req.headers.get('range');
          let start = 0;
          let end = assembledSize - 1;
          let status = 200;
          if (rangeHeader) {
            const m = rangeHeader.match(/^bytes=(\d+)-(\d*)$/);
            if (m) {
              start = Number(m[1]);
              end = m[2] ? Math.min(Number(m[2]), assembledSize - 1) : assembledSize - 1;
              status = 206;
            }
          }
          const length = Math.max(0, end - start + 1);
          let fd = openSync(assembledPath, 'r');
          let pos = start;
          let remaining = length;
          const bodyStream = new ReadableStream({
            pull(controller) {
              if (remaining <= 0) {
                if (fd !== null) {
                  closeSync(fd);
                  fd = null;
                }
                controller.close();
                return;
              }
              const toRead = Math.min(remaining, 1024 * 1024);
              const buf = new Uint8Array(toRead);
              const n = readSync(fd, buf, 0, toRead, pos);
              if (n <= 0) {
                if (fd !== null) {
                  closeSync(fd);
                  fd = null;
                }
                controller.close();
                return;
              }
              pos += n;
              remaining -= n;
              controller.enqueue(n === toRead ? buf : buf.subarray(0, n));
            },
            cancel() {
              if (fd !== null) {
                closeSync(fd);
                fd = null;
              }
            },
          });
          return new Response(bodyStream, {
            status,
            headers: {
              'content-length': String(length),
              ...(status === 206 ? { 'content-range': `bytes ${start}-${end}/${assembledSize}` } : {}),
            },
          });
        }
      }
      return dispatchDeliveryRelay(req, store, { blobStore, s3Presign, fetchImpl });
    };

    const sender = await generateSigningKeyPair();
    const recipient = await generateSigningKeyPair();
    const recipientBucket = await keyHashFromDid(recipient.did);
    const docId = `drill-blob-${blobMb}mb`;

    const openStream = createDeterministicSource(totalBytes);
    const expectedPlainSha256 = await computeSourceSha256(openStream);
    const heapBeforeMb = process.memoryUsage().heapUsed / (1024 * 1024);

    const upStart = performance.now();
    const blobRef = await uploadEncryptedBlobChunksViaMultipart(
      relay,
      openStream,
      {
        docId,
        filename: `benchmark-${blobMb}mb.bin`,
        mimeType: 'application/octet-stream',
        totalPlainBytesEstimate: totalBytes,
        chunkSize,
      },
      {
        fetchImpl,
        auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
        recipientBuckets: [recipientBucket],
        concurrency: 3,
      },
    );
    const uploadMs = performance.now() - upStart;

    const dlHash = createHash('sha256');
    let downloadedBytes = 0;
    const dlStart = performance.now();
    await downloadBlobToWritable(
      [relay],
      blobRef,
      docId,
      new WritableStream({
        write(chunk) {
          dlHash.update(chunk);
          downloadedBytes += chunk.byteLength;
        },
      }),
      {
        fetchImpl,
        auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
      },
    );
    const downloadMs = performance.now() - dlStart;
    const heapAfterMb = process.memoryUsage().heapUsed / (1024 * 1024);

    const actualPlainSha256 = dlHash.digest('hex');
    assert.equal(downloadedBytes, totalBytes, 'Downloaded byte length must match uploaded length');
    assert.equal(actualPlainSha256, expectedPlainSha256, 'Decrypted SHA-256 must match source SHA-256');

    return {
      ok: true,
      mode: useLiveS3 ? 'live-s3' : 'file-backed-s3-sim',
      blobMb,
      chunkMb,
      chunkCount: blobRef.chunk_count,
      uploadMs: Number(uploadMs.toFixed(1)),
      uploadMiBps: Number(((blobMb / uploadMs) * 1000).toFixed(1)),
      downloadMs: Number(downloadMs.toFixed(1)),
      downloadMiBps: Number(((blobMb / downloadMs) * 1000).toFixed(1)),
      heapDeltaMiB: Number((heapAfterMb - heapBeforeMb).toFixed(1)),
      sha256Verified: true,
    };
  } finally {
    if (workDir) rmSync(workDir, { recursive: true, force: true });
  }
}

export async function runAllOperationalDrills(opts = {}) {
  const concurrentLoad = await runConcurrentLoadDrill({ concurrency: opts.concurrency });
  const credentialRotation = await runCredentialRotationFireDrill();
  const failureRecovery = await runSqliteFailureRecoveryDrill();
  const streamingMultipart = await runStreamingMultipartBenchmark({
    blobMb: opts.blobMb,
    chunkMb: opts.chunkMb,
    s3Endpoint: opts.s3Endpoint,
    s3Bucket: opts.s3Bucket,
    s3Region: opts.s3Region,
  });
  return {
    ok: concurrentLoad.ok && credentialRotation.ok && failureRecovery.ok && streamingMultipart.ok,
    timestamp: new Date().toISOString(),
    drills: {
      concurrentLoad,
      credentialRotation,
      failureRecovery,
      streamingMultipart,
    },
  };
}

if (resolve(process.argv[1] || '') === fileURLToPath(import.meta.url)) {
  const opts = parseArgs(process.argv.slice(2));
  const report = await runAllOperationalDrills(opts);
  if (opts.json) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    const { concurrentLoad: c, credentialRotation: r, failureRecovery: f, streamingMultipart: s } = report.drills;
    console.log('=== soraneSend Operational Readiness Drill Report ===');
    console.log(`[1] Concurrent Load (${c.concurrency} parallel PQC envelopes): PASS — p50=${c.p50Ms}ms, p95=${c.p95Ms}ms, max=${c.maxMs}ms, ${c.throughputPerSec} env/s`);
    console.log(`[2] Credential Rotation & Revocation Fire Drill: PASS — KeySuccessionCert ok, seq rollback=${r.seqRollbackRejectedStatus}, KEM=${r.hndlSelectedKem}, instant revoke ok`);
    console.log(`[3] SQLite Crash & Restart Failure Recovery: PASS — ${f.unackedEnvelopesRecovered} unacked envelopes recovered, duplicate ACK idempotent`);
    console.log(`[4] Streaming Chunked-AEAD Multipart (${s.blobMb} MiB, ${s.chunkMb} MiB chunks, ${s.mode}): PASS — up=${s.uploadMiBps} MiB/s, down=${s.downloadMiBps} MiB/s, heapDelta=${s.heapDeltaMiB} MiB`);
  }
  if (!report.ok) process.exit(1);
}
