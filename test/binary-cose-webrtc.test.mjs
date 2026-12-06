// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  exchangeAuthSession,
  sealAndDeliverDocumentAuto,
} from '../protocol/delivery-client.js';
import {
  MAX_COSE_BINARY_BYTES,
  NotificationStreamHub,
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryNotificationStore,
  createMemoryReceiptStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

test('POST /submit accepts raw application/cose binary up to 512 KiB and rejects > 512 KiB with 413', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, { blobStore });
    assert.ok(res, `Unhandled route: ${req.url}`);
    return res;
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#enc-1');
  const relay = { priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' };
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [relay],
    seq: 1,
  });

  // 200 KiB incompressible payload (exceeds old 128 KiB cap, fits within new 512 KiB cap)
  const payloadBytes = new Uint8Array(200 * 1024);
  for (let off = 0; off < payloadBytes.length; off += 65536) {
    crypto.getRandomValues(payloadBytes.subarray(off, Math.min(off + 65536, payloadBytes.length)));
  }

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-bin-512k',
    contentType: 'application/octet-stream',
    payload: { kind: 'document', data: Buffer.from(payloadBytes).toString('base64url') },
  });
  assert.ok(sealed.bytes.byteLength > 128 * 1024 && sealed.bytes.byteLength <= MAX_COSE_BINARY_BYTES);

  // Direct raw Uint8Array open works without base64url round-trip
  const openedRaw = await openDeliveryEnvelope(sealed.bytes, {
    recipientDid: recipient.did,
    recipientPrivateJwk: recEnc.privateJwk,
  });
  assert.equal(openedRaw.envelopeId, sealed.envelopeId);

  // Submit via Content-Type: application/cose
  const res = await deliverEnvelopeToRelays(manifest, sealed, {
    binary: true,
    fetchImpl: callRelay,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
  });
  assert.equal(res.succeeded.length, 1);

  const inbox = await collectInboxFromRelays([relay], recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: callRelay,
  });
  assert.equal(inbox.items.length, 1);
  assert.equal(inbox.items[0].envelope_id, sealed.envelopeId);

  // > 512 KiB binary submit must return 413 payload_too_large
  const recipientBucket = await keyHashFromDid(recipient.did);
  const oversized = new Uint8Array(MAX_COSE_BINARY_BYTES + 1);
  const tooLargeRes = await callRelay(`${relay.url}/submit`, {
    method: 'POST',
    headers: {
      'content-type': 'application/cose',
      'x-delivery-recipient-bucket': recipientBucket,
    },
    body: oversized.buffer,
  });
  assert.equal(tooLargeRes.status, 413);
});

test('sealAndDeliverDocumentAuto routes across inline, presign_single, and multipart tiers', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3Presign = {
    endpoint: 'https://s3.mock.example',
    region: 'auto',
    bucket: 'send-blobs',
    accessKeyId: 'test-key',
    secretAccessKey: 'test-secret',
  };
  const s3Objects = new Map();
  const multipartUploads = new Map();
  let uploadSeq = 0;

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    if (url.origin === 'https://s3.mock.example') {
      const key = url.pathname.replace(/^\/send-blobs\//, '');
      if (req.method === 'POST' && url.searchParams.has('uploads')) {
        const id = `up-${++uploadSeq}`;
        multipartUploads.set(id, { key, parts: new Map() });
        return new Response(`<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`, { status: 200 });
      }
      if (req.method === 'PUT' && url.searchParams.has('uploadId')) {
        const up = multipartUploads.get(url.searchParams.get('uploadId'));
        up.parts.set(Number(url.searchParams.get('partNumber')), new Uint8Array(await req.arrayBuffer()));
        return new Response('', { status: 200, headers: { etag: `"e-${url.searchParams.get('partNumber')}"` } });
      }
      if (req.method === 'POST' && url.searchParams.has('uploadId')) {
        const up = multipartUploads.get(url.searchParams.get('uploadId'));
        s3Objects.set(up.key, up.parts);
        return new Response('<CompleteMultipartUploadResult/>', { status: 200 });
      }
      if (req.method === 'PUT') {
        s3Objects.set(key, new Uint8Array(await req.arrayBuffer()));
        return new Response('', { status: 200 });
      }
    }
    return dispatchDeliveryRelay(req, store, { blobStore, s3Presign, fetchImpl });
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#enc-1');
  const relay = { priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' };
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [relay],
    seq: 1,
  });

  // Tier 1: inline
  const t1 = await sealAndDeliverDocumentAuto(
    {
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'doc-t1',
      filename: 'small.txt',
      mimeType: 'text/plain',
      bytes: new Uint8Array(1024),
      oneShotLimitBytes: 4096,
      multipartThresholdBytes: 16384,
    },
    { fetchImpl },
  );
  assert.equal(t1.tier, 'inline');

  // Tier 2: presign_single
  const t2 = await sealAndDeliverDocumentAuto(
    {
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'doc-t2',
      filename: 'medium.bin',
      mimeType: 'application/octet-stream',
      bytes: new Uint8Array(8192),
      oneShotLimitBytes: 4096,
      multipartThresholdBytes: 16384,
    },
    { fetchImpl },
  );
  assert.equal(t2.tier, 'presign_single');
  assert.ok(t2.blobRef && s3Objects.has(`blobs/${t2.blobRef.blob_id}`));

  // Tier 3: multipart
  const t3 = await sealAndDeliverDocumentAuto(
    {
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'doc-t3',
      filename: 'large.bin',
      mimeType: 'application/octet-stream',
      bytes: new Uint8Array(24 * 1024),
      oneShotLimitBytes: 4096,
      multipartThresholdBytes: 16384,
      chunkSize: 8192,
    },
    { fetchImpl },
  );
  assert.equal(t3.tier, 'multipart');
  assert.equal(t3.blobRef?.chunk_count, 3);
  assert.ok(t3.blobRef && s3Objects.has(`blobs/${t3.blobRef.blob_id}`));
});

test('WebRTC signaling binds callId in AAD, enforces expires_at TTL, and relays ephemeral COSE via stream + access_token', async () => {
  const store = createMemoryDeliveryRelayStore();
  const streamHub = new NotificationStreamHub();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, { streamHub });
    assert.ok(res);
    return res;
  };

  const caller = await generateSigningKeyPair();
  const callee = await generateSigningKeyPair();
  const calleeEnc = await generateEncryptionKeyPair('#enc-1');
  const relay = { priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' };
  const calleeManifest = await createSignedManifest({
    rootPrivateJwk: callee.privateJwk,
    rootPublicJwk: callee.publicJwk,
    encryptionKeys: [{ id: calleeEnc.id, alg: calleeEnc.alg, publicKeyJwk: calleeEnc.publicJwk }],
    relays: [relay],
    seq: 1,
  });

  // Authenticate SSE stream via ?access_token=sdd_sess_... (simulating browser WebSocket/EventSource query auth)
  const sess = await exchangeAuthSession(callee.privateJwk, callee.publicJwk, relay.url, callRelay);
  const streamRes = await callRelay(`${relay.url}/inbox/stream?access_token=${encodeURIComponent(sess.token)}`, {
    method: 'GET',
  });
  assert.equal(streamRes.status, 200);
  const reader = streamRes.body.getReader();
  await reader.read(); // ': connected ...'

  const nowSec = Math.floor(Date.now() / 1000);
  const callId = 'call-2026-xyz';
  const answerSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: caller.privateJwk,
    senderPublicJwk: caller.publicJwk,
    recipientManifest: calleeManifest,
    docId: 'webrtc-sig-1',
    contentType: 'application/json',
    callId,
    now: nowSec,
    payload: {
      kind: 'webrtc.answer',
      call_id: callId,
      sdp: 'v=0\r\na=fingerprint:sha-256 AA:BB:CC\r\n',
      expires_at: nowSec + 30,
    },
  });

  // Relay ephemeral COSE frame
  const callerHeaders = await buildChallengeHeaders(caller.privateJwk, caller.publicJwk, relay.url, callRelay);
  const calleeBucket = await keyHashFromDid(callee.did);
  const copy = new Uint8Array(answerSealed.bytes.byteLength);
  copy.set(answerSealed.bytes);
  const ephRes = await callRelay(`${relay.url}/inbox/ephemeral`, {
    method: 'POST',
    headers: {
      'content-type': 'application/cose',
      'x-delivery-recipient-bucket': calleeBucket,
      ...callerHeaders,
    },
    body: copy.buffer,
  });
  assert.equal(ephRes.status, 200);
  const ephJson = await ephRes.json();
  assert.equal(ephJson.delivered, 1);

  const frame = new TextDecoder().decode((await reader.read()).value);
  assert.match(frame, /event: dev\.sorane\.delivery\.ephemeral\.cose/);
  const dataLine = frame.split('\n').find((l) => l.startsWith('data: '));
  const rawCose = new Uint8Array(Buffer.from(dataLine.slice(6).trim(), 'base64url'));
  await reader.cancel();

  // Valid callId + within TTL -> opens cleanly
  const opened = await openDeliveryEnvelope(rawCose, {
    recipientDid: callee.did,
    recipientPrivateJwk: calleeEnc.privateJwk,
    callId,
    now: nowSec + 5,
  });
  assert.equal(opened.payload.kind, 'webrtc.answer');

  // Wrong callId -> AAD verification fails
  await assert.rejects(
    openDeliveryEnvelope(rawCose, {
      recipientDid: callee.did,
      recipientPrivateJwk: calleeEnc.privateJwk,
      callId: 'call-wrong',
      now: nowSec + 5,
    }),
  );

  // Expired signaling payload -> rejected
  await assert.rejects(
    openDeliveryEnvelope(rawCose, {
      recipientDid: callee.did,
      recipientPrivateJwk: calleeEnc.privateJwk,
      callId,
      now: nowSec + 60,
    }),
    /Delivery payload expired/,
  );
});
