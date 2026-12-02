// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  decryptBlobBytes,
  decryptBlobChunks,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  BlobQuarantinedError,
  buildChallengeHeaders,
  collectInboxFromRelays,
  downloadBlobFromRef,
  uploadEncryptedBlobChunksViaMultipart,
  validateSafeHttpsUrl,
  verifyOid4vpPullResponse,
} from '../protocol/delivery-client.js';
import {
  createFirestoreBlobStore,
  createFirestoreNotificationStore,
  createFirestoreReceiptStore,
} from '../deploy/firebase/firestore-delivery-store.js';
import {
  MAX_SUBSCRIPTIONS_PER_BUCKET,
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryNotificationStore,
  createMemoryReceiptStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

test('POST /submit rejects envelope_id hash mismatch without persisting or issuing receipt', async () => {
  const store = createMemoryDeliveryRelayStore();
  const receiptStore = createMemoryReceiptStore();
  const callRelay = (input, init) =>
    dispatchDeliveryRelay(new Request(input, init), store, { receiptStore });

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#enc-1');
  const recipientBucket = await keyHashFromDid(recipient.did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
  });
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-hash-check',
    contentType: 'text/plain',
    payload: { kind: 'document', text: 'legit payload' },
  });

  const forgedId = 'f'.repeat(64);
  const badRes = await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: recipientBucket,
      items: [{ envelope_id: forgedId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(badRes.status, 400);
  assert.equal((await badRes.json()).error, 'envelope_hash_mismatch');
  assert.equal(await receiptStore.getReceipts(forgedId), null);

  const okRes = await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: recipientBucket,
      items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(okRes.status, 200);
  assert.ok((await receiptStore.getReceipts(sealed.envelopeId))?.submission_receipt);
});

test('POST /notifications/subscriptions blocks SSRF targets and enforces 8-per-bucket cap', async () => {
  const store = createMemoryDeliveryRelayStore();
  const notificationStore = createMemoryNotificationStore();
  const base = 'https://relay.example.jp/api/delivery/v1';
  const callRelay = (input, init) =>
    dispatchDeliveryRelay(new Request(input, init), store, { notificationStore });

  const user = await generateSigningKeyPair();
  const authHeaders = () => buildChallengeHeaders(user.privateJwk, user.publicJwk, base, callRelay);

  const unsafeUrls = [
    'http://webhook.example.jp/hook',
    'https://169.254.169.254/latest/meta-data/',
    'https://127.0.0.1/internal',
    'https://localhost/internal',
    'https://10.0.0.5/hook',
    'https://192.168.1.10/hook',
    'https://[::1]/hook',
    'https://user:pass@webhook.example.jp/hook',
  ];
  for (const endpoint of unsafeUrls) {
    const res = await callRelay(`${base}/notifications/subscriptions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(await authHeaders()) },
      body: JSON.stringify({ channel: 'webhook', endpoint }),
    });
    assert.equal(res.status, 400, `Expected 400 for unsafe endpoint ${endpoint}`);
    assert.equal((await res.json()).error, 'ssrf_endpoint_rejected');
  }

  for (let i = 0; i < MAX_SUBSCRIPTIONS_PER_BUCKET; i++) {
    const res = await callRelay(`${base}/notifications/subscriptions`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(await authHeaders()) },
      body: JSON.stringify({
        subscription_id: `sub_ok_${i}`,
        channel: 'webhook',
        endpoint: `https://hooks.example.jp/hook-${i}`,
      }),
    });
    assert.equal(res.status, 200);
  }

  // Updating an existing subscription_id still succeeds at cap
  const updateRes = await callRelay(`${base}/notifications/subscriptions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(await authHeaders()) },
    body: JSON.stringify({
      subscription_id: 'sub_ok_0',
      channel: 'webhook',
      endpoint: 'https://hooks.example.jp/hook-0-updated',
    }),
  });
  assert.equal(updateRes.status, 200);

  // 9th distinct subscription is rejected with 429
  const overflowRes = await callRelay(`${base}/notifications/subscriptions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(await authHeaders()) },
    body: JSON.stringify({
      subscription_id: 'sub_overflow',
      channel: 'webhook',
      endpoint: 'https://hooks.example.jp/hook-overflow',
    }),
  });
  assert.equal(overflowRes.status, 429);
  assert.equal((await overflowRes.json()).error, 'subscription_limit_exceeded');
});

test('inbox pagination returns same-timestamp envelopes once across page boundaries', async () => {
  const store = createMemoryDeliveryRelayStore();
  const signer = await generateSigningKeyPair();
  const bucket = await keyHashFromDid(didJwkFromPublicJwk(signer.publicJwk));
  const base = 'https://pagination.example/api/delivery/v1';
  const fetchImpl = (input, init) => dispatchDeliveryRelay(new Request(input, init), store);
  const expected = Array.from({ length: 13 }, (_, index) => index.toString(16).padStart(64, '0'));
  await store.putEnvelopes(bucket, expected.toReversed().map((envelope_id) => ({
    envelope_id, envelope: 'sdd1:test',
  })), Date.now());

  const { items, errors } = await collectInboxFromRelays(
    [{ provider: 'cloudflare', priority: 1, url: base }],
    signer.privateJwk, signer.publicJwk, { fetchImpl },
  );
  assert.deepEqual(errors, []);
  assert.deepEqual(items.map((item) => item.envelope_id).sort(), expected);
});

test('Sender-hosted Pull downloadBlobFromRef enforces quarantine non-interference and SSRF guards', async () => {
  const recipient = await generateSigningKeyPair();
  const plain = new TextEncoder().encode('Pull dataset payload from sender S3');
  const { encryptedBytes, ref } = await encryptBlobBytes(plain, {
    filename: 'dataset.parquet',
    mimeType: 'application/octet-stream',
  });
  const pullRef = {
    ...ref,
    hosting_mode: 'sender_hosted',
    blob_url: `https://datasets.sender.example.jp/blobs/${ref.blob_id}?sig=shortlived`,
  };

  let fetchCalls = 0;
  const mockFetch = async () => {
    fetchCalls++;
    return new Response(encryptedBytes, { status: 200 });
  };

  // Unverified sender under quarantine_unknown_senders must NOT trigger any network fetch
  await assert.rejects(
    () =>
      downloadBlobFromRef([], pullRef, {
        auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
        fetchImpl: mockFetch,
        policy: { quarantine_unknown_senders: true, min_trust_level: 'idp_verified' },
        senderTrustLevel: 'self_asserted',
      }),
    BlobQuarantinedError,
  );
  assert.equal(fetchCalls, 0, 'Quarantined sender_hosted blob_url must never trigger a network call');

  // SSRF blob_url is rejected before network fetch even when userApproved=true
  await assert.rejects(
    () =>
      downloadBlobFromRef(
        [],
        { ...pullRef, blob_url: 'https://169.254.169.254/latest/meta-data/' },
        {
          auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
          fetchImpl: mockFetch,
          userApproved: true,
        },
      ),
    /Unsafe private\/loopback IPv4/,
  );
  assert.equal(fetchCalls, 0);
  assert.throws(() => validateSafeHttpsUrl('http://datasets.sender.example.jp/a'), /Unsafe URL scheme/);

  // Verified sender succeeds and decrypts cleanly
  const fetched = await downloadBlobFromRef([], pullRef, {
    auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    fetchImpl: mockFetch,
    policy: { quarantine_unknown_senders: true, min_trust_level: 'idp_verified' },
    senderTrustLevel: 'vc_attested',
  });
  assert.equal(fetchCalls, 1);
  const restored = await decryptBlobBytes(fetched, pullRef);
  assert.deepEqual(restored, plain);
});

test('OID4VP Push policy gates presign-upload & submit, and Pull verifier blocks replay/aud/cnf mismatches', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const base = 'https://relay.example.jp/api/delivery/v1';

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#enc-1');
  const recipientBucket = await keyHashFromDid(recipient.did);

  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
    submissionPolicy: {
      min_trust_level: 'vc_attested',
      require_oid4vp: true,
      accepted_vc_types: ['jp.go.digital.IdentityCredential'],
    },
    seq: 1,
  });

  const callRelay = (input, init) =>
    dispatchDeliveryRelay(new Request(input, init), store, {
      blobStore,
      s3Presign: {
        endpoint: 'https://s3.example.jp',
        bucket: 'send-relay-blobs',
        region: 'auto',
        accessKeyId: 'AKIA_TEST',
        secretAccessKey: 'SECRET_TEST',
      },
      verifyOid4vp: async ({ proofHeader, acceptedVcTypes }) => {
        if (proofHeader === 'valid-vp-proof' && acceptedVcTypes?.includes('jp.go.digital.IdentityCredential')) {
          return { ok: true };
        }
        return { ok: false, reason: 'invalid_vp' };
      },
    });

  // Register manifest with require_oid4vp=true
  const putMan = await callRelay(`${base}/manifests/${recipientBucket}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(putMan.status, 200);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-oid4vp-1',
    contentType: 'text/plain',
    payload: { kind: 'document', text: 'Gated submission' },
  });

  // 1) POST /submit without x-delivery-oid4vp -> 403
  const submitNoVp = await callRelay(`${base}/submit`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: recipientBucket,
      items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(submitNoVp.status, 403);
  assert.equal((await submitNoVp.json()).error, 'oid4vp_required');

  const multipartNoVp = await callRelay(`${base}/blobs/multipart/initiate`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...await buildChallengeHeaders(sender.privateJwk, sender.publicJwk, base, callRelay),
    },
    body: JSON.stringify({
      blob_id: '1'.repeat(64), total_size_bytes: 10, recipients: [recipientBucket],
    }),
  });
  assert.equal(multipartNoVp.status, 403);
  assert.equal((await multipartNoVp.json()).error, 'oid4vp_required');

  // 2) POST /submit with bad proof -> 401
  const submitBadVp = await callRelay(`${base}/submit`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-delivery-oid4vp': 'forged-vp' },
    body: JSON.stringify({
      recipient_bucket: recipientBucket,
      items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(submitBadVp.status, 401);

  // 3) POST /submit with valid proof -> 200
  const submitOk = await callRelay(`${base}/submit`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-delivery-oid4vp': 'valid-vp-proof' },
    body: JSON.stringify({
      recipient_bucket: recipientBucket,
      items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(submitOk.status, 200);

  // 4) POST /blobs/presign-upload targeting OID4VP-gated recipient -> 403 without proof, 200 with proof
  const auth1 = await buildChallengeHeaders(sender.privateJwk, sender.publicJwk, base, callRelay);
  const presignNoVp = await callRelay(`${base}/blobs/presign-upload`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...auth1 },
    body: JSON.stringify({ blob_id: 'a'.repeat(64), size_bytes: 1024, recipients: [recipientBucket] }),
  });
  assert.equal(presignNoVp.status, 403);

  const auth2 = await buildChallengeHeaders(sender.privateJwk, sender.publicJwk, base, callRelay);
  const presignOk = await callRelay(`${base}/blobs/presign-upload`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-delivery-oid4vp': 'valid-vp-proof', ...auth2 },
    body: JSON.stringify({ blob_id: 'a'.repeat(64), size_bytes: 1024, recipients: [recipientBucket] }),
  });
  assert.equal(presignOk.status, 200);

  // 5) Pull OID4VP verifier enforces replay, aud, cnf, expiry, and vcType
  const seenNonces = new Set();
  const pullReq = {
    verifierDid: recipient.did,
    nonce: 'nonce-123',
    expiresAtSec: 2000,
    acceptedVcTypes: ['jp.go.digital.IdentityCredential'],
  };
  const validResp = {
    requesterDid: sender.did,
    cnfDid: sender.did,
    audDid: recipient.did,
    nonce: 'nonce-123',
    vcType: 'jp.go.digital.IdentityCredential',
    sigValid: true,
  };
  assert.deepEqual(
    verifyOid4vpPullResponse(pullReq, { ...validResp, audDid: 'did:jwk:other' }, { nowSec: 1500, seenNonces }),
    { ok: false, reason: 'audience_mismatch' },
  );
  assert.deepEqual(
    verifyOid4vpPullResponse(pullReq, { ...validResp, cnfDid: 'did:jwk:stolen' }, { nowSec: 1500, seenNonces }),
    { ok: false, reason: 'key_binding_mismatch' },
  );
  assert.deepEqual(
    verifyOid4vpPullResponse(pullReq, validResp, { nowSec: 2000, seenNonces }),
    { ok: false, reason: 'request_expired' },
  );
  assert.deepEqual(verifyOid4vpPullResponse(pullReq, validResp, { nowSec: 1500, seenNonces }), { ok: true });
  assert.deepEqual(verifyOid4vpPullResponse(pullReq, validResp, { nowSec: 1500, seenNonces }), {
    ok: false,
    reason: 'nonce_replayed',
  });
});

test('GET /inbox/stream rejects query-string tokens on WebSocket upgrade (ws_query_token_forbidden)', async () => {
  const store = createMemoryDeliveryRelayStore();
  const base = 'https://relay.example.jp/api/delivery/v1';

  const wsWithAccessToken = await dispatchDeliveryRelay(
    new Request(`${base}/inbox/stream?access_token=sdd_sess_leaked`, {
      method: 'GET',
      headers: { upgrade: 'websocket' },
    }),
    store,
  );
  assert.equal(wsWithAccessToken?.status, 400);
  assert.equal((await wsWithAccessToken?.json()).error, 'ws_query_token_forbidden');

  const wsWithToken = await dispatchDeliveryRelay(
    new Request(`${base}/inbox/stream?token=secret`, {
      method: 'GET',
      headers: { upgrade: 'websocket' },
    }),
    store,
  );
  assert.equal(wsWithToken?.status, 400);
  assert.equal((await wsWithToken?.json()).error, 'ws_query_token_forbidden');
});

test('Firebase Firestore NotificationStore, ReceiptStore, and BlobStore support full relay parity', async () => {
  const collections = new Map();
  const makeQuery = (colMap, filters = []) => ({
    where(field, op, value) {
      return makeQuery(colMap, [...filters, { field, op, value }]);
    },
    orderBy() {
      return makeQuery(colMap, filters);
    },
    async get() {
      const docs = [];
      for (const data of colMap.values()) {
        const match = filters.every(({ field, op, value }) => {
          if (op === '==') return data[field] === value;
          if (op === '>=') return Number(data[field]) >= Number(value);
          if (op === 'array-contains') return Array.isArray(data[field]) && data[field].includes(value);
          return false;
        });
        if (match) docs.push({ data: () => ({ ...data }) });
      }
      return { docs };
    },
  });
  const fakeDb = {
    collection(name) {
      if (!collections.has(name)) collections.set(name, new Map());
      const colMap = collections.get(name);
      return {
        doc(id) {
          return {
            async get() {
              const val = colMap.get(id);
              return { exists: val !== undefined, data: () => (val ? { ...val } : undefined) };
            },
            async set(data, opts) {
              const prev = opts?.merge ? (colMap.get(id) ?? {}) : {};
              colMap.set(id, { ...prev, ...data });
            },
            async delete() {
              colMap.delete(id);
            },
          };
        },
        where(field, op, value) {
          return makeQuery(colMap, [{ field, op, value }]);
        },
      };
    },
  };

  const notifStore = createFirestoreNotificationStore(fakeDb);
  const receiptStore = createFirestoreReceiptStore(fakeDb);
  const blobStore = createFirestoreBlobStore(fakeDb);

  const alice = 'a'.repeat(64);
  const bob = 'b'.repeat(64);
  const carol = 'c'.repeat(64);
  const blobId = 'd'.repeat(64);
  const envId = 'e'.repeat(64);

  // Notifications
  await notifStore.putSubscription({
    subscription_id: 'sub_fb_1',
    recipient_bucket: bob,
    channel: 'webhook',
    endpoint: 'https://hooks.example.jp/fb',
    created_at: 1000,
  });
  assert.equal((await notifStore.listSubscriptions(bob)).length, 1);
  assert.equal(await notifStore.deleteSubscription(bob, 'sub_fb_1'), true);
  assert.equal((await notifStore.listSubscriptions(bob)).length, 0);

  // Receipts
  await receiptStore.upsertReceipt(envId, { recipient_bucket: bob, sender_bucket: alice, updated_at: 100 });
  assert.equal((await receiptStore.getReceipts(envId))?.recipient_bucket, bob);

  // Blob metadata reservation + CC reference-counted ACK
  assert.equal(
    await blobStore.reserveBlob(blobId, alice, 4096, { maxOwnerBytes: 8192, recipients: [bob, carol] }),
    'stored',
  );
  assert.equal(await blobStore.reserveBlob(blobId, bob, 4096), 'conflict');
  assert.equal(await blobStore.reserveBlob('1'.repeat(64), alice, 5000, { maxOwnerBytes: 8192 }), 'quota');
  assert.deepEqual((await blobStore.getBlobMeta(blobId))?.recipients, [bob, carol]);
  assert.equal(await blobStore.ackRecipient(blobId, bob), 'retained');
  assert.equal(await blobStore.ackRecipient(blobId, carol), 'deleted');
  assert.equal(await blobStore.getBlobMeta(blobId), null);
});

test('uploadEncryptedBlobChunksViaMultipart streams in 2 constant-memory passes with bounded parallel PUTs', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const base = 'https://relay.example.jp/api/delivery/v1';
  const relay = { priority: 1, url: base, provider: 'cloudflare' };
  const s3Parts = new Map();
  let assembledObject = null;

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipientBucket = await keyHashFromDid(recipient.did);

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const u = new URL(req.url);
    if (u.origin === 'https://s3.example.jp') {
      if (req.method === 'POST' && u.searchParams.has('uploads')) {
        return new Response('<InitiateMultipartUploadResult><UploadId>up-2pass</UploadId></InitiateMultipartUploadResult>', {
          status: 200,
        });
      }
      if (req.method === 'PUT' && u.searchParams.has('partNumber')) {
        const pn = Number(u.searchParams.get('partNumber'));
        const buf = new Uint8Array(await req.arrayBuffer());
        // Simulate out-of-order network completion
        await new Promise((r) => setTimeout(r, (5 - pn) * 2));
        s3Parts.set(pn, buf);
        return new Response('', { status: 200, headers: { etag: `"etag-${pn}"` } });
      }
      if (req.method === 'POST' && u.searchParams.has('uploadId')) {
        const xml = await req.text();
        const partNums = [...xml.matchAll(/<PartNumber>(\d+)<\/PartNumber>/g)].map((m) => Number(m[1]));
        // Must be strictly ascending after client sort
        assert.deepEqual(partNums, [...partNums].sort((a, b) => a - b));
        const ordered = partNums.map((n) => s3Parts.get(n));
        const total = ordered.reduce((acc, p) => acc + p.byteLength, 0);
        const combined = new Uint8Array(total);
        let off = 0;
        for (const p of ordered) {
          combined.set(p, off);
          off += p.byteLength;
        }
        assembledObject = combined;
        return new Response('<CompleteMultipartUploadResult/>', { status: 200 });
      }
    }
    return dispatchDeliveryRelay(req, store, {
      blobStore,
      s3Presign: {
        endpoint: 'https://s3.example.jp',
        bucket: 'send-relay-blobs',
        region: 'auto',
        accessKeyId: 'AKIA_TEST',
        secretAccessKey: 'SECRET_TEST',
      },
      fetchImpl,
    });
  };

  // 100 KiB synthetic payload split into 24 KiB chunks (5 parts) via Blob (2-pass constant-memory)
  const plainBytes = new Uint8Array(100 * 1024);
  for (let i = 0; i < plainBytes.length; i++) plainBytes[i] = (i * 31) & 0xff;
  const plainBlob = new Blob([plainBytes]);

  const ref = await uploadEncryptedBlobChunksViaMultipart(
    relay,
    plainBlob,
    {
      docId: 'doc-2pass-blob',
      filename: 'large.bin',
      mimeType: 'application/octet-stream',
      totalPlainBytesEstimate: plainBytes.byteLength,
      chunkSize: 24 * 1024,
    },
    {
      fetchImpl,
      auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
      recipientBuckets: [recipientBucket],
      concurrency: 3,
    },
  );

  assert.equal(ref.chunk_count, 5);
  assert.ok(assembledObject);
  const restored = await decryptBlobBytes(assembledObject, ref, 'doc-2pass-blob');
  assert.deepEqual(restored, plainBytes);
});
