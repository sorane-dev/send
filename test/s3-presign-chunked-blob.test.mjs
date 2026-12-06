// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  IncrementalSha256,
  createSignedManifest,
  decryptBlobBytes,
  decryptBlobChunks,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  encryptBlobChunks,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  ackInboxEnvelopes,
  buildChallengeHeaders,
  downloadEncryptedBlobViaPresign,
  downloadBlobToWritable,
  requestStorageBuckets,
  sealAndDeliverDocumentAuto,
  uploadEncryptedBlobChunksViaMultipart,
  uploadEncryptedBlobViaPresign,
} from '../protocol/delivery-client.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { configureCustomStorage } from '../worker/custom-storage.js';
import { presignS3Url } from '../worker/s3-presign.js';

test('IncrementalSha256 matches FIPS 180-4 vectors across arbitrary chunk boundaries', async () => {
  const empty = new IncrementalSha256().digestHex();
  assert.equal(empty, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

  const abc = new IncrementalSha256().update(new TextEncoder().encode('abc')).digestHex();
  assert.equal(abc, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

  const multi = new IncrementalSha256()
    .update(new TextEncoder().encode('a'))
    .update(new TextEncoder().encode('b'))
    .update(new TextEncoder().encode('c'))
    .digestHex();
  assert.equal(multi, abc);

  // Cross-check against Web Crypto SHA-256 for > 1 block (200 bytes)
  const sample = new Uint8Array(200);
  for (let i = 0; i < sample.length; i++) sample[i] = (i * 31) & 0xff;
  const inc = new IncrementalSha256()
    .update(sample.subarray(0, 63))
    .update(sample.subarray(63, 129))
    .update(sample.subarray(129))
    .digestHex();
  const webDigest = Array.from(
    new Uint8Array(await crypto.subtle.digest('SHA-256', sample)),
    (b) => b.toString(16).padStart(2, '0'),
  ).join('');
  assert.equal(inc, webDigest);
});

test('Chunked AEAD encryption detects reordering, truncation, tampering, and docId mismatch', async () => {
  const plain = new Uint8Array(100 * 1024);
  for (let i = 0; i < plain.length; i++) plain[i] = (i * 13 + 7) & 0xff;

  const sourceChunks = [plain.subarray(0, 30000), plain.subarray(30000, 70000), plain.subarray(70000)];
  const encChunks = [];
  const gen = encryptBlobChunks(sourceChunks, {
    docId: 'doc-chunk-001',
    filename: 'large.bin',
    mimeType: 'application/octet-stream',
    chunkSize: 32 * 1024, // 32 KiB chunks -> 4 chunks (32+32+32+4 KiB)
  });

  let ref;
  while (true) {
    const step = await gen.next();
    if (step.done) {
      ref = step.value;
      break;
    }
    encChunks.push(step.value.encryptedChunk);
  }
  assert.equal(ref.chunk_count, 4);
  assert.equal(ref.size, plain.byteLength);

  // Happy path round-trip
  const outParts = [];
  for await (const p of decryptBlobChunks(encChunks, ref, 'doc-chunk-001')) {
    outParts.push(p);
  }
  const reconstructed = new Uint8Array(plain.byteLength);
  let off = 0;
  for (const p of outParts) {
    reconstructed.set(p, off);
    off += p.byteLength;
  }
  assert.deepEqual(reconstructed, plain);

  // Single-buffer convenience wrapper also works
  const totalEncLen = encChunks.reduce((a, b) => a + b.byteLength, 0);
  const combinedEnc = new Uint8Array(totalEncLen);
  let encOff = 0;
  for (const c of encChunks) {
    combinedEnc.set(c, encOff);
    encOff += c.byteLength;
  }
  const viaBytes = await decryptBlobBytes(combinedEnc, ref, 'doc-chunk-001');
  assert.deepEqual(viaBytes, plain);

  // Reordering chunks must fail AES-GCM authentication
  await assert.rejects(async () => {
    const reordered = [encChunks[1], encChunks[0], encChunks[2], encChunks[3]];
    for await (const _ of decryptBlobChunks(reordered, ref, 'doc-chunk-001')) {
      // consume
    }
  });

  // Truncating last chunk must fail
  await assert.rejects(async () => {
    const truncated = [encChunks[0], encChunks[1], encChunks[2]];
    for await (const _ of decryptBlobChunks(truncated, ref, 'doc-chunk-001')) {
      // consume
    }
  }, /Truncated blob stream/);

  // Wrong docId must fail AAD check
  await assert.rejects(async () => {
    for await (const _ of decryptBlobChunks(encChunks, ref, 'doc-wrong')) {
      // consume
    }
  });
});

test('AWS SigV4 presignS3Url produces valid query-authenticated URL with checksum and length headers', async () => {
  const result = await presignS3Url(
    {
      endpoint: 'https://account123.r2.cloudflarestorage.com',
      region: 'auto',
      bucket: 'send-relay-blobs',
      accessKeyId: 'AKIAIOSFODNN7EXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
      forcePathStyle: true,
    },
    {
      method: 'PUT',
      key: 'blobs/' + 'a'.repeat(64),
      expiresInSec: 300,
      signedHeaders: {
        'content-length': '1024',
        'x-amz-checksum-sha256': '47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
      },
      nowMs: Date.UTC(2026, 11, 2, 10, 0, 0),
    },
  );
  const parsed = new URL(result.url);
  assert.equal(parsed.origin, 'https://account123.r2.cloudflarestorage.com');
  assert.equal(parsed.pathname, `/send-relay-blobs/blobs/${'a'.repeat(64)}`);
  assert.equal(parsed.searchParams.get('X-Amz-Algorithm'), 'AWS4-HMAC-SHA256');
  assert.equal(parsed.searchParams.get('X-Amz-Credential'), 'AKIAIOSFODNN7EXAMPLE/20261202/auto/s3/aws4_request');
  assert.equal(parsed.searchParams.get('X-Amz-Date'), '20261202T100000Z');
  assert.equal(parsed.searchParams.get('X-Amz-Expires'), '300');
  assert.equal(parsed.searchParams.get('X-Amz-SignedHeaders'), 'content-length;host;x-amz-checksum-sha256');
  assert.match(parsed.searchParams.get('X-Amz-Signature') ?? '', /^[a-f0-9]{64}$/);
});

function createMockS3AndRelayFetch(store, blobStore, s3Presign, options = {}) {
  const s3Objects = new Map();
  const multipartUploads = new Map();
  const objectMetadata = new Map();
  const s3DeletedKeys = [];
  const presignBatches = [];
  const presignRequests = [];
  const partAttempts = new Map();
  let uploadSeq = 0;

  const s3Origin = new URL(s3Presign.endpoint).origin;

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);

    if (url.origin === s3Origin) {
      const key = options.allBuckets ? url.pathname.slice(1) : url.pathname.replace(new RegExp(`^/${s3Presign.bucket}/`), '');
      if (req.method === 'POST' && url.searchParams.has('uploads')) {
        const uploadId = `up-${++uploadSeq}`;
        multipartUploads.set(uploadId, { key, parts: new Map(), blobId: req.headers.get('x-amz-meta-sorane-blob-id') });
        return new Response(`<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`, {
          status: 200,
          headers: { 'content-type': 'application/xml' },
        });
      }
      if (req.method === 'PUT' && url.searchParams.has('uploadId')) {
        const uploadId = url.searchParams.get('uploadId');
        const partNumber = Number(url.searchParams.get('partNumber'));
        const buf = new Uint8Array(await req.arrayBuffer());
        const up = multipartUploads.get(uploadId);
        if (!up) return new Response('NoSuchUpload', { status: 404 });
        const previous = partAttempts.get(partNumber);
        partAttempts.set(partNumber, buf);
        if (options.failFirstPart && partNumber === 1 && !previous) {
          await options.onFirstPart?.(presignRequests[0].body);
          return new Response(null, { status: 503 });
        }
        if (previous) assert.deepEqual(buf, previous);
        up.parts.set(partNumber, buf);
        return new Response('', { status: 200, headers: { etag: `"etag-${partNumber}"` } });
      }
      if (req.method === 'DELETE' && url.searchParams.has('uploadId')) {
        const aborted = multipartUploads.delete(url.searchParams.get('uploadId'));
        return new Response(null, { status: aborted ? 204 : 404 });
      }
      if (req.method === 'POST' && url.searchParams.has('uploadId')) {
        const uploadId = url.searchParams.get('uploadId');
        const up = multipartUploads.get(uploadId);
        if (!up) return new Response('NoSuchUpload', { status: 404 });
        if (options.failComplete) return new Response('<Error><Code>InternalError</Code></Error>');
        const ordered = Array.from(up.parts.entries()).sort((a, b) => a[0] - b[0]);
        const total = ordered.reduce((acc, [, b]) => acc + b.byteLength, 0);
        const combined = new Uint8Array(total);
        let off = 0;
        for (const [, b] of ordered) {
          combined.set(b, off);
          off += b.byteLength;
        }
        s3Objects.set(up.key, combined);
        if (up.blobId) objectMetadata.set(up.key, up.blobId);
        multipartUploads.delete(uploadId);
        if (options.loseCompleteResponse) return new Response(null, { status: 503 });
        return new Response('<CompleteMultipartUploadResult/>', { status: 200 });
      }
      if (req.method === 'PUT') {
        const buf = new Uint8Array(await req.arrayBuffer());
        // Verify x-amz-checksum-sha256 if signed
        const expectedChecksum = req.headers.get('x-amz-checksum-sha256');
        if (expectedChecksum) {
          const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', buf));
          const actualChecksum = btoa(String.fromCharCode(...digest));
          if (actualChecksum !== expectedChecksum) {
            return new Response('BadDigest', { status: 400 });
          }
        }
        s3Objects.set(key, buf);
        return new Response('', { status: 200 });
      }
      if (req.method === 'HEAD') {
        const obj = s3Objects.get(key);
        const blobId = objectMetadata.get(key);
        return obj ? new Response(null, { headers: {
          'content-length': String(obj.byteLength),
          ...(blobId ? { 'x-amz-meta-sorane-blob-id': blobId } : {}),
        } }) : new Response(null, { status: 404 });
      }
      if (req.method === 'GET') {
        const obj = s3Objects.get(key);
        if (!obj) return new Response('NoSuchKey', { status: 404 });
        return new Response(obj, { status: 200 });
      }
      if (req.method === 'DELETE') {
        s3Objects.delete(key);
        s3DeletedKeys.push(key);
        return new Response(null, { status: 204 });
      }
    }

    if (url.pathname.endsWith('/multipart/presign-part')) {
      const body = await req.clone().json();
      presignBatches.push(body.parts?.length ?? 1);
      presignRequests.push({ body, headers: req.headers });
    }
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      s3Presign,
      fetchImpl,
      maxBlobBytesPerKey: 256 * 1024,
      ...options.relay,
    });
    assert.ok(res, `Unhandled route: ${req.url}`);
    return res;
  };

  return { fetchImpl, s3Objects, s3DeletedKeys, presignBatches, presignRequests, multipartUploads };
}

test('S3 presigned upload/download enforces key ownership, recipient authorization, quota, and S3 cleanup on ACK', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3Presign = {
    endpoint: 'https://s3.mock.example',
    region: 'auto',
    bucket: 'send-blobs',
    accessKeyId: 'test-key',
    secretAccessKey: 'test-secret',
  };
  const { fetchImpl, s3Objects, s3DeletedKeys } = createMockS3AndRelayFetch(store, blobStore, s3Presign);

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const stranger = await generateSigningKeyPair();
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(recipient.publicJwk));
  const relay = { priority: 1, url: 'https://relay.mock.local/api/delivery/v1', provider: 'cloudflare' };

  const plain = new Uint8Array(40 * 1024);
  for (let i = 0; i < plain.length; i++) plain[i] = i & 0xff;
  const { encryptedBytes, ref } = await encryptBlobBytes(plain, {
    filename: 'secret.pdf',
    mimeType: 'application/pdf',
  });

  // Upload via S3 presigned URL
  const up = await uploadEncryptedBlobViaPresign(relay, ref.blob_id, encryptedBytes, {
    fetchImpl,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    recipientBuckets: [recipientBucket],
  });
  assert.equal(up.method, 'presign');
  assert.ok(s3Objects.has(`blobs/${ref.blob_id}`), 'Blob should be stored directly in S3 mock');
  assert.equal(await blobStore.get(ref.blob_id), null, 'Worker memory blob store should NOT hold the bytes');

  // Stranger cannot obtain presigned download URL
  const strangerHeaders = await buildChallengeHeaders(stranger.privateJwk, stranger.publicJwk, relay.url, fetchImpl);
  const strangerRes = await fetchImpl(`${relay.url}/blobs/${ref.blob_id}/presign-download`, {
    method: 'GET',
    headers: strangerHeaders,
  });
  assert.equal(strangerRes.status, 403);

  // Authorized recipient can download via presigned URL and decrypt
  const downloaded = await downloadEncryptedBlobViaPresign([relay], ref.blob_id, {
    fetchImpl,
    auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
  });
  const decrypted = await decryptBlobBytes(downloaded, ref);
  assert.deepEqual(decrypted, plain);

  // Oversized upload exceeds per-key quota (256 KiB)
  const tooBigHeaders = await buildChallengeHeaders(sender.privateJwk, sender.publicJwk, relay.url, fetchImpl);
  const quotaRes = await fetchImpl(`${relay.url}/blobs/presign-upload`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...tooBigHeaders },
    body: JSON.stringify({
      blob_id: 'b'.repeat(64),
      size_bytes: 300 * 1024,
    }),
  });
  assert.equal(quotaRes.status, 507);

  // Submit dummy envelope and ACK as recipient -> S3 object is deleted
  const envId = 'c'.repeat(64);
  await store.putEnvelopes(recipientBucket, [{ envelope_id: envId, envelope: 'sdd1:dummy' }], Date.now());
  const ack = await ackInboxEnvelopes([relay], recipient.privateJwk, recipient.publicJwk, [envId], {
    blobIds: [ref.blob_id],
    fetchImpl,
  });
  assert.equal(ack.blobsDeleted, 1);
  assert.ok(s3DeletedKeys.includes(`blobs/${ref.blob_id}`));
  assert.equal(s3Objects.has(`blobs/${ref.blob_id}`), false);
});

test('Chunked multipart S3 upload and presigned download round-trip end-to-end', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3Presign = {
    endpoint: 'https://s3.mock.example',
    region: 'auto',
    bucket: 'send-blobs',
    accessKeyId: 'test-key',
    secretAccessKey: 'test-secret',
  };
  const { fetchImpl, s3Objects } = createMockS3AndRelayFetch(store, blobStore, s3Presign);

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(recipient.publicJwk));
  const relay = { priority: 1, url: 'https://relay.mock.local/api/delivery/v1', provider: 'cloudflare' };

  const plain = new Uint8Array(75 * 1024);
  for (let i = 0; i < plain.length; i++) plain[i] = (i * 7) & 0xff;

  const ref = await uploadEncryptedBlobChunksViaMultipart(
    relay,
    [plain.subarray(0, 40000), plain.subarray(40000)],
    {
      docId: 'doc-mp-001',
      filename: 'archive.zip',
      mimeType: 'application/zip',
      totalPlainBytesEstimate: plain.byteLength,
      chunkSize: 32 * 1024,
    },
    {
      fetchImpl,
      auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
      recipientBuckets: [recipientBucket],
    },
  );
  assert.equal(ref.chunk_count, 3);
  assert.ok(s3Objects.has(`blobs/${ref.blob_id}`));

  const downloaded = await downloadEncryptedBlobViaPresign([relay], ref.blob_id, {
    fetchImpl,
    auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
  });
  const decrypted = await decryptBlobBytes(downloaded, ref, 'doc-mp-001');
  assert.deepEqual(decrypted, plain);
});

test('Container createFileBlobStore supports reserveBlob, getBlobMeta, quota enforcement, and metadata-only delete', async () => {
  const { mkdtemp, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createFileBlobStore } = await import('../deploy/container/server.mjs');

  const dir = await mkdtemp(join(tmpdir(), 'send-blob-reserve-'));
  try {
    const fileStore = createFileBlobStore(dir, 1024 * 1024);
    const id1 = 'd'.repeat(64);
    const id2 = 'e'.repeat(64);
    const ownerA = '1'.repeat(64);
    const ownerB = '2'.repeat(64);
    const rec = '3'.repeat(64);

    assert.equal(await fileStore.reserveBlob(id1, ownerA, 600, { maxOwnerBytes: 1000, recipients: [rec] }), 'stored');
    assert.equal(await fileStore.reserveBlob(id1, ownerA, 600, { maxOwnerBytes: 1000 }), 'duplicate');
    assert.equal(await fileStore.reserveBlob(id1, ownerA, 999999, { maxOwnerBytes: 1000 }), 'conflict');
    assert.equal(await fileStore.put(id1, new Uint8Array(900), ownerA, { maxOwnerBytes: 1000 }), 'conflict');
    assert.equal(await fileStore.reserveBlob(id1, ownerB, 600, { maxOwnerBytes: 1000 }), 'conflict');
    assert.equal(await fileStore.reserveBlob(id2, ownerA, 500, { maxOwnerBytes: 1000 }), 'quota');

    const memStore = createMemoryBlobStore(1024 * 1024);
    assert.equal(await memStore.reserveBlob(id1, ownerA, 1, { maxOwnerBytes: 1000 }), 'stored');
    assert.equal(await memStore.reserveBlob(id1, ownerA, 999999, { maxOwnerBytes: 1000 }), 'conflict');
    assert.equal(await memStore.put(id1, new Uint8Array(900), ownerA, { maxOwnerBytes: 1000 }), 'conflict');

    const meta = await fileStore.getBlobMeta(id1);
    assert.deepEqual(meta, { owner: ownerA, recipients: [rec], sizeBytes: 600 });
    assert.equal(await fileStore.delete(id1), true);
    assert.equal(await fileStore.getBlobMeta(id1), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('Auto delivery reads a non-replayable stream once and verifies a fragmented download before closing', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3 = createMockS3AndRelayFetch(store, blobStore, {
    endpoint: 'https://s3.mock.example', region: 'auto', bucket: 'send-blobs',
    accessKeyId: 'test-key', secretAccessKey: 'test-secret',
  });
  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const relay = { priority: 1, url: 'https://relay.mock.local/api/delivery/v1', provider: 'cloudflare' };
  const plaintext = Uint8Array.from({ length: 53 }, (_, index) => index);
  let opened = 0;
  let offset = 0;
  const sent = await sealAndDeliverDocumentAuto({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
      relays: [relay],
      seq: 1,
    }),
    docId: 'streaming', filename: 'stream.bin', mimeType: 'application/octet-stream',
    source: () => {
      assert.equal(++opened, 1);
      return new ReadableStream({
        pull(controller) {
          if (offset === plaintext.length) return controller.close();
          const end = Math.min(offset + 7, plaintext.length);
          controller.enqueue(plaintext.subarray(offset, end));
          offset = end;
        },
      }, { highWaterMark: 0 });
    },
    size: plaintext.length,
    chunkSize: 10,
    concurrency: 3,
  }, { fetchImpl: s3.fetchImpl });
  const ref = sent.blobRef;
  assert.equal(sent.tier, 'multipart');
  assert.equal(opened, 1);
  assert.deepEqual(s3.presignBatches, [3, 3]);
  assert.notEqual(ref.blob_id, ref.cipher_sha256);
  assert.equal(ref.cipher_sha256, new IncrementalSha256().update(s3.s3Objects.get(`blobs/${ref.blob_id}`)).digestHex());

  const options = {
    auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    fetchImpl: async (input, init) => {
      if (new URL(input).origin !== 'https://s3.mock.example') return s3.fetchImpl(input, init);
      const encrypted = s3.s3Objects.get(`blobs/${ref.blob_id}`);
      let offset = 0;
      const response = new Response(new ReadableStream({
        pull(controller) {
          if (offset === encrypted.length) return controller.close();
          const end = Math.min(offset + 7, encrypted.length);
          controller.enqueue(encrypted.subarray(offset, end));
          offset = end;
        },
      }));
      response.arrayBuffer = () => assert.fail('Chunked download must stream the body');
      return response;
    },
  };
  const chunks = [];
  let closed = false;
  await downloadBlobToWritable([relay], ref, 'streaming', new WritableStream({
    write(chunk) { chunks.push(chunk); },
    close() { closed = true; },
  }), options);
  assert.deepEqual(Buffer.concat(chunks), Buffer.from(plaintext));
  assert.ok(closed);

  let aborted = false;
  await assert.rejects(downloadBlobToWritable([relay], { ...ref, cipher_sha256: '0'.repeat(64) }, 'streaming',
    new WritableStream({
      abort() { aborted = true; },
      close() { assert.fail('An unverified stream must not close the destination'); },
    }), options), /Encrypted blob hash mismatch/);
  assert.ok(aborted);
});

test('Multipart limits reject before storage and upload errors abort the reservation', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3 = createMockS3AndRelayFetch(store, blobStore, {
    endpoint: 'https://s3.mock.example', region: 'auto', bucket: 'send-blobs',
    accessKeyId: 'test-key', secretAccessKey: 'test-secret',
  }, {
    failComplete: true,
    relay: deliveryRelayOptionsFromEnv({ BLOB_MAX_MULTIPART_BYTES: '100', BLOB_MAX_BYTES_PER_KEY: '1000' }),
  });
  const sender = await generateSigningKeyPair();
  const relay = { priority: 1, url: 'https://relay.mock.local/api/delivery/v1', provider: 'cloudflare' };
  const options = {
    fetchImpl: s3.fetchImpl,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    singlePass: true,
  };
  const meta = { docId: 'failed-stream', filename: 'stream.bin', mimeType: 'application/octet-stream' };
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, () => {
    assert.fail('The source should stay unopened when the relay rejects the declared size');
  }, { ...meta, totalPlainBytesEstimate: 100 }, options), /initiate failed: 413/);

  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, new Blob([new Uint8Array(30)]),
    { ...meta, totalPlainBytesEstimate: 31 }, options), /shorter than its declared size/);
  assert.equal(s3.multipartUploads.size, 0);

  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, new Blob([new Uint8Array(30)]),
    { ...meta, totalPlainBytesEstimate: 30 }, options), /complete failed: 502/);
  assert.equal(s3.multipartUploads.size, 0);
  assert.equal(s3.s3Objects.size, 0);
});

test('Custom buckets are account-scoped, pin routing through default changes, and reuse part authentication', async () => {
  const records = new Map();
  const key = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  const customStorage = configureCustomStorage({
    S3_CUSTOM_STORAGE_KEY: key,
    S3_CUSTOM_ENDPOINTS: 'https://s3.mock.example',
    S3_CUSTOM_VERIFIED_10GB_BUCKETS: 'https://s3.mock.example/second-bucket',
  }, {
    async read(scope) { return records.get(scope) ?? null; },
    async write(scope, expected, json) {
      if ((records.get(scope)?.revision ?? 0) !== expected) return false;
      records.set(scope, { revision: expected + 1, json });
      return true;
    },
  });
  const relay = { priority: 1, url: 'https://relay.mock.local/api/delivery/v1', provider: 'cloudflare' };
  const blobStore = createMemoryBlobStore(24_000_000_000);
  const s3 = createMockS3AndRelayFetch(createMemoryDeliveryRelayStore(), blobStore, {
    endpoint: 'https://s3.mock.example', region: 'auto', bucket: 'shared',
    accessKeyId: 'test-key', secretAccessKey: 'test-secret',
  }, {
    allBuckets: true,
    failFirstPart: true,
    loseCompleteResponse: true,
    relay: { customStorage, s3Presign: undefined, maxBlobBytesPerKey: undefined },
    async onFirstPart(body) {
      const changed = await s3.fetchImpl(`${relay.url}/blobs/multipart/presign-part`, {
        method: 'POST',
        body: JSON.stringify({ ...body, parts: [{
          ...body.parts[0], sha256_base64: Buffer.alloc(32).toString('base64'),
        }] }),
      });
      assert.equal(changed.status, 409);
      const wrongUpload = await s3.fetchImpl(`${relay.url}/blobs/multipart/presign-part`, {
        method: 'POST', body: JSON.stringify({ ...body, upload_id: 'wrong-upload-id' }),
      });
      assert.equal(wrongUpload.status, 401);
    },
  });

  const [sender, recipient, stranger] = await Promise.all(Array.from({ length: 3 }, async () => {
    const pair = await generateSigningKeyPair();
    return { rootPrivateJwk: pair.privateJwk, rootPublicJwk: pair.publicJwk };
  }));
  const options = { auth: sender, fetchImpl: s3.fetchImpl };
  const recipientBucket = await keyHashFromDid(didJwkFromPublicJwk(recipient.rootPublicJwk));
  const registration = {
    label: 'First', endpoint: 'https://s3.mock.example', bucket: 'first-bucket', region: 'auto',
    access_key_id: 'first-key', secret_access_key: 'first-secret',
  };
  const { bucket: first } = await requestStorageBuckets(relay, { method: 'POST', body: registration }, options);
  const { bucket: second } = await requestStorageBuckets(relay, {
    method: 'POST', body: { ...registration, label: 'Second', bucket: 'second-bucket' },
  }, options);
  assert.equal(first.maxFileBytes, 5_000_000_000);
  assert.equal(second.maxFileBytes, 10_000_000_000);
  assert.doesNotMatch(JSON.stringify([...records.values()]), /first-secret|first-key/);
  assert.doesNotMatch(JSON.stringify(first), /credentials|first-secret|first-key/);
  const strangerOptions = { fetchImpl: s3.fetchImpl, auth: stranger };
  assert.deepEqual(await requestStorageBuckets(relay, { method: 'GET' }, strangerOptions), { buckets: [], default_id: null });
  await assert.rejects(requestStorageBuckets(relay, { method: 'PATCH', body: { storage_id: first.id } }, strangerOptions), /404/);
  await requestStorageBuckets(relay, { method: 'PATCH', body: { storage_id: first.id } }, options);

  const data = new Uint8Array(35).fill(71);
  const meta = { docId: 'pinned', filename: 'stream.bin', mimeType: 'application/octet-stream',
    totalPlainBytesEstimate: data.length, chunkSize: 10 };
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, [data], meta,
    { ...strangerOptions, storageBucketId: first.id }), /initiate failed: 404/);
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, () => {
    assert.fail('Read occurred before storage admission');
  }, { ...meta, totalPlainBytesEstimate: 10_000_001, chunkSize: 5 * 1024 * 1024 },
    { ...strangerOptions, singlePass: true }), /initiate failed: 413/);
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, () => {
    assert.fail('Read occurred before storage admission');
  }, { ...meta, totalPlainBytesEstimate: 5_000_000_001, chunkSize: 32 * 1024 * 1024 },
    { ...options, storageBucketId: first.id }), /initiate failed: 413/);

  // Admit the 10 GB layout without allocating the file. An empty producer then exercises authenticated abort.
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, () => [],
    { ...meta, totalPlainBytesEstimate: 10_000_000_000, chunkSize: 32 * 1024 * 1024 },
    { ...options, storageBucketId: second.id }), /shorter than its declared size/);
  assert.equal(s3.multipartUploads.size, 0);
  await assert.rejects(uploadEncryptedBlobChunksViaMultipart(relay, () => {
    assert.fail('Read occurred before storage admission');
  }, { ...meta, totalPlainBytesEstimate: 10_000_000_001, chunkSize: 32 * 1024 * 1024 },
    { ...options, storageBucketId: second.id }), /initiate failed: 413/);

  const ref = await uploadEncryptedBlobChunksViaMultipart(relay, [data], meta,
    { ...options, storageBucketId: 'default', recipientBuckets: [recipientBucket] });
  const path = `first-bucket/blobs/${ref.blob_id}`;
  assert.ok(s3.s3Objects.has(path));
  assert.ok(s3.presignRequests.every(({ body, headers }) => body.part_grant && !headers.has('x-delivery-nonce')));
  await requestStorageBuckets(relay, { method: 'PATCH', body: { storage_id: second.id } }, options);
  await requestStorageBuckets(relay, { method: 'DELETE', body: { storage_id: first.id } }, options);

  const chunks = [];
  await downloadBlobToWritable([relay], ref, meta.docId, new WritableStream({
    write(chunk) { chunks.push(chunk); },
  }), { fetchImpl: s3.fetchImpl, auth: recipient });
  assert.deepEqual(Buffer.concat(chunks), Buffer.from(data));
  await assert.rejects(downloadBlobToWritable([relay], ref, meta.docId,
    new WritableStream(), strangerOptions), /Unable to download/);

  const headers = await buildChallengeHeaders(sender.rootPrivateJwk, sender.rootPublicJwk, relay.url, s3.fetchImpl);
  const deleted = await s3.fetchImpl(`${relay.url}/blobs/${ref.blob_id}`, { method: 'DELETE', headers });
  assert.equal(deleted.status, 200);
  assert.ok(s3.s3DeletedKeys.includes(path));
  assert.equal(s3.s3Objects.has(path), false);
});
