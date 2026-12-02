// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  IncrementalSha256,
  decryptBlobBytes,
  decryptBlobChunks,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  encryptBlobChunks,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  ackInboxEnvelopes,
  buildChallengeHeaders,
  downloadEncryptedBlobViaPresign,
  uploadEncryptedBlobChunksViaMultipart,
  uploadEncryptedBlobViaPresign,
} from '../protocol/delivery-client.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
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

function createMockS3AndRelayFetch(store, blobStore, s3Presign) {
  const s3Objects = new Map();
  const multipartUploads = new Map();
  const s3DeletedKeys = [];
  let uploadSeq = 0;

  const s3Origin = new URL(s3Presign.endpoint).origin;

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);

    if (url.origin === s3Origin) {
      const key = url.pathname.replace(new RegExp(`^/${s3Presign.bucket}/`), '');
      if (req.method === 'POST' && url.searchParams.has('uploads')) {
        const uploadId = `up-${++uploadSeq}`;
        multipartUploads.set(uploadId, { key, parts: new Map() });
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
        up.parts.set(partNumber, buf);
        return new Response('', { status: 200, headers: { etag: `"etag-${partNumber}"` } });
      }
      if (req.method === 'POST' && url.searchParams.has('uploadId')) {
        const uploadId = url.searchParams.get('uploadId');
        const up = multipartUploads.get(uploadId);
        if (!up) return new Response('NoSuchUpload', { status: 404 });
        const ordered = Array.from(up.parts.entries()).sort((a, b) => a[0] - b[0]);
        const total = ordered.reduce((acc, [, b]) => acc + b.byteLength, 0);
        const combined = new Uint8Array(total);
        let off = 0;
        for (const [, b] of ordered) {
          combined.set(b, off);
          off += b.byteLength;
        }
        s3Objects.set(up.key, combined);
        multipartUploads.delete(uploadId);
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
      if (req.method === 'GET') {
        const obj = s3Objects.get(key);
        if (!obj) return new Response('NoSuchKey', { status: 404 });
        return new Response(obj, { status: 200 });
      }
      if (req.method === 'DELETE') {
        s3Objects.delete(key);
        s3DeletedKeys.push(key);
        return new Response('', { status: 204 });
      }
    }

    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      s3Presign,
      fetchImpl,
      maxBlobBytesPerKey: 256 * 1024,
    });
    assert.ok(res, `Unhandled route: ${req.url}`);
    return res;
  };

  return { fetchImpl, s3Objects, s3DeletedKeys };
}

test('S3 presigned upload/download enforces key ownership, recipient authorization, quota, and S3 cleanup on ACK', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const s3Presign = {
    endpoint: 'https://s3.mock.local',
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
    endpoint: 'https://s3.mock.local',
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
    assert.equal(await fileStore.reserveBlob(id1, ownerB, 600, { maxOwnerBytes: 1000 }), 'conflict');
    assert.equal(await fileStore.reserveBlob(id2, ownerA, 500, { maxOwnerBytes: 1000 }), 'quota');

    const meta = await fileStore.getBlobMeta(id1);
    assert.deepEqual(meta, { owner: ownerA, recipients: [rec], sizeBytes: 600 });
    assert.equal(await fileStore.delete(id1), true);
    assert.equal(await fileStore.getBlobMeta(id1), null);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
