// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  decryptBlobBytes,
  encryptBlobBytes,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  BlobQuarantinedError,
  buildChallengeHeaders,
  downloadBlobFromRef,
  validateSafeHttpsUrl,
  verifyOid4vpPullResponse,
} from '../protocol/delivery-client.js';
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
