// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  assertRecipientMatches,
  createSignedManifest,
  decryptBlobBytes,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  extractRecipientDidFromDocument,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyEmbeddedSdJwtHolderBinding,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  downloadEncryptedBlobFromRelays,
  uploadEncryptedBlobToRelays,
} from '../protocol/delivery-client.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { createKvRelayBundle, createMemoryKvBackend } from '../worker/kvs-store.js';
import { createFileBlobStore, startContainerServer } from '../deploy/container/server.mjs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  apiBaseForHost,
  buildGitAuthorizeUrl,
  formatAccountSubject,
} from '../worker/git-provider.js';
import {
  GOOGLE_OIDC_PRESET,
  buildOidcAuthorizeUrl,
} from '../worker/oidc-provider.js';
import { base64UrlEncode } from '../protocol/cose-envelope.js';

test('did:jwk EndpointManifest verifies signature and rejects tampering or stale seq', async () => {
  const root = await generateSigningKeyPair();
  const enc1 = await generateEncryptionKeyPair('#enc-1');
  const manifest = await createSignedManifest({
    rootPrivateJwk: root.privateJwk,
    rootPublicJwk: root.publicJwk,
    seq: 2,
    encryptionKeys: [{ id: enc1.id, alg: enc1.alg, publicKeyJwk: enc1.publicJwk }],
    relays: [
      { priority: 1, url: 'https://cf-node.example/api/delivery/v1', provider: 'cloudflare' },
      { priority: 2, url: 'https://fb-node.example/api/delivery/v1', provider: 'firebase' },
    ],
  });

  const verified = await verifySignedManifest(manifest);
  assert.equal(verified.subject_did, root.did);
  assert.equal(verified.relays.length, 2);

  // Tampering relay URL must fail COSE_Sign1 verification
  const tampered = structuredClone(manifest);
  tampered.relays[0].url = 'https://evil.example/api/delivery/v1';
  await assert.rejects(() => verifySignedManifest(tampered), /payload mismatch|verification failed/i);

  // Relay store rejects stale seq (<= current seq)
  const store = createMemoryDeliveryRelayStore();
  const keyHash = await keyHashFromDid(root.did);
  const putRes1 = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
    }),
    store,
  );
  assert.equal(putRes1.status, 200);

  const staleManifest = await createSignedManifest({
    rootPrivateJwk: root.privateJwk,
    rootPublicJwk: root.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: enc1.id, alg: enc1.alg, publicKeyJwk: enc1.publicJwk }],
    relays: manifest.relays,
  });
  const putRes2 = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(staleManifest),
    }),
    store,
  );
  assert.equal(putRes2.status, 409);
});

test('Document-bound recipient extraction + Sign-then-Encrypt supports multi-device and prevents mix-ups', async () => {
  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipDevice1 = await generateEncryptionKeyPair('#pc');
  const recipDevice2 = await generateEncryptionKeyPair('#mobile');
  const wrongParty = await generateEncryptionKeyPair('#wrong');
  const wrongIdentity = await generateSigningKeyPair();

  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: recipDevice1.id, alg: recipDevice1.alg, publicKeyJwk: recipDevice1.publicJwk },
      { id: recipDevice2.id, alg: recipDevice2.alg, publicKeyJwk: recipDevice2.publicJwk },
    ],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const mdDoc = `---\ntitle: 支援要請書\nrecipient_did: "${recipient.did}"\n---\n本文です。`;
  const extracted = extractRecipientDidFromDocument(mdDoc, 'markdown');
  assert.equal(extracted, recipient.did);
  assertRecipientMatches(extracted, manifest.subject_did);
  assert.throws(() => assertRecipientMatches(extracted, wrongIdentity.did), /mismatch/i);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-2026-001',
    contentType: 'text/markdown',
    docSha256: 'abc123',
    payload: { markdown: mdDoc },
  });
  assert.ok(sealed.envelope.startsWith('sdd1:'));

  // Both recipient devices can decrypt and verify sender DID
  const opened1 = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: recipDevice1.privateJwk,
    recipientDid: recipient.did,
    docSha256: 'abc123',
  });
  assert.equal(opened1.senderDid, sender.did);
  assert.equal(opened1.payload.markdown, mdDoc);

  const opened2 = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: recipDevice2.privateJwk,
    recipientDid: recipient.did,
    docSha256: 'abc123',
  });
  assert.equal(opened2.senderDid, sender.did);

  // Wrong key cannot unwrap CEK
  await assert.rejects(
    () =>
      openDeliveryEnvelope(sealed.envelope, {
        recipientPrivateJwk: wrongParty.privateJwk,
        recipientDid: recipient.did,
        docSha256: 'abc123',
      }),
    /Unable to unwrap CEK/i,
  );

  // Tampered docSha256 fails AAD check
  await assert.rejects(
    () =>
      openDeliveryEnvelope(sealed.envelope, {
        recipientPrivateJwk: recipDevice1.privateJwk,
        recipientDid: recipient.did,
        docSha256: 'tampered',
      }),
  );
});

test('GitHub and self-hosted GitLab providers bind accounts to key-based DIDs', async () => {
  assert.equal(
    apiBaseForHost('gitlab', 'gitlab.city.lg.jp'),
    'https://gitlab.city.lg.jp/api/v4',
  );
  assert.equal(
    formatAccountSubject('gitlab', 'gitlab.city.lg.jp', 'tanaka'),
    'gitlab:gitlab.city.lg.jp:tanaka',
  );
  const authUrl = buildGitAuthorizeUrl(
    {
      kind: 'gitlab',
      host: 'gitlab.city.lg.jp',
      clientId: 'cid-123',
      clientSecret: 'sec',
      redirectUri: 'https://spot.sorane.dev/callback',
    },
    'st-1',
  );
  assert.ok(authUrl.startsWith('https://gitlab.city.lg.jp/oauth/authorize?'));

  const store = createMemoryDeliveryRelayStore();
  const mockFetch = async (url) => {
    if (url === 'https://api.github.com/user') {
      return new Response(JSON.stringify({ id: 42, login: 'masanork', name: 'Masanori' }), { status: 200 });
    }
    if (url === 'https://gitlab.city.lg.jp/api/v4/user') {
      return new Response(JSON.stringify({ id: 77, username: 'tanaka', name: 'Tanaka' }), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };

  const ghRoot = await generateSigningKeyPair();
  const ghEnc = await generateEncryptionKeyPair('#gh-enc');
  const ghManifest = await createSignedManifest({
    rootPrivateJwk: ghRoot.privateJwk,
    rootPublicJwk: ghRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: ghEnc.id, alg: ghEnc.alg, publicKeyJwk: ghEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, { fetchImpl: mockFetch });
  const ghAuth = await buildChallengeHeaders(ghRoot.privateJwk, ghRoot.publicJwk, 'https://relay.example/api/delivery/v1', relayFetch);
  const bindGh = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...ghAuth },
      body: JSON.stringify({ provider: 'github', access_token: 'gh-tok', manifest: ghManifest }),
    }),
    store,
    { fetchImpl: mockFetch },
  );
  assert.equal(bindGh.status, 200);

  const glRoot = await generateSigningKeyPair();
  const glEnc = await generateEncryptionKeyPair('#gl-enc');
  const glManifest = await createSignedManifest({
    rootPrivateJwk: glRoot.privateJwk,
    rootPublicJwk: glRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: glEnc.id, alg: glEnc.alg, publicKeyJwk: glEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://fb.example/api/delivery/v1', provider: 'firebase' }],
  });

  // Unallowlisted self-hosted GitLab host is rejected to prevent OAuth token exfiltration / SSRF.
  const glAuth1 = await buildChallengeHeaders(glRoot.privateJwk, glRoot.publicJwk, 'https://relay.example/api/delivery/v1', relayFetch);
  const blockedGl = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...glAuth1 },
      body: JSON.stringify({
        provider: 'gitlab',
        host: 'gitlab.city.lg.jp',
        access_token: 'gl-tok',
        manifest: glManifest,
      }),
    }),
    store,
    { fetchImpl: mockFetch },
  );
  assert.equal(blockedGl.status, 401);

  const glAuth2 = await buildChallengeHeaders(glRoot.privateJwk, glRoot.publicJwk, 'https://relay.example/api/delivery/v1', relayFetch);
  const bindGl = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...glAuth2 },
      body: JSON.stringify({
        provider: 'gitlab',
        host: 'gitlab.city.lg.jp',
        access_token: 'gl-tok',
        manifest: glManifest,
      }),
    }),
    store,
    { fetchImpl: mockFetch, allowedGitHosts: ['github.com', 'gitlab.com', 'gitlab.city.lg.jp'] },
  );
  assert.equal(bindGl.status, 200);

  const lookupGl = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts?subject=gitlab%3Agitlab.city.lg.jp%3Atanaka'),
    store,
  );
  assert.equal(lookupGl.status, 200);
  const glData = await lookupGl.json();
  assert.equal(glData.binding.did, glRoot.did);
  assert.equal(glData.manifest.subject_did, glRoot.did);
});

test('Disaster-resilient multi-cloud fallback, fan-out, and key-challenge inbox deduplication', async () => {
  const cfStore = createMemoryDeliveryRelayStore();
  const fbStore = createMemoryDeliveryRelayStore();
  let cfOutage = true;

  const multiCloudFetch = async (url, init) => {
    const parsed = new URL(url);
    if (parsed.hostname === 'send.sorane.dev') {
      assert.ok(parsed.pathname.startsWith('/api/delivery/v1/'), 'legacy Web relay uses the delivery API prefix');
      if (cfOutage) return new Response('Service Unavailable', { status: 503 });
      return dispatchDeliveryRelay(new Request(url, init), cfStore);
    }
    if (parsed.hostname === 'fb.example') {
      return dispatchDeliveryRelay(new Request(url, init), fbStore);
    }
    return new Response('unknown host', { status: 404 });
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipEnc = await generateEncryptionKeyPair('#enc-1');
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [
      { priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' },
      { priority: 2, url: 'https://fb.example/api/delivery/v1', provider: 'firebase' },
    ],
  });

  const sealed1 = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'evac-roster-01',
    contentType: 'application/json',
    payload: { shelter: '第一小学校', count: 42 },
  });

  // 1. Cloudflare is down -> fallback automatically succeeds on Firebase
  const fallbackResult = await deliverEnvelopeToRelays(manifest, sealed1, {
    mode: 'fallback',
    fetchImpl: multiCloudFetch,
  });
  assert.equal(fallbackResult.succeeded.length, 1);
  assert.equal(fallbackResult.succeeded[0].provider, 'firebase');
  assert.equal(fallbackResult.failed[0].provider, 'cloudflare');

  // 2. Cloudflare recovers -> fan-out delivers to both; inbox collection deduplicates by envelope_id
  cfOutage = false;
  const fanoutResult = await deliverEnvelopeToRelays(manifest, sealed1, {
    mode: 'fanout',
    fetchImpl: multiCloudFetch,
  });
  assert.equal(fanoutResult.succeeded.length, 2);

  const collected = await collectInboxFromRelays(manifest.relays, recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: multiCloudFetch,
  });
  assert.equal(collected.items.length, 1);
  assert.equal(collected.items[0].envelope_id, sealed1.envelopeId);
  assert.equal(collected.items[0].sources.length, 2);

  // 3. Recipient decrypts and acknowledges (deletes) from Firebase using key-challenge auth
  const opened = await openDeliveryEnvelope(collected.items[0].envelope, {
    recipientPrivateJwk: recipEnc.privateJwk,
    recipientDid: recipient.did,
  });
  assert.equal(opened.payload.shelter, '第一小学校');

  const ackHeaders = await buildChallengeHeaders(
    recipient.privateJwk,
    recipient.publicJwk,
    'https://fb.example/api/delivery/v1',
    multiCloudFetch,
  );
  const ackRes = await multiCloudFetch('https://fb.example/api/delivery/v1/inbox/ack', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...ackHeaders },
    body: JSON.stringify({ envelope_ids: [sealed1.envelopeId] }),
  });
  assert.equal(ackRes.status, 200);
  const ackData = await ackRes.json();
  assert.equal(ackData.removed, 1);
});

test('KVS DeliveryRelayStore adapter supports manifest, submit, challenge inbox, and ack', async () => {
  const { store: kvsStore } = createKvRelayBundle(createMemoryKvBackend());
  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipEnc = await generateEncryptionKeyPair('#fb-enc');
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://kvs-node.example/api/delivery/v1', provider: 'gcp' }],
  });

  const keyHash = await keyHashFromDid(recipient.did);
  const putMan = await dispatchDeliveryRelay(
    new Request(`https://kvs-node.example/api/delivery/v1/manifests/${keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
    }),
    kvsStore,
  );
  assert.equal(putMan.status, 200);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'kvs-doc-1',
    contentType: 'application/json',
    payload: { ok: true },
  });

  const kvsFetch = async (url, init) => dispatchDeliveryRelay(new Request(url, init), kvsStore);
  await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback', fetchImpl: kvsFetch });
  const collected = await collectInboxFromRelays(manifest.relays, recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: kvsFetch,
  });
  assert.equal(collected.items.length, 1);
  assert.equal(collected.items[0].envelope_id, sealed.envelopeId);

  const ackHeaders = await buildChallengeHeaders(
    recipient.privateJwk,
    recipient.publicJwk,
    'https://kvs-node.example/api/delivery/v1',
    kvsFetch,
  );
  const ackRes = await kvsFetch('https://kvs-node.example/api/delivery/v1/inbox/ack', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...ackHeaders },
    body: JSON.stringify({ envelope_ids: [sealed.envelopeId] }),
  });
  assert.equal(ackRes.status, 200);
  const afterAck = await collectInboxFromRelays(manifest.relays, recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: kvsFetch,
  });
  assert.equal(afterAck.items.length, 0);
});

test('Hybrid encrypted blob delivery handles 128 KiB binary across multi-cloud relays and rejects tampering', async () => {
  const cfStore = createMemoryDeliveryRelayStore();
  const cfBlobs = createMemoryBlobStore();
  const fbStore = createMemoryDeliveryRelayStore();
  const fbBlobs = createMemoryBlobStore();

  const relayFetch = async (url, init) => {
    const parsed = new URL(url);
    if (parsed.hostname === 'cf.example') {
      return dispatchDeliveryRelay(new Request(url, init), cfStore, { blobStore: cfBlobs });
    }
    if (parsed.hostname === 'fb.example') {
      return dispatchDeliveryRelay(new Request(url, init), fbStore, { blobStore: fbBlobs });
    }
    return new Response('unknown', { status: 404 });
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipEnc = await generateEncryptionKeyPair('#blob-enc');
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [
      { priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' },
      { priority: 2, url: 'https://fb.example/api/delivery/v1', provider: 'firebase' },
    ],
  });

  // 128 KiB synthetic XLSX/PDF binary
  const plainBytes = new Uint8Array(128 * 1024);
  for (let i = 0; i < plainBytes.length; i++) plainBytes[i] = (i * 31) & 0xff;

  const { encryptedBytes, ref } = await encryptBlobBytes(plainBytes, {
    filename: 'evac-roster.xlsx',
    mimeType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  });

  // Upload encrypted blob in fanout mode to both Cloudflare & Firebase
  const uploadRes = await uploadEncryptedBlobToRelays(manifest.relays, ref.blob_id, encryptedBytes, {
    mode: 'fanout',
    fetchImpl: relayFetch,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    recipientBuckets: [await keyHashFromDid(recipient.did)],
  });
  assert.equal(uploadRes.succeeded.length, 2);

  // Reject mismatched blob hash on upload
  const badRes = await relayFetch(`https://cf.example/api/delivery/v1/blobs/${'0'.repeat(64)}`, {
    method: 'PUT',
    headers: await buildChallengeHeaders(sender.privateJwk, sender.publicJwk, 'https://cf.example/api/delivery/v1', relayFetch),
    body: encryptedBytes,
  });
  assert.equal(badRes.status, 400);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'xlsx-blob-01',
    contentType: 'application/vnd.sorane.blob-ref+json',
    payload: { blob_ref: ref },
  });
  await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fanout', fetchImpl: relayFetch });

  const collected = await collectInboxFromRelays(manifest.relays, recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: relayFetch,
  });
  assert.equal(collected.items.length, 1);

  const opened = await openDeliveryEnvelope(collected.items[0].envelope, {
    recipientPrivateJwk: recipEnc.privateJwk,
    recipientDid: recipient.did,
  });
  const downloadedEncrypted = await downloadEncryptedBlobFromRelays(
    manifest.relays,
    opened.payload.blob_ref.blob_id,
    {
      fetchImpl: relayFetch,
      auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    },
  );
  const decryptedPlain = await decryptBlobBytes(downloadedEncrypted, opened.payload.blob_ref);
  assert.deepEqual(decryptedPlain, plainBytes);

  // Tampered ciphertext must fail decryptBlobBytes
  const tamperedCipher = new Uint8Array(downloadedEncrypted);
  tamperedCipher[0] ^= 0xff;
  await assert.rejects(() => decryptBlobBytes(tamperedCipher, opened.payload.blob_ref), /hash mismatch/i);
});

test('Government Cloud container server persists Manifest and Inbox in node:sqlite across restarts', async () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'sorane-container-'));
  const blobDir = join(tempDir, 'blobs');
  const dbPath = join(tempDir, 'delivery.sqlite');
  let server = startContainerServer({ port: 0, blobDir, dbPath });
  try {
    await new Promise((resolve) => server.once('listening', resolve));
    let addr = server.address();
    let port = typeof addr === 'object' && addr ? addr.port : 0;
    let baseUrl = `http://127.0.0.1:${port}`;

    const healthRes = await fetch(`${baseUrl}/healthz`);
    assert.equal(healthRes.status, 200);
    const healthJson = await healthRes.json();
    assert.equal(healthJson.ok, true);
    assert.equal(healthJson.storage, 'sqlite');

    const sender = await generateSigningKeyPair();
    const recipient = await generateSigningKeyPair();
    const recipEnc = await generateEncryptionKeyPair('#gov-enc');
    const manifest = await createSignedManifest({
      rootPrivateJwk: recipient.privateJwk,
      rootPublicJwk: recipient.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
      relays: [{ priority: 1, url: `${baseUrl}/api/delivery/v1`, provider: 'govcloud' }],
    });

    const keyHash = await keyHashFromDid(recipient.did);
    const putMan = await fetch(`${baseUrl}/api/delivery/v1/manifests/${keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
    });
    assert.equal(putMan.status, 200);

    const plainBytes = new TextEncoder().encode('Government Cloud E2EE Document Payload');
    const { encryptedBytes, ref } = await encryptBlobBytes(plainBytes, {
      filename: 'notice.pdf',
      mimeType: 'application/pdf',
    });
    await uploadEncryptedBlobToRelays(manifest.relays, ref.blob_id, encryptedBytes, {
      auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
      recipientBuckets: [keyHash],
    });
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: sender.privateJwk,
      senderPublicJwk: sender.publicJwk,
      recipientManifest: manifest,
      docId: 'gov-doc-1',
      contentType: 'application/vnd.sorane.blob-ref+json',
      payload: { blob_ref: ref },
    });
    await deliverEnvelopeToRelays(manifest, sealed);

    // Restart container server using the same SQLite dbPath and blobDir
    await new Promise((resolve) => server.close(resolve));
    server = startContainerServer({ port: 0, blobDir, dbPath });
    await new Promise((resolve) => server.once('listening', resolve));
    addr = server.address();
    port = typeof addr === 'object' && addr ? addr.port : 0;
    baseUrl = `http://127.0.0.1:${port}`;
    const restartedRelays = [{ priority: 1, url: `${baseUrl}/api/delivery/v1`, provider: 'govcloud' }];

    const manAfterRestart = await fetch(`${baseUrl}/api/delivery/v1/manifests/${keyHash}`);
    assert.equal(manAfterRestart.status, 200);

    const collected = await collectInboxFromRelays(restartedRelays, recipient.privateJwk, recipient.publicJwk);
    assert.equal(collected.items.length, 1);
    const opened = await openDeliveryEnvelope(collected.items[0].envelope, {
      recipientPrivateJwk: recipEnc.privateJwk,
      recipientDid: recipient.did,
    });
    const downloaded = await downloadEncryptedBlobFromRelays(restartedRelays, opened.payload.blob_ref.blob_id, {
      auth: { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    });
    const restored = await decryptBlobBytes(downloaded, opened.payload.blob_ref);
    assert.equal(new TextDecoder().decode(restored), 'Government Cloud E2EE Document Payload');
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('Phase 3A: Generic OIDC RP binds Google Workspace (hd) account to key-based DID and rejects bad audience/signature', async () => {
  const authUrl = buildOidcAuthorizeUrl(GOOGLE_OIDC_PRESET, {
    clientId: 'chromebook-client-123.apps.googleusercontent.com',
    redirectUri: 'https://spot.sorane.dev/oidc/callback',
    state: 'st-xyz',
    nonce: 'nonce-abc',
    codeChallenge: 'chal-123',
    hostedDomain: 'city.example.lg.jp',
  });
  assert.ok(authUrl.includes('hd=city.example.lg.jp'));
  assert.ok(authUrl.includes('code_challenge_method=S256'));

  // Generate RS256 JWKS keypair for mock Google OIDC IdP
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const rsaPubJwk = await crypto.subtle.exportKey('jwk', rsaPair.publicKey);
  rsaPubJwk.kid = 'google-test-kid-1';
  rsaPubJwk.alg = 'RS256';
  const jwks = { keys: [rsaPubJwk] };

  const signJwt = async (claims) => {
    const headerPart = base64UrlEncode(
      new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'google-test-kid-1' })),
    );
    const payloadPart = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
    const input = new TextEncoder().encode(`${headerPart}.${payloadPart}`);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, rsaPair.privateKey, input));
    return `${headerPart}.${payloadPart}.${base64UrlEncode(sig)}`;
  };

  const nowSec = Math.floor(Date.now() / 1000);
  const root = await generateSigningKeyPair();
  const enc = await generateEncryptionKeyPair('#cb-enc');
  const manifest = await createSignedManifest({
    rootPrivateJwk: root.privateJwk,
    rootPublicJwk: root.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const store = createMemoryDeliveryRelayStore();
  const audience = 'chromebook-client-123.apps.googleusercontent.com';
  const oidcOptions = { oidcJwks: jwks, oidcAudience: audience };
  const challenge = await dispatchDeliveryRelay(new Request(
    `https://relay.example/api/delivery/v1/challenge?recipient_bucket=${await keyHashFromDid(root.did)}&purpose=oidc`,
  ), store, oidcOptions);
  const { nonce } = await challenge.json();
  const validIdToken = await signJwt({
    iss: 'https://accounts.google.com',
    aud: 'chromebook-client-123.apps.googleusercontent.com',
    sub: '10987654321',
    email: 'staff@city.example.lg.jp',
    email_verified: true,
    hd: 'city.example.lg.jp',
    name: '自治体 職員',
    nonce,
    iat: nowSec,
    exp: nowSec + 3600,
  });

  const oidcRelayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, oidcOptions);
  const oidcAuth = () => buildChallengeHeaders(root.privateJwk, root.publicJwk, 'https://relay.example/api/delivery/v1', oidcRelayFetch);

  const bindRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind-oidc', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(await oidcAuth()) },
      body: JSON.stringify({
        provider: 'google',
        id_token: validIdToken,
        expected_audience: 'chromebook-client-123.apps.googleusercontent.com',
        expected_nonce: nonce,
        manifest,
      }),
    }),
    store,
    oidcOptions,
  );
  assert.equal(bindRes.status, 200);
  const bindJson = await bindRes.json();
  assert.equal(bindJson.binding.subject, 'google:email:staff@city.example.lg.jp');
  assert.equal(bindJson.binding.org_domain, 'city.example.lg.jp');
  assert.equal(bindJson.binding.did, root.did);

  const replay = await dispatchDeliveryRelay(new Request('https://relay.example/api/delivery/v1/accounts/bind-oidc', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...(await oidcAuth()) },
    body: JSON.stringify({ provider: 'google', id_token: validIdToken, expected_nonce: nonce, manifest }),
  }), store, oidcOptions);
  assert.equal(replay.status, 401);
  assert.equal((await replay.json()).error, 'invalid_or_expired_oidc_nonce');

  // Lookup by Google email subject returns org_domain + did + manifest
  const lookupRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts?subject=google%3Aemail%3Astaff%40city.example.lg.jp'),
    store,
  );
  assert.equal(lookupRes.status, 200);
  const lookupData = await lookupRes.json();
  assert.equal(lookupData.binding.org_domain, 'city.example.lg.jp');
  assert.equal(lookupData.manifest.subject_did, root.did);

  // Wrong audience must be rejected (403)
  const badAudRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind-oidc', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(await oidcAuth()) },
      body: JSON.stringify({
        provider: 'google',
        id_token: validIdToken,
        expected_audience: 'wrong-client-id',
        manifest,
      }),
    }),
    store,
    oidcOptions,
  );
  assert.equal(badAudRes.status, 403);

  // Tampered ID Token must be rejected (401)
  const parts = validIdToken.split('.');
  const tamperedToken = `${parts[0]}.${base64UrlEncode(new TextEncoder().encode(JSON.stringify({
    iss: 'https://accounts.google.com',
    aud: 'chromebook-client-123.apps.googleusercontent.com',
    sub: '10987654321',
    email: 'admin@evil.example',
    nonce,
    email_verified: true,
    exp: nowSec + 3600,
  })))}.${parts[2]}`;
  const badSigRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind-oidc', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        provider: 'google',
        id_token: tamperedToken,
        expected_nonce: nonce,
        expected_audience: 'chromebook-client-123.apps.googleusercontent.com',
        manifest,
      }),
    }),
    store,
    oidcOptions,
  );
  assert.equal(badSigRes.status, 401);
});

test('Ad-hoc Dead Drops (github-drop, gitlab-drop, googledrive-drop) sustain delivery when Cloudflare and Firebase are down', async () => {
  const ghFiles = new Map();
  const glFiles = new Map();
  const gdFiles = new Map();

  const mockDropFetch = async (url, init) => {
    const u = new URL(url);
    if (u.hostname === 'cf.example' || u.hostname === 'fb.example') {
      return new Response('Outage', { status: 503 });
    }
    // GitHub Contents API
    if (u.hostname === 'api.github.com' && u.pathname.startsWith('/repos/org/inbox/contents/')) {
      const rel = decodeURIComponent(u.pathname.replace('/repos/org/inbox/contents/', ''));
      if ((!init?.method || init.method === 'GET') && !rel.endsWith('.sdd')) {
        const list = Array.from(ghFiles.keys())
          .filter((p) => p.startsWith(`${rel}/`))
          .map((p) => ({ type: 'file', name: p.split('/').pop(), path: p }));
        return new Response(JSON.stringify(list), { status: 200 });
      }
      if (!init?.method || init.method === 'GET') {
        const content = ghFiles.get(rel);
        if (!content) return new Response('not found', { status: 404 });
        return new Response(JSON.stringify({ content: Buffer.from(content).toString('base64'), sha: 'sha1' }), { status: 200 });
      }
      if (init.method === 'PUT') {
        const body = JSON.parse(String(init.body));
        ghFiles.set(rel, Buffer.from(body.content, 'base64').toString('utf8'));
        return new Response(JSON.stringify({ content: { sha: 'sha2' } }), { status: 200 });
      }
    }
    // Self-hosted GitLab Repository Files & Tree API
    if (u.hostname === 'gitlab.city.lg.jp' && u.pathname.startsWith('/api/v4/projects/')) {
      if (u.pathname.endsWith('/repository/tree')) {
        const list = Array.from(glFiles.keys()).map((p) => ({ type: 'blob', name: p.split('/').pop(), path: p }));
        return new Response(JSON.stringify(list), { status: 200 });
      }
      const m = u.pathname.match(/\/repository\/files\/(.+)$/);
      if (m) {
        const rel = decodeURIComponent(m[1]);
        if (!init?.method || init.method === 'GET') {
          const content = glFiles.get(rel);
          if (!content) return new Response('not found', { status: 404 });
          return new Response(JSON.stringify({ content: Buffer.from(content).toString('base64'), commit_id: 'c1' }), { status: 200 });
        }
        const body = JSON.parse(String(init.body));
        glFiles.set(rel, Buffer.from(body.content, 'base64').toString('utf8'));
        return new Response(JSON.stringify({ file_path: rel, commit_id: 'c2' }), { status: 201 });
      }
    }
    // Google Drive proxy (/api/google/drive)
    if (u.hostname === 'docs.sorane.dev' && u.pathname === '/api/google/drive/file') {
      if (init?.method === 'PUT') {
        const name = u.searchParams.get('name');
        gdFiles.set(`gd-${gdFiles.size + 1}`, { id: `gd-${gdFiles.size + 1}`, name, content: String(init.body) });
        return new Response(JSON.stringify({ id: `gd-${gdFiles.size}`, name }), { status: 201 });
      }
      const id = u.searchParams.get('id');
      const entry = gdFiles.get(id);
      return entry ? new Response(entry.content, { status: 200 }) : new Response('not found', { status: 404 });
    }
    if (u.hostname === 'docs.sorane.dev' && u.pathname === '/api/google/drive/files') {
      const files = Array.from(gdFiles.values()).map(({ id, name }) => ({ id, name }));
      return new Response(JSON.stringify({ files }), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipEnc = await generateEncryptionKeyPair('#drop-enc');
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [
      { priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' },
      { priority: 2, url: 'https://fb.example/api/delivery/v1', provider: 'firebase' },
      { priority: 3, url: 'github://org/inbox/main/drops', provider: 'github-drop' },
      { priority: 4, url: 'gitlab://gitlab.city.lg.jp/disaster/inbox/-/main/drops', provider: 'gitlab-drop' },
      { priority: 5, url: 'https://docs.sorane.dev/api/google/drive?folder_id=folder_xyz', provider: 'googledrive-drop' },
    ],
  });

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'drop-doc-1',
    contentType: 'text/markdown',
    payload: { body: '災害時迂回配送テスト' },
  });

  const dropAuth = {
    githubToken: 'gh-tok',
    gitlabToken: 'gl-tok',
    allowedGitHosts: ['github.com', 'gitlab.com', 'gitlab.city.lg.jp'],
  };
  // Fan-out: Cloudflare & Firebase fail (503), all 3 ad-hoc drops succeed
  const res = await deliverEnvelopeToRelays(manifest, sealed, {
    mode: 'fanout',
    fetchImpl: mockDropFetch,
    dropAuth,
  });
  assert.equal(res.failed.length, 2);
  assert.equal(res.succeeded.length, 3);
  assert.deepEqual(
    res.succeeded.map((s) => s.provider),
    ['github-drop', 'gitlab-drop', 'googledrive-drop'],
  );

  // Collect across all relays -> deduplicated to 1 envelope with 3 sources
  const collected = await collectInboxFromRelays(manifest.relays, recipient.privateJwk, recipient.publicJwk, {
    fetchImpl: mockDropFetch,
    dropAuth,
  });
  assert.equal(collected.items.length, 1);
  assert.equal(collected.items[0].sources.length, 3);
  const opened = await openDeliveryEnvelope(collected.items[0].envelope, {
    recipientPrivateJwk: recipEnc.privateJwk,
    recipientDid: recipient.did,
  });
  assert.equal(opened.payload.body, '災害時迂回配送テスト');
});







test('blob ids from an envelope must be a SHA-256 hex digest before they go into a relay URL', async () => {
  const requested = [];
  const fetchImpl = async (url) => {
    requested.push(url);
    return new Response(new Uint8Array([1]), { status: 200 });
  };
  const relays = [{ url: 'https://relay.example/api/delivery/v1', priority: 0, provider: 'sorane' }];
  for (const bad of ['../inbox/abc', 'a'.repeat(63), 'A'.repeat(64), `${'a'.repeat(64)}?x=1`, `${'a'.repeat(32)}/${'a'.repeat(31)}`]) {
    await assert.rejects(downloadEncryptedBlobFromRelays(relays, bad, { fetchImpl }), /Invalid blob id/);
    await assert.rejects(uploadEncryptedBlobToRelays(relays, bad, new Uint8Array([1]), { fetchImpl }), /Invalid blob id/);
  }
  assert.deepEqual(requested, []);
  const good = 'a'.repeat(64);
  await downloadEncryptedBlobFromRelays(relays, good, { fetchImpl });
  assert.equal(requested.length, 1);
  assert.ok(requested[0].endsWith(`/blobs/${good}`), requested[0]);
});

test('Crypto-agility: X-Wing default + P-256 QR fallback + unknown future alg forward compatibility', async () => {
  const { base64UrlDecode, base64UrlEncode, concatBytes, decodeCborAt, encodeCbor, encodeHeader } = await import('../protocol/cose-envelope.js');
  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const xwingKey = await generateEncryptionKeyPair('#enc-xwing', 'X-Wing');
  const p256Key = await generateEncryptionKeyPair('#enc-qr', 'ECDH-ES+HKDF-256');

  assert.equal(xwingKey.alg, 'X-Wing');
  assert.equal(xwingKey.publicJwk.kty, 'AKP');
  assert.equal(p256Key.alg, 'ECDH-ES+HKDF-256');
  assert.equal(p256Key.publicJwk.kty, 'EC');

  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: '#enc-future', alg: 'ML-KEM-1024-X448', publicKeyJwk: { kty: 'AKP', alg: 'ML-KEM-1024-X448', pub: 'AAAA' } },
      { id: p256Key.id, alg: p256Key.alg, publicKeyJwk: p256Key.publicJwk },
      { id: xwingKey.id, alg: xwingKey.alg, publicKeyJwk: xwingKey.publicJwk },
    ],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  // Manifest with unknown future encryption alg still verifies cleanly
  const verifiedManifest = await verifySignedManifest(manifest);
  assert.equal(verifiedManifest.encryption_keys.length, 3);

  // Sender skips unknown #enc-future and wraps only for X-Wing: wrapping to P-256 as well would let the
  // classical key open the envelope (harvest-now-decrypt-later).
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-pqc-001',
    contentType: 'text/markdown',
    payload: { markdown: 'post-quantum ready' },
  });

  const decoded = decodeCborAt(sealed.bytes, 0);
  const sealedRecipients = decoded.value[3];
  assert.equal(sealedRecipients.length, 1);
  assert.equal(decodeCborAt(sealedRecipients[0][0], 0).value.get(1), -65537);

  const openedXWing = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: xwingKey.privateJwk,
    recipientDid: recipient.did,
  });
  assert.equal(openedXWing.payload.markdown, 'post-quantum ready');
  await assert.rejects(
    () => openDeliveryEnvelope(sealed.envelope, { recipientPrivateJwk: p256Key.privateJwk, recipientDid: recipient.did }),
    /Unable to unwrap CEK/,
  );

  // A P-256-only manifest still works (QR / legacy path).
  const p256OnlyManifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 3,
    encryptionKeys: [{ id: p256Key.id, alg: p256Key.alg, publicKeyJwk: p256Key.publicJwk }],
    relays: manifest.relays,
  });
  const p256Sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: p256OnlyManifest,
    docId: 'doc-p256-001',
    contentType: 'text/markdown',
    payload: { markdown: 'classical only' },
  });
  const p256Recipients = decodeCborAt(p256Sealed.bytes, 0).value[3];

  assert.equal(p256Recipients.length, 1);
  assert.equal(decodeCborAt(p256Recipients[0][0], 0).value.get(1), -29);
  const openedP256 = await openDeliveryEnvelope(p256Sealed.envelope, {
    recipientPrivateJwk: p256Key.privateJwk,
    recipientDid: recipient.did,
  });
  assert.equal(openedP256.payload.markdown, 'classical only');
  const recipients = sealedRecipients;

  // Receiver forward compatibility (and multi-recipient envelopes sealed before this change): open() walks every
  // COSE_recipient and every candidate key. Prepend an unknown COSE_recipient alg (-99999).
  const unknownRecipProtected = encodeCbor(new Map([[1, -99999], [4, new TextEncoder().encode('#future')]]));
  const unknownRecipUnprotected = new Map([[-1, new Uint8Array([1, 2, 3])], [5, new Uint8Array(12)]]);
  const [encProtected, encUnprotected, ciphertext] = decoded.value;
  const mutatedBody = encodeCbor([
    encProtected,
    encUnprotected,
    ciphertext,
    [[unknownRecipProtected, unknownRecipUnprotected, new Uint8Array(32)], ...recipients],
  ]);
  const mutatedEnvelope = `sdd1:${base64UrlEncode(concatBytes(encodeHeader(6, 96), mutatedBody))}`;
  const openedWithUnknownPrefix = await openDeliveryEnvelope(mutatedEnvelope, {
    recipientPrivateJwk: [p256Key.privateJwk, xwingKey.privateJwk],
    recipientDid: recipient.did,
  });
  assert.equal(openedWithUnknownPrefix.payload.markdown, 'post-quantum ready');

  // Algorithm confusion / key-type mismatch rejection
  const xwingOnlyManifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 2,
    encryptionKeys: [{ id: xwingKey.id, alg: xwingKey.alg, publicKeyJwk: xwingKey.publicJwk }],
    relays: manifest.relays,
  });
  const xwingOnlySealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: xwingOnlyManifest,
    docId: 'doc-pqc-002',
    contentType: 'text/markdown',
    payload: { markdown: 'xwing only' },
  });
  await assert.rejects(
    () => openDeliveryEnvelope(xwingOnlySealed.envelope, {
      recipientPrivateJwk: p256Key.privateJwk,
      recipientDid: recipient.did,
    }),
    /Unable to unwrap CEK/,
  );

  // Clean schema enforcement: manifest encryption_keys without alg is rejected
  const missingAlgManifest = structuredClone(manifest);
  delete missingAlgManifest.encryption_keys[0].alg;
  await assert.rejects(
    () => verifySignedManifest(missingAlgManifest),
    /missing alg/i,
  );
  void base64UrlDecode;
});

test('Crypto-agility signing: SLH-DSA-SHA2-128f and FN-DSA-512 did:jwk + Manifest + COSE_Sign1 + X-Wing round-trip', async () => {
  const { signCoseSign1, verifyCoseSign1 } = await import('../protocol/delivery-envelope.js');
  const slhSender = await generateSigningKeyPair('SLH-DSA-SHA2-128f');
  const fnRecipient = await generateSigningKeyPair('FN-DSA-512');
  const esSender = await generateSigningKeyPair('ES256');
  const recipEnc = await generateEncryptionKeyPair('#enc-xwing', 'X-Wing');

  assert.equal(slhSender.alg, 'SLH-DSA-SHA2-128f');
  assert.equal(slhSender.publicJwk.kty, 'AKP');
  assert.equal(fnRecipient.alg, 'FN-DSA-512');
  assert.equal(fnRecipient.publicJwk.kty, 'AKP');

  // FN-DSA-512 signed EndpointManifest with X-Wing encryption key
  const manifest = await createSignedManifest({
    rootPrivateJwk: fnRecipient.privateJwk,
    rootPublicJwk: fnRecipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });
  await verifySignedManifest(manifest);

  // Tampered FN-DSA manifest must fail verification
  const tamperedManifest = structuredClone(manifest);
  tamperedManifest.seq = 2;
  await assert.rejects(
    () => verifySignedManifest(tamperedManifest),
    /mismatch|verification failed/i,
  );

  // SLH-DSA-SHA2-128f inner COSE_Sign1 + X-Wing outer COSE_Encrypt
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: slhSender.privateJwk,
    senderPublicJwk: slhSender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-pqc-sig-001',
    contentType: 'text/markdown',
    payload: { markdown: 'signed with SLH-DSA, encrypted with X-Wing' },
  });
  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: recipEnc.privateJwk,
    recipientDid: fnRecipient.did,
    expectedSenderDid: slhSender.did,
  });
  assert.equal(opened.senderDid, slhSender.did);
  assert.equal(opened.recipientDid, fnRecipient.did);
  assert.equal(opened.payload.markdown, 'signed with SLH-DSA, encrypted with X-Wing');

  // FN-DSA-512 sender -> SLH-DSA-SHA2-128f recipient also round-trips
  const slhManifest = await createSignedManifest({
    rootPrivateJwk: slhSender.privateJwk,
    rootPublicJwk: slhSender.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: manifest.relays,
  });
  const sealedFn = await sealDeliveryEnvelope({
    senderPrivateJwk: fnRecipient.privateJwk,
    senderPublicJwk: fnRecipient.publicJwk,
    recipientManifest: slhManifest,
    docId: 'doc-pqc-sig-002',
    contentType: 'text/markdown',
    payload: { markdown: 'signed with FN-DSA-512' },
  });
  const openedFn = await openDeliveryEnvelope(sealedFn.envelope, {
    recipientPrivateJwk: recipEnc.privateJwk,
    recipientDid: slhSender.did,
    expectedSenderDid: fnRecipient.did,
  });
  assert.equal(openedFn.payload.markdown, 'signed with FN-DSA-512');

  // COSE_Sign1 Algorithm Confusion prevention: ES256 key cannot verify SLH-DSA or FN-DSA signature
  const slhSig = await signCoseSign1(new TextEncoder().encode('hello'), slhSender.privateJwk);
  const verifiedSlh = await verifyCoseSign1(slhSig, slhSender.publicJwk);
  assert.equal(verifiedSlh.alg, -65538);
  await assert.rejects(
    () => verifyCoseSign1(slhSig, esSender.publicJwk),
    /Invalid SLH-DSA-SHA2-128f JWK/,
  );
  await assert.rejects(
    () => verifyCoseSign1(slhSig, fnRecipient.publicJwk),
    /Invalid SLH-DSA-SHA2-128f JWK/,
  );
});



test('relay blobs: uploads are signed, only the uploader deletes, and each key has a byte quota', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const base = 'https://relay.example/api/delivery/v1';
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, { blobStore });
  const owner = await generateSigningKeyPair();
  const other = await generateSigningKeyPair();
  const signed = (keys) => buildChallengeHeaders(keys.privateJwk, keys.publicJwk, base, relayFetch);

  const bytes = new TextEncoder().encode('ciphertext');
  const blobId = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)), (b) => b.toString(16).padStart(2, '0')).join('');
  const url = `${base}/blobs/${blobId}`;

  assert.equal((await relayFetch(url, { method: 'PUT', body: bytes })).status, 401, 'an unsigned upload is refused');
  assert.equal((await relayFetch(url, { method: 'PUT', headers: await signed(owner), body: bytes })).status, 201);
  assert.equal((await relayFetch(url, { method: 'GET' })).status, 401, 'an unsigned download is refused');
  assert.equal((await relayFetch(url, { method: 'GET', headers: await signed(other) })).status, 403, 'another key cannot download the blob');
  assert.equal((await relayFetch(url, { method: 'GET', headers: await signed(owner) })).status, 200);

  const otherDelete = await relayFetch(url, { method: 'DELETE', headers: await signed(other) });
  assert.equal(otherDelete.status, 403, 'another key cannot delete the blob');
  assert.equal((await relayFetch(url, { method: 'GET', headers: await signed(owner) })).status, 200);

  const ownerDelete = await relayFetch(url, { method: 'DELETE', headers: await signed(owner) });
  assert.equal(ownerDelete.status, 200);
  assert.equal((await relayFetch(url, { method: 'GET', headers: await signed(owner) })).status, 404);
  assert.equal((await relayFetch(url, { method: 'DELETE', headers: await signed(owner) })).status, 404);

  // Another key cannot take over an existing id; the owner re-uploading it is a no-op.
  assert.equal((await relayFetch(url, { method: 'PUT', headers: await signed(owner), body: bytes })).status, 201);
  const takeover = await relayFetch(url, { method: 'PUT', headers: await signed(other), body: bytes });
  assert.equal(takeover.status, 409);
  assert.equal(await blobStore.ownerOf(blobId), await keyHashFromDid(didJwkFromPublicJwk(owner.publicJwk)));
  assert.equal((await relayFetch(url, { method: 'PUT', headers: await signed(owner), body: bytes })).status, 200);

  // The per-key quota holds when one key uploads several blobs at once.
  const quotaStore = createMemoryBlobStore();
  const quotaFetch = (u, init) => dispatchDeliveryRelay(new Request(u, init), store, { blobStore: quotaStore, maxBlobBytesPerKey: 25 });
  const uploads = await Promise.all(Array.from({ length: 5 }, async (_, i) => {
    const body = new TextEncoder().encode(`ciphertext-${i}`); // 12 bytes each: only two fit in 25
    const id = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', body)), (b) => b.toString(16).padStart(2, '0')).join('');
    const headers = await buildChallengeHeaders(owner.privateJwk, owner.publicJwk, base, quotaFetch);
    return (await quotaFetch(`${base}/blobs/${id}`, { method: 'PUT', headers, body })).status;
  }));
  assert.equal(uploads.filter((st) => st === 201).length, 2);
  assert.equal(uploads.filter((st) => st === 507).length, 3);

  // The in-memory store has its own ceiling across all keys.
  const tiny = createMemoryBlobStore(4);
  assert.equal(await tiny.put(blobId, bytes, 'x', { maxOwnerBytes: 100 }), 'full');
});

test('container blob store: concurrent uploads of one id leave exactly one owner, and caps hold', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-blobs-'));
  try {
    const files = createFileBlobStore(dir, 30);
    const bytes = new TextEncoder().encode('same-ciphertext');
    const id = 'a'.repeat(64);
    const outcomes = await Promise.all(['k1', 'k2', 'k3', 'k4'].map((k) => files.put(id, bytes, k, { maxOwnerBytes: 100 })));
    assert.equal(outcomes.filter((o) => o === 'stored').length, 1);
    assert.equal(outcomes.filter((o) => o === 'conflict').length, 3);
    const winner = ['k1', 'k2', 'k3', 'k4'][outcomes.indexOf('stored')];
    assert.equal(await files.ownerOf(id), winner);
    assert.equal(await files.put(id, bytes, winner, { maxOwnerBytes: 100 }), 'duplicate');

    assert.equal(await files.put('b'.repeat(64), new Uint8Array(10), 'q', { maxOwnerBytes: 5 }), 'quota');
    assert.equal(await files.put('c'.repeat(64), new Uint8Array(20), 'q', { maxOwnerBytes: 100 }), 'full', 'total cap 30 with 15 stored');
    assert.equal(await files.ownerOf('c'.repeat(64)), null, 'a refused upload leaves no claim');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Crypto hardening: CBOR rejects trailing bytes, duplicate map keys, deep nesting, and did:jwk rejects KEM keys', async () => {
  const {
    base64UrlEncode,
    concatBytes,
    decodeCborExact,
    encodeCbor,
    generateRecipientKeyPair,
    openSpotEnvelope,
    sealSpotEnvelope,
  } = await import('../protocol/cose-envelope.js');
  const { publicJwkFromDidJwk, signCoseSign1, verifyCoseSign1 } = await import('../protocol/delivery-envelope.js');

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipEnc = await generateEncryptionKeyPair('#enc-xwing', 'X-Wing');
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: recipEnc.id, alg: recipEnc.alg, publicKeyJwk: recipEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://cf.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  // 1. Trailing bytes on sdd1: COSE_Encrypt must be rejected
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-cbor-001',
    contentType: 'text/markdown',
    payload: { markdown: 'strict cbor' },
  });
  const sddWithTrailing = `sdd1:${base64UrlEncode(concatBytes(sealed.bytes, new Uint8Array([0x00])))}`;
  await assert.rejects(
    () => openDeliveryEnvelope(sddWithTrailing, {
      recipientPrivateJwk: recipEnc.privateJwk,
      recipientDid: recipient.did,
    }),
    /Trailing bytes/,
  );

  // 2. Trailing bytes on COSE_Sign1 must be rejected
  const sigBytes = await signCoseSign1(new TextEncoder().encode('hello'), sender.privateJwk);
  await assert.rejects(
    () => verifyCoseSign1(concatBytes(sigBytes, new Uint8Array([0x42])), sender.publicJwk),
    /Trailing bytes/,
  );

  // 3. Trailing bytes on spot1: COSE_Encrypt0 must be rejected
  const spotKey = await generateRecipientKeyPair('#spot-1');
  const spotCtx = { tenantId: 't1', formId: 'f1', version: '1' };
  const spotSealed = await sealSpotEnvelope(spotKey.publicJwk, spotCtx, { ok: true });
  const spotWithTrailing = `spot1:${base64UrlEncode(concatBytes(spotSealed.bytes, new Uint8Array([0xff])))}`;
  await assert.rejects(
    () => openSpotEnvelope(spotWithTrailing, spotKey.privateJwk, spotCtx),
    /Trailing bytes/,
  );

  // 4. Duplicate CBOR map key must be rejected (map of 2 pairs with same integer key 1)
  const dupMap = new Uint8Array([0xa2, 0x01, 0x02, 0x01, 0x03]);
  assert.throws(() => decodeCborExact(dupMap), /Duplicate CBOR map key/);

  // 5. Excessive CBOR nesting depth (> 32) must be rejected
  const deepBytes = new Uint8Array(40);
  deepBytes.fill(0x81, 0, 39); // 39 nested 1-element arrays
  deepBytes[39] = 0x00;
  assert.throws(() => decodeCborExact(deepBytes), /maximum depth/);

  // 6. did:jwk must reject X-Wing encryption keys
  assert.throws(() => didJwkFromPublicJwk(recipEnc.publicJwk), /Unsupported signing JWK/);
  const xwingDid = `did:jwk:${base64UrlEncode(new TextEncoder().encode(JSON.stringify(recipEnc.publicJwk)))}`;
  assert.throws(() => publicJwkFromDidJwk(xwingDid), /Unsupported signing JWK/);
  void encodeCbor;
});

test('Crypto hardening: verifyKeyChallenge enforces header size caps and does not burn nonce on bad signature', async () => {
  const { base64UrlEncode } = await import('../protocol/cose-envelope.js');
  const { signCoseSign1 } = await import('../protocol/delivery-envelope.js');
  const { createMemoryDeliveryRelayStore } = await import('../worker/delivery-relay.js');

  const user = await generateSigningKeyPair();
  const attacker = await generateSigningKeyPair();
  const bucket = await keyHashFromDid(user.did);
  const store = createMemoryDeliveryRelayStore();

  // Issue challenge nonce
  const chRes = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/challenge?recipient_bucket=${bucket}`),
    store,
    { nowMs: () => 1_700_000_000_000 },
  );
  assert.equal(chRes.status, 200);
  const { nonce } = await chRes.json();

  // 1. Oversized x-delivery-sig header (> 32768 chars) is rejected before decoding
  const oversizedRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/inbox', {
      headers: {
        'x-delivery-did': user.did,
        'x-delivery-nonce': nonce,
        'x-delivery-sig': 'A'.repeat(32769),
      },
    }),
    store,
    { nowMs: () => 1_700_000_001_000 },
  );
  assert.equal(oversizedRes.status, 401);
  assert.equal((await oversizedRes.json()).error, 'invalid_challenge_signature');

  // 2. Forged signature using user's DID + valid nonce fails AND does not consume the nonce
  const forgedSig = await signCoseSign1(new TextEncoder().encode(`${nonce}:${bucket}`), attacker.privateJwk);
  const forgedRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/inbox', {
      headers: {
        'x-delivery-did': user.did,
        'x-delivery-nonce': nonce,
        'x-delivery-sig': base64UrlEncode(forgedSig),
      },
    }),
    store,
    { nowMs: () => 1_700_000_002_000 },
  );
  assert.equal(forgedRes.status, 401);
  assert.equal((await forgedRes.json()).error, 'invalid_challenge_signature');

  // 3. Legitimate user can still authenticate with the unconsumed nonce
  const validSig = await signCoseSign1(new TextEncoder().encode(`${nonce}:${bucket}`), user.privateJwk);
  const okRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/inbox', {
      headers: {
        'x-delivery-did': user.did,
        'x-delivery-nonce': nonce,
        'x-delivery-sig': base64UrlEncode(validSig),
      },
    }),
    store,
    { nowMs: () => 1_700_000_003_000 },
  );
  assert.equal(okRes.status, 200);

  // 4. Replay of the same nonce after valid consumption is rejected
  const replayRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/inbox', {
      headers: {
        'x-delivery-did': user.did,
        'x-delivery-nonce': nonce,
        'x-delivery-sig': base64UrlEncode(validSig),
      },
    }),
    store,
    { nowMs: () => 1_700_000_004_000 },
  );
  assert.equal(replayRes.status, 401);
  assert.equal((await replayRes.json()).error, 'invalid_or_expired_nonce');
});

test('verifyEmbeddedSdJwtHolderBinding enforces cnf.jwk, ES256 alg, exp/nbf, and KB-JWT sd_hash', async () => {
  const { base64UrlEncode } = await import('../protocol/cose-envelope.js');
  const issuer = await generateSigningKeyPair();
  const holder = await generateSigningKeyPair();
  const nowSec = 1_800_000_000;

  async function signEs256Jwt(header, payload, privateJwk) {
    const h = base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)));
    const p = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
    const key = await crypto.subtle.importKey(
      'jwk',
      privateJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    const sig = new Uint8Array(
      await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        new TextEncoder().encode(`${h}.${p}`),
      ),
    );
    return `${h}.${p}.${base64UrlEncode(sig)}`;
  }

  // 1. Valid SD-JWT with cnf.jwk and valid KB-JWT passes
  const validIssuerJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'vc+sd-jwt' },
    { iss: 'https://issuer.example', exp: nowSec + 3600, cnf: { jwk: holder.publicJwk } },
    issuer.privateJwk,
  );
  const sdPrefix = `${validIssuerJwt}~`;
  const sdHash = base64UrlEncode(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sdPrefix))),
  );
  const validKbJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'kb+jwt' },
    { sd_hash: sdHash, iat: nowSec, aud: 'https://relay.example' },
    holder.privateJwk,
  );
  const res = await verifyEmbeddedSdJwtHolderBinding(
    `${sdPrefix}${validKbJwt}`,
    holder.did,
    issuer.publicJwk,
    { nowSec },
  );
  assert.equal(res.holderDid, holder.did);
  assert.equal(res.issuerVerified, true);

  // 2. Missing cnf.jwk must fail closed
  const unboundJwt = await signEs256Jwt(
    { alg: 'ES256' },
    { iss: 'https://issuer.example', exp: nowSec + 3600 },
    issuer.privateJwk,
  );
  await assert.rejects(
    () => verifyEmbeddedSdJwtHolderBinding(unboundJwt, holder.did, issuer.publicJwk, { nowSec }),
    /missing cnf\.jwk/,
  );

  // 3. Expired SD-JWT must be rejected
  const expiredJwt = await signEs256Jwt(
    { alg: 'ES256' },
    { iss: 'https://issuer.example', exp: nowSec - 10, cnf: { jwk: holder.publicJwk } },
    issuer.privateJwk,
  );
  await assert.rejects(
    () => verifyEmbeddedSdJwtHolderBinding(expiredJwt, holder.did, issuer.publicJwk, { nowSec }),
    /expired/,
  );

  // 4. alg: 'none' must be rejected even without issuerPublicJwk
  const algNoneJwt = `${base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: 'none' })))}.${base64UrlEncode(new TextEncoder().encode(JSON.stringify({ cnf: { jwk: holder.publicJwk } })))}.`;
  await assert.rejects(
    () => verifyEmbeddedSdJwtHolderBinding(algNoneJwt, holder.did, undefined, { nowSec }),
    /Unsupported SD-JWT alg/,
  );

  // 5. Tampered KB-JWT sd_hash must be rejected
  const badKbJwt = await signEs256Jwt(
    { alg: 'ES256', typ: 'kb+jwt' },
    { sd_hash: 'tampered', iat: nowSec },
    holder.privateJwk,
  );
  await assert.rejects(
    () => verifyEmbeddedSdJwtHolderBinding(`${sdPrefix}${badKbJwt}`, holder.did, issuer.publicJwk, { nowSec }),
    /sd_hash mismatch/,
  );
});

test('Memory, KVS, and SQLite DeliveryRelayStore adapters enforce 64-envelope unverified-sender inbox cap', async () => {
  const bucket = 'a'.repeat(64);
  const now = Date.now();
  const makeItem = (i) => ({
    envelope_id: i.toString(16).padStart(64, '0'),
    envelope: `sdd1:stub-${i}`,
  });

  const { createSqliteDeliveryRelayStore } = await import('../deploy/container/server.mjs');
  const sqlite = createSqliteDeliveryRelayStore(':memory:');
  const { store: kvs } = createKvRelayBundle(createMemoryKvBackend());
  const stores = [
    ['memory', createMemoryDeliveryRelayStore()],
    ['kvs', kvs],
    ['sqlite', sqlite],
  ];
  try {
    for (const [label, store] of stores) {
      for (let i = 0; i < 64; i++) {
        const res = await store.putEnvelopes(bucket, [makeItem(i)], now + i, false);
        assert.equal(res.quotaExceeded, undefined, `${label} should accept unverified #${i}`);
        assert.equal(res.accepted.length, 1);
      }
      // 65th unverified envelope MUST be rejected
      const blocked = await store.putEnvelopes(bucket, [makeItem(64)], now + 64, false);
      assert.equal(blocked.quotaExceeded, true, `${label} must cap unverified senders at 64`);
      // Verified sender MUST still be accepted (up to 256)
      const verifiedOk = await store.putEnvelopes(bucket, [makeItem(100)], now + 100, true);
      assert.equal(verifiedOk.quotaExceeded, undefined, `${label} must still allow verified senders`);
      assert.equal(verifiedOk.accepted.length, 1);
      // Acking one unverified envelope frees one unverified slot
      await store.ackEnvelopes(bucket, [makeItem(0).envelope_id]);
      const reopened = await store.putEnvelopes(bucket, [makeItem(65)], now + 101, false);
      assert.equal(reopened.quotaExceeded, undefined, `${label} should allow unverified after ack`);
      assert.equal(reopened.accepted.length, 1);
    }
  } finally {
    sqlite.close();
  }
});
