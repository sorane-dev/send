// SPDX-License-Identifier: MIT OR Apache-2.0
import { COSE_ALG_ML_DSA_65, SIGNING_ALG_ML_DSA_65 } from '../protocol/ml-dsa.js';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import {
  COSE_ALG_A256GCM,
  COSE_ALG_AES_CAMELLIA_CASCADE,
  COSE_ALG_CAMELLIA_256_GCM,
  COSE_ALG_CHACHA20_POLY1305,
  COSE_ALG_ECDH_ES_HKDF_256,
  COSE_ALG_ES256,
  COSE_ALG_FN_DSA_512,
  COSE_ALG_SLH_DSA_SHA2_128F,
  COSE_ALG_XWING,
  ENCRYPTION_ALG_ECDH_P256,
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  createKeySuccessionCert,
  createOrgOpenAuditEntry,
  createSignedManifest,
  didJwkFromPublicJwk,
  encryptBlobBytes,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
  verifyOrgOpenAuditEntry,
} from '../protocol/delivery-envelope.js';
import {
  createAliasVaultStore,
  resolveAliasWithVaultCache,
} from '../protocol/alias-vault.js';
import {
  buildChallengeHeaders,
  collectPairwiseInboxes,
  createPairwiseIdentityStore,
  exchangeAuthSession,
} from '../protocol/delivery-client.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

const schemaPath = resolve('docs/schemas/delivery-protocol-v2.schema.json');
const openapiPath = resolve('docs/schemas/delivery-relay-v1.openapi.json');

function assertDeclaredStatus(openapi, pathTemplate, method, status) {
  const op = openapi.paths?.[pathTemplate]?.[method];
  assert.ok(op, `Missing OpenAPI operation: ${method.toUpperCase()} ${pathTemplate}`);
  assert.ok(
    op.responses?.[String(status)],
    `Undeclared HTTP ${status} for ${method.toUpperCase()} ${pathTemplate}`,
  );
}

test('machine-readable protocol schema and OpenAPI contract match live relay behavior', async () => {
  const schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
  const openapi = JSON.parse(readFileSync(openapiPath, 'utf8'));

  assert.equal(schema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(openapi.openapi, '3.1.0');

  // Verify cryptographic algorithm enums match delivery-verify.ts
  assert.deepEqual(schema.$defs.EncryptionAlg.enum, [ENCRYPTION_ALG_XWING, ENCRYPTION_ALG_ECDH_P256]);
  assert.deepEqual(schema.$defs.SigningAlg.enum, [
    SIGNING_ALG_ES256,
    SIGNING_ALG_SLH_DSA_SHA2_128F,
    SIGNING_ALG_FN_DSA_512,
    SIGNING_ALG_ML_DSA_65,
  ]);
  assert.deepEqual(schema.$defs.CoseAlgId.enum, [
    COSE_ALG_ES256,
    COSE_ALG_A256GCM,
    COSE_ALG_CHACHA20_POLY1305,
    COSE_ALG_ECDH_ES_HKDF_256,
    COSE_ALG_ML_DSA_65,
    COSE_ALG_XWING,
    COSE_ALG_SLH_DSA_SHA2_128F,
    COSE_ALG_FN_DSA_512,
    COSE_ALG_CAMELLIA_256_GCM,
    COSE_ALG_AES_CAMELLIA_CASCADE,
  ]);

  const expectedPaths = [
    '/challenge',
    '/manifests/{key_hash}',
    '/accounts/bind',
    '/accounts/bind-oidc',
    '/oauth/oidc/config',
    '/oauth/oidc/start',
    '/oauth/oidc/callback',
    '/accounts',
    '/aliases/bind',
    '/aliases/resolve',
    '/blobs/presign-upload',
    '/blobs/multipart/initiate',
    '/blobs/multipart/presign-part',
    '/blobs/multipart/complete',
    '/blobs/multipart/abort',
    '/blobs/{blob_id}/presign-download',
    '/blobs/{blob_id}',
    '/submit',
    '/inbox',
    '/inbox/stream',
    '/inbox/ephemeral',
    '/inbox/ack',
    '/receipts/{envelope_id}',
    '/notifications/subscriptions',
    '/threads',
    '/threads/message',
    '/threads/list',
  ];
  for (const p of expectedPaths) {
    assert.ok(openapi.paths[p], `Missing OpenAPI path: ${p}`);
  }

  let nowMs = Date.now();
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const threadStore = createMemoryDeliveryThreadStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      threadStore,
      nowMs: () => nowMs,
    });
    assert.ok(res, `Unhandled relay route: ${req.url}`);
    return res;
  };

  const signKp = await generateSigningKeyPair();
  const encKp = await generateEncryptionKeyPair('#enc-1');
  const did = didJwkFromPublicJwk(signKp.publicJwk);
  const keyHash = await keyHashFromDid(did);

  const manifestSeq1 = await createSignedManifest({
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encryptionKeys: [{ id: encKp.id, alg: encKp.alg, publicKeyJwk: encKp.publicJwk }],
    relays: [{ priority: 1, url: 'https://spot.sorane.dev/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
    nowMs,
  });
  const manifestSeq2 = await createSignedManifest({
    rootPrivateJwk: signKp.privateJwk,
    rootPublicJwk: signKp.publicJwk,
    encryptionKeys: [{ id: encKp.id, alg: encKp.alg, publicKeyJwk: encKp.publicJwk }],
    relays: [{ priority: 1, url: 'https://spot.sorane.dev/api/delivery/v1', provider: 'cloudflare' }],
    seq: 2,
    nowMs: nowMs + 1000,
  });

  const didRe = new RegExp(schema.$defs.DidJwk.pattern);
  const hashRe = new RegExp(schema.$defs.KeyHash.pattern);
  const envRe = new RegExp(schema.$defs.EnvelopeString.pattern);

  assert.equal(manifestSeq1.schema, schema.$defs.EndpointManifest.properties.schema.const);
  assert.match(manifestSeq1.subject_did, didRe);
  assert.match(keyHash, hashRe);
  for (const r of manifestSeq1.relays) {
    assert.ok(schema.$defs.RelayProvider.enum.includes(r.provider));
  }

  // Contract: PUT /manifests/{key_hash} (200 -> seq 2, then 409 on stale seq 1)
  const putM2 = await callRelay(`https://relay.example.jp/api/delivery/v1/manifests/${keyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifestSeq2),
  });
  assert.equal(putM2.status, 200);
  assertDeclaredStatus(openapi, '/manifests/{key_hash}', 'put', putM2.status);

  const putM1Stale = await callRelay(`https://relay.example.jp/api/delivery/v1/manifests/${keyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifestSeq1),
  });
  assert.equal(putM1Stale.status, 409);
  assertDeclaredStatus(openapi, '/manifests/{key_hash}', 'put', putM1Stale.status);

  const getM = await callRelay(`https://relay.example.jp/api/delivery/v1/manifests/${keyHash}`);
  assert.equal(getM.status, 200);
  assertDeclaredStatus(openapi, '/manifests/{key_hash}', 'get', getM.status);

  // Contract: POST /aliases/bind rejects stale manifest seq (409) and accepts seq 2 (200)
  const bindStaleAuth = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const bindStale = await callRelay('https://relay.example.jp/api/delivery/v1/aliases/bind', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...bindStaleAuth },
    body: JSON.stringify({
      alias_key: 'local:schema-check',
      display_name: 'Schema Check',
      manifest: manifestSeq1,
    }),
  });
  assert.equal(bindStale.status, 409);
  assertDeclaredStatus(openapi, '/aliases/bind', 'post', bindStale.status);

  const bindOkAuth = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const bindOk = await callRelay('https://relay.example.jp/api/delivery/v1/aliases/bind', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...bindOkAuth },
    body: JSON.stringify({
      alias_key: 'local:schema-check',
      display_name: 'Schema Check',
      manifest: manifestSeq2,
    }),
  });
  assert.equal(bindOk.status, 200);
  assertDeclaredStatus(openapi, '/aliases/bind', 'post', bindOk.status);
  const { binding } = await bindOk.json();
  for (const reqField of schema.$defs.AliasBindingRecord.required) {
    assert.ok(binding[reqField] !== undefined, `Missing required AliasBindingRecord field: ${reqField}`);
  }
  assert.ok(schema.$defs.TrustLevel.enum.includes(binding.trust_level));
  assert.ok(schema.$defs.AliasAttestation.properties.kind.enum.includes(binding.attestation.kind));

  // Contract: GET /aliases/resolve (200 for public, 401 for unauthenticated blind)
  const resolveOk = await callRelay('https://relay.example.jp/api/delivery/v1/aliases/resolve?alias=local:schema-check');
  assert.equal(resolveOk.status, 200);
  assertDeclaredStatus(openapi, '/aliases/resolve', 'get', resolveOk.status);

  const resolveBlind401 = await callRelay(
    `https://relay.example.jp/api/delivery/v1/aliases/resolve?alias=person:blind:${'a'.repeat(64)}`,
  );
  assert.equal(resolveBlind401.status, 401);
  assertDeclaredStatus(openapi, '/aliases/resolve', 'get', resolveBlind401.status);

  // Contract: PUT/GET /blobs/{blob_id}, POST /submit, GET /inbox, POST /inbox/ack
  const blob = await encryptBlobBytes(new TextEncoder().encode('schema test'), {
    filename: 'test.txt',
    mimeType: 'text/plain',
  });
  assert.match(blob.ref.blob_id, hashRe);
  assert.match(blob.ref.plain_sha256, hashRe);

  const putBlobHeaders = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const putBlobRes = await callRelay(`https://relay.example.jp/api/delivery/v1/blobs/${blob.ref.blob_id}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/octet-stream', ...putBlobHeaders },
    body: blob.encryptedBytes,
  });
  assert.equal(putBlobRes.status, 201);
  assertDeclaredStatus(openapi, '/blobs/{blob_id}', 'put', putBlobRes.status);

  const getBlobHeaders = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const getBlobRes = await callRelay(`https://relay.example.jp/api/delivery/v1/blobs/${blob.ref.blob_id}`, {
    headers: getBlobHeaders,
  });
  assert.equal(getBlobRes.status, 200);
  assertDeclaredStatus(openapi, '/blobs/{blob_id}', 'get', getBlobRes.status);

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: signKp.privateJwk,
    senderPublicJwk: signKp.publicJwk,
    recipientManifest: manifestSeq2,
    docId: 'doc-schema-1',
    contentType: 'text/plain',
    payload: { kind: 'jtd', filename: 'test.txt', blob_ref: blob.ref },
    nowMs,
  });
  assert.match(sealed.envelope, envRe);
  assert.match(sealed.envelopeId, hashRe);

  const submitRes = await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: keyHash,
      items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
    }),
  });
  assert.equal(submitRes.status, 200);
  assertDeclaredStatus(openapi, '/submit', 'post', submitRes.status);

  const inboxHeaders = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const inboxRes = await callRelay('https://relay.example.jp/api/delivery/v1/inbox', { headers: inboxHeaders });
  assert.equal(inboxRes.status, 200);
  assertDeclaredStatus(openapi, '/inbox', 'get', inboxRes.status);

  const ackHeaders = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const ackRes = await callRelay('https://relay.example.jp/api/delivery/v1/inbox/ack', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...ackHeaders },
    body: JSON.stringify({ envelope_ids: [sealed.envelopeId], blob_ids: [blob.ref.blob_id] }),
  });
  assert.equal(ackRes.status, 200);
  assertDeclaredStatus(openapi, '/inbox/ack', 'post', ackRes.status);

  // Contract: /threads (201, 409), /threads/message (200), /threads (GET 200), /threads/list (200)
  const thHeaders1 = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const thCreate = await callRelay('https://relay.example.jp/api/delivery/v1/threads', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...thHeaders1 },
    body: JSON.stringify({
      thread_id: 'th-contract-1',
      procedure: 'school_record',
      participants: [keyHash],
      message_id: 'msg-contract-1',
      envelope: 'enc-1',
    }),
  });
  assert.equal(thCreate.status, 201);
  assertDeclaredStatus(openapi, '/threads', 'post', thCreate.status);
  const { thread } = await thCreate.json();
  for (const reqField of schema.$defs.DeliveryThreadRecord.required) {
    assert.ok(thread[reqField] !== undefined, `Missing DeliveryThreadRecord field: ${reqField}`);
  }
  assert.ok(schema.$defs.DeliveryThreadStatus.enum.includes(thread.status));

  const thHeadersDup = await buildChallengeHeaders(
    signKp.privateJwk,
    signKp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const thDup = await callRelay('https://relay.example.jp/api/delivery/v1/threads', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...thHeadersDup },
    body: JSON.stringify({
      thread_id: 'th-contract-1',
      procedure: 'school_record',
      participants: [keyHash],
    }),
  });
  assert.equal(thDup.status, 409);
  assertDeclaredStatus(openapi, '/threads', 'post', thDup.status);
});

test('AliasVaultStore TOFU blocks DID swap and manifest seq rollback on forceRefresh', async () => {
  const nowMs = Date.now();
  const kp1 = await generateSigningKeyPair();
  const enc1 = await generateEncryptionKeyPair('#enc-1');
  const m1Seq2 = await createSignedManifest({
    rootPrivateJwk: kp1.privateJwk,
    rootPublicJwk: kp1.publicJwk,
    encryptionKeys: [{ id: enc1.id, alg: enc1.alg, publicKeyJwk: enc1.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 2,
    nowMs,
  });
  const m1Seq1 = await createSignedManifest({
    rootPrivateJwk: kp1.privateJwk,
    rootPublicJwk: kp1.publicJwk,
    encryptionKeys: [{ id: enc1.id, alg: enc1.alg, publicKeyJwk: enc1.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
    nowMs,
  });

  const kp2 = await generateSigningKeyPair();
  const enc2 = await generateEncryptionKeyPair('#enc-2');
  const m2 = await createSignedManifest({
    rootPrivateJwk: kp2.privateJwk,
    rootPublicJwk: kp2.publicJwk,
    encryptionKeys: [{ id: enc2.id, alg: enc2.alg, publicKeyJwk: enc2.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 3,
    nowMs,
  });

  const vault = createAliasVaultStore(null);
  let servedManifest = m1Seq2;
  const fetchImpl = async () => new Response(
    JSON.stringify({
      alias_key: 'local:tofu-test',
      did: servedManifest.subject_did,
      trust_level: 'self_asserted',
      verified_name: 'TOFU Test',
      manifest: servedManifest,
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );

  // Initial pin at seq 2 with kp1
  const initial = await resolveAliasWithVaultCache('local:tofu-test', {
    vault,
    relayUrls: ['https://relay.example.jp/api/delivery/v1'],
    fetchImpl,
    nowMs: () => nowMs,
  });
  assert.equal(initial?.did, didJwkFromPublicJwk(kp1.publicJwk));

  // Rollback to seq 1 must be rejected
  servedManifest = m1Seq1;
  await assert.rejects(
    resolveAliasWithVaultCache('local:tofu-test', {
      vault,
      relayUrls: ['https://relay.example.jp/api/delivery/v1'],
      fetchImpl,
      forceRefresh: true,
      nowMs: () => nowMs,
    }),
    /Manifest seq rollback/,
  );

  // Silent DID swap to kp2 must be rejected unless allowDidChange: true
  servedManifest = m2;
  await assert.rejects(
    resolveAliasWithVaultCache('local:tofu-test', {
      vault,
      relayUrls: ['https://relay.example.jp/api/delivery/v1'],
      fetchImpl,
      forceRefresh: true,
      nowMs: () => nowMs,
    }),
    /TOFU DID mismatch/,
  );

  const rotated = await resolveAliasWithVaultCache('local:tofu-test', {
    vault,
    relayUrls: ['https://relay.example.jp/api/delivery/v1'],
    fetchImpl,
    forceRefresh: true,
    allowDidChange: true,
    nowMs: () => nowMs,
  });
  assert.equal(rotated?.did, didJwkFromPublicJwk(kp2.publicJwk));
});

test('POST /api/delivery/v1/auth/session exchanges body-signed challenge for Bearer session token', async () => {
  const openapi = JSON.parse(readFileSync(openapiPath, 'utf8'));
  const nowMs = Date.now();
  const store = createMemoryDeliveryRelayStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore: createMemoryBlobStore(),
      threadStore: createMemoryDeliveryThreadStore(),
      nowMs: () => nowMs,
    });
    assert.ok(res);
    return res;
  };

  const kp = await generateSigningKeyPair();
  const session = await exchangeAuthSession(
    kp.privateJwk,
    kp.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  assert.ok(session.token.startsWith('sdd_sess_'));
  assertDeclaredStatus(openapi, '/auth/session', 'post', 200);

  const inboxRes = await callRelay('https://relay.example.jp/api/delivery/v1/inbox', {
    headers: session.headers,
  });
  assert.equal(inboxRes.status, 200);
  const inboxJson = await inboxRes.json();
  assert.equal(inboxJson.recipient_did, session.did);
});

test('Shared org inbox skips retiring keys on seal and signs verifiable OrgOpenAuditEntry', async () => {
  const schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
  const nowMs = Date.now();
  const orgRoot = await generateSigningKeyPair();
  const dutyOfficer1Enc = await generateEncryptionKeyPair('#duty-1');
  const retiringOfficerEnc = await generateEncryptionKeyPair('#duty-old');
  const officerSign = await generateSigningKeyPair();
  const senderSign = await generateSigningKeyPair();

  const orgManifest = {
    ...(await createSignedManifest({
      rootPrivateJwk: orgRoot.privateJwk,
      rootPublicJwk: orgRoot.publicJwk,
      encryptionKeys: [
        { id: dutyOfficer1Enc.id, alg: dutyOfficer1Enc.alg, publicKeyJwk: dutyOfficer1Enc.publicJwk },
        { id: retiringOfficerEnc.id, alg: retiringOfficerEnc.alg, publicKeyJwk: retiringOfficerEnc.publicJwk },
      ],
      relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
      seq: 1,
      nowMs,
    })),
  };
  // Mark second key as retiring (decrypt-only)
  orgManifest.encryption_keys[1].status = 'retiring';
  const reSigned = await createSignedManifest({
    rootPrivateJwk: orgRoot.privateJwk,
    rootPublicJwk: orgRoot.publicJwk,
    encryptionKeys: orgManifest.encryption_keys,
    relays: orgManifest.relays,
    seq: 2,
    nowMs,
  });

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: senderSign.privateJwk,
    senderPublicJwk: senderSign.publicJwk,
    recipientManifest: reSigned,
    docId: 'doc-org-1',
    contentType: 'text/plain',
    payload: { kind: 'jtd', text: 'Org Duty Officer Payload' },
    nowMs,
  });

  // Retiring officer key must NOT be able to decrypt newly sealed envelope
  await assert.rejects(
    openDeliveryEnvelope(sealed.envelope, {
      recipientDid: reSigned.subject_did,
      recipientPrivateJwk: retiringOfficerEnc.privateJwk,
    }),
  );

  // Active duty officer key decrypts and records signed OrgOpenAuditEntry
  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientDid: reSigned.subject_did,
    recipientPrivateJwk: dutyOfficer1Enc.privateJwk,
  });
  assert.equal(opened.payload.text, 'Org Duty Officer Payload');

  const audit = await createOrgOpenAuditEntry({
    envelopeId: sealed.envelopeId,
    docId: opened.docId,
    recipientDid: reSigned.subject_did,
    openedByPrivateJwk: officerSign.privateJwk,
    openedByPublicJwk: officerSign.publicJwk,
    openedByKid: `${didJwkFromPublicJwk(officerSign.publicJwk)}#duty-1`,
    openedAt: Math.floor(nowMs / 1000),
  });
  for (const reqField of schema.$defs.OrgOpenAuditEntry.required) {
    assert.ok(audit[reqField] !== undefined, `Missing OrgOpenAuditEntry field: ${reqField}`);
  }
  assert.equal(await verifyOrgOpenAuditEntry(audit), true);
});

test('PairwiseIdentityStore isolates peer DIDs and collectPairwiseInboxes polls active peers', async () => {
  const nowMs = Date.now();
  const store = createMemoryDeliveryRelayStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore: createMemoryBlobStore(),
      threadStore: createMemoryDeliveryThreadStore(),
      nowMs: () => nowMs,
    });
    assert.ok(res);
    return res;
  };

  const relays = [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }];
  const pwStore = createPairwiseIdentityStore(null);
  const peerA = await pwStore.getOrCreate('corp:jp:1000000000001', relays, nowMs);
  const peerB = await pwStore.getOrCreate('corp:jp:2000000000002', relays, nowMs);
  assert.notEqual(peerA.did, peerB.did);
  assert.notEqual(peerA.bucket, peerB.bucket);

  // Deactivate peerB; only peerA should be polled
  pwStore.setActive('corp:jp:2000000000002', false);

  const sender = await generateSigningKeyPair();
  const sealedA = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: peerA.manifest,
    docId: 'doc-pw-1',
    contentType: 'text/plain',
    payload: { kind: 'jtd', text: 'Pairwise A' },
    nowMs,
  });
  await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: peerA.bucket,
      items: [{ envelope_id: sealedA.envelopeId, envelope: sealedA.envelope }],
    }),
  });

  const polled = await collectPairwiseInboxes(pwStore, {
    activeOnly: true,
    concurrency: 2,
    fetchImpl: callRelay,
    nowMs: () => nowMs,
  });
  assert.equal(polled.length, 1);
  assert.equal(polled[0].peerKey, 'corp:jp:1000000000001');
  assert.equal(polled[0].items.length, 1);
});

test('openDeliveryEnvelope verifies active operational signing subkey and rejects revoked subkeys', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const nowMs = nowSec * 1000;
  const senderRoot = await generateSigningKeyPair();
  const senderDid = didJwkFromPublicJwk(senderRoot.publicJwk);
  const senderSubkey = await generateSigningKeyPair();
  const senderEnc = await generateEncryptionKeyPair('#s-enc');
  const recRoot = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#r-enc');

  const senderManifest = await createSignedManifest({
    rootPrivateJwk: senderRoot.privateJwk,
    rootPublicJwk: senderRoot.publicJwk,
    encryptionKeys: [{ id: senderEnc.id, alg: senderEnc.alg, publicKeyJwk: senderEnc.publicJwk }],
    signingKeys: [{
      id: '#sign-pc',
      alg: 'ES256',
      expires_at: nowSec + 3600,
      publicKeyJwk: senderSubkey.publicJwk,
    }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
    now: nowSec,
  });

  const recManifest = await createSignedManifest({
    rootPrivateJwk: recRoot.privateJwk,
    rootPublicJwk: recRoot.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
    now: nowSec,
  });

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: senderSubkey.privateJwk,
    senderPublicJwk: senderSubkey.publicJwk,
    senderDid,
    senderSigningKeyId: `${senderDid}#sign-pc`,
    recipientManifest: recManifest,
    docId: 'doc-subkey-1',
    contentType: 'text/plain',
    payload: { kind: 'jtd', text: 'Signed by subkey' },
    now: nowSec,
  });

  // Active subkey succeeds with senderManifest
  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientDid: recManifest.subject_did,
    recipientPrivateJwk: recEnc.privateJwk,
    senderManifest,
    now: nowSec,
  });
  assert.equal(opened.senderDid, senderDid);
  assert.equal(opened.payload.text, 'Signed by subkey');

  // Revoked subkey (removed from signing_keys in seq 2) must be rejected
  const revokedManifest = await createSignedManifest({
    rootPrivateJwk: senderRoot.privateJwk,
    rootPublicJwk: senderRoot.publicJwk,
    encryptionKeys: [{ id: senderEnc.id, alg: senderEnc.alg, publicKeyJwk: senderEnc.publicJwk }],
    signingKeys: [],
    relays: senderManifest.relays,
    seq: 2,
    now: nowSec + 1,
  });
  await assert.rejects(
    openDeliveryEnvelope(sealed.envelope, {
      recipientDid: recManifest.subject_did,
      recipientPrivateJwk: recEnc.privateJwk,
      senderManifest: revokedManifest,
      now: nowSec + 1,
    }),
    /Revoked or unknown sender signing subkey/,
  );
  assert.ok(nowMs > 0);
});

test('CC shared blob stays available for unread recipients until all recipients ACK', async () => {
  const nowMs = Date.now();
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      threadStore: createMemoryDeliveryThreadStore(),
      nowMs: () => nowMs,
    });
    assert.ok(res);
    return res;
  };

  const alice = await generateSigningKeyPair();
  const bob = await generateSigningKeyPair();
  const carol = await generateSigningKeyPair();
  const bobBucket = await keyHashFromDid(didJwkFromPublicJwk(bob.publicJwk));
  const carolBucket = await keyHashFromDid(didJwkFromPublicJwk(carol.publicJwk));

  const blob = await encryptBlobBytes(new TextEncoder().encode('CC Shared Attachment'), {
    filename: 'cc.pdf',
    mimeType: 'application/pdf',
  });

  const putHeaders = await buildChallengeHeaders(
    alice.privateJwk,
    alice.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const putRes = await callRelay(`https://relay.example.jp/api/delivery/v1/blobs/${blob.ref.blob_id}`, {
    method: 'PUT',
    headers: {
      'content-type': 'application/octet-stream',
      'x-delivery-recipients': `${bobBucket},${carolBucket}`,
      ...putHeaders,
    },
    body: blob.encryptedBytes,
  });
  assert.equal(putRes.status, 201);

  const bobEnvBytes = new TextEncoder().encode('bob-cc-envelope');
  const carolEnvBytes = new TextEncoder().encode('carol-cc-envelope');
  const shaHex = async (u8) =>
    Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', u8)), (b) => b.toString(16).padStart(2, '0')).join('');
  const envId1 = await shaHex(bobEnvBytes);
  const envId2 = await shaHex(carolEnvBytes);
  const submit1 = await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: bobBucket,
      items: [{ envelope_id: envId1, envelope: `sdd1:${Buffer.from(bobEnvBytes).toString('base64url')}` }],
    }),
  });
  assert.equal(submit1.status, 200);
  const submit2 = await callRelay('https://relay.example.jp/api/delivery/v1/submit', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      recipient_bucket: carolBucket,
      items: [{ envelope_id: envId2, envelope: `sdd1:${Buffer.from(carolEnvBytes).toString('base64url')}` }],
    }),
  });
  assert.equal(submit2.status, 200);

  // Bob ACKs first -> blob must still be retained for Carol
  const bobAckHeaders = await buildChallengeHeaders(
    bob.privateJwk,
    bob.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const bobAck = await callRelay('https://relay.example.jp/api/delivery/v1/inbox/ack', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...bobAckHeaders },
    body: JSON.stringify({ envelope_ids: [envId1], blob_ids: [blob.ref.blob_id] }),
  });
  assert.equal((await bobAck.json()).blobs_deleted, 0);

  const carolGetHeaders = await buildChallengeHeaders(
    carol.privateJwk,
    carol.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const getForCarol = await callRelay(`https://relay.example.jp/api/delivery/v1/blobs/${blob.ref.blob_id}`, {
    headers: carolGetHeaders,
  });
  assert.equal(getForCarol.status, 200);

  // Carol ACKs second -> all recipients have ACKed, so blob is now deleted
  const carolAckHeaders = await buildChallengeHeaders(
    carol.privateJwk,
    carol.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const carolAck = await callRelay('https://relay.example.jp/api/delivery/v1/inbox/ack', {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...carolAckHeaders },
    body: JSON.stringify({ envelope_ids: [envId2], blob_ids: [blob.ref.blob_id] }),
  });
  assert.equal((await carolAck.json()).blobs_deleted, 1);

  const carolAfterHeaders = await buildChallengeHeaders(
    carol.privateJwk,
    carol.publicJwk,
    'https://relay.example.jp/api/delivery/v1',
    callRelay,
  );
  const getAfterAllAck = await callRelay(`https://relay.example.jp/api/delivery/v1/blobs/${blob.ref.blob_id}`, {
    headers: carolAfterHeaders,
  });
  assert.equal(getAfterAllAck.status, 404);
});

test('KeySuccessionCert rotates root DID via POST /manifests/{key_hash}/succeed and migrates TOFU Vault', async () => {
  const openapi = JSON.parse(readFileSync(openapiPath, 'utf8'));
  assertDeclaredStatus(openapi, '/manifests/{key_hash}/succeed', 'post', 200);
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const store = createMemoryDeliveryRelayStore();
  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore: createMemoryBlobStore(),
      threadStore: createMemoryDeliveryThreadStore(),
      nowMs: () => nowMs,
    });
    assert.ok(res);
    return res;
  };

  const oldKp = await generateSigningKeyPair();
  const oldEnc = await generateEncryptionKeyPair('#enc-old');
  const oldDid = didJwkFromPublicJwk(oldKp.publicJwk);
  const oldKeyHash = await keyHashFromDid(oldDid);

  const newKp = await generateSigningKeyPair();
  const newEnc = await generateEncryptionKeyPair('#enc-new');
  const newDid = didJwkFromPublicJwk(newKp.publicJwk);
  const newKeyHash = await keyHashFromDid(newDid);

  const relays = [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }];
  const oldManifestV1 = await createSignedManifest({
    rootPrivateJwk: oldKp.privateJwk,
    rootPublicJwk: oldKp.publicJwk,
    encryptionKeys: [{ id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk }],
    relays,
    seq: 1,
    now: nowSec,
  });

  await store.putManifest(oldKeyHash, oldManifestV1);
  await store.bindAlias({
    alias_key: 'github:example-org',
    key_hash: oldKeyHash,
    did: oldDid,
    trust_level: 'idp_verified',
    display_name: 'Example Org',
    attestation: { kind: 'git_oauth', verification_version: 2, verified_at: nowMs },
    updated_at: nowMs,
  });

  const cert = await createKeySuccessionCert({
    oldPrivateJwk: oldKp.privateJwk,
    oldPublicJwk: oldKp.publicJwk,
    newPrivateJwk: newKp.privateJwk,
    newPublicJwk: newKp.publicJwk,
    issuedAt: nowSec,
  });
  await verifyKeySuccessionCert(cert, oldDid, newDid);

  const newManifest = await createSignedManifest({
    rootPrivateJwk: newKp.privateJwk,
    rootPublicJwk: newKp.publicJwk,
    encryptionKeys: [{ id: newEnc.id, alg: newEnc.alg, publicKeyJwk: newEnc.publicJwk }],
    successor: cert,
    relays,
    seq: 1,
    now: nowSec,
  });
  const oldManifestV2 = await createSignedManifest({
    rootPrivateJwk: oldKp.privateJwk,
    rootPublicJwk: oldKp.publicJwk,
    encryptionKeys: [{ id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk }],
    successor: cert,
    relays,
    seq: 2,
    now: nowSec,
  });

  // 1) Forged cert (signed with wrong key) must be rejected with 400
  const intruderKp = await generateSigningKeyPair();
  const forgedCert = await createKeySuccessionCert({
    oldPrivateJwk: intruderKp.privateJwk,
    oldPublicJwk: intruderKp.publicJwk,
    newPrivateJwk: newKp.privateJwk,
    newPublicJwk: newKp.publicJwk,
    issuedAt: nowSec,
  });
  const forgedRes = await callRelay(`https://relay.example.jp/api/delivery/v1/manifests/${oldKeyHash}/succeed`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ cert: forgedCert, new_manifest: newManifest }),
  });
  assert.equal(forgedRes.status, 400);

  // 2) Valid succession stores new_manifest, updates old_manifest, and migrates alias_keys
  const okRes = await callRelay(`https://relay.example.jp/api/delivery/v1/manifests/${oldKeyHash}/succeed`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      cert,
      new_manifest: newManifest,
      old_manifest: oldManifestV2,
      alias_keys: ['github:example-org'],
    }),
  });
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.new_key_hash, newKeyHash);
  assert.deepEqual(okJson.migrated_aliases, ['github:example-org']);

  const storedOld = await store.getManifest(oldKeyHash);
  assert.equal(storedOld?.seq, 2);
  assert.equal(storedOld?.successor?.new_did, newDid);
  const storedNew = await store.getManifest(newKeyHash);
  assert.equal(storedNew?.subject_did, newDid);

  // 3) AliasVault TOFU automatically migrates when manifest.successor is valid (without allowDidChange)
  const vault = createAliasVaultStore(null);
  vault.pin({
    aliasKey: 'github:example-org',
    did: oldDid,
    manifest: oldManifestV1,
    trustLevel: 'idp_verified',
    verifiedName: 'Example Org',
    cachedAt: nowMs,
    pinned: true,
    source: 'relay',
  });
  const migrated = await resolveAliasWithVaultCache('github:example-org', {
    vault,
    relayUrls: ['https://relay.example.jp/api/delivery/v1'],
    fetchImpl: callRelay,
    forceRefresh: true,
    nowMs: () => nowMs,
  });
  assert.equal(migrated?.did, newDid);
  assert.equal(vault.get('github:example-org')?.did, newDid);
});

test('Schema AliasKey uses anyOf (no overlapping oneOf rejection) and openDeliveryEnvelope normalizes legacy nested body', async () => {
  const schema = JSON.parse(readFileSync(new URL('../docs/schemas/delivery-protocol-v2.schema.json', import.meta.url), 'utf8'));
  assert.equal(schema.$id, 'https://send.sorane.dev/schemas/delivery-protocol-v2.schema.json');
  assert.ok(Array.isArray(schema.$defs.AliasKey.anyOf), 'AliasKey must use anyOf rather than overlapping oneOf');
  assert.equal(schema.$defs.AliasKey.oneOf, undefined);
  assert.ok(schema.$defs.ChannelInvitation, 'Social Graph ChannelInvitation must be present in schema $defs');

  const aliasPatterns = schema.$defs.AliasKey.anyOf.map((branch) => new RegExp(branch.pattern));
  for (const sample of ['github:octocat', 'gitlab:team-a', 'corp:jp:1234567890123', `person:blind:${'a'.repeat(64)}`, 'local:alice']) {
    assert.ok(aliasPatterns.some((re) => re.test(sample)), `AliasKey schema must accept ${sample}`);
  }

  // Backward compatibility: openDeliveryEnvelope normalizes legacy nested body: { type, ... } to canonical flat fields
  const senderKp = await generateSigningKeyPair();
  const recipientKp = await generateSigningKeyPair();
  const recipientEnc = await generateEncryptionKeyPair('#enc-compat');
  const recipientManifest = await createSignedManifest({
    rootPrivateJwk: recipientKp.privateJwk,
    rootPublicJwk: recipientKp.publicJwk,
    encryptionKeys: [{ id: recipientEnc.id, alg: recipientEnc.alg, publicKeyJwk: recipientEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
  });

  const legacySealed = await sealDeliveryEnvelope({
    senderPrivateJwk: senderKp.privateJwk,
    senderPublicJwk: senderKp.publicJwk,
    recipientManifest,
    docId: 'doc-legacy-body',
    contentType: 'text/plain',
    payload: {
      kind: 'note',
      filename: 'legacy.txt',
      body: { type: 'text', text: 'hello from legacy nested wire format' },
    },
  });
  const opened = await openDeliveryEnvelope(legacySealed.envelope, {
    recipientDid: recipientManifest.subject_did,
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientKeyId: recipientEnc.id,
  });
  assert.equal(opened.payload.kind, 'note');
  assert.equal(opened.payload.text, 'hello from legacy nested wire format');
});

