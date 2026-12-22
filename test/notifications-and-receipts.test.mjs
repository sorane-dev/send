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
  ackInboxEnvelopes,
  buildChallengeHeaders,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  fetchDeliveryReceipts,
  registerNotificationSubscription,
  unregisterNotificationSubscription,
} from '../protocol/delivery-client.js';
import {
  attachPqcTimestampToReceipt,
  issueDeliveryReceiptCredential,
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import {
  RECEIPT_BUNDLE_SCHEMA_V1,
  RECEIPT_CERTIFICATE_SCHEMA_V1,
  buildReceiptEvidenceBundle,
  buildRecipientReceiptSubject,
  computeReceiptBundleSha256,
  didJwkAlgLabel,
  renderReceiptEvidenceMarkdown,
  resolveReceiptVerifyPolicy,
  verifyReceiptEvidenceBundle,
  verifyReceiptLayer,
} from '../protocol/receipt-bundle.js';
import {
  NotificationStreamHub,
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryNotificationStore,
  createMemoryReceiptStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

async function createTestVapid() {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const privateJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const publicKeyBase64Url = Buffer.from(rawPub).toString('base64url');
  return { subject: 'mailto:ops@sorane.dev', publicKeyBase64Url, privateJwk };
}

test('eDelivery receipt VCs (submission, relay delivery, recipient) and zero-knowledge notifications end-to-end', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const notificationStore = createMemoryNotificationStore();
  const receiptStore = createMemoryReceiptStore();
  const streamHub = new NotificationStreamHub();
  const vapid = await createTestVapid();
  const relayKey = await generateSigningKeyPair();

  const receivedWebhooks = [];
  const receivedPushes = [];

  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);

    if (url.origin === 'https://webhook.recipient.example') {
      assert.equal(req.redirect, 'error');
      const text = await req.text();
      receivedWebhooks.push({
        url: req.url,
        contentType: req.headers.get('content-type'),
        sig: req.headers.get('x-sorane-signature-256'),
        body: JSON.parse(text),
        rawBody: text,
      });
      return new Response('', { status: 202 });
    }
    if (url.origin === 'https://push.browser.example') {
      receivedPushes.push({
        url: req.url,
        auth: req.headers.get('authorization'),
        ttl: req.headers.get('ttl'),
      });
      return new Response('', { status: 201 });
    }

    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      notificationStore,
      receiptStore,
      streamHub,
      vapid,
      relaySigningKey: {
        did: relayKey.did,
        publicJwk: relayKey.publicJwk,
        privateJwk: relayKey.privateJwk,
      },
      fetchImpl,
    });
    assert.ok(res, `Unhandled route: ${req.url}`);
    return res;
  };

  const sender = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const stranger = await generateSigningKeyPair();
  const recEnc = await generateEncryptionKeyPair('#enc-1');
  const relay = { priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' };
  const manifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recEnc.id, alg: recEnc.alg, publicKeyJwk: recEnc.publicJwk }],
    relays: [relay],
    seq: 1,
  });

  // 1. Recipient subscribes to Webhook (CloudEvents), Web Push (VAPID), and SSE stream
  const webhookSub = await registerNotificationSubscription(
    relay,
    {
      channel: 'webhook',
      endpoint: 'https://webhook.recipient.example/hook',
      webhook_secret: 'whsec_test_123',
    },
    { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    fetchImpl,
  );
  await registerNotificationSubscription(
    relay,
    {
      channel: 'web_push',
      endpoint: 'https://push.browser.example/sub/123',
      p256dh: 'dummy-p256dh',
      auth: 'dummy-auth',
    },
    { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    fetchImpl,
  );

  // Sender also subscribes to Webhook to receive delivery receipt notifications
  await registerNotificationSubscription(
    relay,
    {
      channel: 'webhook',
      endpoint: 'https://webhook.recipient.example/sender-receipts',
      webhook_secret: 'whsec_sender_456',
    },
    { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    fetchImpl,
  );

  // Open SSE stream as recipient
  const sseHeaders = await buildChallengeHeaders(recipient.privateJwk, recipient.publicJwk, relay.url, fetchImpl);
  const sseRes = await fetchImpl(`${relay.url}/inbox/stream`, { method: 'GET', headers: sseHeaders });
  assert.equal(sseRes.status, 200);
  assert.match(sseRes.headers.get('content-type') ?? '', /text\/event-stream/);
  const sseReader = sseRes.body.getReader();
  const firstFrame = new TextDecoder().decode((await sseReader.read()).value);
  assert.match(firstFrame, /^: connected /);

  // 2. Sender seals and submits document (authenticated so sender can later query receipts)
  const docText = JSON.stringify({ title: 'Notice', body: 'Official delivery' });
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-receipt-001',
    contentType: 'application/json',
    payload: { title: 'Notice', body: 'Official delivery' },
  });

  const submitRes = await deliverEnvelopeToRelays(manifest, sealed, {
    fetchImpl,
    auth: { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
  });
  const subVc = submitRes.succeeded[0].submissionReceipt;
  assert.ok(subVc, 'Relay should return SubmissionReceiptCredential');
  const subVerify = await verifyDeliveryReceiptCredential(subVc);
  assert.equal(subVerify.valid, true);
  assert.equal(subVerify.receiptType, 'SubmissionReceiptCredential');
  assert.equal(subVerify.issuerDid, relayKey.did);

  // Tampering with SubmissionReceiptCredential must fail verification
  const tamperedVc = {
    ...subVc,
    credentialSubject: { ...subVc.credentialSubject, submitted_at: 999 },
  };
  assert.equal((await verifyDeliveryReceiptCredential(tamperedVc)).valid, false);

  // 3. Recipient receives zero-knowledge notifications (Webhook, Web Push, SSE)
  assert.equal(receivedWebhooks.length, 1);
  assert.equal(receivedWebhooks[0].body.specversion, '1.0');
  assert.equal(receivedWebhooks[0].body.type, 'dev.sorane.delivery.inbox.updated');
  assert.deepEqual(receivedWebhooks[0].body.data.envelope_ids, [sealed.envelopeId]);
  assert.match(receivedWebhooks[0].sig ?? '', /^sha256=[a-f0-9]{64}$/);

  assert.equal(receivedPushes.length, 1);
  assert.match(receivedPushes[0].auth ?? '', /^vapid t=[^,]+, k=/);

  const sseEventFrame = new TextDecoder().decode((await sseReader.read()).value);
  assert.match(sseEventFrame, /event: dev\.sorane\.delivery\.inbox\.updated/);
  await sseReader.cancel();

  // 4. Recipient collects, opens, verifies, and issues RecipientReceiptCredential on ACK
  const collected = await collectInboxFromRelays([relay], recipient.privateJwk, recipient.publicJwk, { fetchImpl });
  assert.equal(collected.items.length, 1);
  const opened = await openDeliveryEnvelope(collected.items[0].envelope, {
    recipientDid: recipient.did,
    recipientPrivateJwk: recEnc.privateJwk,
  });
  assert.equal(opened.senderDid, sender.did);

  const docDigest = Buffer.from(
    await crypto.subtle.digest('SHA-256', new TextEncoder().encode(docText)),
  ).toString('hex');
  const recVc = await issueRecipientReceiptCredential({
    envelopeId: sealed.envelopeId,
    docSha256: docDigest,
    senderDid: sender.did,
    recipientPrivateJwk: recipient.privateJwk,
    recipientPublicJwk: recipient.publicJwk,
  });

  // Forged recipient receipt (signed by stranger) must be rejected with 400
  const forgedRecVc = await issueRecipientReceiptCredential({
    envelopeId: sealed.envelopeId,
    docSha256: docDigest,
    senderDid: sender.did,
    recipientPrivateJwk: stranger.privateJwk,
    recipientPublicJwk: stranger.publicJwk,
  });
  const badAckHeaders = await buildChallengeHeaders(recipient.privateJwk, recipient.publicJwk, relay.url, fetchImpl);
  const badAckRes = await fetchImpl(`${relay.url}/inbox/ack`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...badAckHeaders },
    body: JSON.stringify({
      envelope_ids: [sealed.envelopeId],
      recipient_receipt: forgedRecVc,
    }),
  });
  assert.equal(badAckRes.status, 400);

  const unrelatedEnvelopeId = 'a'.repeat(64);
  const unrelatedBucket = await keyHashFromDid(didJwkFromPublicJwk(stranger.publicJwk));
  await receiptStore.upsertReceipt(unrelatedEnvelopeId, { recipient_bucket: unrelatedBucket, updated_at: Date.now() });

  // A mixed ACK issues a receipt only for an envelope actually removed from this inbox.
  const ackRes = await ackInboxEnvelopes(
    [relay],
    recipient.privateJwk,
    recipient.publicJwk,
    [sealed.envelopeId, unrelatedEnvelopeId],
    {
      fetchImpl,
      recipientReceipts: { [sealed.envelopeId]: recVc },
    },
  );
  assert.equal(ackRes.removed, 1);
  assert.equal(ackRes.deliveryReceipts.length, 1);
  assert.equal(ackRes.deliveryReceipts[0].credentialSubject.envelope_id, sealed.envelopeId);
  const unrelated = await receiptStore.getReceipts(unrelatedEnvelopeId);
  assert.equal(unrelated.recipient_bucket, unrelatedBucket);
  assert.equal(unrelated.delivery_receipt, undefined);
  assert.equal((await verifyDeliveryReceiptCredential(
    ackRes.deliveryReceipts[0], didJwkFromPublicJwk(stranger.publicJwk),
  )).reason, 'untrusted_issuer');
  const delivVerify = await verifyDeliveryReceiptCredential(ackRes.deliveryReceipts[0]);
  assert.equal(delivVerify.valid, true);
  assert.equal(delivVerify.receiptType, 'RelayDeliveryReceiptCredential');

  // Sender receives receipt notification webhook
  assert.equal(receivedWebhooks.length, 2);
  assert.equal(receivedWebhooks[1].url, 'https://webhook.recipient.example/sender-receipts');
  assert.equal(receivedWebhooks[1].body.type, 'dev.sorane.delivery.receipt.issued');

  // 5. Sender and recipient can fetch full 3-VC receipt chain; stranger gets 403
  const senderReceipts = await fetchDeliveryReceipts(
    relay,
    sealed.envelopeId,
    { rootPrivateJwk: sender.privateJwk, rootPublicJwk: sender.publicJwk },
    fetchImpl,
  );
  assert.equal((await verifyDeliveryReceiptCredential(senderReceipts.submission_receipt)).valid, true);
  assert.equal((await verifyDeliveryReceiptCredential(senderReceipts.delivery_receipt)).valid, true);
  assert.equal((await verifyDeliveryReceiptCredential(senderReceipts.recipient_receipt)).valid, true);

  const strangerHeaders = await buildChallengeHeaders(stranger.privateJwk, stranger.publicJwk, relay.url, fetchImpl);
  const strangerReceiptRes = await fetchImpl(`${relay.url}/receipts/${sealed.envelopeId}`, {
    method: 'GET',
    headers: strangerHeaders,
  });
  assert.equal(strangerReceiptRes.status, 403);

  // 6. Recipient can unregister subscription
  const unreg = await unregisterNotificationSubscription(
    relay,
    webhookSub.subscription_id,
    { rootPrivateJwk: recipient.privateJwk, rootPublicJwk: recipient.publicJwk },
    fetchImpl,
  );
  assert.equal(unreg, true);
});

test('Container SQLite notification and receipt stores persist across restarts', async () => {
  const { mkdtemp, rm } = await import('node:fs/promises');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { createSqliteNotificationStore, createSqliteReceiptStore } = await import('../deploy/container/server.mjs');

  const dir = await mkdtemp(join(tmpdir(), 'send-notif-receipt-'));
  const dbPath = join(dir, 'relay.sqlite');
  const bucket = 'a'.repeat(64);
  const envId = 'b'.repeat(64);

  try {
    const n1 = createSqliteNotificationStore(dbPath);
    const r1 = createSqliteReceiptStore(dbPath);
    await n1.putSubscription({
      subscription_id: 'sub_persist_1',
      recipient_bucket: bucket,
      channel: 'webhook',
      endpoint: 'https://example.jp/hook',
      created_at: 1000,
    });
    await r1.upsertReceipt(envId, {
      recipient_bucket: bucket,
      sender_bucket: 'c'.repeat(64),
      updated_at: 2000,
    });
    n1.close();
    r1.close();

    const n2 = createSqliteNotificationStore(dbPath);
    const r2 = createSqliteReceiptStore(dbPath);
    const subs = await n2.listSubscriptions(bucket);
    assert.equal(subs.length, 1);
    assert.equal(subs[0].subscription_id, 'sub_persist_1');
    const rec = await r2.getReceipts(envId);
    assert.equal(rec.sender_bucket, 'c'.repeat(64));
    assert.equal(await n2.deleteSubscription(bucket, 'sub_persist_1'), true);
    assert.equal((await n2.listSubscriptions(bucket)).length, 0);
    n2.close();
    r2.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('shared receipt type and level verification contract', async () => {
  const { readFile } = await import('node:fs/promises');
  const vectors = JSON.parse(await readFile(new URL('./fixtures/receipt-verification.json', import.meta.url), 'utf8'));
  const issuer = await generateSigningKeyPair('ES256');
  for (const { type, subject, valid } of vectors) {
    const vc = await issueDeliveryReceiptCredential({
      receiptType: type, subject, issuerPrivateJwk: issuer.privateJwk, issuerPublicJwk: issuer.publicJwk,
    });
    assert.equal((await verifyDeliveryReceiptCredential(vc, issuer.did)).valid, valid, JSON.stringify(subject));
  }
});

test('shared signed receipt wire contract', async () => {
  const { readFile } = await import('node:fs/promises');
  const { receipt, changes } = JSON.parse(await readFile(new URL('./fixtures/receipt-wire.json', import.meta.url)));
  assert.equal((await verifyDeliveryReceiptCredential(receipt, receipt.issuer)).valid, true);
  for (const [path, replacement] of changes) {
    const changed = structuredClone(receipt);
    const parts = path.split('.');
    const field = parts.pop();
    parts.reduce((obj, key) => obj[key], changed)[field] = replacement;
    assert.equal((await verifyDeliveryReceiptCredential(changed, receipt.issuer)).valid, false, path);
  }
});

test('receipt verification enforces agilityPolicy and matches Rust alg set (ES256, ML-DSA-65/87)', async () => {
  const { GOV_PQC_2027_PROFILE, toAgilityPolicy } = await import('../protocol/ds5x1-profile.js');
  const gov = toAgilityPolicy(GOV_PQC_2027_PROFILE);
  const esIssuer = await generateSigningKeyPair('ES256');
  const esVc = await issueDeliveryReceiptCredential({
    receiptType: 'RecipientReceiptCredential',
    subject: { id: esIssuer.did, envelope_id: 'a'.repeat(64), receipt_level: 'principal_confirmed' },
    issuerPrivateJwk: esIssuer.privateJwk,
    issuerPublicJwk: esIssuer.publicJwk,
  });
  assert.equal((await verifyDeliveryReceiptCredential(esVc, esIssuer.did, gov, { requireMint: false })).valid, true);
  assert.equal((await verifyDeliveryReceiptCredential(esVc, esIssuer.did, gov, { requireMint: true })).valid, false);

  const slhIssuer = await generateSigningKeyPair('SLH-DSA-SHA2-128f');
  const slhVc = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject: { id: slhIssuer.did, envelope_id: 'b'.repeat(64) },
    issuerPrivateJwk: slhIssuer.privateJwk,
    issuerPublicJwk: slhIssuer.publicJwk,
  });
  assert.equal((await verifyDeliveryReceiptCredential(slhVc, slhIssuer.did)).valid, true);
  assert.equal((await verifyDeliveryReceiptCredential(slhVc, slhIssuer.did, gov)).valid, false);

  const fnIssuer = await generateSigningKeyPair('FN-DSA-512');
  const fnVc = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject: { id: fnIssuer.did, envelope_id: 'c'.repeat(64) },
    issuerPrivateJwk: fnIssuer.privateJwk,
    issuerPublicJwk: fnIssuer.publicJwk,
  });
  const fnVer = await verifyDeliveryReceiptCredential(fnVc, fnIssuer.did);
  assert.equal(fnVer.valid, false);
  assert.equal(fnVer.reason, 'unsupported_receipt_alg');
});

test('receipt-bundle helpers: didJwkAlgLabel, policy resolution, subject & bundle builders', async () => {
  const esKey = await generateSigningKeyPair('ES256');
  const pqcKey = await generateSigningKeyPair('ML-DSA-65');
  assert.equal(didJwkAlgLabel(esKey.did), 'ES256');
  assert.equal(didJwkAlgLabel(pqcKey.did), 'ML-DSA-65');
  assert.equal(didJwkAlgLabel('did:web:example.com'), null);
  assert.equal(didJwkAlgLabel(null), null);
  assert.equal(didJwkAlgLabel('did:jwk:%%%invalid%%%'), null);
  const noAlgDid = `did:jwk:${Buffer.from(JSON.stringify({ kty: 'OKP', crv: 'Ed25519' })).toString('base64url')}`;
  assert.equal(didJwkAlgLabel(noAlgDid), null);

  assert.equal(resolveReceiptVerifyPolicy().profile, 'gov-pqc-2027');
  assert.equal(resolveReceiptVerifyPolicy('gov-pqc-2027').profile, 'gov-pqc-2027');
  assert.equal(resolveReceiptVerifyPolicy('compat-default').profile, 'compat-default');

  const envId = 'd'.repeat(64);
  const docHash = 'e'.repeat(64);
  const minimalSub = buildRecipientReceiptSubject({
    recipientDid: pqcKey.did,
    envelopeId: envId,
    verifiedAtMs: 1700000000000,
  });
  assert.equal(minimalSub.status, 'received');
  assert.equal(minimalSub.receipt_level, 'principal_confirmed');
  assert.equal('sender_did' in minimalSub, false);
  assert.equal('doc_sha256' in minimalSub, false);

  const fullSub = buildRecipientReceiptSubject({
    recipientDid: pqcKey.did,
    envelopeId: envId,
    verifiedAtMs: 1700000000000,
    senderDid: esKey.did,
    docSha256: docHash,
  });
  assert.equal(fullSub.sender_did, esKey.did);
  assert.equal(fullSub.doc_sha256, docHash);

  const partialBundle = buildReceiptEvidenceBundle({
    envelopeId: envId,
    relayBase: 'https://relay.example',
    relayIssuerDid: pqcKey.did,
  });
  assert.equal(partialBundle.schema, RECEIPT_BUNDLE_SCHEMA_V1);
  assert.equal(partialBundle.profile, 'gov-pqc-2027');
  assert.equal(typeof partialBundle.collected_at, 'number');
  assert.equal('sender_did' in partialBundle, false);
  assert.equal('submission_receipt' in partialBundle, false);
});

test('receipt-bundle offline verifier validates 3-layer PQC receipts, TSA timestamps, and rejects tampering', async () => {
  const relayKey = await generateSigningKeyPair('ML-DSA-65');
  const senderKey = await generateSigningKeyPair('ML-DSA-65');
  const recipientKey = await generateSigningKeyPair('ML-DSA-65');
  const tsaKey = await generateSigningKeyPair('ML-DSA-65');
  const esRecipient = await generateSigningKeyPair('ES256');
  const envelopeId = 'f'.repeat(64);
  const docSha256 = '1'.repeat(64);
  const nowMs = Date.UTC(2026, 11, 22, 10, 0, 0);

  // Use Rust-style validFromIso (no .000 ms) and attach a PQC timestamp to confirm validFrom preservation
  const submissionRaw = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject: {
      id: senderKey.did,
      envelope_id: envelopeId,
      recipient_bucket: 'a'.repeat(64),
      accepted_at: nowMs,
      relay_url: 'https://relay.example',
    },
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    issuedAtMs: nowMs,
    validFromIso: '2026-12-22T10:00:00Z',
  });
  const submissionReceipt = await attachPqcTimestampToReceipt(submissionRaw, {
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    tsaPrivateJwk: tsaKey.privateJwk,
    tsaPublicJwk: tsaKey.publicJwk,
    genTimeIso: '2026-12-22T10:00:01Z',
  });
  assert.equal(submissionReceipt.validFrom, '2026-12-22T10:00:00Z');

  const deliveryReceipt = await issueDeliveryReceiptCredential({
    receiptType: 'RelayDeliveryReceiptCredential',
    subject: {
      id: recipientKey.did,
      envelope_id: envelopeId,
      recipient_bucket: 'a'.repeat(64),
      acked_at: nowMs + 1000,
      relay_url: 'https://relay.example',
    },
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    issuedAtMs: nowMs + 1000,
  });

  const recipientReceipt = await issueDeliveryReceiptCredential({
    receiptType: 'RecipientReceiptCredential',
    subject: buildRecipientReceiptSubject({
      recipientDid: recipientKey.did,
      envelopeId,
      verifiedAtMs: nowMs + 2000,
      senderDid: senderKey.did,
      docSha256,
    }),
    issuerPrivateJwk: recipientKey.privateJwk,
    issuerPublicJwk: recipientKey.publicJwk,
    issuedAtMs: nowMs + 2000,
  });

  const bundle = buildReceiptEvidenceBundle({
    envelopeId,
    relayBase: 'https://relay.example',
    relayIssuerDid: relayKey.did,
    senderDid: senderKey.did,
    recipientDid: recipientKey.did,
    docSha256,
    profile: 'gov-pqc-2027',
    collectedAtMs: nowMs + 3000,
    submissionReceipt,
    deliveryReceipt,
    recipientReceipt,
  });

  // Full 3-layer verification passes under gov-pqc-2027 including PQC timestamp
  const ok = await verifyReceiptEvidenceBundle(bundle, { expectedTsaDid: tsaKey.did });
  assert.equal(ok.valid, true);
  assert.equal(ok.allThreeLayersVerified, true);
  assert.equal(ok.profile, 'gov-pqc-2027');
  assert.equal(ok.layers[0].tsVerified, true);
  assert.equal(ok.layers[0].tsGenTime, '2026-12-22T10:00:01Z');
  assert.equal(ok.layers[0].alg, 'ML-DSA-65');
  assert.equal(ok.layers[2].docSha256, docSha256);
  assert.equal(ok.layers[2].receiptLevel, 'principal_confirmed');

  // Wrong TSA DID fails timestamp check
  const wrongTsa = await verifyReceiptEvidenceBundle(bundle, { expectedTsaDid: senderKey.did });
  assert.equal(wrongTsa.valid, false);
  assert.equal(wrongTsa.layers[0].verified, false);
  assert.match(wrongTsa.layers[0].error || '', /タイムスタンプ検証失敗/);

  // Partial bundle (L1 only) is valid=true, allThreeLayersVerified=false
  const l1Only = buildReceiptEvidenceBundle({
    envelopeId,
    relayBase: 'https://relay.example',
    relayIssuerDid: relayKey.did,
    submissionReceipt,
  });
  const partialReport = await verifyReceiptEvidenceBundle(l1Only);
  assert.equal(partialReport.valid, true);
  assert.equal(partialReport.allThreeLayersVerified, false);
  assert.equal(partialReport.layers[1].present, false);
  assert.equal(partialReport.layers[2].present, false);

  // Empty bundle is invalid
  const emptyReport = await verifyReceiptEvidenceBundle(
    buildReceiptEvidenceBundle({
      envelopeId,
      relayBase: 'https://relay.example',
      relayIssuerDid: relayKey.did,
    }),
  );
  assert.equal(emptyReport.valid, false);

  // Wrong doc_sha256 is rejected on L3
  const badDoc = await verifyReceiptEvidenceBundle(bundle, { expectedDocSha256: '2'.repeat(64) });
  assert.equal(badDoc.valid, false);
  assert.equal(badDoc.layers[2].error, 'doc_sha256 不一致');

  // Direct verifyReceiptLayer edge cases: type confusion, envelope_id mismatch, invalid signature
  const { agilityPolicy } = resolveReceiptVerifyPolicy('gov-pqc-2027');
  const wrongType = await verifyReceiptLayer({
    label: 'L1',
    expectedType: 'SubmissionReceiptCredential',
    vc: deliveryReceipt,
    envelopeId,
    expectedIssuerDid: relayKey.did,
    agilityPolicy,
  });
  assert.equal(wrongType.verified, false);
  assert.match(wrongType.error || '', /種別不一致/);

  const wrongEnv = await verifyReceiptLayer({
    label: 'L2',
    expectedType: 'RelayDeliveryReceiptCredential',
    vc: deliveryReceipt,
    envelopeId: '0'.repeat(64),
    expectedIssuerDid: relayKey.did,
    agilityPolicy,
  });
  assert.equal(wrongEnv.verified, false);
  assert.equal(wrongEnv.error, 'envelope_id 不一致');

  const wrongIssuer = await verifyReceiptLayer({
    label: 'L2',
    expectedType: 'RelayDeliveryReceiptCredential',
    vc: deliveryReceipt,
    envelopeId,
    expectedIssuerDid: senderKey.did,
    agilityPolicy,
  });
  assert.equal(wrongIssuer.verified, false);

  // Classical ES256 L3 receipt rejected under gov-pqc-2027 (requireMint) but accepted under compat-default
  const esL3 = await issueDeliveryReceiptCredential({
    receiptType: 'RecipientReceiptCredential',
    subject: buildRecipientReceiptSubject({
      recipientDid: esRecipient.did,
      envelopeId,
      verifiedAtMs: nowMs + 2000,
      senderDid: senderKey.did,
      docSha256,
    }),
    issuerPrivateJwk: esRecipient.privateJwk,
    issuerPublicJwk: esRecipient.publicJwk,
    issuedAtMs: nowMs + 2000,
  });
  const esBundle = buildReceiptEvidenceBundle({
    envelopeId,
    relayBase: 'https://relay.example',
    relayIssuerDid: relayKey.did,
    recipientDid: esRecipient.did,
    docSha256,
    submissionReceipt,
    deliveryReceipt,
    recipientReceipt: esL3,
  });
  assert.equal((await verifyReceiptEvidenceBundle(esBundle, { profileName: 'gov-pqc-2027' })).allThreeLayersVerified, false);
  assert.equal((await verifyReceiptEvidenceBundle(esBundle, { profileName: 'compat-default' })).allThreeLayersVerified, true);

  // Markdown certificate generation across PASS, partial WARNING, FAIL CAUTION, and cryptoPosture
  const bundleSha = await computeReceiptBundleSha256(bundle);
  assert.match(bundleSha, /^[0-9a-f]{64}$/);
  const mdPass = renderReceiptEvidenceMarkdown({
    bundle,
    report: ok,
    bundleSha256: bundleSha,
    title: '組織間 PQC 送達証明書',
    organization: 'Org A | 情報政策課',
    cryptoPosture: { profile: 'gov-pqc-2027', pqc_enforced: true, nested: { skip: true } },
    generatedAtIso: '2026-12-22T10:05:00Z',
  });
  assert.match(mdPass, new RegExp(`schema: "${RECEIPT_CERTIFICATE_SCHEMA_V1}"`));
  assert.match(mdPass, /3層すべて検証済み（PASS）/);
  assert.match(mdPass, /Org A \\\| 情報政策課/);
  assert.match(mdPass, /## 3\. 暗号ポスチャ監査スナップショット/);
  assert.match(mdPass, /## 4\. オフライン再検証手順/);
  assert.match(mdPass, /sorane-typeset --auto-fonts --page-size A4 --pdf-standard pdf-a2b/);

  const mdPartial = renderReceiptEvidenceMarkdown({
    bundle: l1Only,
    report: partialReport,
    cryptoPosture: { nestedOnly: { a: 1 } },
  });
  assert.match(mdPartial, /> \[!WARNING\]/);
  assert.match(mdPartial, /```json/);

  const mdFail = renderReceiptEvidenceMarkdown({
    bundle,
    report: badDoc,
  });
  assert.match(mdFail, /> \[!CAUTION\]/);
  assert.match(mdFail, /## 3\. オフライン再検証手順/);

  // Test scripts/receipt-certificate.mjs CLI helpers & mocked sorane-typeset PDF export
  const { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { generateReceiptCertificate, parseArgs } = await import('../scripts/receipt-certificate.mjs');

  const tmp = mkdtempSync(join(tmpdir(), 'sorane-cert-test-'));
  try {
    const bundlePath = join(tmp, 'bundle.json');
    const posturePath = join(tmp, 'posture.json');
    const outMd = join(tmp, 'cert.md');
    const outPdf = join(tmp, 'cert.pdf');
    const fakeTypeset = join(tmp, 'fake-sorane-typeset.sh');
    writeFileSync(bundlePath, JSON.stringify(bundle, null, 2));
    writeFileSync(posturePath, JSON.stringify({ profile: 'gov-pqc-2027', pqc_only: true }));
    writeFileSync(
      fakeTypeset,
      '#!/bin/sh\nout=""\nwhile [ "$#" -gt 0 ]; do\n  if [ "$1" = "-o" ]; then out="$2"; shift 2; continue; fi\n  shift\ndone\nprintf "%%PDF-1.7 mock" > "$out"\n',
    );
    chmodSync(fakeTypeset, 0o755);

    const parsed = parseArgs([
      '--bundle', bundlePath,
      '--posture', posturePath,
      '--profile', 'gov-pqc-2027',
      '--tsa-did', tsaKey.did,
      '--org', 'Org A',
      '--out-md', outMd,
      '--out-pdf', outPdf,
      '--pdf-standard', 'pdf-a2b',
      '--typeset-bin', fakeTypeset,
      '--require-all-layers',
    ]);
    const res = await generateReceiptCertificate(parsed);
    assert.equal(res.report.allThreeLayersVerified, true);
    assert.match(readFileSync(outMd, 'utf8'), /3層すべて検証済み（PASS）/);
    assert.match(readFileSync(outPdf, 'utf8'), /^%PDF-1\.7 mock/);

    assert.throws(() => parseArgs(['--bundle', bundlePath, '--out-pdf', outPdf, '--pdf-standard', 'invalid']));
    await assert.rejects(
      () => generateReceiptCertificate({ ...parsed, outMd: '', typesetBin: '/nonexistent/sorane-typeset' }),
      /sorane-typeset binary not found/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});


