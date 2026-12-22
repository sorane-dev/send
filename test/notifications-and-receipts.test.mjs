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
  issueDeliveryReceiptCredential,
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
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
