// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import { verifyDeliveryReceiptCredential } from '../protocol/delivery-receipt.js';
import { GOV_PQC_2027_PROFILE, toAgilityPolicy } from '../protocol/ds5x1-profile.js';
import { buildSignedWellKnownDescriptor } from '../protocol/findability.js';
import {
  SITE_CONTACT_LIMITS,
  SITE_CONTACT_SCHEMA_V1,
  buildSiteContactPayload,
  sealAndSubmitSiteContact,
} from '../protocol/site-contact-intake.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryNotificationStore,
  createMemoryReceiptStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

test('buildSiteContactPayload validates inputs and builds text and inline-attachment payloads', () => {
  assert.throws(
    () => buildSiteContactPayload({ email: 'a@example.jp', subject: 's', body: 'b', consent: false }),
    /Consent is required/,
  );
  assert.throws(
    () => buildSiteContactPayload({ email: 'not-an-email', subject: 's', body: 'b', consent: true }),
    /Valid email/,
  );
  assert.throws(
    () => buildSiteContactPayload({ email: 'a@example.jp', subject: '', body: 'b', consent: true }),
    /Subject is required/,
  );
  assert.throws(
    () => buildSiteContactPayload({ email: 'a@example.jp', subject: 's', body: '', consent: true }),
    /Message body is required/,
  );
  assert.throws(
    () =>
      buildSiteContactPayload({
        email: 'a@example.jp',
        subject: 's',
        body: 'b',
        consent: true,
        attachment: { filename: 'big.bin', bytes: new Uint8Array(SITE_CONTACT_LIMITS.maxAttachmentBytes + 1) },
      }),
    /Attachment exceeds/,
  );

  const textBuilt = buildSiteContactPayload({
    name: '山田 太郎',
    email: 'taro@example.jp',
    subject: '資料請求',
    body: '詳細を教えてください。',
    consent: true,
    department: 'intake',
    pageOrigin: 'https://org-b.example.jp',
    requestId: 'req-123',
  });
  assert.equal(textBuilt.contentType, 'application/json');
  assert.match(String(textBuilt.payload.body), /【Web 問い合わせ】資料請求/);
  assert.equal(textBuilt.payload.contact_inquiry.schema, SITE_CONTACT_SCHEMA_V1);

  const xmlBytes = new TextEncoder().encode('<?xml version="1.0"?><Notice>Test</Notice>');
  const fileBuilt = buildSiteContactPayload({
    email: 'taro@example.jp',
    subject: '公文書送付',
    body: 'XMLを添付します。',
    consent: true,
    attachment: { filename: 'notice.xml', mimeType: 'application/xml', bytes: xmlBytes },
  });
  assert.equal(fileBuilt.payload.type, 'file');
  assert.equal(fileBuilt.payload.filename, 'notice.xml');
  assert.equal(fileBuilt.payload.body.type, 'inline');
  assert.equal(fileBuilt.payload.contact_inquiry.schema, SITE_CONTACT_SCHEMA_V1);
});

test('sealAndSubmitSiteContact delivers PQC E2EE inquiry + attachment under gov-pqc-2027 and returns verifiable L1 receipt', async () => {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const notificationStore = createMemoryNotificationStore();
  const receiptStore = createMemoryReceiptStore();
  const relayKey = await generateSigningKeyPair('ML-DSA-65');
  const orgKey = await generateSigningKeyPair('ML-DSA-65');
  const deptSign = await generateSigningKeyPair('ML-DSA-65');
  const deptEnc = await generateEncryptionKeyPair('X-Wing');
  const deptKeyHash = await keyHashFromDid(deptSign.did);

  const relayOrigin = 'https://relay.org-b.example.jp';
  const relayApiBase = `${relayOrigin}/api/delivery/v1`;

  const deptManifest = await createSignedManifest({
    rootPrivateJwk: deptSign.privateJwk,
    rootPublicJwk: deptSign.publicJwk,
    encryptionKeys: [{ id: deptEnc.id, alg: deptEnc.alg, publicKeyJwk: deptEnc.publicJwk }],
    relays: [{ priority: 1, url: relayApiBase, provider: 'custom' }],
    seq: 1,
  });

  const wellKnownDesc = await buildSignedWellKnownDescriptor({
    signingPrivateJwk: orgKey.privateJwk,
    signingPublicJwk: orgKey.publicJwk,
    relays: [{ priority: 1, url: relayApiBase, provider: 'custom' }],
    departments: [
      {
        department: 'intake',
        display_name: '総務受付',
        key_hash: deptKeyHash,
        did: deptSign.did,
        relays: [{ priority: 1, url: relayApiBase, provider: 'custom' }],
      },
    ],
  });

  const govPolicy = toAgilityPolicy(GOV_PQC_2027_PROFILE);
  const fetchImpl = async (input, init = {}) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const url = new URL(req.url);
    if (url.hostname === 'org-b.example.jp' && url.pathname === '/.well-known/sorane-send.json') {
      return new Response(JSON.stringify(wellKnownDesc), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return dispatchDeliveryRelay(req, store, {
      blobStore,
      notificationStore,
      receiptStore,
      relaySigningKey: {
        did: relayKey.did,
        publicJwk: relayKey.publicJwk,
        privateJwk: relayKey.privateJwk,
      },
      agilityPolicy: govPolicy,
      fetchImpl,
    });
  };

  // Publish recipient department manifest to the gov-pqc-2027 relay
  const putRes = await fetchImpl(`${relayApiBase}/manifests/${deptKeyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(deptManifest),
  });
  assert.equal(putRes.status, 200);

  // Submit encrypted contact inquiry with XML attachment
  const xmlBytes = new TextEncoder().encode('<?xml version="1.0"?><Application><Id>APP-9</Id></Application>');
  const submitted = await sealAndSubmitSiteContact(
    {
      domain: 'org-b.example.jp',
      department: 'intake',
      pinnedKeyHash: deptKeyHash,
      pinnedDid: deptSign.did,
    },
    {
      name: '佐藤 花子',
      email: 'hanako@org-a.example.jp',
      subject: '電子申請書 XML 送付',
      body: '申請 XML を暗号化して送付いたします。',
      consent: true,
      pageOrigin: 'https://org-b.example.jp',
      attachment: { filename: 'application.xml', mimeType: 'application/xml', bytes: xmlBytes },
    },
    { fetchImpl },
  );

  assert.match(submitted.envelopeId, /^[a-f0-9]{64}$/);
  assert.equal(submitted.recipientKeyHash, deptKeyHash);
  assert.equal(submitted.department, 'intake');
  assert.ok(submitted.submissionReceipt, 'Relay must return L1 SubmissionReceiptCredential');

  // Verify L1 SubmissionReceiptCredential under strict gov-pqc-2027 policy
  const receiptVer = await verifyDeliveryReceiptCredential(
    submitted.submissionReceipt,
    relayKey.did,
    govPolicy,
    { requireMint: true },
  );
  assert.equal(receiptVer.valid, true);

  // Verify recipient can decrypt envelope with X-Wing private key
  const inboxItems = await store.listInbox(deptKeyHash, 0);
  assert.equal(inboxItems.length, 1);
  const opened = await openDeliveryEnvelope(inboxItems[0].envelope, {
    recipientPrivateJwk: deptEnc.privateJwk,
    recipientDid: deptSign.did,
  });
  assert.equal(opened.senderDid, submitted.senderDid);
  assert.equal(opened.payload.type, 'file');
  assert.equal(opened.payload.filename, 'application.xml');
  assert.equal(opened.payload.contact_inquiry.email, 'hanako@org-a.example.jp');
  const decodedXml = Buffer.from(opened.payload.body.bytes_b64, 'base64url').toString('utf8');
  assert.equal(decodedXml, '<?xml version="1.0"?><Application><Id>APP-9</Id></Application>');

  // Mismatched build-time pinnedKeyHash must fail closed
  await assert.rejects(
    () =>
      sealAndSubmitSiteContact(
        { domain: 'org-b.example.jp', department: 'intake', pinnedKeyHash: '0'.repeat(64) },
        { email: 'x@example.jp', subject: 's', body: 'b', consent: true },
        { fetchImpl },
      ),
    /pinned key_hash/,
  );

  // Forged L1 submission_receipt returned by a malicious relay must fail closed
  const forgedReceiptFetch = async (input, init = {}) => {
    const res = await fetchImpl(input, init);
    const reqUrl = String(input instanceof Request ? input.url : input);
    if (reqUrl.endsWith('/submit') && res.ok) {
      const json = await res.json();
      if (json.submission_receipt?.credentialSubject) {
        json.submission_receipt.credentialSubject.envelope_id = 'f'.repeat(64);
      }
      return new Response(JSON.stringify(json), {
        status: res.status,
        headers: { 'content-type': 'application/json' },
      });
    }
    return res;
  };
  await assert.rejects(
    () =>
      sealAndSubmitSiteContact(
        { domain: 'org-b.example.jp', department: 'intake', pinnedKeyHash: deptKeyHash },
        { email: 'x@example.jp', subject: 's', body: 'b', consent: true },
        { fetchImpl: forgedReceiptFetch },
      ),
    /submission receipt/i,
  );
});
