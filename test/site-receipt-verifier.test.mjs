// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';

import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import {
  attachPqcTimestampToReceipt,
  issueDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import {
  buildReceiptEvidenceBundle,
  buildRecipientReceiptSubject,
} from '../protocol/receipt-bundle.js';
import {
  computeBytesSha256Hex,
  normalizeReceiptInput,
  verifySiteReceiptEvidence,
} from '../protocol/site-receipt-verifier.js';

async function makeSignedFixture() {
  const relayKey = await generateSigningKeyPair('ML-DSA-65');
  const senderKey = await generateSigningKeyPair('ML-DSA-65');
  const recipientKey = await generateSigningKeyPair('ML-DSA-65');
  const tsaKey = await generateSigningKeyPair('ML-DSA-65');
  const docBytes = new TextEncoder().encode('<?xml version="1.0"?><Notice>PQC verified delivery</Notice>');
  const docSha256 = await computeBytesSha256Hex(docBytes);
  const envelopeId = 'e'.repeat(64);
  const nowMs = Date.UTC(2026, 11, 23, 6, 0, 0);

  const l1Raw = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject: {
      id: senderKey.did,
      envelope_id: envelopeId,
      recipient_bucket: 'b'.repeat(64),
      accepted_at: nowMs,
      relay_url: 'https://relay.org-b.example.jp/api/delivery/v1',
    },
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    issuedAtMs: nowMs,
  });
  const l1 = await attachPqcTimestampToReceipt(l1Raw, {
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    tsaPrivateJwk: tsaKey.privateJwk,
    tsaPublicJwk: tsaKey.publicJwk,
    genTimeIso: '2026-12-23T06:00:01Z',
  });

  const l2 = await issueDeliveryReceiptCredential({
    receiptType: 'RelayDeliveryReceiptCredential',
    subject: {
      id: recipientKey.did,
      envelope_id: envelopeId,
      recipient_bucket: 'b'.repeat(64),
      acked_at: nowMs + 1000,
      relay_url: 'https://relay.org-b.example.jp/api/delivery/v1',
    },
    issuerPrivateJwk: relayKey.privateJwk,
    issuerPublicJwk: relayKey.publicJwk,
    issuedAtMs: nowMs + 1000,
  });

  const l3 = await issueDeliveryReceiptCredential({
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
    relayBase: 'https://relay.org-b.example.jp/api/delivery/v1',
    relayIssuerDid: relayKey.did,
    senderDid: senderKey.did,
    recipientDid: recipientKey.did,
    docSha256,
    profile: 'gov-pqc-2027',
    collectedAtMs: nowMs + 3000,
    submissionReceipt: l1,
    deliveryReceipt: l2,
    recipientReceipt: l3,
  });

  return { relayKey, senderKey, recipientKey, tsaKey, docBytes, docSha256, envelopeId, l1, l2, l3, bundle };
}

test('verifySiteReceiptEvidence verifies 3-layer gov-pqc-2027 bundle, doc hash, org binding, and renders certificates', async () => {
  const f = await makeSignedFixture();

  const res = await verifySiteReceiptEvidence(JSON.stringify(f.bundle), {
    profileName: 'gov-pqc-2027',
    pinnedOrgDid: f.recipientKey.did,
    originalDocBytes: f.docBytes,
    organization: 'Org B Portal',
    generatedAtIso: '2026-12-23T06:05:00Z',
  });

  assert.equal(res.inputKind, 'receipt_bundle');
  assert.equal(res.report.valid, true);
  assert.equal(res.report.allThreeLayersVerified, true);
  assert.equal(res.report.layers[0].tsVerified, true);
  assert.equal(res.docHashCheck?.matched, true);
  assert.equal(res.docHashCheck?.computedSha256, f.docSha256);
  assert.equal(res.orgBinding.status, 'matched');
  assert.equal(res.orgBinding.matchedRole, 'recipient_did');
  assert.match(res.bundleSha256, /^[0-9a-f]{64}$/);
  assert.match(res.certificateMarkdown, /sorane\.delivery\.receipt_certificate\.v1/);
  assert.match(res.certificateMarkdown, /3層すべて検証済み（PASS）/);
  assert.match(res.printableHtml, /<!DOCTYPE html>/);
  assert.match(res.printableHtml, /badge-pass/);
  assert.match(res.printableHtml, /Org B Portal/);

  // Wrong original document fails closed
  const wrongDoc = await verifySiteReceiptEvidence(f.bundle, {
    profileName: 'gov-pqc-2027',
    originalDocBytes: new TextEncoder().encode('tampered document'),
  });
  assert.equal(wrongDoc.docHashCheck?.matched, false);
  assert.equal(wrongDoc.report.valid, false);
  assert.equal(wrongDoc.report.allThreeLayersVerified, false);

  // Mismatched pinned org DID is reported
  const otherOrg = await generateSigningKeyPair('ML-DSA-65');
  const mismatchOrg = await verifySiteReceiptEvidence(f.bundle, {
    profileName: 'gov-pqc-2027',
    pinnedOrgDid: otherOrg.did,
  });
  assert.equal(mismatchOrg.orgBinding.status, 'mismatch');
  assert.equal(mismatchOrg.orgBinding.expectedDid, otherOrg.did);
});

test('verifySiteReceiptEvidence verifies standalone L1 contact-form receipt VC and rejects tampering or classical fallback', async () => {
  const f = await makeSignedFixture();

  // Standalone L1 credential (exact artifact downloaded from Step 4 contact form)
  const l1Res = await verifySiteReceiptEvidence(JSON.stringify(f.l1), {
    profileName: 'gov-pqc-2027',
    pinnedOrgDid: f.relayKey.did,
  });
  assert.equal(l1Res.inputKind, 'single_credential');
  assert.equal(l1Res.report.valid, true);
  assert.equal(l1Res.report.allThreeLayersVerified, false);
  assert.equal(l1Res.report.layers[0].verified, true);
  assert.equal(l1Res.report.layers[1].present, false);
  assert.equal(l1Res.report.layers[2].present, false);
  assert.equal(l1Res.orgBinding.status, 'matched');
  assert.equal(l1Res.orgBinding.matchedRole, 'relay_issuer_did');
  assert.match(l1Res.printableHtml, /badge-partial/);

  // Tampered L1 proof fails closed
  const tamperedL1 = structuredClone(f.l1);
  tamperedL1.credentialSubject.envelope_id = '0'.repeat(64);
  const tamperedRes = await verifySiteReceiptEvidence(tamperedL1, { profileName: 'gov-pqc-2027' });
  assert.equal(tamperedRes.report.valid, false);
  assert.match(tamperedRes.printableHtml, /badge-fail/);

  // Classical ES256 credential rejected under gov-pqc-2027, accepted under compat-default
  const esRelay = await generateSigningKeyPair('ES256');
  const esL1 = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject: {
      id: f.senderKey.did,
      envelope_id: f.envelopeId,
      recipient_bucket: 'c'.repeat(64),
      accepted_at: Date.UTC(2026, 11, 23, 6, 0, 0),
      relay_url: 'https://relay.example',
    },
    issuerPrivateJwk: esRelay.privateJwk,
    issuerPublicJwk: esRelay.publicJwk,
  });
  const pqcStrict = await verifySiteReceiptEvidence(esL1, { profileName: 'gov-pqc-2027' });
  assert.equal(pqcStrict.report.valid, false);
  const compat = await verifySiteReceiptEvidence(esL1, { profileName: 'compat-default' });
  assert.equal(compat.report.valid, true);
});

test('normalizeReceiptInput rejects invalid JSON and unsupported schemas', () => {
  assert.throws(() => normalizeReceiptInput('{bad json'), /構文/);
  assert.throws(() => normalizeReceiptInput([]), /オブジェクト形式/);
  assert.throws(() => normalizeReceiptInput({ hello: 'world' }), /対応していない JSON 形式/);
  assert.throws(
    () => normalizeReceiptInput({ schema: 'sorane.delivery.receipt_bundle.v1', relay_issuer_did: 'did:jwk:x' }),
    /envelope_id/,
  );
});

test('verifySiteReceiptEvidence prevents spoofed unsigned orgBinding, tracks tsPinned, and sanitizes certificate markdown', async () => {
  const f = await makeSignedFixture();
  const realOrg = await generateSigningKeyPair('ML-DSA-65');

  // 1. Spoofed unsigned wrapper fields with attacker-signed L1 must NOT match realOrg
  const spoofedBundle = structuredClone(f.bundle);
  spoofedBundle.recipient_did = realOrg.did;
  spoofedBundle.relay_issuer_did = f.relayKey.did;
  spoofedBundle.sender_did = realOrg.did;
  delete spoofedBundle.recipient_receipt;
  delete spoofedBundle.delivery_receipt;

  const spoofedRes = await verifySiteReceiptEvidence(spoofedBundle, {
    profileName: 'gov-pqc-2027',
    pinnedOrgDid: realOrg.did,
  });
  assert.equal(spoofedRes.orgBinding.status, 'mismatch');

  // 2. Unpinned TSA vs pinned expectedTsaDid
  const unpinnedRes = await verifySiteReceiptEvidence(f.bundle, {
    profileName: 'gov-pqc-2027',
  });
  assert.equal(unpinnedRes.report.layers[0].tsVerified, true);
  assert.equal(unpinnedRes.report.layers[0].tsPinned, false);
  assert.match(unpinnedRes.certificateMarkdown, /TSA未ピン留め/);

  const pinnedRes = await verifySiteReceiptEvidence(f.bundle, {
    profileName: 'gov-pqc-2027',
    expectedTsaDid: f.tsaKey.did,
  });
  assert.equal(pinnedRes.report.layers[0].tsVerified, true);
  assert.equal(pinnedRes.report.layers[0].tsPinned, true);
  assert.match(pinnedRes.certificateMarkdown, /TSA検証済/);

  // 3. Markdown escaping of backticks/newlines and rejecting non-hex doc_sha256 in shell snippet
  const injectedBundle = structuredClone(f.bundle);
  injectedBundle.doc_sha256 = 'deadbeef; rm -rf /';
  injectedBundle.envelope_id = 'env`id`\n|injected|';
  const mdRes = await verifySiteReceiptEvidence(injectedBundle, {
    profileName: 'gov-pqc-2027',
    organization: 'Org `evil`\n# Heading',
  });
  const shBlock = /```sh\n([\s\S]*?)\n```/.exec(mdRes.certificateMarkdown)?.[1] ?? '';
  assert.doesNotMatch(shBlock, /rm -rf/);
  assert.doesNotMatch(shBlock, /--doc-sha256/);
  assert.doesNotMatch(mdRes.certificateMarkdown, /\n# Heading/);
  assert.match(mdRes.certificateMarkdown, /\\`id\\`/);
});
