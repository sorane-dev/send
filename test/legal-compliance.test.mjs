// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createMemoryComplianceStore,
  extractClientNetworkInfo,
  openAccessNetworkInfo,
  openAccessNetworkInfoWithPrivateJwk,
  sealAccessNetworkInfo,
  sealAccessNetworkInfoWithPublicJwk,
  verifyAdminAuditChain,
} from '../worker/compliance.js';
import {
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
  generateRelaySigningKey,
} from '../worker/delivery-relay.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
  signCoseSign1,
} from '../protocol/delivery-envelope.js';
import {
  createVerifiedAbuseReport,
  verifyAbuseReport,
} from '../protocol/abuse-report.js';
import {
  assessAttachmentSafety,
  FileBlockedBySafetyPolicyError,
  sanitizeAttachmentFilename,
} from '../protocol/file-safety.js';
import {
  BlobQuarantinedError,
  buildChallengeHeaders,
  downloadBlobToWritable,
} from '../protocol/delivery-client.js';

async function makeIdentity(relayUrl = 'https://relay.example/api/delivery/v1') {
  const sig = await generateSigningKeyPair();
  const enc = await generateEncryptionKeyPair();
  const did = didJwkFromPublicJwk(sig.publicJwk);
  const keyHash = await keyHashFromDid(did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: sig.privateJwk,
    rootPublicJwk: sig.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ priority: 1, url: relayUrl, provider: 'custom' }],
  });
  return { sig, enc, did, keyHash, manifest };
}

async function authHeadersFor(store, options, identity) {
  const fetchImpl = (input, init) =>
    dispatchDeliveryRelay(new Request(input, init), store, options);
  return buildChallengeHeaders(
    identity.sig.privateJwk,
    identity.sig.publicJwk,
    'https://relay.example/api/delivery/v1',
    fetchImpl,
  );
}

test('P0: takedown returns 451 Unavailable For Legal Reasons and records tamper-evident admin audit chain', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const relayKey = await generateRelaySigningKey();
  const opts = {
    complianceStore,
    adminAuthToken: 'admin-secret-token',
    accessLogEncKey: 'enc-key-2026',
    trustProxy: true,
    appealUrl: 'https://send.sorane.dev/android/privacy/',
    relaySigningKey: relayKey,
  };
  const alice = await makeIdentity();

  // Publish manifest with IP + TCP source port headers
  const putResp = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${alice.keyHash}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/json',
        'x-forwarded-for': '203.0.113.77',
        'x-forwarded-port': '49152',
      },
      body: JSON.stringify(alice.manifest),
    }),
    store,
    opts,
  );
  assert.equal(putResp.status, 200);

  // Admin executes takedown
  const tdResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/takedown', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer admin-secret-token',
        'x-admin-actor': 'legal-officer-1',
      },
      body: JSON.stringify({
        target_kind: 'key_hash',
        target_id: alice.keyHash,
        reason_code: 'impersonation_takedown',
        case_ref: 'JP-2026-0042',
      }),
    }),
    store,
    opts,
  );
  assert.equal(tdResp.status, 200);
  const tdJson = await tdResp.json();
  assert.equal(tdJson.deleted, true);

  // Subsequent GET manifest returns 451 with appeal_url
  const getResp = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${alice.keyHash}`),
    store,
    opts,
  );
  assert.equal(getResp.status, 451);
  const getJson = await getResp.json();
  assert.equal(getJson.error, 'unavailable_for_legal_reasons');
  assert.equal(getJson.reason_code, 'impersonation_takedown');
  assert.equal(getJson.appeal_url, 'https://send.sorane.dev/android/privacy/');

  // Disclosure export returns AES-256-GCM sealed IP + TCP port
  const expResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/disclosure-export', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer admin-secret-token',
      },
      body: JSON.stringify({
        case_ref: 'JP-2026-0042',
        target_id: alice.keyHash,
      }),
    }),
    store,
    opts,
  );
  assert.equal(expResp.status, 200);
  const expJson = await expResp.json();
  assert.equal(expJson.access_audit_records.length, 1);
  const sealed = expJson.access_audit_records[0].sealed_network_info;
  assert.ok(sealed.startsWith('aesgcm1:'));
  assert.ok(!sealed.includes('203.0.113.77'));
  const opened = await openAccessNetworkInfo(sealed, 'enc-key-2026');
  assert.equal(opened.ip, '203.0.113.77');
  assert.equal(opened.port, 49152);

  // Admin audit log chain verifies
  const auditResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/audit-log', {
      headers: { authorization: 'Bearer admin-secret-token' },
    }),
    store,
    opts,
  );
  assert.equal(auditResp.status, 200);
  const auditJson = await auditResp.json();
  assert.equal(auditJson.chain_valid, true);
  assert.equal(auditJson.entries.length, 2);
  // Tamper check
  const tampered = structuredClone(auditJson.entries);
  tampered[0].case_ref = 'FORGED';
  assert.equal(await verifyAdminAuditChain(tampered), false);
});

test('P0: Legal Hold preserves envelope evidence across recipient ACK and blocks APPI self-erasure', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const relayKey = await generateRelaySigningKey();
  const opts = {
    complianceStore,
    adminAuthToken: 'admin-secret',
    accessLogEncKey: 'enc-key-hold',
    trustProxy: true,
    relaySigningKey: relayKey,
  };
  const alice = await makeIdentity();
  const bob = await makeIdentity();

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: alice.sig.privateJwk,
    senderPublicJwk: alice.sig.publicJwk,
    recipientManifest: bob.manifest,
    docId: 'doc-hold-1',
    contentType: 'application/json',
    docSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    payload: { kind: 'text', text: 'evidence test' },
  });

  // Submit envelope
  const submitResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/submit', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-forwarded-for': '198.51.100.12',
        'x-forwarded-port': '60123',
      },
      body: JSON.stringify({
        recipient_bucket: bob.keyHash,
        items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
      }),
    }),
    store,
    opts,
  );
  assert.equal(submitResp.status, 200);

  // Place legal hold on envelope_id and bob's key_hash
  const holdResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/legal-hold', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer admin-secret',
      },
      body: JSON.stringify({
        target_kind: 'envelope_id',
        target_id: sealed.envelopeId,
        case_ref: 'COURT-ORDER-2026-9',
        hold_days: 60,
      }),
    }),
    store,
    opts,
  );
  assert.equal(holdResp.status, 200);

  const eraseBeforeAck = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/self', {
      method: 'DELETE',
      headers: await authHeadersFor(store, opts, bob),
    }),
    store,
    opts,
  );
  assert.equal(eraseBeforeAck.status, 423);
  assert.equal(await store.hasEnvelope(bob.keyHash, sealed.envelopeId), true);

  // Bob acknowledges envelope (removes from his inbox, but evidence is preserved!)
  const ackHeaders = await authHeadersFor(store, opts, bob);
  const ackResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/inbox/ack', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...ackHeaders },
      body: JSON.stringify({ envelope_ids: [sealed.envelopeId] }),
    }),
    store,
    opts,
  );
  assert.equal(ackResp.status, 200);
  assert.equal(await store.hasEnvelope(bob.keyHash, sealed.envelopeId), false);

  // Disclosure export still has the preserved envelope ciphertext
  const expResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/disclosure-export', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer admin-secret',
      },
      body: JSON.stringify({
        case_ref: 'COURT-ORDER-2026-9',
        target_id: sealed.envelopeId,
      }),
    }),
    store,
    opts,
  );
  const expJson = await expResp.json();
  assert.equal(expJson.preserved_envelopes.length, 1);
  assert.equal(expJson.preserved_envelopes[0].target_id, sealed.envelopeId);

  // Place legal hold on Bob's key_hash -> APPI DELETE /self returns 423 Locked
  await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/legal-hold', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer admin-secret',
      },
      body: JSON.stringify({
        target_kind: 'key_hash',
        target_id: bob.keyHash,
        case_ref: 'COURT-ORDER-2026-9',
      }),
    }),
    store,
    opts,
  );
  const delHeaders = await authHeadersFor(store, opts, bob);
  const delResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/self', {
      method: 'DELETE',
      headers: delHeaders,
    }),
    store,
    opts,
  );
  assert.equal(delResp.status, 423);
});

test('P1: E2EE Verified Abuse Report (Message Franking) verifies authentic report and rejects forged sender proof', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const relayKey = await generateRelaySigningKey();
  const opts = {
    complianceStore,
    adminAuthToken: 'admin-secret',
    relaySigningKey: relayKey,
  };
  const sender = await makeIdentity();
  const recipient = await makeIdentity();

  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.sig.privateJwk,
    senderPublicJwk: sender.sig.publicJwk,
    recipientManifest: recipient.manifest,
    docId: 'doc-abuse-1',
    contentType: 'application/json',
    docSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    payload: { kind: 'text', text: 'malicious phishing link' },
  });

  const submitResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        recipient_bucket: recipient.keyHash,
        items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
      }),
    }),
    store,
    opts,
  );
  const { submission_receipt } = await submitResp.json();

  // Sender-signed inner COSE_Sign1 proof
  const senderSign1 = await signCoseSign1(
    new TextEncoder().encode('malicious phishing link'),
    sender.sig.privateJwk,
  );

  const report = await createVerifiedAbuseReport({
    envelopeId: sealed.envelopeId,
    reporterPrivateJwk: recipient.sig.privateJwk,
    reporterPublicJwk: recipient.sig.publicJwk,
    senderDid: sender.did,
    reasonCode: 'phishing',
    description: 'Received credential phishing attempt',
    submissionReceipt: submission_receipt,
    senderCoseSign1Bytes: senderSign1,
    excerpt: 'malicious phishing link',
  });

  const check = await verifyAbuseReport(report, {
    expectedRelayIssuerDid: relayKey.did,
    requireSubmissionReceipt: true,
    requireSenderSignature: true,
  });
  assert.equal(check.valid, true);
  assert.equal(check.receiptVerified, true);
  assert.equal(check.senderSignatureVerified, true);

  // Submit to relay endpoint
  const repHeaders = await authHeadersFor(store, opts, recipient);
  const repResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/abuse/report', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...repHeaders },
      body: JSON.stringify(report),
    }),
    store,
    opts,
  );
  assert.equal(repResp.status, 200);
  const repJson = await repResp.json();
  assert.equal(repJson.receipt_verified, true);
  assert.equal(repJson.sender_signature_verified, true);

  // Forged report: recipient signs a fake COSE_Sign1 pretending to be sender
  const forgedSign1 = await signCoseSign1(
    new TextEncoder().encode('forged message'),
    recipient.sig.privateJwk,
  );
  const forgedReport = await createVerifiedAbuseReport({
    envelopeId: sealed.envelopeId,
    reporterPrivateJwk: recipient.sig.privateJwk,
    reporterPublicJwk: recipient.sig.publicJwk,
    senderDid: sender.did,
    reasonCode: 'defamation',
    submissionReceipt: submission_receipt,
    senderCoseSign1Bytes: forgedSign1,
  });
  const forgedCheck = await verifyAbuseReport(forgedReport, {
    expectedRelayIssuerDid: relayKey.did,
    requireSenderSignature: true,
  });
  assert.equal(forgedCheck.valid, false);
  assert.equal(forgedCheck.reason, 'invalid_sender_cose_sign1');
});

test('P1: Client-side file safety detects BiDi RLO spoofing, double extensions, and PE-as-PDF magic-byte mismatch', () => {
  // BiDi RLO spoofing
  const bidi = assessAttachmentSafety({
    filename: 'invoice_\u202Efdp.exe',
    declaredMimeType: 'application/pdf',
  });
  assert.equal(bidi.sanitizedFilename, 'invoice_fdp.exe');
  assert.equal(bidi.risk, 'high');
  assert.ok(bidi.reasons.includes('bidi_or_control_chars_stripped'));
  assert.ok(bidi.reasons.includes('high_risk_extension:.exe'));

  // Double extension spoofing
  const dbl = assessAttachmentSafety({
    filename: 'contract.pdf.exe',
    declaredMimeType: 'application/pdf',
  });
  assert.equal(dbl.risk, 'high');
  assert.ok(dbl.reasons.includes('double_extension_spoofing:.pdf.exe'));

  // PE executable disguised as PDF
  const peHead = new Uint8Array([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00]);
  const disguised = assessAttachmentSafety({
    filename: 'statement.pdf',
    declaredMimeType: 'application/pdf',
    headBytes: peHead,
  });
  assert.equal(disguised.risk, 'high');
  assert.equal(disguised.detectedMagicType, 'application/vnd.microsoft.portable-executable');
  assert.ok(disguised.reasons.some((r) => r.startsWith('mime_magic_mismatch:')));

  // Safe PDF passes cleanly
  const pdfHead = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  const safe = assessAttachmentSafety({
    filename: 'statement.pdf',
    declaredMimeType: 'application/pdf',
    headBytes: pdfHead,
  });
  assert.equal(safe.risk, 'safe');
  assert.equal(safe.reasons.length, 0);
  assert.equal(sanitizeAttachmentFilename('../evil/..').sanitized, 'attachment.bin');
});

test('P1/P2: Push quarantine, closed-organization relay mode, and APPI self export/delete', async () => {
  const store = createMemoryDeliveryRelayStore();
  const alice = await makeIdentity();
  const bob = await makeIdentity();

  const closedSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: alice.sig.privateJwk,
    senderPublicJwk: alice.sig.publicJwk,
    recipientManifest: bob.manifest,
    docId: 'doc-closed-1',
    contentType: 'application/json',
    docSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    payload: { kind: 'text', text: 'closed mode test' },
  });

  // Closed-organization mode rejects unauthenticated public submit
  const closedResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/submit', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        recipient_bucket: bob.keyHash,
        items: [{ envelope_id: closedSealed.envelopeId, envelope: closedSealed.envelope }],
      }),
    }),
    store,
    { allowPublicSubmit: false },
  );
  assert.equal(closedResp.status, 403);
  assert.equal((await closedResp.json()).error, 'public_submit_disabled');

  // Push attachment quarantine blocks unverified sender when quarantinePushAttachments is true
  await assert.rejects(
    downloadBlobToWritable(
      [{ url: 'https://relay.example' }],
      {
        blob_id: 'b'.repeat(64),
        size: 16,
        key: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        iv: 'AAAAAAAAAAAAAAAA',
        filename: 'test.pdf',
      },
      'doc-q',
      new WritableStream(),
      {
        auth: { rootPrivateJwk: bob.sig.privateJwk, rootPublicJwk: bob.sig.publicJwk },
        policy: { quarantine_unknown_senders: true, min_trust_level: 'idp_verified' },
        senderTrustLevel: 'self_asserted',
        quarantinePushAttachments: true,
      },
    ),
    BlobQuarantinedError,
  );

  // APPI self export & delete
  await store.putManifest(alice.keyHash, alice.manifest);
  const expHeaders = await authHeadersFor(store, {}, alice);
  const selfExp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/self/export', { headers: expHeaders }),
    store,
    {},
  );
  assert.equal(selfExp.status, 200);
  const selfExpJson = await selfExp.json();
  assert.equal(selfExpJson.did, alice.did);
  assert.ok(selfExpJson.manifest);

  const delHeaders = await authHeadersFor(store, {}, alice);
  const selfDel = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/self', {
      method: 'DELETE',
      headers: delHeaders,
    }),
    store,
    {},
  );
  assert.equal(selfDel.status, 200);
  assert.equal((await selfDel.json()).manifest_deleted, true);
  assert.equal(await store.getManifest(alice.keyHash), null);

  // Extract RFC 7239 Forwarded IP + TCP port
  const netInfo = extractClientNetworkInfo(
    new Request('https://relay.example/api/delivery/v1/submit', {
      headers: { forwarded: 'for="[2001:db8::9]:51234";proto=https' },
    }),
    { trustProxy: true },
  );
  assert.equal(netInfo.ip, '2001:db8::9');
  assert.equal(netInfo.port, 51234);

  // Seal without key falls back to non-reversible hash (no plaintext IP leakage)
  const unsealed = await sealAccessNetworkInfo(netInfo, undefined);
  assert.ok(unsealed.startsWith('unsealed_hash:'));
  assert.ok(!unsealed.includes('2001:db8::9'));
  assert.ok(FileBlockedBySafetyPolicyError.prototype instanceof Error);
});

test('SQLite persistence: createSqliteComplianceStore persists across reopen, blocks UPDATE/DELETE on admin audit, and protects Legal Hold logs from purge', async () => {
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { DatabaseSync } = await import('node:sqlite');
  const { createSqliteComplianceStore } = await import('../deploy/container/server.mjs');

  const dir = mkdtempSync(join(tmpdir(), 'sorane-compliance-'));
  const dbPath = join(dir, 'compliance.sqlite');
  try {
    const cs1 = createSqliteComplianceStore(dbPath);
    await cs1.putSuspension({
      target_kind: 'alias_key',
      target_id: 'web:evil.example',
      reason_code: 'impersonation',
      takedown: true,
      created_at: 1000,
    });
    await cs1.putLegalHold({
      hold_id: 'hold-sqlite-1',
      target_kind: 'envelope_id',
      target_id: 'env-held',
      case_ref: 'COURT-2026-SQLITE',
      created_at: 1000,
      expires_at: 10_000,
    });
    const sealed = await sealAccessNetworkInfo({ ip: '198.51.100.44', port: 44321 }, 'sqlite-enc-key');
    await cs1.appendAccessAudit({
      event_id: 'ev-held',
      event_type: 'submit',
      target_id: 'env-held',
      occurred_at_ms: 1000,
      sealed_network_info: sealed,
      expires_at: 2000,
    });
    await cs1.appendAccessAudit({
      event_id: 'ev-normal',
      event_type: 'submit',
      target_id: 'env-normal',
      occurred_at_ms: 1000,
      sealed_network_info: sealed,
      expires_at: 2000,
    });
    await cs1.appendAdminAudit({
      action: 'takedown',
      actor: 'legal-1',
      target_kind: 'alias_key',
      target_id: 'web:evil.example',
      case_ref: 'COURT-2026-SQLITE',
      occurred_at_ms: 1000,
    });
    cs1.close();

    // Verify DB-level append-only triggers reject UPDATE and DELETE
    const rawDb = new DatabaseSync(dbPath);
    assert.throws(
      () => rawDb.exec("UPDATE compliance_admin_audit SET entry_hash = 'forged' WHERE seq = 1"),
      /append-only/,
    );
    assert.throws(
      () => rawDb.exec('DELETE FROM compliance_admin_audit WHERE seq = 1'),
      /append-only/,
    );
    rawDb.close();

    // Reopen and verify persistence + Legal Hold protection on purge
    const cs2 = createSqliteComplianceStore(dbPath);
    const susp = await cs2.getSuspension('alias_key', 'web:evil.example', 5000);
    assert.equal(susp?.takedown, true);
    assert.equal(await cs2.purgeExpiredAccessAudit(5000), 1);
    const remaining = await cs2.queryAccessAudit({});
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].event_id, 'ev-held');
    const opened = await openAccessNetworkInfo(remaining[0].sealed_network_info, 'sqlite-enc-key');
    assert.equal(opened.ip, '198.51.100.44');
    assert.equal(opened.port, 44321);
    const entries = await cs2.listAdminAudit(10);
    assert.equal(entries.length, 1);
    assert.equal(await verifyAdminAuditChain(entries), true);
    cs2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('US/EU compliance: Write-Only P-256 ECIES access log, NCMEC CSAM auto-hold, DMCA dispute-hold/restore & repeat infringer, DSA Art. 17/22 & transparency stats', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const relayKey = await generateRelaySigningKey();

  // Offline P-256 key pair: relay ONLY receives the public JWK (write-only)
  const auditKp = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const auditPubJwk = await crypto.subtle.exportKey('jwk', auditKp.publicKey);
  const auditPrivJwk = await crypto.subtle.exportKey('jwk', auditKp.privateKey);
  assert.throws(() => deliveryRelayOptionsFromEnv({
    DELIVERY_AUDIT_PUBLIC_KEY_JWK: JSON.stringify(auditPrivJwk),
  }), /must contain only a P-256, X-Wing, or ML-KEM-1024 public key/);

  const trustedFlagger = await makeIdentity();
  const infringer = await makeIdentity();
  const opts = {
    complianceStore,
    adminAuthToken: 'admin-secret',
    ...deliveryRelayOptionsFromEnv({ DELIVERY_AUDIT_PUBLIC_KEY_JWK: JSON.stringify(auditPubJwk) }),
    trustProxy: true,
    appealUrl: 'https://send.sorane.dev/android/privacy/',
    trustedFlaggerBuckets: new Set([trustedFlagger.keyHash]),
    repeatInfringerThreshold: 2,
    relaySigningKey: relayKey,
  };

  // 1. Write-only ECIES access audit on manifest PUT
  const putResp = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${infringer.keyHash}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/json',
        'x-forwarded-for': '203.0.113.99',
        'x-forwarded-port': '52001',
      },
      body: JSON.stringify(infringer.manifest),
    }),
    store,
    opts,
  );
  assert.equal(putResp.status, 200);
  const logs = await complianceStore.queryAccessAudit({ target_id: infringer.keyHash });
  assert.equal(logs.length, 1);
  assert.ok(logs[0].sealed_network_info.startsWith('eciesp256v1:'));
  assert.ok(!logs[0].sealed_network_info.includes('203.0.113.99'));
  const openedNet = await openAccessNetworkInfoWithPrivateJwk(logs[0].sealed_network_info, auditPrivJwk);
  assert.equal(openedNet.ip, '203.0.113.99');
  assert.equal(openedNet.port, 52001);
  // Direct helper roundtrip check
  const directSealed = await sealAccessNetworkInfoWithPublicJwk({ ip: '198.51.100.1', port: 443 }, auditPubJwk);
  assert.equal((await openAccessNetworkInfoWithPrivateJwk(directSealed, auditPrivJwk)).port, 443);

  // 2. DMCA dispute_hold hides manifest with 451 + DSA Art. 17 statement_of_reasons WITHOUT deleting it
  const dhResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/takedown', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer admin-secret' },
      body: JSON.stringify({
        target_kind: 'key_hash',
        target_id: infringer.keyHash,
        reason_code: 'dmca_copyright',
        legal_basis: '17 U.S.C. § 512(c)',
        case_ref: 'DMCA-2026-1',
        dispute_hold: true,
        record_strike: true,
      }),
    }),
    store,
    opts,
  );
  assert.equal(dhResp.status, 200);
  const dhJson = await dhResp.json();
  assert.equal(dhJson.deleted, false);
  assert.equal(dhJson.dispute_hold, true);
  assert.equal(dhJson.strike_count, 1);
  assert.equal(dhJson.auto_suspended_infringer, false);

  const blockedGet = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${infringer.keyHash}`),
    store,
    opts,
  );
  assert.equal(blockedGet.status, 451);
  const blockedJson = await blockedGet.json();
  assert.equal(blockedJson.statement_of_reasons.action_taken, 'dispute_hold');
  assert.equal(blockedJson.statement_of_reasons.legal_basis, '17 U.S.C. § 512(c)');
  assert.ok(blockedJson.statement_of_reasons.redress_options.includes('counter_notice'));

  // Counter-notice restores access without needing to re-upload manifest
  const restoreResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/dispute-restore', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer admin-secret' },
      body: JSON.stringify({
        target_kind: 'key_hash',
        target_id: infringer.keyHash,
        case_ref: 'DMCA-COUNTER-2026-1',
      }),
    }),
    store,
    opts,
  );
  assert.equal(restoreResp.status, 200);
  const restoredGet = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${infringer.keyHash}`),
    store,
    opts,
  );
  assert.equal(restoredGet.status, 200);

  // 3. Second strike hits repeatInfringerThreshold=2 -> auto-suspends infringer key_hash
  const strike2Resp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/takedown', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer admin-secret' },
      body: JSON.stringify({
        target_kind: 'alias_key',
        target_id: 'web:pirate.example',
        reason_code: 'dmca_copyright',
        case_ref: 'DMCA-2026-2',
        record_strike: true,
        infringer_key_hash: infringer.keyHash,
      }),
    }),
    store,
    opts,
  );
  const strike2Json = await strike2Resp.json();
  assert.equal(strike2Json.strike_count, 2);
  assert.equal(strike2Json.auto_suspended_infringer, true);
  const suspendedGet = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/manifests/${infringer.keyHash}`),
    store,
    opts,
  );
  assert.equal(suspendedGet.status, 403);
  assert.equal((await suspendedGet.json()).reason_code, 'repeat_infringer_policy');

  // 4. US 18 U.S.C. § 2258A NCMEC CSAM report from EU DSA Art. 22 Trusted Flagger auto-creates 90-day Legal Hold
  const csamEnvelopeId = 'c'.repeat(64);
  const csamReport = await createVerifiedAbuseReport({
    envelopeId: csamEnvelopeId,
    reporterPrivateJwk: trustedFlagger.sig.privateJwk,
    reporterPublicJwk: trustedFlagger.sig.publicJwk,
    senderDid: infringer.did,
    reasonCode: 'csam',
    description: 'Statutory CSAM report',
  });
  const tfHeaders = await authHeadersFor(store, opts, trustedFlagger);
  const csamResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/abuse/report', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...tfHeaders },
      body: JSON.stringify(csamReport),
    }),
    store,
    opts,
  );
  assert.equal(csamResp.status, 200);
  const csamJson = await csamResp.json();
  assert.equal(csamJson.flagger_tier, 'trusted_flagger');
  assert.ok(csamJson.auto_legal_hold_id);
  const holds = await complianceStore.getActiveLegalHolds('envelope_id', csamEnvelopeId, Date.now());
  assert.equal(holds.length, 1);

  // 5. EU DSA / 情プラ法 Transparency Stats
  const statsResp = await dispatchDeliveryRelay(
    new Request('https://relay.example/internal/admin/transparency-stats', {
      headers: { authorization: 'Bearer admin-secret' },
    }),
    store,
    opts,
  );
  assert.equal(statsResp.status, 200);
  const statsJson = await statsResp.json();
  assert.equal(statsJson.abuse_report_count, 1);
  assert.equal(statsJson.trusted_flagger_report_count, 1);
  assert.equal(statsJson.abuse_reports_by_reason.csam, 1);
  assert.equal(statsJson.enforcement_by_reason.repeat_infringer_policy, 1);
});

test('5-cloud KVS ComplianceStore: suspensions, strikes, legal holds, evidence, access audit, CAS admin chain, abuse reports', async () => {
  const { createMemoryKvBackend, createKvRelayBundle } = await import('../worker/kvs-store.js');
  const kv = createMemoryKvBackend();
  let now = 1_750_000_000_000;
  const bundle = createKvRelayBundle(kv, { nowMs: () => now });
  const cs = bundle.complianceStore;
  assert.ok(cs, 'createKvRelayBundle must expose complianceStore');

  const keyHash = 'a'.repeat(64);
  const envId = 'b'.repeat(64);

  // 1. Suspensions + strikes
  await cs.putSuspension({
    target_kind: 'key_hash',
    target_id: keyHash,
    status: 'dispute_hold',
    reason: 'dmca_takedown',
    case_ref: 'DMCA-KVS-1',
    created_at: now,
    strike_count: 1,
  });
  const susp = await cs.getSuspension('key_hash', keyHash, now);
  assert.equal(susp?.status, 'dispute_hold');
  assert.equal(susp?.strike_count, 1);
  assert.equal(await cs.recordInfringementStrike(keyHash, 'DMCA-KVS-1', now), 1);
  assert.equal(await cs.recordInfringementStrike(keyHash, 'DMCA-KVS-2', now + 100), 2);
  assert.equal(await cs.getInfringementStrikes(keyHash), 2);
  assert.equal((await cs.listSuspensions(now)).length, 1);

  // 2. Legal hold + preserved evidence
  await cs.putLegalHold({
    hold_id: 'HOLD-KVS-1',
    target_kind: 'key_hash',
    target_id: keyHash,
    case_ref: 'CASE-KVS-1',
    created_at: now,
    expires_at: now + 86_400_000,
  });
  assert.equal((await cs.getActiveLegalHolds('key_hash', keyHash, now)).length, 1);
  await cs.preserveEvidence({
    preserve_id: 'EV-KVS-1',
    hold_id: 'HOLD-KVS-1',
    target_kind: 'key_hash',
    target_id: keyHash,
    payload_kind: 'envelope',
    payload_json: '{"sealed":true}',
    preserved_at: now,
    expires_at: now + 86_400_000,
  });
  const evList = await cs.listPreservedEvidence('key_hash', keyHash);
  assert.equal(evList.length, 1);
  assert.equal(evList[0].preserve_id, 'EV-KVS-1');
  assert.equal(await cs.deleteLegalHold('HOLD-KVS-1'), true);
  assert.equal((await cs.getActiveLegalHolds('key_hash', keyHash, now + 2000)).length, 0);

  // 3. Access audit + TTL expiry
  await cs.appendAccessAudit({
    event_id: 'AUD-KVS-1',
    occurred_at_ms: now,
    action: 'submit',
    actor_bucket: keyHash,
    target_id: envId,
    network_info_sealed: 'eciesp256v1:test',
    expires_at: now + 10_000,
  });
  const queried = await cs.queryAccessAudit({ target_id: envId });
  assert.equal(queried.length, 1);
  assert.equal(queried[0].event_id, 'AUD-KVS-1');
  now += 20_000;
  assert.equal((await cs.queryAccessAudit({ target_id: envId })).length, 0);

  // 4. CAS-serialized Admin Audit Chain
  const a1 = await cs.appendAdminAudit({
    occurred_at_ms: now,
    operator_id: 'admin-1',
    action: 'takedown',
    target_id: keyHash,
    case_ref: 'DMCA-KVS-1',
  });
  const a2 = await cs.appendAdminAudit({
    occurred_at_ms: now + 100,
    operator_id: 'admin-1',
    action: 'dispute_restore',
    target_id: keyHash,
    case_ref: 'DMCA-KVS-1',
  });
  assert.equal(a1.seq, 1);
  assert.equal(a2.seq, 2);
  assert.equal(a2.prev_hash, a1.entry_hash);
  const chain = await cs.listAdminAudit();
  assert.equal(await verifyAdminAuditChain(chain), true);

  // 5. Abuse reports
  await cs.putAbuseReport({
    report_id: 'REP-KVS-1',
    envelope_id: envId,
    reporter_did: 'did:jwk:reporter',
    sender_did: 'did:jwk:sender',
    reason_code: 'malware',
    flagger_tier: 'trusted_flagger',
    receipt_verified: true,
    sender_signature_verified: true,
    report_json: '{}',
    submitted_at: now,
  });
  const reports = await cs.listAbuseReports();
  assert.equal(reports.length, 1);
  assert.equal(reports[0].flagger_tier, 'trusted_flagger');
});


test('Relay administrators can suspend and restore a published identity without altering its manifest', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const alice = await makeIdentity();
  let nowMs = Date.now();
  const opts = { complianceStore, adminAuthToken: 'test-suspension-admin', nowMs: () => nowMs };
  const request = (path, init) => dispatchDeliveryRelay(new Request(`https://relay.example${path}`, init), store, opts);
  const admin = (method, body, authorized = true) => request('/internal/admin/suspend', {
    method,
    headers: {
      'content-type': 'application/json',
      ...(authorized ? { authorization: 'Bearer test-suspension-admin' } : {}),
    },
    body: JSON.stringify(body),
  });
  const target = { target_kind: 'key_hash', target_id: alice.keyHash };
  const read = () => request(`/api/delivery/v1/manifests/${alice.keyHash}`);
  await store.putManifest(alice.keyHash, alice.manifest);

  assert.equal((await admin('POST', target, false)).status, 401);
  for (const method of ['POST', 'DELETE']) {
    const invalid = await admin(method, { target_kind: 'unknown', target_id: alice.keyHash });
    assert.equal(invalid.status, 400);
    assert.equal((await invalid.json()).error, 'invalid_suspend_request');
  }
  assert.equal((await read()).status, 200);

  const timed = await admin('POST', { ...target, ttl_seconds: 2, reason_code: 'verification_review', case_ref: 'TEST-1' });
  assert.equal(timed.status, 200);
  const restricted = await read();
  assert.equal(restricted.status, 403);
  assert.equal((await restricted.json()).reason_code, 'verification_review');
  nowMs += 2_000;
  assert.deepEqual(await (await read()).json(), alice.manifest);

  assert.equal((await admin('POST', target)).status, 200);
  assert.equal((await read()).status, 403);
  const restored = await admin('DELETE', target);
  assert.equal(restored.status, 200);
  assert.equal((await restored.json()).removed, true);
  assert.deepEqual(await (await read()).json(), alice.manifest);

  const entries = await complianceStore.listAdminAudit();
  assert.deepEqual(entries.map((entry) => entry.action), ['suspend', 'suspend', 'unsuspend']);
  assert.equal(await verifyAdminAuditChain(entries), true);
});

test('Expired access audit rows remain exportable until the hold on their actor is released', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const nowMs = Date.now();
  const opts = { complianceStore, adminAuthToken: 'test-hold-admin', nowMs: () => nowMs };
  const admin = (path, method, body) => dispatchDeliveryRelay(new Request(`https://relay.example/internal/admin/${path}`, {
    method, headers: { authorization: 'Bearer test-hold-admin', 'content-type': 'application/json' },
    body: JSON.stringify(body),
  }), store, opts);
  const actorBucket = 'a'.repeat(64);
  const targetId = 'b'.repeat(64);
  const caseRef = 'TEST-AUDIT-HOLD';
  for (const [eventId, actor] of [['held', actorBucket], ['ordinary', 'c'.repeat(64)]]) {
    await complianceStore.appendAccessAudit({
      event_id: eventId, event_type: 'submit', target_id: targetId,
      actor_bucket: actor, occurred_at_ms: nowMs - 2_000, sealed_network_info: 'unsealed_hash:fixture',
      expires_at: nowMs - 1_000,
    });
  }
  const created = await admin('legal-hold', 'POST', { target_kind: 'key_hash', target_id: actorBucket, case_ref: caseRef });
  assert.equal(created.status, 200);
  const { hold_id: holdId } = await created.json();
  assert.equal(await complianceStore.purgeExpiredAccessAudit(nowMs), 1);

  const disclose = () => admin('disclosure-export', 'POST', { case_ref: caseRef, actor_bucket: actorBucket });
  const before = await disclose();
  assert.equal(before.status, 200);
  assert.deepEqual((await before.json()).access_audit_records.map((row) => row.event_id), ['held']);
  assert.equal((await admin('legal-hold', 'DELETE', {})).status, 400);
  const released = await admin('legal-hold', 'DELETE', { hold_id: holdId });
  assert.equal(released.status, 200);
  assert.equal((await released.json()).removed, true);
  assert.equal(await complianceStore.purgeExpiredAccessAudit(nowMs), 1);
  assert.deepEqual((await (await disclose()).json()).access_audit_records, []);
});

test('DMCA dispute-restore rejects early restoration while restore_after_ms waiting period is active', async () => {
  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  let fakeNow = 1_700_000_000_000;
  const opts = {
    adminAuthToken: 'admin-secret',
    complianceStore,
    nowMs: () => fakeNow,
  };
  const targetId = 'e'.repeat(64);
  const admin = (path, body) => dispatchDeliveryRelay(
    new Request(`https://relay.example/internal/admin/${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer admin-secret' },
      body: JSON.stringify(body),
    }),
    store,
    opts,
  );

  // Place dispute_hold with 10-day waiting period
  const tenDaysMs = 10 * 24 * 60 * 60 * 1000;
  const holdRes = await admin('takedown', {
    target_kind: 'key_hash',
    target_id: targetId,
    reason_code: 'dmca_copyright',
    dispute_hold: true,
    waiting_period_ms: tenDaysMs,
    case_ref: 'DMCA-WAIT-1',
  });
  assert.equal(holdRes.status, 200);
  const holdJson = await holdRes.json();
  assert.equal(holdJson.restore_after_ms, fakeNow + tenDaysMs);

  // Attempting to restore before waiting period elapses returns 409
  const earlyRes = await admin('dispute-restore', {
    target_kind: 'key_hash',
    target_id: targetId,
    case_ref: 'DMCA-COUNTER-1',
  });
  assert.equal(earlyRes.status, 409);
  assert.equal((await earlyRes.json()).error, 'dispute_hold_waiting_period_active');

  // After waiting period elapses, restore succeeds
  fakeNow += tenDaysMs + 1;
  const okRes = await admin('dispute-restore', {
    target_kind: 'key_hash',
    target_id: targetId,
    case_ref: 'DMCA-COUNTER-1',
  });
  assert.equal(okRes.status, 200);
  assert.equal((await okRes.json()).restored, true);
});
