// SPDX-License-Identifier: MIT OR Apache-2.0
// DS-5x2 §11.4.4 HTTP-only Black-Box Conformance Suite for Store-and-Forward PQC Delivery Relays.

import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  GOV_PQC_2027_PROFILE,
  toAgilityPolicy,
} from '../protocol/ds5x1-profile.js';
import {
  createKeySuccessionCert,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
  signCoseSign1,
} from '../protocol/delivery-envelope.js';
import { buildChallengeHeaders } from '../protocol/delivery-client.js';
import {
  issueDeliveryReceiptCredential,
  issueRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import { base64UrlEncode } from '../protocol/cose-envelope.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

function normalizeBase(url) {
  const clean = url.replace(/\/+$/, '');
  return clean.endsWith('/api/delivery/v1') ? clean : `${clean}/api/delivery/v1`;
}

async function sha256Hex(bytes) {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', copy.buffer));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function runBlackboxConformance({
  relayUrl,
  fetchImpl = fetch,
  profile = GOV_PQC_2027_PROFILE,
} = {}) {
  const base = normalizeBase(relayUrl || 'https://relay.example.jp/api/delivery/v1');
  const nowSec = Math.floor(Date.now() / 1000);
  const agilityPolicy = toAgilityPolicy(profile);
  const checks = [];

  const recordCheck = async (id, requirement, title, fn) => {
    try {
      const detail = await fn();
      checks.push({ id, requirement, title, passed: true, ...(detail ? { detail } : {}) });
    } catch (err) {
      checks.push({
        id,
        requirement,
        title,
        passed: false,
        error: err instanceof Error ? err.message : String(err),
      });
    }
  };

  const alice = await generateSigningKeyPair('ML-DSA-65');
  const aliceEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
  const aliceKh = await keyHashFromDid(alice.did);
  const bob = await generateSigningKeyPair('ML-DSA-87');
  const bobEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
  const bobKh = await keyHashFromDid(bob.did);
  const stranger = await generateSigningKeyPair('ML-DSA-65');

  const bobManifestV1 = await createSignedManifest({
    rootPrivateJwk: bob.privateJwk,
    rootPublicJwk: bob.publicJwk,
    seq: 1,
    now: nowSec,
    ttlSeconds: 3600,
    relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
    encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: bobEnc.publicJwk }],
  });

  // BB-01 (CA-DES-02): Classical ES256 manifest rejected under gov-pqc-2027 policy
  await recordCheck('BB-01', 'CA-DES-02', 'Reject classical ES256 manifest under fallback: deny', async () => {
    const esKey = await generateSigningKeyPair('ES256');
    const p256Enc = await generateEncryptionKeyPair('#p256', 'ECDH-ES+HKDF-256');
    const esKh = await keyHashFromDid(esKey.did);
    const esManifest = await createSignedManifest({
      rootPrivateJwk: esKey.privateJwk,
      rootPublicJwk: esKey.publicJwk,
      seq: 1,
      now: nowSec,
      ttlSeconds: 3600,
      relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
      encryptionKeys: [{ id: '#p256', alg: 'ECDH-ES+HKDF-256', publicKeyJwk: p256Enc.publicJwk }],
    });
    const res = await fetchImpl(`${base}/manifests/${esKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(esManifest),
    });
    if (res.status !== 400) {
      throw new Error(`Expected 400 for ES256 manifest under strict PQC, got ${res.status}`);
    }
    const rejection = await res.json();
    if (rejection.error !== 'invalid_manifest' || rejection.reason !== 'manifest_policy_denied') {
      throw new Error('Wrong reason for manifest rejection');
    }
    const lookup = await fetchImpl(`${base}/manifests/${esKh}`);
    if (lookup.status !== 404) throw new Error('Rejected manifest must remain absent');
    return 'policy rejected, absent';
  });

  // BB-02 (CA-ALG-01, CA-COM-05): ML-DSA + X-Wing manifest PUT & GET round-trip
  await recordCheck('BB-02', 'CA-ALG-01', 'Accept and serve signed ML-DSA + X-Wing manifest', async () => {
    const putRes = await fetchImpl(`${base}/manifests/${bobKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(bobManifestV1),
    });
    if (!putRes.ok) throw new Error(`PUT manifest failed: ${putRes.status}`);
    const getRes = await fetchImpl(`${base}/manifests/${bobKh}`);
    if (!getRes.ok) throw new Error(`GET manifest failed: ${getRes.status}`);
    const got = await getRes.json();
    if (got.subject_did !== bob.did || got.seq !== 1) {
      throw new Error('Returned manifest mismatch');
    }
    return 'seq=1 verified';
  });

  // BB-03 (CA-COM-05): Reject manifest rollback / equivocation (409)
  await recordCheck('BB-03', 'CA-COM-05', 'Reject manifest rollback / equivocation (409)', async () => {
    const equivManifest = await createSignedManifest({
      rootPrivateJwk: bob.privateJwk,
      rootPublicJwk: bob.publicJwk,
      seq: 1,
      now: nowSec + 10,
      ttlSeconds: 3600,
      relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
      encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: bobEnc.publicJwk }],
    });
    const res = await fetchImpl(`${base}/manifests/${bobKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(equivManifest),
    });
    if (res.status !== 409) {
      throw new Error(`Expected 409 stale_manifest_seq, got ${res.status}`);
    }
    return '409 stale_manifest_seq';
  });

  // BB-04 (CA-KEY-02, CA-KEY-05): KeySuccessionCert migration ES256 -> ML-DSA-65
  await recordCheck('BB-04', 'CA-KEY-02', 'Verify dual-signed KeySuccessionCert (ES256 -> ML-DSA-65)', async () => {
    const oldEs = await generateSigningKeyPair('ES256');
    const oldKh = await keyHashFromDid(oldEs.did);
    const newMl = await generateSigningKeyPair('ML-DSA-65');
    const newManifest = await createSignedManifest({
      rootPrivateJwk: newMl.privateJwk,
      rootPublicJwk: newMl.publicJwk,
      seq: 2,
      now: nowSec,
      ttlSeconds: 3600,
      relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
      encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: aliceEnc.publicJwk }],
    });
    const cert = await createKeySuccessionCert({
      oldPrivateJwk: oldEs.privateJwk,
      oldPublicJwk: oldEs.publicJwk,
      newPrivateJwk: newMl.privateJwk,
      newPublicJwk: newMl.publicJwk,
      issuedAt: nowSec,
    });
    const res = await fetchImpl(`${base}/manifests/${oldKh}/succeed`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ cert, new_manifest: newManifest }),
    });
    if (!res.ok) throw new Error(`Key succession failed: ${res.status}`);
    const got = await fetchImpl(`${base}/manifests/${await keyHashFromDid(newMl.did)}`);
    if (!got.ok || (await got.json()).proof !== newManifest.proof) throw new Error('Successor not stored');
    // An old verification key is permitted for migration, but not as the new signing key.
    const retired = await generateSigningKeyPair('ES256');
    const reverse = await createKeySuccessionCert({
      oldPrivateJwk: newMl.privateJwk, oldPublicJwk: newMl.publicJwk,
      newPrivateJwk: retired.privateJwk, newPublicJwk: retired.publicJwk, issuedAt: nowSec,
    });
    const retiredManifest = await createSignedManifest({
      rootPrivateJwk: retired.privateJwk, rootPublicJwk: retired.publicJwk,
      seq: 3, now: nowSec, ttlSeconds: 3600,
      relays: newManifest.relays, encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: aliceEnc.publicJwk }],
    });
    const current = `${base}/manifests/${await keyHashFromDid(newMl.did)}`;
    const denied = await fetchImpl(`${current}/succeed`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ cert: reverse, new_manifest: retiredManifest }),
    });
    const after = await fetchImpl(current);
    const unused = await fetchImpl(`${base}/manifests/${await keyHashFromDid(retired.did)}`);
    if (denied.status !== 400 || unused.status !== 404 || !after.ok || (await after.json()).proof !== newManifest.proof) {
      throw new Error('Disallowed succession must leave both manifests unchanged');
    }
    return 'ES256 -> ML-DSA-65 ok, verify-only successor rejected';
  });

  // BB-05 (CA-DES-05): Auth challenge rejects forgery & supports ML-DSA /auth/session
  await recordCheck('BB-05', 'CA-DES-05', 'Reject forged challenge (401) & exchange ML-DSA /auth/session', async () => {
    const badRes = await fetchImpl(`${base}/inbox`, {
      headers: {
        'x-delivery-did': alice.did,
        'x-delivery-nonce': 'forged-nonce',
        'x-delivery-sig': 'invalid',
      },
    });
    if (badRes.status !== 401) throw new Error(`Expected 401 for forged challenge, got ${badRes.status}`);

    const chRes = await fetchImpl(`${base}/challenge?recipient_bucket=${aliceKh}`);
    if (!chRes.ok) throw new Error(`Challenge failed: ${chRes.status}`);
    const { nonce } = await chRes.json();
    const sigBytes = await signCoseSign1(
      new TextEncoder().encode(`${nonce}:${aliceKh}`),
      alice.privateJwk,
      { kid: `${alice.did}#root`, agilityPolicy },
    );
    const sessRes = await fetchImpl(`${base}/auth/session`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        did: alice.did,
        nonce,
        sig: base64UrlEncode(sigBytes),
      }),
    });
    if (!sessRes.ok) throw new Error(`POST /auth/session failed: ${sessRes.status}`);
    const { token } = await sessRes.json();
    const inboxRes = await fetchImpl(`${base}/inbox`, {
      headers: { authorization: `Bearer ${token}` },
    });
    if (!inboxRes.ok) throw new Error(`Bearer inbox failed: ${inboxRes.status}`);
    return 'Bearer session verified';
  });

  let bb06EnvelopeId = '';
  let bb06RelayIssuer = '';

  // BB-06 (CA-COM-03, CA-KEY-07): Envelope hash integrity + X-Wing/ML-DSA submit + VC Receipt check
  await recordCheck('BB-06', 'CA-KEY-07', 'Enforce envelope digest, deliver PQC COSE, and verify SubmissionReceipt VC', async () => {
    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: alice.privateJwk,
      senderPublicJwk: alice.publicJwk,
      senderDid: alice.did,
      recipientManifest: bobManifestV1,
      docId: 'bb-06-doc',
      contentType: 'text/plain',
      payload: { kind: 'text', body: { type: 'text', text: 'Black-box PQC payload' } },
      now: nowSec,
      agilityPolicy,
    });
    const badSubmit = await fetchImpl(`${base}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        recipient_bucket: bobKh,
        items: [{ envelope_id: '0'.repeat(64), envelope: sealed.envelope }],
      }),
    });
    if (badSubmit.status !== 400) {
      throw new Error(`Expected 400 for envelope hash mismatch, got ${badSubmit.status}`);
    }

    const hdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
    const okSubmit = await fetchImpl(`${base}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...hdrs },
      body: JSON.stringify({
        recipient_bucket: bobKh,
        items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
      }),
    });
    if (!okSubmit.ok) throw new Error(`POST /submit failed: ${okSubmit.status}`);
    const json = await okSubmit.json();
    if (!json.submission_receipt) {
      throw new Error('Expected SubmissionReceiptCredential in response');
    }
    const issuerRes = await fetchImpl(`${base}/receipt-issuer`);
    const issuer = (await issuerRes.json()).issuer;
    if (!issuerRes.ok || !issuer) throw new Error('Missing relay issuer');
    const vcVer = await verifyDeliveryReceiptCredential(json.submission_receipt, issuer, agilityPolicy, { requireMint: true });
    const subject = json.submission_receipt.credentialSubject;
    if (!vcVer.valid || vcVer.receiptType !== 'SubmissionReceiptCredential'
        || subject.envelope_id !== sealed.envelopeId || subject.recipient_bucket !== bobKh) {
      throw new Error(`SubmissionReceiptCredential verification failed: ${vcVer.reason ?? 'mismatch'}`);
    }
    bb06EnvelopeId = sealed.envelopeId;
    bb06RelayIssuer = issuer;
    return 'receipt VC verified';
  });

  // BB-07 (CA-COM-04): Encrypted blob hash check, recipient authz GET, stranger 403, owner DELETE
  await recordCheck('BB-07', 'CA-COM-04', 'Enforce encrypted blob authz (recipient allow, stranger 403, owner DELETE)', async () => {
    const blobBytes = new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]);
    const blobId = await sha256Hex(blobBytes);

    const badPutHdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
    const mismatchRes = await fetchImpl(`${base}/blobs/${'f'.repeat(64)}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/octet-stream', ...badPutHdrs },
      body: blobBytes,
    });
    if (mismatchRes.status !== 400) {
      throw new Error(`Expected 400 for blob hash mismatch, got ${mismatchRes.status}`);
    }

    const putHdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
    const putRes = await fetchImpl(`${base}/blobs/${blobId}`, {
      method: 'PUT',
      headers: {
        'content-type': 'application/octet-stream',
        'x-delivery-recipients': bobKh,
        ...putHdrs,
      },
      body: blobBytes,
    });
    if (!putRes.ok) throw new Error(`PUT blob failed: ${putRes.status}`);

    const bobHdrs = await buildChallengeHeaders(bob.privateJwk, bob.publicJwk, base, fetchImpl);
    const bobGet = await fetchImpl(`${base}/blobs/${blobId}`, { headers: bobHdrs });
    if (!bobGet.ok) throw new Error(`Recipient GET blob failed: ${bobGet.status}`);

    const strHdrs = await buildChallengeHeaders(stranger.privateJwk, stranger.publicJwk, base, fetchImpl);
    const strGet = await fetchImpl(`${base}/blobs/${blobId}`, { headers: strHdrs });
    if (strGet.status !== 403) throw new Error(`Expected 403 for unauthorized GET blob, got ${strGet.status}`);

    const delHdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
    const delRes = await fetchImpl(`${base}/blobs/${blobId}`, { method: 'DELETE', headers: delHdrs });
    if (!delRes.ok) throw new Error(`Owner DELETE blob failed: ${delRes.status}`);
    return 'PUT/GET/403/DELETE ok';
  });

  // BB-08 (CA-IDN-01): Reject unverified self-asserted corporate alias claim
  await recordCheck('BB-08', 'CA-IDN-01', 'Reject unverified self-asserted corp:jp alias claim (403)', async () => {
    const aliceManifest = await createSignedManifest({
      rootPrivateJwk: alice.privateJwk,
      rootPublicJwk: alice.publicJwk,
      seq: 1,
      now: nowSec,
      ttlSeconds: 3600,
      relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
      encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: aliceEnc.publicJwk }],
    });
    const hdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
    const res = await fetchImpl(`${base}/aliases/bind`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...hdrs },
      body: JSON.stringify({
        alias_key: 'corp:jp:8000012010038',
        manifest: aliceManifest,
      }),
    });
    if (res.status !== 403) {
      throw new Error(`Expected 403 corp_requires_attestation, got ${res.status}`);
    }
    return '403 corp_requires_attestation';
  });

  // BB-09 (CA-KEY-07, CA-DES-02): 3-layer receipts & negative ACK receipt checks (policy, type confusion, invalid level, unknown fields)
  await recordCheck('BB-09', 'CA-KEY-07', 'Enforce 3-layer PQC receipts and reject invalid/ES256/confused recipient receipts', async () => {
    if (!bb06EnvelopeId || !bb06RelayIssuer) {
      throw new Error('BB-06 envelope missing');
    }
    const postAck = async (recipientReceipt) => {
      const hdrs = await buildChallengeHeaders(bob.privateJwk, bob.publicJwk, base, fetchImpl);
      return fetchImpl(`${base}/inbox/ack`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...hdrs },
        body: JSON.stringify({
          envelope_ids: [bb06EnvelopeId],
          recipient_receipts: { [bb06EnvelopeId]: recipientReceipt },
        }),
      });
    };

    // 1. Receipt type confusion (SubmissionReceiptCredential passed as recipient_receipt) -> 400
    const confusedVc = await issueDeliveryReceiptCredential({
      receiptType: 'SubmissionReceiptCredential',
      issuerPrivateJwk: bob.privateJwk,
      issuerPublicJwk: bob.publicJwk,
      subject: { id: bob.did, envelope_id: bb06EnvelopeId },
    });
    if ((await postAck(confusedVc)).status !== 400) {
      throw new Error('Expected 400 for receipt type confusion');
    }

    // 2. Invalid receipt_level -> 400
    const badLevelVc = await issueDeliveryReceiptCredential({
      receiptType: 'RecipientReceiptCredential',
      issuerPrivateJwk: bob.privateJwk,
      issuerPublicJwk: bob.publicJwk,
      subject: { id: bob.did, envelope_id: bb06EnvelopeId, receipt_level: 'principal_accepted' },
    });
    if ((await postAck(badLevelVc)).status !== 400) {
      throw new Error('Expected 400 for invalid receipt_level');
    }

    // 3. Unknown top-level field -> 400
    const validRecVc = await issueRecipientReceiptCredential({
      envelopeId: bb06EnvelopeId,
      docSha256: await sha256Hex(new TextEncoder().encode('bb-06-doc')),
      senderDid: alice.did,
      recipientPrivateJwk: bob.privateJwk,
      recipientPublicJwk: bob.publicJwk,
    });
    if ((await postAck({ ...validRecVc, unexpected: true })).status !== 400) {
      throw new Error('Expected 400 for unknown top-level receipt field');
    }

    // 4. Classical ES256 recipient receipt rejected under strict PQC profile -> 400
    if (profile.fallback === 'deny') {
      const esHolder = await generateSigningKeyPair('ES256');
      const esRecVc = await issueRecipientReceiptCredential({
        envelopeId: bb06EnvelopeId,
        docSha256: await sha256Hex(new TextEncoder().encode('bb-06-doc')),
        senderDid: alice.did,
        recipientPrivateJwk: esHolder.privateJwk,
        recipientPublicJwk: esHolder.publicJwk,
      });
      const esHdrs = await buildChallengeHeaders(esHolder.privateJwk, esHolder.publicJwk, base, fetchImpl);
      const esAck = await fetchImpl(`${base}/inbox/ack`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...esHdrs },
        body: JSON.stringify({
          envelope_ids: [bb06EnvelopeId],
          recipient_receipts: { [bb06EnvelopeId]: esRecVc },
        }),
      });
      if (esAck.status !== 400 && esAck.status !== 401) {
        throw new Error(`Expected 400/401 for ES256 recipient receipt under strict PQC, got ${esAck.status}`);
      }
    }

    // 5. Valid PQC RecipientReceiptCredential -> 200 with RelayDeliveryReceiptCredential + all 3 stored at /receipts
    const okAck = await postAck(validRecVc);
    if (!okAck.ok) throw new Error(`POST /inbox/ack failed: ${okAck.status}`);
    const ackJson = await okAck.json();
    const delivVc = ackJson.delivery_receipts?.[0];
    if (!delivVc) throw new Error('Missing RelayDeliveryReceiptCredential in /inbox/ack');
    const delivVer = await verifyDeliveryReceiptCredential(delivVc, bb06RelayIssuer, agilityPolicy, { requireMint: true });
    if (!delivVer.valid || delivVer.receiptType !== 'RelayDeliveryReceiptCredential'
        || delivVc.credentialSubject?.envelope_id !== bb06EnvelopeId) {
      throw new Error(`RelayDeliveryReceiptCredential verification failed: ${delivVer.reason ?? 'mismatch'}`);
    }

    const recHdrs = await buildChallengeHeaders(bob.privateJwk, bob.publicJwk, base, fetchImpl);
    const recRes = await fetchImpl(`${base}/receipts/${bb06EnvelopeId}?recipient_bucket=${bobKh}`, { headers: recHdrs });
    if (!recRes.ok) throw new Error(`GET /receipts failed: ${recRes.status}`);
    const recJson = await recRes.json();
    for (const [label, vc, expectedIssuer, expectedType] of [
      ['submission_receipt', recJson.submission_receipt, bb06RelayIssuer, 'SubmissionReceiptCredential'],
      ['delivery_receipt', recJson.delivery_receipt, bb06RelayIssuer, 'RelayDeliveryReceiptCredential'],
      ['recipient_receipt', recJson.recipient_receipt, bob.did, 'RecipientReceiptCredential'],
    ]) {
      if (!vc) throw new Error(`Missing ${label} in /receipts`);
      const v = await verifyDeliveryReceiptCredential(vc, expectedIssuer, agilityPolicy, { requireMint: true });
      if (!v.valid || v.receiptType !== expectedType) {
        throw new Error(`${label} failed verification: ${v.reason ?? v.receiptType}`);
      }
    }
    return '3-layer receipts & negative cases ok';
  });

  // BB-10 (CA-IDN-01): Reject spoofed namespaces and unverified reserved IdP namespaces
  await recordCheck('BB-10', 'CA-IDN-01', 'Reject unknown/spoofed namespaces (400) and unverified IdP namespaces (403)', async () => {
    const aliceManifest = await createSignedManifest({
      rootPrivateJwk: alice.privateJwk,
      rootPublicJwk: alice.publicJwk,
      seq: 1,
      now: nowSec,
      ttlSeconds: 3600,
      relays: [{ priority: 1, url: base, provider: 'cloudflare' }],
      encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: aliceEnc.publicJwk }],
    });
    const tryBind = async (aliasKey) => {
      const hdrs = await buildChallengeHeaders(alice.privateJwk, alice.publicJwk, base, fetchImpl);
      return fetchImpl(`${base}/aliases/bind`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...hdrs },
        body: JSON.stringify({ alias_key: aliasKey, manifest: aliceManifest }),
      });
    };
    const unknownRes = await tryBind('org:spoofed-agency');
    if (unknownRes.status !== 400) {
      throw new Error(`Expected 400 for unknown namespace org:spoofed-agency, got ${unknownRes.status}`);
    }
    for (const reserved of ['oidc:sub:aXNz:c3Vi', 'github:spoofed']) {
      const res = await tryBind(reserved);
      if (res.status !== 403) {
        throw new Error(`Expected 403 for unverified ${reserved}, got ${res.status}`);
      }
    }
    return '400 unknown / 403 reserved ok';
  });

  const passedCount = checks.filter((c) => c.passed).length;
  return {
    passed: passedCount === checks.length,
    total: checks.length,
    passedCount,
    failedCount: checks.length - passedCount,
    profile: profile.profile,
    checks,
  };
}

function parseCliArgs(argv) {
  const args = {
    relay: null,
    selfTest: false,
    json: false,
    lang: 'ja',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--relay' && argv[i + 1]) args.relay = argv[++i];
    else if (a === '--self-test') args.selfTest = true;
    else if (a === '--json') args.json = true;
    else if (a === '--lang' && argv[i + 1]) args.lang = argv[++i];
    else if (a === '--help' || a === '-h') {
      console.log(
        'Usage: node scripts/check-conformance-blackbox.mjs [--relay <url> | --self-test] [--json] [--lang ja|en]',
      );
      process.exit(0);
    }
  }
  return args;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = parseCliArgs(process.argv.slice(2));
  let fetchImpl = fetch;
  let relayUrl = args.relay;

  if (args.selfTest || !relayUrl) {
    relayUrl = 'https://relay.example.jp/api/delivery/v1';
    const store = createMemoryDeliveryRelayStore();
    const blobStore = createMemoryBlobStore();
    const options = {
      ...deliveryRelayOptionsFromEnv({}, { blobStore }),
      agilityPolicy: toAgilityPolicy(GOV_PQC_2027_PROFILE),
    };
    fetchImpl = async (input, init = {}) => {
      const u = typeof input === 'string' ? input : input.url;
      const res = await dispatchDeliveryRelay(new Request(u, init), store, options);
      if (!res) throw new Error(`Unrouted request: ${u}`);
      return res;
    };
  }

  const report = await runBlackboxConformance({ relayUrl, fetchImpl });
  if (args.json) {
    console.log(JSON.stringify(report, null, 2));
  } else if (args.lang === 'en') {
    console.log(
      `=== DS-5x2 Black-Box Conformance Result: ${report.passed ? 'PASS' : 'FAIL'} (${report.passedCount}/${report.total}) ===`,
    );
    for (const c of report.checks) {
      console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.id} (${c.requirement}): ${c.title}${c.detail ? ` [${c.detail}]` : ''}${c.error ? ` -> ${c.error}` : ''}`);
    }
  } else {
    console.log(
      `=== DS-5x2 黒箱適合性試験結果: ${report.passed ? '合格 (PASS)' : '不合格 (FAIL)'} (${report.passedCount}/${report.total}) ===`,
    );
    for (const c of report.checks) {
      console.log(`  [${c.passed ? 'PASS' : 'FAIL'}] ${c.id} (${c.requirement}): ${c.title}${c.detail ? ` [${c.detail}]` : ''}${c.error ? ` -> ${c.error}` : ''}`);
    }
  }
  process.exit(report.passed ? 0 : 1);
}
