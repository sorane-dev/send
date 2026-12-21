// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';

import {
  AEAD_ALG_AES_256_GCM,
  HASH_ALG_SHA256,
  HASH_ALG_SHA384,
  HASH_ALG_SHA512,
  HASH_ALG_SHA3_256,
  KDF_ALG_HKDF_SHA384,
  KDF_ALG_HKDF_SHA512,
  KDF_BY_ALG_NAME,
  computeTaggedDigest,
  createCnsa2Policy,
  formatTaggedDigest,
  parseTaggedDigest,
  verifyTaggedDigest,
} from '../protocol/crypto-agility.js';
import {
  COSE_ALG_ML_DSA_87,
  ENCRYPTION_ALG_ML_KEM_1024,
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  hasOnlyPqcRecipientWraps,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  base64UrlDecodeBytes,
} from '../protocol/delivery-verify.js';
import {
  assessManifestPqcReadiness,
  assessPqcReadiness,
  migrateIdentityToPqc,
} from '../protocol/pqc-migration.js';
import {
  issueDeliveryReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import {
  parseRelaySigningKeyEnv,
} from '../worker/delivery-relay.js';

test('CNSA 2.0 end-to-end: ML-DSA-87 + ML-KEM-1024 + AES-256-GCM + HKDF-SHA384 + SHA-384/512', async () => {
  const cnsa2 = createCnsa2Policy();

  // 1. TaggedDigest: SHA-384 (96 hex) and SHA-512 (128 hex) pass; SHA-256 / SHA3-256 denied under CNSA 2.0
  const msg = new TextEncoder().encode('cnsa2-payload');
  await assert.rejects(() => computeTaggedDigest(msg, HASH_ALG_SHA256, cnsa2));
  await assert.rejects(() => computeTaggedDigest(msg, HASH_ALG_SHA3_256, cnsa2));

  const d384 = await computeTaggedDigest(msg, HASH_ALG_SHA384, cnsa2);
  const d512 = await computeTaggedDigest(msg, HASH_ALG_SHA512, cnsa2);
  assert.equal(d384.value.length, 96);
  assert.equal(d512.value.length, 128);
  assert.deepEqual(parseTaggedDigest(formatTaggedDigest(d384)), d384);
  assert.deepEqual(parseTaggedDigest(formatTaggedDigest(d512)), d512);
  assert.equal(verifyTaggedDigest(cnsa2, d384, d384), true);
  assert.equal(verifyTaggedDigest(cnsa2, d512, d512), true);

  // 2. HKDF-SHA384 & HKDF-SHA512 derive distinct 32-byte keys
  const k384 = await KDF_BY_ALG_NAME.get(KDF_ALG_HKDF_SHA384).deriveBytes(
    new Uint8Array(32).fill(1),
    new Uint8Array(0),
    new TextEncoder().encode('info'),
    32,
  );
  const k512 = await KDF_BY_ALG_NAME.get(KDF_ALG_HKDF_SHA512).deriveBytes(
    new Uint8Array(32).fill(1),
    new Uint8Array(0),
    new TextEncoder().encode('info'),
    32,
  );
  assert.equal(k384.length, 32);
  assert.equal(k512.length, 32);
  assert.notDeepEqual(k384, k512);

  // 3. One-click migration to CNSA 2.0 profile from legacy ES256/P-256
  const now = 1_770_000_000;
  const oldSign = await generateSigningKeyPair(SIGNING_ALG_ES256);
  const oldEnc = await generateEncryptionKeyPair('#enc-p256', 'ECDH-ES+HKDF-256');
  const oldManifest = await createSignedManifest({
    rootPrivateJwk: oldSign.privateJwk,
    rootPublicJwk: oldSign.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: oldEnc.id, alg: oldEnc.alg, publicKeyJwk: oldEnc.publicJwk, status: 'active' }],
    relays: [{ priority: 1, url: 'https://relay.example.invalid', provider: 'custom' }],
    now,
  });

  const migrated = await migrateIdentityToPqc({
    oldPrivateJwk: oldSign.privateJwk,
    oldPublicJwk: oldSign.publicJwk,
    currentManifest: oldManifest,
    profile: 'cnsa-2.0',
    nowMs: now * 1000,
  });

  assert.equal(migrated.newSigning.alg, SIGNING_ALG_ML_DSA_87);
  assert.equal(migrated.newEncryption.alg, ENCRYPTION_ALG_ML_KEM_1024);
  await verifyKeySuccessionCert(migrated.successionCert);
  await verifySignedManifest(migrated.newManifest, now, cnsa2);

  const assessment = assessManifestPqcReadiness(migrated.newManifest, now);
  assert.equal(assessment.grade, 'A');
  assert.equal(assessment.cnsa2_compliant, true);
  assert.deepEqual(assessment.cnsa2_gaps, []);

  // Standard PQC (ML-DSA-65 + X-Wing) gets Grade A for HNDL, but is explicitly flagged non-CNSA-2.0
  const standardMigrated = await migrateIdentityToPqc({
    oldPrivateJwk: oldSign.privateJwk,
    oldPublicJwk: oldSign.publicJwk,
    currentManifest: oldManifest,
    profile: 'standard-pqc',
    nowMs: now * 1000,
  });
  const stdAssessment = assessManifestPqcReadiness(standardMigrated.newManifest, now);
  assert.equal(stdAssessment.grade, 'A');
  assert.equal(stdAssessment.cnsa2_compliant, false);
  assert.ok(stdAssessment.cnsa2_gaps.some((g) => g.startsWith('CNSA2_ROOT_SIGNING')));
  assert.ok(stdAssessment.cnsa2_gaps.some((g) => g.startsWith('CNSA2_KEM')));

  const report = assessPqcReadiness([migrated.newManifest, standardMigrated.newManifest]);
  assert.equal(report.cnsa2_compliant_count, 1);

  // 4. Seal & open envelope under strict CNSA 2.0 policy
  const sender87 = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_87);
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender87.privateJwk,
    senderPublicJwk: sender87.publicJwk,
    recipientManifest: migrated.newManifest,
    docId: 'cnsa2-doc-1',
    contentType: 'application/json',
    payload: { hello: 'cnsa-2.0' },
    now,
    agilityPolicy: cnsa2,
  });
  assert.equal(hasOnlyPqcRecipientWraps(base64UrlDecodeBytes(sealed.envelope.slice(5))), true);

  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: migrated.newEncryption.privateJwk,
    recipientDid: migrated.newDid,
    now,
    agilityPolicy: cnsa2,
  });
  assert.deepEqual(opened.payload, { hello: 'cnsa-2.0' });
  assert.equal(opened.senderDid, sender87.did);

  // 5. CNSA 2.0 policy rejects ML-DSA-65 sender and X-Wing-only recipient
  const sender65 = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_65);
  await assert.rejects(() => sealDeliveryEnvelope({
    senderPrivateJwk: sender65.privateJwk,
    senderPublicJwk: sender65.publicJwk,
    recipientManifest: migrated.newManifest,
    docId: 'cnsa2-doc-reject-65',
    contentType: 'application/json',
    payload: { nope: true },
    now,
    agilityPolicy: cnsa2,
  }));
  await assert.rejects(() => sealDeliveryEnvelope({
    senderPrivateJwk: sender87.privateJwk,
    senderPublicJwk: sender87.publicJwk,
    recipientManifest: standardMigrated.newManifest,
    docId: 'cnsa2-doc-reject-xwing',
    contentType: 'application/json',
    payload: { nope: true },
    now,
    agilityPolicy: cnsa2,
  }));
});

test('Worker parseRelaySigningKeyEnv supports ML-DSA-65 and ML-DSA-87 for PQC VC receipts', async () => {
  for (const alg of [SIGNING_ALG_ML_DSA_65, SIGNING_ALG_ML_DSA_87]) {
    const kp = await generateSigningKeyPair(alg);
    const parsed = parseRelaySigningKeyEnv(JSON.stringify(kp.privateJwk));
    assert.ok(parsed);
    assert.equal(parsed.did, kp.did);
    assert.equal(parsed.publicJwk.alg, alg);

    const vc = await issueDeliveryReceiptCredential({
      receiptType: 'SubmissionReceiptCredential',
      issuerPublicJwk: parsed.publicJwk,
      issuerPrivateJwk: parsed.privateJwk,
      subject: {
        id: kp.did,
        envelope_id: 'a'.repeat(64),
        recipient_bucket: 'b'.repeat(64),
        submitted_at: Date.parse('2026-12-07T00:00:00Z'),
        relay_url: 'https://relay.example.invalid',
      },
      issuedAtMs: Date.parse('2026-12-07T00:00:00Z'),
    });
    const verified = await verifyDeliveryReceiptCredential(vc, parsed.did);
    assert.equal(verified.valid, true, verified.reason);
    assert.equal(vc.credentialSubject.envelope_id, 'a'.repeat(64));
    assert.equal(verified.issuerDid, parsed.did);
    if (alg === SIGNING_ALG_ML_DSA_87) {
      assert.equal(COSE_ALG_ML_DSA_87, -50);
    }
  }
});
