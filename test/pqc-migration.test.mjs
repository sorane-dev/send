// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
} from '../protocol/delivery-envelope.js';
import {
  assessManifestPqcReadiness,
  assessPqcReadiness,
  migrateIdentityToPqc,
} from '../protocol/pqc-migration.js';

test('migrateIdentityToPqc rotates classical ES256/P-256 identity to ML-DSA-65 + X-Wing with verified KeySuccessionCert', async () => {
  const classicalRoot = await generateSigningKeyPair('ES256');
  const classicalEnc = await generateEncryptionKeyPair('#enc-p256-1', 'ECDH-ES+HKDF-256');
  const oldManifest = await createSignedManifest({
    rootPrivateJwk: classicalRoot.privateJwk,
    rootPublicJwk: classicalRoot.publicJwk,
    seq: 3,
    encryptionKeys: [{ id: classicalEnc.id, alg: classicalEnc.alg, publicKeyJwk: classicalEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  // Before migration: classical-only manifest scores F and is flagged as HNDL vulnerable
  const before = assessManifestPqcReadiness(oldManifest);
  assert.equal(before.root_signing_pqc, false);
  assert.equal(before.has_pqc_encryption, false);
  assert.equal(before.require_pqc_encryption, false);
  assert.equal(before.grade, 'F');
  assert.ok(before.risks.some((r) => r.startsWith('HNDL_VULNERABLE')));

  // One-click PQC migration
  const migrated = await migrateIdentityToPqc({
    oldPrivateJwk: classicalRoot.privateJwk,
    oldPublicJwk: classicalRoot.publicJwk,
    currentManifest: oldManifest,
  });

  assert.equal(migrated.oldDid, classicalRoot.did);
  assert.notEqual(migrated.newDid, migrated.oldDid);
  assert.equal(migrated.newManifest.subject_did, migrated.newDid);
  assert.equal(migrated.newManifest.submission_policy?.require_pqc_encryption, true);
  assert.equal(migrated.newManifest.encryption_keys[0].alg, 'X-Wing');

  // KeySuccessionCert verifies cryptographically from old ES256 DID -> new ML-DSA-65 DID
  const verifiedCert = await verifyKeySuccessionCert(
    migrated.successionCert,
    migrated.oldDid,
    migrated.newDid,
  );
  assert.equal(verifiedCert.old_did, migrated.oldDid);
  assert.equal(verifiedCert.new_did, migrated.newDid);

  // New manifest receives X-Wing encrypted envelopes end-to-end
  const sender = await generateSigningKeyPair('ML-DSA-65');
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: migrated.newManifest,
    docId: 'doc-pqc-migrated-1',
    contentType: 'application/json',
    payload: { msg: 'quantum-safe' },
  });
  const opened = await openDeliveryEnvelope(sealed.bytes, {
    recipientPrivateJwk: migrated.newEncryption.privateJwk,
    recipientDid: migrated.newDid,
  });
  assert.deepEqual(opened.payload, { msg: 'quantum-safe' });

  // After migration: scores 100 / Grade A with zero risks
  const after = assessManifestPqcReadiness(migrated.newManifest);
  assert.equal(after.score, 100);
  assert.equal(after.grade, 'A');
  assert.deepEqual(after.risks, []);

  // Organization readiness report across both manifests
  const report = assessPqcReadiness([oldManifest, migrated.newManifest]);
  assert.equal(report.total_manifests, 2);
  assert.equal(report.pqc_encryption_coverage_pct, 50);
  assert.equal(report.pqc_root_signing_coverage_pct, 50);
  assert.equal(report.pqc_policy_enforced_pct, 50);
  assert.equal(report.hndl_vulnerable_count, 1);
  assert.ok(report.recommendations.length > 0);

  const mixedReport = assessManifestPqcReadiness({
    ...oldManifest,
    subject_did: 'did:example:unknown',
    encryption_keys: [
      { id: '#xwing', alg: 'X-Wing', publicKeyJwk: { kty: 'AKP', alg: 'X-Wing', pub: 'AA' }, status: 'active' },
      { id: '#p256', alg: 'ECDH-ES+HKDF-256', publicKeyJwk: classicalEnc.publicJwk, status: 'active' },
    ],
    signing_keys: [
      { id: '#agent-1', alg: 'ES256', publicKeyJwk: classicalRoot.publicJwk },
    ],
  });
  assert.equal(mixedReport.root_signing_alg, 'unknown');
  assert.equal(mixedReport.delegated_agents_total, 1);
  assert.equal(mixedReport.delegated_agents_pqc, 0);
  assert.ok(mixedReport.risks.some((r) => r.startsWith('CLASSICAL_DELEGATED_AGENTS')));
  assert.ok(mixedReport.recommendations.some((r) => r.includes('Retire classical P-256')));
});

