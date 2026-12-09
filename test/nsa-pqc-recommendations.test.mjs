// SPDX-License-Identifier: MIT OR Apache-2.0
// Tests for Dec. 2026 ONCD/NSA/CISA PQC Recommendations:
//   1. Non-lattice Cat. 5 SLH-DSA (SLH-DSA-SHA2-256f, SLH-DSA-SHAKE-256f) & SLH-DSA-SHAKE-128f parity
//   2. Release artifact PQC detached signing & verification (ML-DSA-87 & SLH-DSA-SHA2-256f + SHA-384/512)
//   3. Live traffic telemetry + GET /internal/admin/crypto-readiness (including external-standard-fixed dependencies)

import test from 'node:test';
import assert from 'node:assert/strict';
import {
  CryptoAlgorithmTelemetry,
  DEFAULT_AGILITY_POLICY,
  algorithmQuantumSecurityLevel,
  effectiveAlgorithmState,
  parseAgilityPolicy,
} from '../protocol/crypto-agility.js';
import {
  ENCRYPTION_ALG_ML_KEM_1024,
  SIGNING_ALG_ML_DSA_87,
  SIGNING_ALG_SLH_DSA_SHA2_256F,
  SIGNING_ALG_SLH_DSA_SHAKE_128F,
  SIGNING_ALG_SLH_DSA_SHAKE_256F,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  signCoseSign1,
  verifyCoseSign1,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  createMemoryDeliveryRelayStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import {
  generateReleasePqcKeyPair,
  signReleaseBytes,
  verifyReleaseBytes,
} from '../scripts/release-pqc-sign.mjs';

test('SLH-DSA-SHAKE-128f, SLH-DSA-SHA2-256f, and SLH-DSA-SHAKE-256f COSE_Sign1 roundtrip & Cat. 5 policy', async () => {
  assert.equal(algorithmQuantumSecurityLevel(SIGNING_ALG_SLH_DSA_SHAKE_128F), 1);
  assert.equal(algorithmQuantumSecurityLevel(SIGNING_ALG_SLH_DSA_SHA2_256F), 5);
  assert.equal(algorithmQuantumSecurityLevel(SIGNING_ALG_SLH_DSA_SHAKE_256F), 5);

  // Under SHA-2 kill switch, SLH-DSA-SHA2-256f is transitively denied while SLH-DSA-SHAKE-256f stays usable.
  const sha2KillSwitch = parseAgilityPolicy('sha2-kill-switch');
  assert.equal(
    effectiveAlgorithmState(sha2KillSwitch, SIGNING_ALG_SLH_DSA_SHA2_256F),
    'denied',
  );
  assert.notEqual(
    effectiveAlgorithmState(sha2KillSwitch, SIGNING_ALG_SLH_DSA_SHAKE_256F),
    'denied',
  );

  // Under a NIST Cat. 5 floor (with slhDsa allowed), Cat. 5 SLH-DSA passes while Cat. 1 is denied.
  const cat5Policy = { ...DEFAULT_AGILITY_POLICY, minQuantumSecurityLevel: 5 };
  assert.equal(effectiveAlgorithmState(cat5Policy, SIGNING_ALG_SLH_DSA_SHA2_256F), 'allowed');
  assert.equal(effectiveAlgorithmState(cat5Policy, SIGNING_ALG_SLH_DSA_SHAKE_256F), 'allowed');
  assert.equal(effectiveAlgorithmState(cat5Policy, SIGNING_ALG_SLH_DSA_SHAKE_128F), 'denied');

  for (const alg of [
    SIGNING_ALG_SLH_DSA_SHAKE_128F,
    SIGNING_ALG_SLH_DSA_SHA2_256F,
    SIGNING_ALG_SLH_DSA_SHAKE_256F,
  ]) {
    const kp = await generateSigningKeyPair(alg);
    assert.equal(kp.alg, alg);
    const payload = new TextEncoder().encode(`sorane-non-lattice-backup:${alg}`);
    const cose = await signCoseSign1(payload, kp.privateJwk);
    const verified = await verifyCoseSign1(cose, kp.publicJwk);
    assert.deepEqual(verified.payload, payload);

    // Tampered COSE_Sign1 must fail verification
    const tampered = new Uint8Array(cose);
    tampered[tampered.length - 1] ^= 0xff;
    await assert.rejects(() => verifyCoseSign1(tampered, kp.publicJwk));
  }
});

test('Release artifact PQC signing & verification (ML-DSA-87 and SLH-DSA-SHA2-256f)', async () => {
  const checksums = new TextEncoder().encode(
    'abc123  send-relay-linux-x86_64.tar.gz\ndef456  bom.cdx.json\n',
  );

  for (const alg of ['ML-DSA-87', 'SLH-DSA-SHA2-256f']) {
    const pair = await generateReleasePqcKeyPair(alg);
    const bundle = await signReleaseBytes({
      subjectFile: 'release-dist/SHA384SUMS.txt',
      subjectBytes: checksums,
      privateJwk: pair.privateJwk,
      signedAt: '2026-12-08T00:00:00Z',
    });
    assert.equal(bundle.alg, alg);
    assert.equal(bundle.sha384.length, 96);
    assert.equal(bundle.sha512.length, 128);

    const okRes = await verifyReleaseBytes({
      subjectBytes: checksums,
      signatureBundle: bundle,
      expectedPublicJwk: pair.publicJwk,
    });
    assert.deepEqual(okRes, { ok: true });

    // Tampering with checksums must fail digest check
    const tamperedBytes = new TextEncoder().encode('tampered\n');
    const badDigest = await verifyReleaseBytes({
      subjectBytes: tamperedBytes,
      signatureBundle: bundle,
      expectedPublicJwk: pair.publicJwk,
    });
    assert.equal(badDigest.ok, false);
    assert.equal(badDigest.reason, 'digest_mismatch');

    // Wrong expected public key must fail public_key_mismatch
    const otherPair = await generateReleasePqcKeyPair(alg);
    const badKey = await verifyReleaseBytes({
      subjectBytes: checksums,
      signatureBundle: bundle,
      expectedPublicJwk: otherPair.publicJwk,
    });
    assert.equal(badKey.ok, false);
    assert.equal(badKey.reason, 'public_key_mismatch');
  }
});

test('GET /internal/admin/crypto-readiness reports live telemetry and external-standard-fixed dependencies', async () => {
  const store = createMemoryDeliveryRelayStore();
  const telemetry = new CryptoAlgorithmTelemetry();
  const adminToken = 'test-admin-secret-token-2026';

  // 1. Unauthorized without admin bearer token
  const unauthRes = await dispatchDeliveryRelay(
    new Request('https://relay.example.test/internal/admin/crypto-readiness'),
    store,
    { enabled: true, adminAuthToken: adminToken, cryptoTelemetry: telemetry },
  );
  assert.equal(unauthRes.status, 401);

  // 2. Publish a CNSA 2.0 manifest (ML-DSA-87 + ML-KEM-1024 + SHA-384/HKDF-SHA384)
  const pqcRoot = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_87);
  const pqcEnc = await generateEncryptionKeyPair('#enc-cnsa2', ENCRYPTION_ALG_ML_KEM_1024);
  const nowSec = Math.floor(Date.now() / 1000);
  const pqcManifest = await createSignedManifest({
    rootPrivateJwk: pqcRoot.privateJwk,
    rootPublicJwk: pqcRoot.publicJwk,
    encryptionKeys: [
      { id: pqcEnc.id, alg: pqcEnc.alg, status: 'active', publicKeyJwk: pqcEnc.publicJwk },
    ],
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'custom' }],
    cryptoCapabilities: {
      aead: ['AES-256-GCM'],
      kdf: ['hkdf-sha384'],
      hash: ['sha-384'],
    },
    seq: 1,
    now: nowSec,
  });
  await verifySignedManifest(pqcManifest, nowSec);

  const { keyHashFromDid } = await import('../protocol/delivery-verify.js');
  const pqcKeyHash = await keyHashFromDid(pqcRoot.did);

  const putPqc = await dispatchDeliveryRelay(
    new Request(`https://relay.example.test/api/delivery/v1/manifests/${pqcKeyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(pqcManifest),
    }),
    store,
    { enabled: true, adminAuthToken: adminToken, cryptoTelemetry: telemetry },
  );
  assert.equal(putPqc.status, 200);

  // 3. Publish a classical ES256 manifest to verify quantum_vulnerable_observations tracking
  const classicalRoot = await generateSigningKeyPair('ES256');
  const classicalEnc = await generateEncryptionKeyPair('#enc-p256', 'ECDH-ES+HKDF-256');
  const classicalManifest = await createSignedManifest({
    rootPrivateJwk: classicalRoot.privateJwk,
    rootPublicJwk: classicalRoot.publicJwk,
    encryptionKeys: [
      { id: classicalEnc.id, alg: classicalEnc.alg, status: 'active', publicKeyJwk: classicalEnc.publicJwk },
    ],
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'custom' }],
    seq: 1,
    now: nowSec,
  });
  const classicalKeyHash = await keyHashFromDid(classicalRoot.did);
  const putClassical = await dispatchDeliveryRelay(
    new Request(`https://relay.example.test/api/delivery/v1/manifests/${classicalKeyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(classicalManifest),
    }),
    store,
    { enabled: true, adminAuthToken: adminToken, cryptoTelemetry: telemetry },
  );
  assert.equal(putClassical.status, 200);

  // 4. Query GET /internal/admin/crypto-readiness
  const res = await dispatchDeliveryRelay(
    new Request('https://relay.example.test/internal/admin/crypto-readiness', {
      headers: { authorization: `Bearer ${adminToken}` },
    }),
    store,
    { enabled: true, adminAuthToken: adminToken, cryptoTelemetry: telemetry },
  );
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.telemetry.by_category.signing['ML-DSA-87'], 1);
  assert.equal(body.telemetry.by_category.signing['ES256'], 1);
  assert.equal(body.telemetry.by_category.kem['ML-KEM-1024'], 1);
  assert.equal(body.telemetry.by_category.kem['ECDH-ES+HKDF-256'], 1);
  assert.equal(body.quantum_vulnerable_observations, 2); // ES256 + ECDH-ES+HKDF-256
  assert.ok(
    body.external_standard_dependencies.some((d) => d.id === 'webauthn-passkey-p256'),
    'must track WebAuthn Passkey external-standard-fixed dependency',
  );
});
