// SPDX-License-Identifier: MIT OR Apache-2.0
// Full-stack Cryptographic Agility & Crypto-Break Fire Drill test suite:
//   1. Primitive interoperability & RFC/NIST test vectors:
//      - SHA3-256 & SHAKE256 vs Node.js OpenSSL (node:crypto)
//      - Camellia-256 block cipher vs RFC 3713 Appendix A + Node.js OpenSSL camellia-256-ecb
//      - Camellia-256-GCM round-trip & tamper detection
//      - ChaCha20-Poly1305 vs RFC 8439 §2.8.2 + Node.js OpenSSL chacha20-poly1305
//      - AES256GCM+Camellia256GCM cascade AEAD round-trip & tamper detection
//   2. Fire Drill 1: ES256 verify-only phase-out + FN-DSA-512 cutover + KeySuccessionCert verification
//   3. Fire Drill 2: SHA-2 transitive kill switch + SHA3-256/KMAC256 E2E + audit chain epoch transition
//   4. Fire Drill 3: AES kill switch -> Camellia-256-GCM / ChaCha20-Poly1305 automatic failover

import test from 'node:test';
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';

import {
  AEAD_ALG_AES_256_GCM,
  AEAD_ALG_AES_CAMELLIA_CASCADE,
  AEAD_ALG_CAMELLIA_256_GCM,
  AEAD_ALG_CHACHA20_POLY1305,
  HASH_ALG_SHA256,
  HASH_ALG_SHA3_256,
  KDF_ALG_HKDF_SHA256,
  KDF_ALG_HKDF_SHA3_256,
  KDF_ALG_KMAC256,
  bytesToHex,
  camellia256EncryptBlock,
  camellia256GcmDecrypt,
  camellia256GcmEncrypt,
  chacha20Poly1305Decrypt,
  chacha20Poly1305Encrypt,
  computeTaggedDigest,
  createAesKillSwitchFireDrillPolicy,
  createAgileAuditEntry,
  createAgilityPolicy,
  createEs256VerifyOnlyFireDrillPolicy,
  createSha2KillSwitchFireDrillPolicy,
  effectiveLifecycleState,
  formatTaggedDigest,
  hkdfSha3_256,
  kmac256,
  parseTaggedDigest,
  sha3_256,
  shake256,
  signingAlgFamilies,
  verifyAgileAuditTransitionLink,
  verifyTaggedDigest,
} from '../protocol/crypto-agility.js';

import {
  ENCRYPTION_ALG_XWING,
  SIGNING_ALG_ES256,
  SIGNING_ALG_FN_DSA_512,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  createKeySuccessionCert,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
} from '../protocol/delivery-envelope.js';

function hexToBytes(hex) {
  const clean = hex.replace(/\s+/g, '');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

// ============================================================================
// 1. Cryptographic Primitive Test Vectors & OpenSSL Cross-Checks
// ============================================================================

test('SHA3-256 and SHAKE256 match Node.js OpenSSL across empty, short, and multi-block inputs', () => {
  const inputs = [
    new Uint8Array(0),
    new TextEncoder().encode('abc'),
    new TextEncoder().encode('sorane.delivery.crypto-agility.v3'.repeat(20)),
  ];
  for (const input of inputs) {
    const actualSha3 = bytesToHex(sha3_256(input));
    const expectedSha3 = nodeCrypto.createHash('sha3-256').update(input).digest('hex');
    assert.equal(actualSha3, expectedSha3);

    const actualShake = bytesToHex(shake256(input, 64));
    const expectedShake = nodeCrypto.createHash('shake256', { outputLength: 64 }).update(input).digest('hex');
    assert.equal(actualShake, expectedShake);
  }
});

test('Camellia-256 block cipher matches RFC 3713 Appendix A test vector and Node.js OpenSSL', () => {
  // RFC 3713 Appendix A (256-bit key)
  const key = hexToBytes('0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff');
  const pt = hexToBytes('0123456789abcdeffedcba9876543210');
  const expected = '9acc237dff16d76c20ef7c919e3a7509';

  const actual = bytesToHex(camellia256EncryptBlock(key, pt));
  assert.equal(actual, expected);

  // Cross-check random key/block against OpenSSL camellia-256-ecb if supported by runtime
  if (nodeCrypto.getCiphers().includes('camellia-256-ecb')) {
    const rKey = nodeCrypto.randomBytes(32);
    const rBlock = nodeCrypto.randomBytes(16);
    const cipher = nodeCrypto.createCipheriv('camellia-256-ecb', rKey, null);
    cipher.setAutoPadding(false);
    const opensslOut = Buffer.concat([cipher.update(rBlock), cipher.final()]).toString('hex');
    assert.equal(bytesToHex(camellia256EncryptBlock(rKey, rBlock)), opensslOut);
  }
});

test('Camellia-256-GCM encrypt/decrypt round-trips and rejects tampered ciphertext, tag, or AAD', () => {
  const key = nodeCrypto.randomBytes(32);
  const iv = nodeCrypto.randomBytes(12);
  const aad = new TextEncoder().encode('sorane.delivery.aad.camellia');
  const pt = new TextEncoder().encode('Confidential payload protected by Feistel Camellia-256-GCM!'.repeat(4));

  const ct = camellia256GcmEncrypt(key, iv, pt, aad);
  assert.equal(ct.length, pt.length + 16);
  const decrypted = camellia256GcmDecrypt(key, iv, ct, aad);
  assert.deepEqual(decrypted, pt);

  // Tamper ciphertext byte
  const badCt = new Uint8Array(ct);
  badCt[5] ^= 0x01;
  assert.throws(() => camellia256GcmDecrypt(key, iv, badCt, aad), /authentication tag mismatch/);

  // Tamper tag byte
  const badTag = new Uint8Array(ct);
  badTag[badTag.length - 1] ^= 0x80;
  assert.throws(() => camellia256GcmDecrypt(key, iv, badTag, aad), /authentication tag mismatch/);

  // Tamper AAD
  const badAad = new Uint8Array(aad);
  badAad[0] ^= 0xff;
  assert.throws(() => camellia256GcmDecrypt(key, iv, ct, badAad), /authentication tag mismatch/);
});

test('ChaCha20-Poly1305 matches RFC 8439 Section 2.8.2 test vector and Node.js OpenSSL', () => {
  const key = hexToBytes('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
  const nonce = hexToBytes('070000004041424344454647');
  const aad = hexToBytes('50515253c0c1c2c3c4c5c6c7');
  const pt = new TextEncoder().encode(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  );
  const expectedCt =
    'd31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6'
    + '3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36'
    + '92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc'
    + '3ff4def08e4b7a9de576d26586cec64b6116';
  const expectedTag = '1ae10b594f09e26a7e902ecbd0600691';

  const out = chacha20Poly1305Encrypt(key, nonce, pt, aad);
  assert.equal(bytesToHex(out), expectedCt + expectedTag);
  assert.deepEqual(chacha20Poly1305Decrypt(key, nonce, out, aad), pt);

  // Cross-check against Node.js OpenSSL chacha20-poly1305
  const cipher = nodeCrypto.createCipheriv('chacha20-poly1305', key, nonce, { authTagLength: 16 });
  cipher.setAAD(aad);
  const nodeOut = Buffer.concat([cipher.update(pt), cipher.final(), cipher.getAuthTag()]).toString('hex');
  assert.equal(bytesToHex(out), nodeOut);
});

test('KMAC256 and HKDF-SHA3-256 produce deterministic, domain-separated keys', () => {
  const ikm = new TextEncoder().encode('shared-secret-material');
  const k1 = kmac256(ikm, new TextEncoder().encode('info-a'), 32, new TextEncoder().encode('dom-1'));
  const k2 = kmac256(ikm, new TextEncoder().encode('info-b'), 32, new TextEncoder().encode('dom-1'));
  const k3 = kmac256(ikm, new TextEncoder().encode('info-a'), 32, new TextEncoder().encode('dom-2'));
  assert.equal(k1.length, 32);
  assert.notEqual(bytesToHex(k1), bytesToHex(k2));
  assert.notEqual(bytesToHex(k1), bytesToHex(k3));

  const h1 = hkdfSha3_256(ikm, new Uint8Array(32), new TextEncoder().encode('ctx-1'), 32);
  const h2 = hkdfSha3_256(ikm, new Uint8Array(32), new TextEncoder().encode('ctx-2'), 32);
  assert.equal(h1.length, 32);
  assert.notEqual(bytesToHex(h1), bytesToHex(h2));
});

// ============================================================================
// 2. Fire Drill 1: ES256 Verify-Only Phase-Out & KeySuccessionCert Migration
// ============================================================================

test('Fire Drill 1: ES256 verify-only blocks new ES256 minting, allows FN-DSA-512, and preserves KeySuccessionCert', async () => {
  const policy = createEs256VerifyOnlyFireDrillPolicy();
  const es256Sender = await generateSigningKeyPair(SIGNING_ALG_ES256);
  const fnDsaSender = await generateSigningKeyPair(SIGNING_ALG_FN_DSA_512);
  const recipientRoot = await generateSigningKeyPair(SIGNING_ALG_FN_DSA_512);
  const recipientEnc = await generateEncryptionKeyPair('#enc-xwing-1', ENCRYPTION_ALG_XWING);

  const manifest = await createSignedManifest({
    rootPrivateJwk: recipientRoot.privateJwk,
    rootPublicJwk: recipientRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: recipientEnc.publicJwk }],
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_256_GCM, AEAD_ALG_CAMELLIA_256_GCM],
      hash: [HASH_ALG_SHA256, HASH_ALG_SHA3_256],
      kdf: [KDF_ALG_HKDF_SHA256, KDF_ALG_KMAC256],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });

  // 1a. Historical envelope sealed with ES256 BEFORE the drill
  const legacySealed = await sealDeliveryEnvelope({
    senderPrivateJwk: es256Sender.privateJwk,
    senderPublicJwk: es256Sender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-legacy-1',
    contentType: 'application/json',
    payload: { msg: 'historical es256 payload' },
  });

  // 1b. Under ES256 verify-only Fire Drill, minting a NEW ES256 envelope MUST fail
  await assert.rejects(
    () =>
      sealDeliveryEnvelope({
        senderPrivateJwk: es256Sender.privateJwk,
        senderPublicJwk: es256Sender.publicJwk,
        recipientManifest: manifest,
        docId: 'doc-blocked-es256',
        contentType: 'application/json',
        payload: { msg: 'should be blocked' },
        agilityPolicy: policy,
      }),
    /ES256 is not permitted for minting/,
  );

  // 1c. Historical ES256 envelope CAN still be opened under verify-only policy
  const openedLegacy = await openDeliveryEnvelope(legacySealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: policy,
  });
  assert.deepEqual(openedLegacy.payload, { msg: 'historical es256 payload' });

  // 1d. KeySuccessionCert migrating old ES256 root key -> new FN-DSA-512 root key PASSES under verify-only
  const successionCert = await createKeySuccessionCert({
    oldPrivateJwk: es256Sender.privateJwk,
    oldPublicJwk: es256Sender.publicJwk,
    newPrivateJwk: fnDsaSender.privateJwk,
    newPublicJwk: fnDsaSender.publicJwk,
  });
  await verifyKeySuccessionCert(successionCert, es256Sender.did, fnDsaSender.did, policy);

  // 1e. New FN-DSA-512 envelope succeeds end-to-end under the Fire Drill policy
  const pqcSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: fnDsaSender.privateJwk,
    senderPublicJwk: fnDsaSender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-pqc-1',
    contentType: 'application/json',
    payload: { msg: 'post-cutover FN-DSA-512' },
    agilityPolicy: policy,
  });
  assert.equal(pqcSealed.selectedSuite?.signing, SIGNING_ALG_FN_DSA_512);
  const pqcOpened = await openDeliveryEnvelope(pqcSealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: policy,
  });
  assert.deepEqual(pqcOpened.payload, { msg: 'post-cutover FN-DSA-512' });

  // 1f. Escalating ES256 to `denied` blocks BOTH legacy envelope opening and succession verification
  const deniedPolicy = createAgilityPolicy({ ecdsaP256: 'denied', fnDsa: 'preferred', sha3: 'preferred' });
  await assert.rejects(
    () =>
      openDeliveryEnvelope(legacySealed.envelope, {
        recipientPrivateJwk: recipientEnc.privateJwk,
        recipientDid: recipientRoot.did,
        agilityPolicy: deniedPolicy,
      }),
    /ES256 is denied by active agility policy/,
  );
  await assert.rejects(
    () => verifyKeySuccessionCert(successionCert, es256Sender.did, fnDsaSender.did, deniedPolicy),
    /ES256 is denied by active agility policy/,
  );
});

// ============================================================================
// 3. Fire Drill 2: SHA-2 Transitive Kill Switch & Audit Chain Epoch Transition
// ============================================================================

test('Fire Drill 2: SHA-2 kill switch transitively excludes SLH-DSA-SHA2 & ES256, fails over to SHA3-256 + KMAC256', async () => {
  const sha2Denied = createSha2KillSwitchFireDrillPolicy('denied');

  // Transitive exclusion check
  assert.equal(effectiveLifecycleState(sha2Denied, signingAlgFamilies(SIGNING_ALG_ES256)), 'denied');
  assert.equal(effectiveLifecycleState(sha2Denied, signingAlgFamilies(SIGNING_ALG_SLH_DSA_SHA2_128F)), 'denied');
  assert.equal(effectiveLifecycleState(sha2Denied, signingAlgFamilies(SIGNING_ALG_FN_DSA_512)), 'preferred');

  const slhSender = await generateSigningKeyPair(SIGNING_ALG_SLH_DSA_SHA2_128F);
  const fnDsaSender = await generateSigningKeyPair(SIGNING_ALG_FN_DSA_512);
  const recipientRoot = await generateSigningKeyPair(SIGNING_ALG_FN_DSA_512);
  const recipientEnc = await generateEncryptionKeyPair('#enc-xwing-1', ENCRYPTION_ALG_XWING);

  const manifest = await createSignedManifest({
    rootPrivateJwk: recipientRoot.privateJwk,
    rootPublicJwk: recipientRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: recipientEnc.publicJwk }],
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_256_GCM],
      hash: [HASH_ALG_SHA256, HASH_ALG_SHA3_256],
      kdf: [KDF_ALG_HKDF_SHA256, KDF_ALG_KMAC256],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });

  // SLH-DSA-SHA2-128f is blocked because it depends on SHA-2 internally
  await assert.rejects(
    () =>
      sealDeliveryEnvelope({
        senderPrivateJwk: slhSender.privateJwk,
        senderPublicJwk: slhSender.publicJwk,
        recipientManifest: manifest,
        docId: 'doc-slh-sha2-blocked',
        contentType: 'application/json',
        payload: { msg: 'blocked' },
        agilityPolicy: sha2Denied,
      }),
    /SLH-DSA-SHA2-128f is not permitted for minting/,
  );

  // FN-DSA-512 + X-Wing + KMAC256 + SHA3-256 succeeds completely without SHA-2
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: fnDsaSender.privateJwk,
    senderPublicJwk: fnDsaSender.publicJwk,
    recipientManifest: manifest,
    docId: 'doc-sha3-e2e',
    contentType: 'application/json',
    payload: { msg: 'zero-sha2 envelope' },
    agilityPolicy: sha2Denied,
  });
  assert.equal(sealed.selectedSuite?.kdf, KDF_ALG_KMAC256);
  assert.equal(sealed.selectedSuite?.hash, HASH_ALG_SHA3_256);
  assert.equal(sealed.envelopeDigest?.alg, HASH_ALG_SHA3_256);

  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: sha2Denied,
  });
  assert.equal(opened.kdfAlg, KDF_ALG_KMAC256);
  assert.deepEqual(opened.payload, { msg: 'zero-sha2 envelope' });

  // TaggedDigest algorithm confusion check (same hex bytes, different tag -> MUST reject)
  const sha3VerifyPolicy = createSha2KillSwitchFireDrillPolicy('verify-only');
  const d1 = await computeTaggedDigest(new TextEncoder().encode('hello'), HASH_ALG_SHA3_256, sha3VerifyPolicy);
  assert.equal(verifyTaggedDigest(sha3VerifyPolicy, d1, d1), true);
  assert.equal(verifyTaggedDigest(sha3VerifyPolicy, { alg: HASH_ALG_SHA256, value: d1.value }, d1), false);
  assert.deepEqual(parseTaggedDigest(formatTaggedDigest(d1)), d1);

  // Audit chain cross-epoch transition: Entry 1 (SHA-256) -> Entry 2 (SHA3-256) under sha2=verify-only
  const genesis = { alg: HASH_ALG_SHA256, value: '0'.repeat(64) };
  const entry1 = await createAgileAuditEntry({
    seq: 1,
    hashAlg: HASH_ALG_SHA256,
    prevDigest: genesis,
    payload: { event: 'open', doc: 'doc-1' },
  });
  const entry2 = await createAgileAuditEntry({
    seq: 2,
    hashAlg: HASH_ALG_SHA3_256,
    prevDigest: entry1.entry_digest,
    payload: { event: 'open', doc: 'doc-2' },
    policy: sha3VerifyPolicy,
  });
  assert.equal(await verifyAgileAuditTransitionLink(sha3VerifyPolicy, entry1, entry2), true);

  // Tampering with prev_digest tag across epoch boundary MUST fail verification
  const tamperedEntry2 = {
    ...entry2,
    prev_digest: { alg: HASH_ALG_SHA3_256, value: entry1.entry_digest.value },
  };
  assert.equal(await verifyAgileAuditTransitionLink(sha3VerifyPolicy, entry1, tamperedEntry2), false);
});

// ============================================================================
// 4. Fire Drill 3: AES Kill Switch -> Camellia-256-GCM / ChaCha20-Poly1305 / Cascade
// ============================================================================

test('Fire Drill 3: AES kill switch fails over to Camellia-256-GCM, rejects AES downgrade, and supports ChaCha20 & Cascade', async () => {
  const aesDeniedPolicy = createAesKillSwitchFireDrillPolicy();
  const sender = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_65);
  const recipientRoot = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_65);
  const recipientEnc = await generateEncryptionKeyPair('#enc-xwing-1', ENCRYPTION_ALG_XWING);

  // 4a. Capable recipient declaring AES + Camellia + ChaCha20
  const agileManifest = await createSignedManifest({
    rootPrivateJwk: recipientRoot.privateJwk,
    rootPublicJwk: recipientRoot.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: recipientEnc.publicJwk }],
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_256_GCM, AEAD_ALG_CAMELLIA_256_GCM, AEAD_ALG_CHACHA20_POLY1305],
      hash: [HASH_ALG_SHA256, HASH_ALG_SHA3_256],
      kdf: [KDF_ALG_HKDF_SHA256, KDF_ALG_HKDF_SHA3_256],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });

  const camelliaSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: agileManifest,
    docId: 'doc-camellia-1',
    contentType: 'application/json',
    payload: { msg: 'Feistel Camellia-256-GCM failover succeeded' },
    agilityPolicy: aesDeniedPolicy,
  });
  assert.equal(camelliaSealed.selectedSuite?.aead, AEAD_ALG_CAMELLIA_256_GCM);

  const camelliaOpened = await openDeliveryEnvelope(camelliaSealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: aesDeniedPolicy,
  });
  assert.equal(camelliaOpened.aeadAlg, AEAD_ALG_CAMELLIA_256_GCM);
  assert.deepEqual(camelliaOpened.payload, { msg: 'Feistel Camellia-256-GCM failover succeeded' });

  // 4b. AES-only legacy recipient MUST fail under AES kill switch (no silent downgrade)
  const aesOnlyManifest = await createSignedManifest({
    rootPrivateJwk: recipientRoot.privateJwk,
    rootPublicJwk: recipientRoot.publicJwk,
    seq: 2,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: recipientEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });
  await assert.rejects(
    () =>
      sealDeliveryEnvelope({
        senderPrivateJwk: sender.privateJwk,
        senderPublicJwk: sender.publicJwk,
        recipientManifest: aesOnlyManifest,
        docId: 'doc-aes-blocked',
        contentType: 'application/json',
        payload: { msg: 'blocked' },
        agilityPolicy: aesDeniedPolicy,
      }),
    /No permitted AEAD algorithm/,
  );

  // 4c. AES-sealed envelope MUST be rejected when opened under AES kill switch
  const aesSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: aesOnlyManifest,
    docId: 'doc-aes-sealed',
    contentType: 'application/json',
    payload: { msg: 'aes envelope' },
  });
  await assert.rejects(
    () =>
      openDeliveryEnvelope(aesSealed.envelope, {
        recipientPrivateJwk: recipientEnc.privateJwk,
        recipientDid: recipientRoot.did,
        agilityPolicy: aesDeniedPolicy,
      }),
    /AES-256-GCM is denied by active agility policy/,
  );

  // 4d. ChaCha20-Poly1305 and AES x Camellia Hybrid Cascade E2E
  const chachaPolicy = createAgilityPolicy({ aes: 'denied', camellia: 'denied', chacha20: 'preferred' });
  const chachaSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: agileManifest,
    docId: 'doc-chacha-1',
    contentType: 'application/json',
    payload: { msg: 'ARX ChaCha20-Poly1305' },
    agilityPolicy: chachaPolicy,
  });
  assert.equal(chachaSealed.selectedSuite?.aead, AEAD_ALG_CHACHA20_POLY1305);
  const chachaOpened = await openDeliveryEnvelope(chachaSealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: chachaPolicy,
  });
  assert.equal(chachaOpened.aeadAlg, AEAD_ALG_CHACHA20_POLY1305);
  assert.deepEqual(chachaOpened.payload, { msg: 'ARX ChaCha20-Poly1305' });

  const cascadePolicy = createAgilityPolicy({ aes: 'preferred', camellia: 'preferred', sha3: 'preferred' });
  const cascadeManifest = await createSignedManifest({
    rootPrivateJwk: recipientRoot.privateJwk,
    rootPublicJwk: recipientRoot.publicJwk,
    seq: 3,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: recipientEnc.publicJwk }],
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_CAMELLIA_CASCADE],
      hash: [HASH_ALG_SHA3_256],
      kdf: [KDF_ALG_KMAC256],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });
  const cascadeSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: cascadeManifest,
    docId: 'doc-cascade-1',
    contentType: 'application/json',
    payload: { msg: 'SPN x Feistel hybrid cascade' },
    agilityPolicy: cascadePolicy,
  });
  assert.equal(cascadeSealed.selectedSuite?.aead, AEAD_ALG_AES_CAMELLIA_CASCADE);
  const cascadeOpened = await openDeliveryEnvelope(cascadeSealed.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipientRoot.did,
    agilityPolicy: cascadePolicy,
  });
  assert.equal(cascadeOpened.aeadAlg, AEAD_ALG_AES_CAMELLIA_CASCADE);
  assert.deepEqual(cascadeOpened.payload, { msg: 'SPN x Feistel hybrid cascade' });
});

test('Agility policy fails closed on unknown algorithms and is enforced in verifySignedManifest', async () => {
  const {
    DEFAULT_AGILITY_POLICY,
    createSha2KillSwitchFireDrillPolicy,
    effectiveLifecycleState,
    kemAlgFamilies,
    signingAlgFamilies,
  } = await import('../protocol/crypto-agility.js');
  const { verifySignedManifest } = await import('../protocol/delivery-verify.js');

  assert.equal(effectiveLifecycleState(DEFAULT_AGILITY_POLICY, []), 'denied');
  assert.equal(effectiveLifecycleState(DEFAULT_AGILITY_POLICY, signingAlgFamilies('UNKNOWN-ALG')), 'denied');
  assert.equal(effectiveLifecycleState(DEFAULT_AGILITY_POLICY, kemAlgFamilies('UNKNOWN-KEM')), 'denied');

  const es256Root = await generateSigningKeyPair('ES256');
  const enc = await generateEncryptionKeyPair('#enc-xwing-1', ENCRYPTION_ALG_XWING);
  const manifest = await createSignedManifest({
    rootPrivateJwk: es256Root.privateJwk,
    rootPublicJwk: es256Root.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: '#enc-xwing-1', alg: ENCRYPTION_ALG_XWING, publicKeyJwk: enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });

  // Under SHA-2 kill switch ('denied'), ES256-signed manifest must be rejected
  const deniedPolicy = createSha2KillSwitchFireDrillPolicy('denied');
  await assert.rejects(
    () => verifySignedManifest(manifest, Math.floor(Date.now() / 1000), deniedPolicy),
    /denied|not permitted/i,
  );

  // Non-finite expires_at must fail closed
  await assert.rejects(
    () => verifySignedManifest({ ...manifest, expires_at: Number.NaN }),
    /expired/i,
  );
});

test('Hardened defaults, transitive dependencies, CNSA 2.0 downgrade rejection, and KEM policy priority', async () => {
  const {
    DEFAULT_AGILITY_POLICY,
    HASH_ALG_SHA384,
    KDF_ALG_HKDF_SHA384,
    createCnsa2Policy,
    effectiveAlgorithmState,
    parseAgilityPolicy,
  } = await import('../protocol/crypto-agility.js');
  const {
    ENCRYPTION_ALG_ML_KEM_1024,
    SIGNING_ALG_ML_DSA_87,
    selectRecipientEncryptionAlgorithm,
  } = await import('../protocol/delivery-envelope.js');
  const { assessManifestPqcReadiness } = await import('../protocol/pqc-migration.js');

  // 1. Draft FN-DSA-512 and PoC table-driven Camellia default to denied
  assert.equal(effectiveAlgorithmState(DEFAULT_AGILITY_POLICY, 'FN-DSA-512'), 'denied');
  assert.equal(effectiveAlgorithmState(DEFAULT_AGILITY_POLICY, 'Camellia-256-GCM'), 'denied');
  assert.equal(effectiveAlgorithmState(DEFAULT_AGILITY_POLICY, 'ML-DSA-65'), 'allowed');

  // 2. Transitive dependencies: ECDH-ES+HKDF-256 depends on sha2; Cascade depends on sha3
  const sha2Denied = createSha2KillSwitchFireDrillPolicy('denied');
  assert.equal(effectiveAlgorithmState(sha2Denied, 'ECDH-ES+HKDF-256'), 'denied');
  const sha3Denied = createAgilityPolicy({ aes: 'preferred', camellia: 'preferred', sha3: 'denied' });
  assert.equal(effectiveAlgorithmState(sha3Denied, AEAD_ALG_AES_CAMELLIA_CASCADE), 'denied');

  // 3. External policy parser: named profiles, JSON, and fail-closed on invalid input
  assert.equal(parseAgilityPolicy('cnsa-2.0').minQuantumSecurityLevel, 5);
  assert.equal(parseAgilityPolicy('{"families":{"aes":"denied","chacha20":"preferred"}}').families.aes, 'denied');
  assert.throws(() => parseAgilityPolicy('{"families":{"unknownFam":"allowed"}}'), /Unknown crypto family/);
  assert.throws(() => parseAgilityPolicy('{"families":{"aes":"bogus"}}'), /Invalid lifecycle state/);

  // 4. CNSA 2.0 seal hash selection when manifest advertises ['sha-256', 'sha-384']
  const cnsa2 = createCnsa2Policy();
  const root87 = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_87);
  const enc1024 = await generateEncryptionKeyPair('#enc-mlkem1024-1', ENCRYPTION_ALG_ML_KEM_1024);
  const encXwing = await generateEncryptionKeyPair('#enc-xwing-1', ENCRYPTION_ALG_XWING);

  const mixedHashManifest = await createSignedManifest({
    rootPrivateJwk: root87.privateJwk,
    rootPublicJwk: root87.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: enc1024.id, alg: ENCRYPTION_ALG_ML_KEM_1024, publicKeyJwk: enc1024.publicJwk }],
    submissionPolicy: { require_pqc_encryption: true },
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_256_GCM],
      hash: [HASH_ALG_SHA256, HASH_ALG_SHA384],
      kdf: [KDF_ALG_HKDF_SHA256, KDF_ALG_HKDF_SHA384],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });

  // Strict CNSA 2.0 readiness rejects mixed sha-256 / hkdf-sha256
  const mixedAssess = assessManifestPqcReadiness(mixedHashManifest);
  assert.equal(mixedAssess.cnsa2_compliant, false);
  assert.ok(mixedAssess.cnsa2_gaps.some((g) => g.startsWith('CNSA2_HASH')));
  assert.ok(mixedAssess.cnsa2_gaps.some((g) => g.startsWith('CNSA2_KDF')));

  // Sealing under CNSA 2.0 selects sha-384 & hkdf-sha384 (skipping sha-256)
  const sealedCnsa2 = await sealDeliveryEnvelope({
    senderPrivateJwk: root87.privateJwk,
    senderPublicJwk: root87.publicJwk,
    recipientManifest: mixedHashManifest,
    docId: 'doc-cnsa2-mixed-cap',
    contentType: 'application/json',
    payload: { ok: true },
    agilityPolicy: cnsa2,
  });
  assert.equal(sealedCnsa2.selectedSuite?.hash, HASH_ALG_SHA384);
  assert.equal(sealedCnsa2.selectedSuite?.kdf, KDF_ALG_HKDF_SHA384);

  // 5. Downgrade envelope sealed with HKDF-SHA256 MUST be rejected by openDeliveryEnvelope under CNSA 2.0
  const hkdf256Manifest = await createSignedManifest({
    rootPrivateJwk: root87.privateJwk,
    rootPublicJwk: root87.publicJwk,
    seq: 2,
    encryptionKeys: [{ id: enc1024.id, alg: ENCRYPTION_ALG_ML_KEM_1024, publicKeyJwk: enc1024.publicJwk }],
    cryptoCapabilities: {
      aead: [AEAD_ALG_AES_256_GCM],
      hash: [HASH_ALG_SHA256],
      kdf: [KDF_ALG_HKDF_SHA256],
    },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });
  const downgradedSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: root87.privateJwk,
    senderPublicJwk: root87.publicJwk,
    recipientManifest: hkdf256Manifest,
    docId: 'doc-cnsa2-downgrade-kdf',
    contentType: 'application/json',
    payload: { downgraded: true },
  });
  assert.equal(downgradedSealed.selectedSuite?.kdf, KDF_ALG_HKDF_SHA256);
  await assert.rejects(
    () => openDeliveryEnvelope(downgradedSealed.envelope, {
      recipientPrivateJwk: enc1024.privateJwk,
      recipientDid: root87.did,
      agilityPolicy: cnsa2,
    }),
    /Unable to unwrap CEK/,
  );

  // 6. Strict CNSA 2.0 readiness rejects active X-Wing alongside ML-KEM-1024
  const dualPqcManifest = await createSignedManifest({
    rootPrivateJwk: root87.privateJwk,
    rootPublicJwk: root87.publicJwk,
    seq: 3,
    encryptionKeys: [
      { id: enc1024.id, alg: ENCRYPTION_ALG_ML_KEM_1024, publicKeyJwk: enc1024.publicJwk, status: 'active' },
      { id: encXwing.id, alg: ENCRYPTION_ALG_XWING, publicKeyJwk: encXwing.publicJwk, status: 'active' },
    ],
    submissionPolicy: { require_pqc_encryption: true },
    cryptoCapabilities: { aead: [AEAD_ALG_AES_256_GCM], hash: [HASH_ALG_SHA384], kdf: [KDF_ALG_HKDF_SHA384] },
    relays: [{ priority: 1, url: 'https://relay.example.test', provider: 'cloudflare' }],
  });
  const dualAssess = assessManifestPqcReadiness(dualPqcManifest);
  assert.equal(dualAssess.cnsa2_compliant, false);
  assert.ok(dualAssess.cnsa2_gaps.some((g) => g.startsWith('CNSA2_NON_CAT5_ENC_KEY')));

  // 7. selectRecipientEncryptionAlgorithm respects policy preferred > allowed over fixed priority
  const preferXwingOverP256 = createAgilityPolicy({ mlKem: 'preferred', x25519: 'preferred' });
  assert.equal(selectRecipientEncryptionAlgorithm(dualPqcManifest, false, preferXwingOverP256), ENCRYPTION_ALG_ML_KEM_1024);
  const denyX25519 = createAgilityPolicy({ mlKem: 'preferred', x25519: 'denied' });
  assert.equal(selectRecipientEncryptionAlgorithm(dualPqcManifest, false, denyX25519), ENCRYPTION_ALG_ML_KEM_1024);
});

test('Blob AEAD/hash agility, PQC compliance access log sealing, agile webhook HMAC, Spot policy, and relay telemetry', async () => {
  const {
    CryptoAlgorithmTelemetry,
    HASH_ALG_SHA384,
  } = await import('../protocol/crypto-agility.js');
  const {
    ENCRYPTION_ALG_ML_KEM_1024,
    decryptBlobBytes,
    encryptBlobBytes,
    encryptBlobChunks,
    decryptBlobChunks,
  } = await import('../protocol/delivery-envelope.js');
  const {
    computeAdminAuditHash,
    GENESIS_ADMIN_AUDIT_HASH,
    openAccessNetworkInfoWithPrivateJwk,
    sealAccessNetworkInfoWithPublicJwk,
    verifyAdminAuditChain,
  } = await import('../worker/compliance.js');
  const { signWebhookHmac } = await import('../worker/notification-dispatcher.js');
  const {
    generateXWingRecipientKeyPair,
    openSpotEnvelope,
    sealSpotEnvelope,
  } = await import('../protocol/cose-envelope.js');

  // 1. Single-shot & chunked blob agility with ChaCha20-Poly1305 + SHA3-256
  const chachaPolicy = createAgilityPolicy({ aes: 'denied', chacha20: 'preferred', sha3: 'preferred' });
  const plain = new TextEncoder().encode('Agile blob content for ChaCha20-Poly1305 + SHA3-256!'.repeat(8));
  const single = await encryptBlobBytes(plain, {
    filename: 'doc.txt',
    mimeType: 'text/plain',
    aeadAlg: AEAD_ALG_CHACHA20_POLY1305,
    hashAlg: HASH_ALG_SHA3_256,
    agilityPolicy: chachaPolicy,
  });
  assert.equal(single.ref.aead_alg, AEAD_ALG_CHACHA20_POLY1305);
  assert.equal(single.ref.plain_digest?.alg, HASH_ALG_SHA3_256);
  const singleDec = await decryptBlobBytes(single.encryptedBytes, single.ref, undefined, chachaPolicy);
  assert.deepEqual(singleDec, plain);

  // Chunked blob with ChaCha20-Poly1305
  const encChunks = [];
  const gen = encryptBlobChunks([plain], {
    docId: 'doc-agile-chunk',
    filename: 'chunked.bin',
    mimeType: 'application/octet-stream',
    chunkSize: 64,
    aeadAlg: AEAD_ALG_CHACHA20_POLY1305,
    hashAlg: HASH_ALG_SHA3_256,
    agilityPolicy: chachaPolicy,
  });
  let chunkRef;
  while (true) {
    const step = await gen.next();
    if (step.done) { chunkRef = step.value; break; }
    encChunks.push(step.value.encryptedChunk);
  }
  const decParts = [];
  for await (const p of decryptBlobChunks(encChunks, chunkRef, 'doc-agile-chunk', chachaPolicy)) {
    decParts.push(p);
  }
  assert.deepEqual(Buffer.concat(decParts), Buffer.from(plain));

  // 2. Compliance PQC access-log sealing (X-Wing & ML-KEM-1024) + cross-epoch admin audit chain
  const xwingKey = await generateEncryptionKeyPair('#audit-xwing', ENCRYPTION_ALG_XWING);
  const mlkemKey = await generateEncryptionKeyPair('#audit-mlkem', ENCRYPTION_ALG_ML_KEM_1024);
  const netInfo = { ip: '203.0.113.42', port: 54321 };
  const sealedXwing = await sealAccessNetworkInfoWithPublicJwk(netInfo, xwingKey.publicJwk);
  assert.ok(sealedXwing.startsWith('xwing1:'));
  assert.deepEqual(await openAccessNetworkInfoWithPrivateJwk(sealedXwing, xwingKey.privateJwk), netInfo);
  const sealedMlKem = await sealAccessNetworkInfoWithPublicJwk(netInfo, mlkemKey.publicJwk);
  assert.ok(sealedMlKem.startsWith('mlkem1024v1:'));
  assert.deepEqual(await openAccessNetworkInfoWithPrivateJwk(sealedMlKem, mlkemKey.privateJwk), netInfo);

  const e1Body = { seq: 1, action: 'suspend', actor: 'admin', occurred_at_ms: 1000, prev_hash: GENESIS_ADMIN_AUDIT_HASH };
  const e1 = { ...e1Body, entry_hash: await computeAdminAuditHash(e1Body) };
  const e2Body = { seq: 2, action: 'unsuspend', actor: 'admin', occurred_at_ms: 2000, hash_alg: HASH_ALG_SHA3_256, prev_hash: e1.entry_hash };
  const e2 = { ...e2Body, entry_hash: await computeAdminAuditHash(e2Body, createSha2KillSwitchFireDrillPolicy('verify-only')) };
  assert.equal(await verifyAdminAuditChain([e1, e2], createSha2KillSwitchFireDrillPolicy('verify-only')), true);
  assert.equal(await verifyAdminAuditChain([e1, e2], createSha2KillSwitchFireDrillPolicy('denied')), false);

  // 3. Agile webhook HMAC
  const sha3Sig = await signWebhookHmac('secret', '{"event":1}', HASH_ALG_SHA3_256, createSha2KillSwitchFireDrillPolicy('denied'));
  assert.match(sha3Sig, /^sha3-256=[a-f0-9]{64}$/);
  const sha384Sig = await signWebhookHmac('secret', '{"event":1}', HASH_ALG_SHA384);
  assert.match(sha384Sig, /^sha384=[a-f0-9]{96}$/);
  await assert.rejects(
    () => signWebhookHmac('secret', '{"event":1}', HASH_ALG_SHA256, createSha2KillSwitchFireDrillPolicy('denied')),
    /denied by active agility policy/,
  );

  // 4. Spot COSE_Encrypt0 AgilityPolicy enforcement
  const spotKey = await generateXWingRecipientKeyPair('#spot-1');
  const spotCtx = { tenantId: 't1', formId: 'f1', version: 'v1' };
  const spotSealed = await sealSpotEnvelope(spotKey.publicJwk, spotCtx, { ok: 1 });
  const spotOpened = await openSpotEnvelope(spotSealed.envelope, spotKey.privateJwk, spotCtx);
  assert.deepEqual(spotOpened.payload, { ok: 1 });
  await assert.rejects(
    () => openSpotEnvelope(spotSealed.envelope, spotKey.privateJwk, spotCtx, { agilityPolicy: createAesKillSwitchFireDrillPolicy() }),
    /denied by active agility policy/,
  );

  // 5. CryptoAlgorithmTelemetry & sunset readiness
  const telemetry = new CryptoAlgorithmTelemetry();
  telemetry.record('signing', 'ML-DSA-65');
  telemetry.record('kem', 'X-Wing');
  const voPolicy = createEs256VerifyOnlyFireDrillPolicy();
  assert.equal(telemetry.canSunsetFamily('ecdsaP256', voPolicy), true);
  telemetry.record('signing', 'ES256');
  assert.equal(telemetry.canSunsetFamily('ecdsaP256', voPolicy), false);
  const snap = telemetry.snapshot(voPolicy);
  assert.equal(snap.total_observations, 3);
  assert.equal(snap.verify_only_observations, 1);
});

