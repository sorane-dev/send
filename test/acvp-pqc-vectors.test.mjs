// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import { ml_kem1024, ml_kem768_x25519 } from '../protocol/vendor/xwing.mjs';
import { ml_dsa65, ml_dsa87 } from '../protocol/vendor/ml-dsa.mjs';

const VECTORS = JSON.parse(readFileSync('test/fixtures/acvp-pqc-vectors.json', 'utf8'));

function fromHex(hex) {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

test('FIPS 203 ML-KEM-1024 and X-Wing deterministic ACVP vectors match expected digests & reject tampered ciphertexts', () => {
  {
    const v = VECTORS.ml_kem_1024;
    const kp = ml_kem1024.keygen(fromHex(v.seed_hex));
    assert.equal(sha256Hex(kp.publicKey), v.expected_ek_sha256);

    const enc = ml_kem1024.encapsulate(kp.publicKey, fromHex(v.encap_randomness_hex));
    assert.equal(sha256Hex(enc.cipherText), v.expected_ct_sha256);
    assert.equal(Buffer.from(enc.sharedSecret).toString('hex'), v.expected_shared_secret_hex);

    const dec = ml_kem1024.decapsulate(enc.cipherText, kp.secretKey);
    assert.equal(Buffer.from(dec).toString('hex'), v.expected_shared_secret_hex);

    // Implicit rejection: mutated ciphertext produces a different shared secret
    const badCt = new Uint8Array(enc.cipherText);
    badCt[0] ^= 0xff;
    const badDec = ml_kem1024.decapsulate(badCt, kp.secretKey);
    assert.notEqual(Buffer.from(badDec).toString('hex'), v.expected_shared_secret_hex);
  }

  {
    const v = VECTORS.xwing;
    const kp = ml_kem768_x25519.keygen(fromHex(v.seed_hex));
    assert.equal(sha256Hex(kp.publicKey), v.expected_ek_sha256);

    const enc = ml_kem768_x25519.encapsulate(kp.publicKey, fromHex(v.encap_randomness_hex));
    assert.equal(sha256Hex(enc.cipherText), v.expected_ct_sha256);
    assert.equal(Buffer.from(enc.sharedSecret).toString('hex'), v.expected_shared_secret_hex);

    const dec = ml_kem768_x25519.decapsulate(enc.cipherText, kp.secretKey);
    assert.equal(Buffer.from(dec).toString('hex'), v.expected_shared_secret_hex);

    const badCt = new Uint8Array(enc.cipherText);
    badCt[badCt.length - 1] ^= 0x01;
    const badDec = ml_kem768_x25519.decapsulate(badCt, kp.secretKey);
    assert.notEqual(Buffer.from(badDec).toString('hex'), v.expected_shared_secret_hex);
  }
});

test('FIPS 204 ML-DSA-65 and ML-DSA-87 deterministic ACVP vectors match expected digests & reject tampered sig/msg', () => {
  for (const [key, impl] of [
    ['ml_dsa_65', ml_dsa65],
    ['ml_dsa_87', ml_dsa87],
  ]) {
    const v = VECTORS[key];
    const kp = impl.keygen(fromHex(v.seed_hex));
    assert.equal(sha256Hex(kp.publicKey), v.expected_pk_sha256);

    const msg = new TextEncoder().encode(v.message_utf8);
    const sig = impl.sign(msg, kp.secretKey, { extraEntropy: false });
    assert.equal(sha256Hex(sig), v.expected_sig_sha256);
    assert.equal(impl.verify(sig, msg, kp.publicKey), true);

    // Mutated message must fail verify
    const badMsg = new Uint8Array(msg);
    badMsg[0] ^= 0x01;
    assert.equal(impl.verify(sig, badMsg, kp.publicKey), false);

    // Mutated signature must fail verify
    const badSig = new Uint8Array(sig);
    badSig[10] ^= 0x80;
    assert.equal(impl.verify(badSig, msg, kp.publicKey), false);
  }
});
