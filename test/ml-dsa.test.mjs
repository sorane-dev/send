// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createPublicKey, verify } from 'node:crypto';
import test from 'node:test';
import {
  COSE_ALG_ML_DSA_65, SIGNING_ALG_ML_DSA_65,
  generateSigningKeyPair, signCoseSign1, verifyCoseSign1,
} from '../protocol/delivery-envelope.js';
import { decodeCborExact, encodeCbor } from '../protocol/delivery-verify.js';
import { signMlDsa65 } from '../protocol/ml-dsa.js';

test('RFC 9964 ML-DSA-65 uses the registered COSE algorithm and a 32-byte AKP seed', async () => {
  const key = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_65);
  assert.equal(key.publicJwk.kty, 'AKP');
  assert.equal(Buffer.from(key.privateJwk.priv, 'base64url').length, 32);
  const data = new TextEncoder().encode('synthetic evidence');
  const cose = await signCoseSign1(data, key.privateJwk);
  const { value: [protectedHeader, , body, signature] } = decodeCborExact(cose);
  assert.equal(decodeCborExact(protectedHeader).value.get(1), COSE_ALG_ML_DSA_65);
  assert.equal(signature.length, 3309);
  assert.deepEqual((await verifyCoseSign1(cose, key.publicJwk)).payload, data);
  const tampered = cose.slice();
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(verifyCoseSign1(tampered, key.publicJwk), /signature verification failed/i);
  const different = await generateSigningKeyPair(SIGNING_ALG_ML_DSA_65);
  await assert.rejects(signMlDsa65(data, { ...key.privateJwk, priv: different.privateJwk.priv }), /key parts do not match/);

  // Node 24+ uses an independent OpenSSL implementation. Node 22 still exercises COSE above.
  if (Number(process.versions.node.split('.')[0]) >= 24) {
    const prefix = Buffer.from('308207b2300b0609608648016503040312038207a100', 'hex');
    const publicKey = createPublicKey({
      key: Buffer.concat([prefix, Buffer.from(key.publicJwk.pub, 'base64url')]), type: 'spki', format: 'der',
    });
    assert.equal(verify(null, encodeCbor(['Signature1', protectedHeader, new Uint8Array(), body]), publicKey, signature), true);
  }
});
