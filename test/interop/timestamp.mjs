// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import test from 'node:test';
import { generateSigningKeyPair } from '../../protocol/delivery-envelope.js';
import { buildRfc3161TimeStampReq, issuePqcTimestampToken, verifyPqcTimestampToken } from '../../protocol/delivery-receipt.js';

test('TS and Rust exchange signed COSE timestamp evidence and agree on DER requests', async () => {
  const tsa = await generateSigningKeyPair('ML-DSA-87');
  const messageImprint = new Uint8Array(48).fill(42);
  const token = await issuePqcTimestampToken({
    messageImprint, tsaPrivateJwk: tsa.privateJwk, tsaPublicJwk: tsa.publicJwk,
    genTimeIso: '2026-12-19T00:00:01Z', policyOid: '1.2.3.4',
  });
  const [did, evidence, requests] = JSON.parse(execFileSync('target/debug/examples/timestamp_interop', {
    input: JSON.stringify([tsa.did, token]), encoding: 'utf8', timeout: 15000,
  }));
  assert.equal((await verifyPqcTimestampToken(evidence, messageImprint, did)).valid, true);
  assert.equal((await verifyPqcTimestampToken(evidence, messageImprint, tsa.did)).valid, false);
  const expected = ['sha-256', 'sha-384'].flatMap(alg => {
    const input = new Uint8Array(alg === 'sha-256' ? 32 : 48).fill(42);
    return [[], [0], [0, 1], [128], [0, 128]].map(nonce =>
      Buffer.from(buildRfc3161TimeStampReq(input, alg, Uint8Array.from(nonce))).toString('hex'));
  });
  assert.deepEqual(requests, expected);
});
