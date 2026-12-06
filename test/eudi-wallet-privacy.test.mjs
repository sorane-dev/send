// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { parseCredentialReusePolicy } from '../deploy/oid4vci-wallet/reuse-policy.mjs';
import { openIssuanceVault } from '../deploy/oid4vci-wallet/vault.mjs';
import {
  deriveBbsAgeProof, generateBbsAgeIssuer, issueSyntheticBbsAge, newBbsAgeChallenge, verifyBbsAgeProof,
} from '../deploy/bbs-age/age.mjs';

test('ARF policy takes issuer preference and reserves once-only credentials across Wallet restarts', async (t) => {
  assert.deepEqual(parseCredentialReusePolicy({
    id: 'arf_annex_ii',
    options: [{ details: ['per-relying-party', 'once_only'], batch_size: 8, reissue_trigger_unused: 2 }],
  }), { method: 'once_only', batchSize: 8, renewBelow: 2 });
  assert.deepEqual(parseCredentialReusePolicy({
    id: 'arf_annex_ii',
    options: [{ details: ['limited-time'], reissue_trigger_lifetime_left: 600 }],
  }), { method: 'limited_time', batchSize: 1, renewBefore: 600 });
  assert.throws(() => parseCredentialReusePolicy({
    id: 'arf_annex_ii',
    options: [{ details: ['once_only'], batch_size: 8, reissue_trigger_unused: 8 }],
  }), /threshold/);

  const dir = await mkdtemp(join(tmpdir(), 'send-eudi-wallet-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const key = randomBytes(32);
  const [vaultA, vaultB] = await Promise.all([openIssuanceVault(dir, key), openIssuanceVault(dir, key)]);
  const result = await Promise.allSettled([vaultA.reserveOnce('synthetic-credential'), vaultB.reserveOnce('synthetic-credential')]);
  assert.deepEqual(result.map((entry) => entry.status).sort(), ['fulfilled', 'rejected']);
  const reopened = await openIssuanceVault(dir, key);
  assert.equal(await reopened.isUsed('synthetic-credential'), true);
  assert.equal(await reopened.isUsed('different-credential'), false);
  await assert.rejects(reopened.reserveOnce('synthetic-credential'), /already reserved/);
});

test('same BBS credential gives distinct RP-bound proofs and reveals only the age decision', async () => {
  const { privateKey, publicKey } = await generateBbsAgeIssuer('https://example.org/issuer');
  const credential = await issueSyntheticBbsAge({ privateKey });
  const first = newBbsAgeChallenge('https://first.example');
  const second = newBbsAgeChallenge('https://second.example');
  const derive = (challenge) => deriveBbsAgeProof({ challenge, verifierOrigin: challenge.origin, credential, publicKey });
  const [proofA, proofB, proofARepeat] = await Promise.all([derive(first), derive(second), derive(first)]);
  for (const proof of [proofA, proofB]) {
    assert.deepEqual(proof.credentialSubject, { ageOver18: true });
    assert.equal(proof.proof.created, undefined);
    assert.ok(!JSON.stringify(proof).includes(credential.credentialSubject.syntheticReference));
  }
  assert.notEqual(proofA.proof.proofValue, proofB.proof.proofValue);
  assert.notEqual(proofA.proof.proofValue, proofARepeat.proof.proofValue);
  const verify = (proof, challenge) => verifyBbsAgeProof({ publicKey, proof, challenge, verifierOrigin: challenge.origin });
  assert.equal(await verify(proofA, first), true);
  assert.equal(await verify(proofB, second), true);
  await assert.rejects(verify(proofA, second), /failed verification/);
  await assert.rejects(verify(proofA, { ...first, nonce: second.nonce }), /failed verification/);
  await assert.rejects(verify(proofA, { ...first, expiresAt: Date.now() - 1 }), /expired/);
});
