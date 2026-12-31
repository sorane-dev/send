// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  issueComplianceReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import { generateMlDsaKey } from '../protocol/ml-dsa.js';
import { createCnsa2Policy } from '../protocol/crypto-agility.js';

const MANIFEST_SHA = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const PROFILE_SHA = 'e13a0a389274f6616732b6b84d929394b566b5ff6b957f972ad8cdd7627b9f7a';
const SCHEMA_SHA = '0278f88e77ad8cecc1b80d7e4b93db86263a46feae474c49ad7e28db3bef20bc';
const SDR_SCHEMA_SHA = '0bd2d1699d5f4d263a69123ef04ec1b68e98ae5b3221a681ece2e419d4c8ff70';

const BASE_RULESET = {
  regime: 'fedramp-cr26',
  baseline: 'CR26',
  release: 'CR26.v33',
  version: '33',
  profile: '20x-a',
  profile_sha256: PROFILE_SHA,
  schema_url: 'https://www.fedramp.gov/2026/sources/CR26.v33/fedramp-consolidated-rules.schema.json',
  schema_sha256: SCHEMA_SHA,
};

test('ComplianceReceiptCredential issues, verifies, enforces stages, and rejects tampering', async () => {
  const issuer = await generateMlDsaKey('ML-DSA-87');
  const policy = createCnsa2Policy();

  // 1. Received allows empty verified_schemas and validation_passed = false.
  const receivedVc = await issueComplianceReceiptCredential({
    subject: {
      envelope_id: 'env-cr26-001',
      submission_id: 'sub-cr26-001',
      evidence_bundle_manifest_sha256: MANIFEST_SHA,
      ruleset: BASE_RULESET,
      verified_schemas: [],
      validation_passed: false,
      attested_stage: 'received',
    },
    issuerPrivateJwk: issuer.privateJwk,
    issuerPublicJwk: issuer.publicJwk,
    issuedAtMs: Date.UTC(2026, 11, 31, 12, 0, 0),
  });
  const okReceived = await verifyDeliveryReceiptCredential(receivedVc, undefined, policy, {
    requireMint: true,
  });
  assert.equal(okReceived.valid, true);
  assert.equal(okReceived.receiptType, 'ComplianceReceiptCredential');

  // 2. Verified rejects empty verified_schemas.
  await assert.rejects(() =>
    issueComplianceReceiptCredential({
      subject: {
        envelope_id: 'env-cr26-001',
        submission_id: 'sub-cr26-001',
        evidence_bundle_manifest_sha256: MANIFEST_SHA,
        ruleset: BASE_RULESET,
        verified_schemas: [],
        validation_passed: true,
        attested_stage: 'verified',
      },
      issuerPrivateJwk: issuer.privateJwk,
      issuerPublicJwk: issuer.publicJwk,
    }),
  );

  // 3. FormallySubmitted rejects validation_passed = false.
  await assert.rejects(() =>
    issueComplianceReceiptCredential({
      subject: {
        envelope_id: 'env-cr26-001',
        submission_id: 'sub-cr26-001',
        evidence_bundle_manifest_sha256: MANIFEST_SHA,
        ruleset: BASE_RULESET,
        verified_schemas: [
          {
            role: 'sdr',
            url: 'https://fedramp.gov/schemas/fedramp-security-decision-record-schema-2026-06-24.json',
            sha256: SDR_SCHEMA_SHA,
          },
        ],
        validation_passed: false,
        attested_stage: 'formally_submitted',
      },
      issuerPrivateJwk: issuer.privateJwk,
      issuerPublicJwk: issuer.publicJwk,
    }),
  );

  // 4. Valid FormallySubmitted passes & rejects tampering.
  const formalVc = await issueComplianceReceiptCredential({
    subject: {
      envelope_id: 'env-cr26-001',
      submission_id: 'sub-cr26-001',
      evidence_bundle_manifest_sha256: MANIFEST_SHA,
      ruleset: BASE_RULESET,
      verified_schemas: [
        {
          role: 'sdr',
          url: 'https://fedramp.gov/schemas/fedramp-security-decision-record-schema-2026-06-24.json',
          sha256: SDR_SCHEMA_SHA,
        },
      ],
      validation_passed: true,
      attested_stage: 'formally_submitted',
    },
    issuerPrivateJwk: issuer.privateJwk,
    issuerPublicJwk: issuer.publicJwk,
    issuedAtMs: Date.UTC(2026, 11, 31, 12, 1, 0),
  });
  const okFormal = await verifyDeliveryReceiptCredential(formalVc, undefined, policy, {
    requireMint: true,
  });
  assert.equal(okFormal.valid, true);

  const tampered = structuredClone(formalVc);
  tampered.credentialSubject.ruleset.version = '32';
  const bad = await verifyDeliveryReceiptCredential(tampered, undefined, policy, {
    requireMint: true,
  });
  assert.equal(bad.valid, false);
});
