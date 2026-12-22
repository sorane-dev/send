// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

import {
  CA_INV_02_REQUIRED_ALGO_PROPS,
  CA_INV_02_REQUIRED_COMMON_PROPS,
  CA_INV_02_REQUIRED_MATERIAL_PROPS,
  compareCbomAssets,
  inspectCbomAcceptance,
} from '../scripts/check-cbom-acceptance.mjs';
import {
  GOV_PQC_2027_PROFILE,
  parseDs5x1CryptoProfileJson,
  toAgilityPolicy,
} from '../protocol/ds5x1-profile.js';

const CHECKED_IN_CBOM = JSON.parse(readFileSync('docs/security/cbom.cdx.json', 'utf8'));

function cloneValidCbom() {
  return structuredClone(CHECKED_IN_CBOM);
}

function removeProp(comp, name) {
  comp.properties = (comp.properties || []).filter((p) => p.name !== name);
}

test('DS-5x1 external profile schema loads cleanly and bridges to AgilityPolicy', () => {
  const schemaJson = readFileSync('docs/schemas/crypto-profile-gov-pqc-2027.json', 'utf8');
  const parsed = parseDs5x1CryptoProfileJson(schemaJson);
  assert.deepEqual(parsed, GOV_PQC_2027_PROFILE);
  const policy = toAgilityPolicy(parsed);
  assert.deepEqual(policy, JSON.parse(readFileSync('crates/send-crypto/src/gov-pqc-2027.json', 'utf8')));
  const mixed = { ...parsed.algorithm_states, 'ML-DSA-87': 'verify-only' };
  for (const entries of [Object.entries(mixed), Object.entries(mixed).reverse()]) {
    assert.throws(() => toAgilityPolicy({
      ...parsed, signing_algorithms: ['ML-DSA-65'], algorithm_states: Object.fromEntries(entries),
    }), /incompatible states/);
  }
  assert.equal(policy.families.mlDsa, 'preferred');
  assert.equal(policy.families.mlKem, 'preferred');
  assert.equal(policy.families.ecdsaP256, 'verify-only');
  assert.equal(policy.families.slhDsa, 'denied');
  assert.throws(() =>
    parseDs5x1CryptoProfileJson(
      JSON.stringify({ ...parsed, default_signing: 'SLH-DSA-SHA2-128f' }),
    ),
  );
});

test('Checked-in docs/security/cbom.cdx.json passes CA-INV-02 offline acceptance inspection', () => {
  const res = inspectCbomAcceptance(CHECKED_IN_CBOM, { checkEvidenceFiles: true });
  assert.equal(res.passed, true);
  assert.deepEqual(res.schemaErrors, []);
  assert.deepEqual(res.errors, []);
  assert.deepEqual(res.summary, {
    totalAlgorithms: 38,
    pqcOrQuantumSafe: 25,
    quantumVulnerable: 5,
    hndlHighPriority: 1,
    exceptionCandidates: 17,
    experimentalCount: 7,
    protocols: 8,
    cryptoMaterials: 5,
    vendoredLibraries: 4,
  });
  assert.equal(res.findings.length, 19);
  assert.ok(CA_INV_02_REQUIRED_COMMON_PROPS.length >= 10);
  assert.ok(CA_INV_02_REQUIRED_MATERIAL_PROPS.includes('ca:storage-location'));
  assert.ok(CA_INV_02_REQUIRED_ALGO_PROPS.includes('ca:registry-state'));
});

test('Synthetic CBOM fault injection detects missing CA-INV-02 (1)..(7), raw key leakage, and unannotated vulnerable algorithm', () => {
  {
    const doc = cloneValidCbom();
    const alg = doc.components.find((c) => c['bom-ref'] === 'crypto:alg:ml-dsa-65');
    delete alg.cryptoProperties.algorithmProperties.parameterSetIdentifier;
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(1)' && e.bomRef === 'crypto:alg:ml-dsa-65'));
  }

  {
    const doc = cloneValidCbom();
    const alg = doc.components.find((c) => c['bom-ref'] === 'crypto:alg:ecdsa-p256-sha256');
    removeProp(alg, 'ca:target-migration-date');
    alg.properties.find((p) => p.name === 'ca:exception-candidate').value = 'false';
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(1)' && e.bomRef === 'crypto:alg:ecdsa-p256-sha256'));
  }

  {
    const doc = cloneValidCbom();
    const proto = doc.components.find((c) => c['bom-ref'] === 'crypto:proto:tls-1.3');
    delete proto.cryptoProperties.protocolProperties.cryptoRefArray;
    removeProp(proto, 'ca:tls-key-exchange-groups');
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(2)' && e.bomRef === 'crypto:proto:tls-1.3'));
  }

  {
    const doc = cloneValidCbom();
    const mat = doc.components.find((c) => c['bom-ref'] === 'crypto:material:root-signing-key');
    removeProp(mat, 'ca:storage-location');
    removeProp(mat, 'ca:expiration-policy');
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    const matErrs = res.errors.filter((e) => e.rule === 'CA-INV-02(3)' && e.bomRef === 'crypto:material:root-signing-key');
    assert.equal(matErrs.length, 2);
  }

  {
    const doc = cloneValidCbom();
    const mat = doc.components.find((c) => c['bom-ref'] === 'crypto:material:cek-and-blob-key');
    mat.cryptoProperties.relatedCryptoMaterialProperties.value = '00'.repeat(32);
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(3)' && e.bomRef === 'crypto:material:cek-and-blob-key'));
  }

  {
    const doc = cloneValidCbom();
    const alg = doc.components.find((c) => c['bom-ref'] === 'crypto:alg:aes-256-gcm');
    removeProp(alg, 'ca:data-confidentiality-period');
    removeProp(alg, 'ca:data-retention-period');
    removeProp(alg, 'ca:post-hoc-verification');
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    const errs4 = res.errors.filter((e) => e.rule === 'CA-INV-02(4)' && e.bomRef === 'crypto:alg:aes-256-gcm');
    assert.equal(errs4.length, 3);
  }

  {
    const doc = cloneValidCbom();
    const alg = doc.components.find((c) => c['bom-ref'] === 'crypto:alg:passport-sha-1');
    removeProp(alg, 'ca:external-standard-ref');
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(5)' && e.bomRef === 'crypto:alg:passport-sha-1'));
  }

  {
    const doc = cloneValidCbom();
    const alg = doc.components.find((c) => c['bom-ref'] === 'crypto:alg:x-wing');
    removeProp(alg, 'ca:impl-status:rust');
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(6)' && e.bomRef === 'crypto:alg:x-wing'));
  }

  {
    const doc = cloneValidCbom();
    const vendor = doc.components.find((c) => c['bom-ref'] === 'vendor:noble-ml-dsa');
    delete vendor.pedigree;
    delete vendor.evidence;
    const res = inspectCbomAcceptance(doc);
    assert.equal(res.passed, false);
    assert.ok(res.errors.some((e) => e.rule === 'CA-INV-02(7)' && e.bomRef === 'vendor:noble-ml-dsa'));
  }
});

test('R2-3 compareCbomAssets detects added, removed, and changed cryptographic assets deterministically', () => {
  const baseline = cloneValidCbom();
  const current = cloneValidCbom();

  current.components = current.components.filter((c) => c['bom-ref'] !== 'crypto:alg:passport-dh');

  const es256 = current.components.find((c) => c['bom-ref'] === 'crypto:alg:ecdsa-p256-sha256');
  es256.properties.find((p) => p.name === 'ca:registry-state').value = 'verify-only';

  const ml44 = structuredClone(current.components.find((c) => c['bom-ref'] === 'crypto:alg:ml-dsa-65'));
  ml44['bom-ref'] = 'crypto:alg:ml-dsa-44';
  ml44.name = 'ML-DSA-44';
  current.components.push(ml44);

  const diff = compareCbomAssets(baseline, current);
  assert.deepEqual(diff, {
    added: ['crypto:alg:ml-dsa-44'],
    removed: ['crypto:alg:passport-dh'],
    changed: ['crypto:alg:ecdsa-p256-sha256'],
  });
});

test('R2-5 CLI check-cbom-acceptance.mjs runs offline with --json and --lang en and exits 0', () => {
  const outJson = execFileSync(
    process.execPath,
    ['scripts/check-cbom-acceptance.mjs', '--cbom', 'docs/security/cbom.cdx.json', '--check-files', '--json'],
    { encoding: 'utf8' },
  );
  const parsed = JSON.parse(outJson);
  assert.equal(parsed.passed, true);
  assert.equal(parsed.summary.totalAlgorithms, 38);

  const outEn = execFileSync(
    process.execPath,
    ['scripts/check-cbom-acceptance.mjs', '--cbom', 'docs/security/cbom.cdx.json', '--check-files', '--lang', 'en'],
    { encoding: 'utf8' },
  );
  assert.match(outEn, /CBOM Acceptance Inspection: PASS/);
});

test('CBOM government and compat states cover every profile algorithm and agree with both IdP implementations', async () => {
  const { COMPAT_DEFAULT_PROFILE, parseDs5x1CryptoProfileJson, toAgilityPolicy } = await import('../protocol/ds5x1-profile.js');
  const compatJson = JSON.parse(readFileSync('docs/schemas/crypto-profile-compat-default.json', 'utf8'));
  assert.deepEqual(parseDs5x1CryptoProfileJson(JSON.stringify(compatJson)), COMPAT_DEFAULT_PROFILE);
  assert.deepEqual(
    toAgilityPolicy(COMPAT_DEFAULT_PROFILE),
    JSON.parse(readFileSync('crates/send-crypto/src/compat-default.json', 'utf8')),
  );

  const profile = GOV_PQC_2027_PROFILE;
  assert.deepEqual(profile.external_idp_verify.allowed_algs, ['ES256', 'RS256']);
  const exceptions = {
    ES256: 'ecdsa-p256-sha256', RS256: 'rsassa-pkcs1v15-sha256', 'ECDH-ES+HKDF-256': 'ecdh-es-p256',
  };
  for (const [alg, state] of Object.entries(profile.algorithm_states)) {
    const ref = 'crypto:alg:' + (exceptions[alg] ?? alg.toLowerCase());
    const comp = CHECKED_IN_CBOM.components.find(c => c['bom-ref'] === ref);
    assert.ok(comp, ref);
    const values = comp.properties.filter(p => p.name === 'ca:profile-gov-pqc-2027-state');
    assert.deepEqual(values.map(p => p.value), [state], alg);
  }
  for (const [alg, state] of Object.entries(COMPAT_DEFAULT_PROFILE.algorithm_states)) {
    const ref = 'crypto:alg:' + (exceptions[alg] ?? alg.toLowerCase());
    const comp = CHECKED_IN_CBOM.components.find(c => c['bom-ref'] === ref);
    assert.ok(comp, ref);
    const values = comp.properties.filter(p => p.name === 'ca:registry-state');
    assert.deepEqual(values.map(p => p.value), [state], alg);
  }

  // Drifting a CBOM state away from the profile JSON must fail acceptance inspection
  const drifted = structuredClone(CHECKED_IN_CBOM);
  const camellia = drifted.components.find(c => c['bom-ref'] === 'crypto:alg:camellia-256-gcm');
  const regProp = camellia.properties.find(p => p.name === 'ca:registry-state');
  regProp.value = 'production';
  const driftRes = inspectCbomAcceptance(drifted, { checkEvidenceFiles: false });
  assert.equal(driftRes.passed, false);
  assert.ok(driftRes.errors.some(e => e.rule === 'CA-ALG-03' && e.bomRef === 'crypto:alg:camellia-256-gcm'));
});
