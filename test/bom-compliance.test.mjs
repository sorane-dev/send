// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';

import {
  REPO_ROOT,
  checkCryptoAndSlsaHygiene,
  generateBoms,
  validateCycloneDx16,
} from '../scripts/generate-bom.mjs';

test('CycloneDX 1.6 SBOM, CBOM, and unified BOM generation is deterministic and valid', () => {
  const first = generateBoms(REPO_ROOT);
  const second = generateBoms(REPO_ROOT);

  assert.equal(JSON.stringify(first.sbom), JSON.stringify(second.sbom));
  assert.equal(JSON.stringify(first.cbom), JSON.stringify(second.cbom));
  assert.equal(JSON.stringify(first.bom), JSON.stringify(second.bom));
  assert.equal(JSON.stringify(first.vex), JSON.stringify(second.vex));

  assert.deepEqual(validateCycloneDx16(first.sbom, REPO_ROOT), []);
  assert.deepEqual(validateCycloneDx16(first.cbom, REPO_ROOT), []);
  assert.deepEqual(validateCycloneDx16(first.bom, REPO_ROOT), []);
  assert.deepEqual(validateCycloneDx16(first.vex, REPO_ROOT), []);
  assert.ok(Array.isArray(first.vex.vulnerabilities));
  assert.ok(
    first.vex.metadata?.component?.properties?.some(
      (p) => p.name === 'send:sbom-serial-number' && p.value === first.sbom.serialNumber,
    ),
    'VEX must link to SBOM serialNumber',
  );
});

test('SBOM covers npm, Cargo workspace & crates, vendored PQC bundles, and digest-pinned containers', () => {
  const { sbom } = generateBoms(REPO_ROOT);
  const byRef = new Map(sbom.components.map((c) => [c['bom-ref'], c]));

  // npm packages present with SHA-512 integrity hashes
  const npmComponents = sbom.components.filter((c) =>
    c.properties?.some((p) => p.name === 'send:ecosystem' && p.value === 'npm'),
  );
  assert.ok(npmComponents.length > 20, 'expected > 20 npm components');
  assert.ok(
    npmComponents.some((c) => c.name === 'typescript' && c.hashes?.[0]?.alg === 'SHA-512'),
    'expected typescript with SHA-512 hash',
  );

  // All 5 Rust workspace crates + transitive crates with SHA-256 checksums
  for (const crate of ['send-types', 'send-crypto', 'send-relay-core', 'send-relay-bin', 'send-client']) {
    assert.ok(byRef.has(`pkg:cargo/${crate}@0.1.0`), `missing workspace crate ${crate}`);
  }
  const cargoExternal = sbom.components.filter(
    (c) =>
      c.properties?.some((p) => p.name === 'send:ecosystem' && p.value === 'cargo') &&
      c.properties?.some((p) => p.name === 'send:workspace-member' && p.value === 'false'),
  );
  assert.ok(cargoExternal.length > 100, 'expected > 100 external Cargo crates');
  assert.ok(
    cargoExternal.every((c) => c.hashes?.[0]?.alg === 'SHA-256'),
    'all external Cargo crates must carry SHA-256 checksums',
  );

  const passauf = byRef.get('pkg:cargo/passauf@0.4.0');
  assert.match(passauf?.hashes?.[0]?.content, /^[0-9a-f]{64}$/);
  assert.deepEqual(passauf.licenses, [{ expression: 'MIT' }]);
  assert.ok(passauf.properties.some((p) => p.name === 'send:vendored-source' && p.value === 'crates/vendor/passauf'));

  // Vendored PQC bundles present with live SHA-256 hashes
  for (const ref of ['vendor:noble-xwing', 'vendor:noble-slh-dsa', 'vendor:noble-fn-dsa']) {
    const comp = byRef.get(ref);
    assert.ok(comp, `missing vendored PQC bundle ${ref}`);
    assert.equal(comp.hashes?.[0]?.alg, 'SHA-256');
    assert.match(comp.hashes[0].content, /^[0-9a-f]{64}$/);
  }

  // Digest-pinned container base images
  const containers = sbom.components.filter((c) => c.type === 'container');
  assert.equal(containers.length, 3, 'expected node:26-alpine, rust:1.89-bookworm, debian:bookworm-slim');
  for (const c of containers) {
    assert.equal(c.hashes?.[0]?.alg, 'SHA-256', `container ${c['bom-ref']} must carry SHA-256 digest`);
  }
});

test('CBOM accurately inventories PQC/classical algorithms and matches checked-in docs/security/cbom.cdx.json', () => {
  const { cbom } = generateBoms(REPO_ROOT);
  const byRef = new Map(cbom.components.map((c) => [c['bom-ref'], c]));

  // Verify key PQC & classical security levels
  assert.equal(byRef.get('crypto:alg:x-wing')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 3);
  assert.equal(byRef.get('crypto:alg:ml-kem-768')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 3);
  assert.equal(byRef.get('crypto:alg:slh-dsa-sha2-128f')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 1);
  assert.equal(byRef.get('crypto:alg:fn-dsa-512')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 1);
  assert.equal(byRef.get('crypto:alg:aes-256-gcm')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 5);
  assert.equal(byRef.get('crypto:alg:ecdsa-p256-sha256')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 0);
  assert.equal(byRef.get('crypto:alg:rsassa-pkcs1v15-sha256')?.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel, 0);

  // Zero drift against checked-in CBOM
  const checkedIn = readFileSync(join(REPO_ROOT, 'docs/security/cbom.cdx.json'), 'utf8');
  assert.equal(checkedIn, JSON.stringify(cbom, null, 2) + '\n');
});

test('SLSA workflow pinning, Dockerfile digest pinning, and weak-crypto hygiene checks pass', () => {
  const errors = checkCryptoAndSlsaHygiene(REPO_ROOT);
  assert.deepEqual(errors, []);
});
