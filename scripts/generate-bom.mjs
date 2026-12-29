#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Deterministic CycloneDX 1.6 SBOM, CBOM, and unified BOM generator & SLSA hygiene verifier
// for @sorane-dev/send (Node.js/TypeScript + Rust Cargo + vendored PQC + Docker).

import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
export const REPO_ROOT = resolve(__dirname, '..');

const CYCLONEDX_SCHEMA = 'http://cyclonedx.org/schema/bom-1.6.schema.json';
const CYCLONEDX_SPEC_VERSION = '1.6';
const REPO_URL = 'https://github.com/sorane-dev/send';
const GENERATOR_VERSION = '1.0.0';
const CHECKED_IN_CBOM_REL = 'docs/security/cbom.cdx.json';

import { buildCbomPayload, enrichDs5x1CbomComponent } from './bom-cbom-inventory.mjs';
import {
  checkCbomSourceCoverage,
  checkCryptoAndSlsaHygiene,
  validateCycloneDx16,
} from './bom-validation.mjs';

export { checkCryptoAndSlsaHygiene, validateCycloneDx16 };
// RFC 4122 URL namespace UUID for deterministic UUIDv5 serial numbers
const UUID_NAMESPACE_BYTES = Buffer.from('6ba7b8119dad11d180b400c04fd430c8', 'hex');

function deterministicUuidV5(input) {
  const hash = createHash('sha1').update(UUID_NAMESPACE_BYTES).update(input, 'utf8').digest();
  hash[6] = (hash[6] & 0x0f) | 0x50; // version 5
  hash[8] = (hash[8] & 0x3f) | 0x80; // variant RFC 4122
  const hex = hash.subarray(0, 16).toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function sha256File(absPath) {
  return createHash('sha256').update(readFileSync(absPath)).digest('hex');
}

function sriToCycloneDxHash(integrity) {
  if (!integrity || typeof integrity !== 'string') return null;
  const match = integrity.match(/^(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)$/);
  if (!match) return null;
  const algMap = { sha256: 'SHA-256', sha384: 'SHA-384', sha512: 'SHA-512' };
  const hex = Buffer.from(match[2], 'base64').toString('hex');
  return { alg: algMap[match[1]], content: hex };
}

function makeLicenseChoice(licenseStr) {
  if (!licenseStr || typeof licenseStr !== 'string') return undefined;
  const trimmed = licenseStr.trim();
  if (!trimmed) return undefined;
  // Valid SPDX-like expression vs freeform notice
  if (/^[A-Za-z0-9.+-]+(\s+(OR|AND|WITH)\s+[A-Za-z0-9.+-]+|\s*\(|\s*\))*$/i.test(trimmed)) {
    return [{ expression: trimmed }];
  }
  return [{ license: { name: trimmed } }];
}

function encodeNpmPurl(name, version) {
  if (name.startsWith('@')) {
    const [scope, pkg] = name.split('/');
    return `pkg:npm/${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${encodeURIComponent(version)}`;
  }
  return `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
}

function parseNpmNameFromPath(pkgPath) {
  const parts = pkgPath.split('node_modules/');
  return parts[parts.length - 1];
}

function parsePackageLock(rootDir) {
  const lockPath = join(rootDir, 'package-lock.json');
  const lock = JSON.parse(readFileSync(lockPath, 'utf8'));
  const packages = lock.packages || {};
  const rootPkg = packages[''] || {};

  const componentsByRef = new Map();
  const pathToRef = new Map();

  for (const [pkgPath, entry] of Object.entries(packages)) {
    if (pkgPath === '' || !entry || typeof entry !== 'object') continue;
    const name = entry.name || parseNpmNameFromPath(pkgPath);
    const version = entry.version;
    if (!name || !version) continue;

    const purl = encodeNpmPurl(name, version);
    const bomRef = purl;
    pathToRef.set(pkgPath, bomRef);

    const existing = componentsByRef.get(bomRef);
    const isDev = Boolean(entry.dev);
    const isOptional = Boolean(entry.optional);

    if (existing) {
      // If any occurrence is runtime (non-dev), upgrade scope to required/runtime
      if (!isDev) {
        const scopeProp = existing.properties.find((p) => p.name === 'send:dependency-scope');
        if (scopeProp) scopeProp.value = isOptional ? 'optional' : 'runtime';
        existing.scope = isOptional ? 'optional' : 'required';
      }
      continue;
    }

    let group;
    let shortName = name;
    if (name.startsWith('@')) {
      const idx = name.indexOf('/');
      group = name.slice(0, idx);
      shortName = name.slice(idx + 1);
    }

    const component = {
      type: 'library',
      'bom-ref': bomRef,
      ...(group ? { group } : {}),
      name: shortName,
      version,
      scope: isOptional ? 'optional' : 'required',
      purl,
      properties: [
        { name: 'send:ecosystem', value: 'npm' },
        { name: 'send:dependency-scope', value: isDev ? 'dev' : isOptional ? 'optional' : 'runtime' },
      ],
    };

    const hash = sriToCycloneDxHash(entry.integrity);
    if (hash) component.hashes = [hash];

    const licenses = makeLicenseChoice(entry.license);
    if (licenses) component.licenses = licenses;

    if (entry.resolved) {
      component.externalReferences = [{ type: 'distribution', url: entry.resolved }];
    }

    componentsByRef.set(bomRef, component);
  }

  // Build npm dependency graph
  const depGraph = new Map(); // ref -> Set<ref>
  const addEdge = (from, to) => {
    if (!from || !to || from === to) return;
    if (!depGraph.has(from)) depGraph.set(from, new Set());
    depGraph.get(from).add(to);
  };

  function resolveNpmChildRef(parentPath, depName) {
    // Walk up node_modules scopes just like Node module resolution
    const prefixes = [];
    if (parentPath) {
      let cur = parentPath;
      while (cur) {
        prefixes.push(`${cur}/node_modules/${depName}`);
        const idx = cur.lastIndexOf('/node_modules/');
        if (idx === -1) break;
        cur = cur.slice(0, idx);
      }
    }
    prefixes.push(`node_modules/${depName}`);
    for (const candidate of prefixes) {
      if (pathToRef.has(candidate)) return pathToRef.get(candidate);
    }
    return null;
  }

  const rootDirectRefs = new Set();
  for (const depMap of [rootPkg.dependencies, rootPkg.devDependencies, rootPkg.optionalDependencies]) {
    if (!depMap) continue;
    for (const depName of Object.keys(depMap)) {
      const childRef = resolveNpmChildRef('', depName);
      if (childRef) rootDirectRefs.add(childRef);
    }
  }

  for (const [pkgPath, entry] of Object.entries(packages)) {
    if (pkgPath === '' || !entry) continue;
    const fromRef = pathToRef.get(pkgPath);
    if (!fromRef) continue;
    for (const depMap of [entry.dependencies, entry.optionalDependencies]) {
      if (!depMap) continue;
      for (const depName of Object.keys(depMap)) {
        const toRef = resolveNpmChildRef(pkgPath, depName);
        if (toRef) addEdge(fromRef, toRef);
      }
    }
  }

  return {
    rootMeta: {
      name: rootPkg.name || '@sorane-dev/send',
      version: rootPkg.version || '0.1.0',
      license: rootPkg.license || 'MIT OR Apache-2.0',
    },
    components: Array.from(componentsByRef.values()),
    rootDirectRefs,
    depGraph,
  };
}

function parseCargoLock(rootDir) {
  const lockText = readFileSync(join(rootDir, 'Cargo.lock'), 'utf8');
  const cargoToml = readFileSync(join(rootDir, 'Cargo.toml'), 'utf8');

  // Parse workspace member crate names
  const workspaceMembers = new Set();
  const membersMatch = cargoToml.match(/members\s*=\s*\[([\s\S]*?)\]/);
  if (membersMatch) {
    for (const m of membersMatch[1].matchAll(/"([^"]+)"/g)) {
      const memberToml = readFileSync(join(rootDir, m[1], 'Cargo.toml'), 'utf8');
      const nameMatch = memberToml.match(/^\s*name\s*=\s*"([^"]+)"/m);
      if (nameMatch) workspaceMembers.add(nameMatch[1]);
    }
  }

  // Parse [[package]] blocks in Cargo.lock
  const blocks = lockText.split(/^\[\[package\]\]\s*$/m).slice(1);
  const rawPackages = [];
  for (const block of blocks) {
    const name = block.match(/^name\s*=\s*"([^"]+)"/m)?.[1];
    const version = block.match(/^version\s*=\s*"([^"]+)"/m)?.[1];
    const source = block.match(/^source\s*=\s*"([^"]+)"/m)?.[1];
    const checksum = block.match(/^checksum\s*=\s*"([^"]+)"/m)?.[1];
    const deps = [];
    const depsMatch = block.match(/^dependencies\s*=\s*\[([\s\S]*?)\]/m);
    if (depsMatch) {
      for (const dm of depsMatch[1].matchAll(/"([^"]+)"/g)) {
        deps.push(dm[1]);
      }
    }
    if (name && version) {
      rawPackages.push({ name, version, source, checksum, deps });
    }
  }

  // Index by name for dependency resolution
  const byName = new Map();
  for (const pkg of rawPackages) {
    if (!byName.has(pkg.name)) byName.set(pkg.name, []);
    byName.get(pkg.name).push(pkg);
  }

  const components = [];
  const workspaceRefs = new Set();
  const depGraph = new Map();

  for (const pkg of rawPackages) {
    const purl = `pkg:cargo/${encodeURIComponent(pkg.name)}@${encodeURIComponent(pkg.version)}`;
    const isWorkspace = workspaceMembers.has(pkg.name);
    if (isWorkspace) workspaceRefs.add(purl);

    const component = {
      type: pkg.name === 'send-relay-bin' || pkg.name === 'send-client' ? 'application' : 'library',
      'bom-ref': purl,
      name: pkg.name,
      version: pkg.version,
      scope: 'required',
      purl,
      properties: [
        { name: 'send:ecosystem', value: 'cargo' },
        { name: 'send:workspace-member', value: String(isWorkspace) },
      ],
    };

    if (isWorkspace) {
      component.licenses = [{ expression: 'MIT OR Apache-2.0' }];
    }
    if (pkg.checksum) {
      component.hashes = [{ alg: 'SHA-256', content: pkg.checksum }];
    }
    if (pkg.name === 'passauf' && !pkg.source) {
      const sourcePath = 'crates/vendor/passauf';
      const sourceDir = join(rootDir, sourcePath);
      const sourceFiles = readdirSync(sourceDir, { recursive: true, withFileTypes: true })
        .filter((entry) => entry.isFile())
        .map((entry) => relative(sourceDir, join(entry.parentPath, entry.name)).replaceAll('\\', '/'))
        .filter((path) => path === 'Cargo.toml' || path === 'LICENSE' || path.startsWith('src/'))
        .sort();
      const sourceManifest = sourceFiles.map((path) => [path, sha256File(join(sourceDir, path))]);
      component.hashes = [{ alg: 'SHA-256', content: createHash('sha256').update(JSON.stringify(sourceManifest)).digest('hex') }];
      component.licenses = [{ expression: 'MIT' }];
      component.properties.push({ name: 'send:vendored-source', value: sourcePath });
    }
    if (pkg.source && pkg.source.startsWith('registry+')) {
      component.externalReferences = [
        { type: 'distribution', url: pkg.source.slice('registry+'.length) },
      ];
    }

    components.push(component);

    const edges = new Set();
    for (const depSpec of pkg.deps) {
      // Cargo.lock dependency entries are "name", "name version", or "name version (source)"
      const parts = depSpec.split(' ');
      const depName = parts[0];
      const depVer = parts[1];
      if (depVer) {
        edges.add(`pkg:cargo/${encodeURIComponent(depName)}@${encodeURIComponent(depVer)}`);
      } else {
        const candidates = byName.get(depName) || [];
        if (candidates.length === 1) {
          edges.add(`pkg:cargo/${encodeURIComponent(depName)}@${encodeURIComponent(candidates[0].version)}`);
        }
      }
    }
    if (edges.size > 0) depGraph.set(purl, edges);
  }

  return { components, workspaceRefs, depGraph };
}

function buildVendoredPqcComponents(rootDir) {
  const specs = [
    {
      bomRef: 'vendor:noble-xwing',
      name: 'noble-post-quantum-xwing-bundle',
      file: 'protocol/vendor/xwing.mjs',
      typesFile: 'protocol/vendor/xwing.d.mts',
      description: 'Vendored ESM bundle of @noble/post-quantum (ML-KEM-768 + X-Wing hybrid) and @noble/curves (X25519)',
      upstream: '@noble/post-quantum, @noble/curves',
    },
    {
      bomRef: 'vendor:noble-slh-dsa',
      name: 'noble-post-quantum-slh-dsa-bundle',
      file: 'protocol/vendor/slh-dsa.mjs',
      typesFile: 'protocol/vendor/slh-dsa.d.mts',
      description: 'Vendored ESM bundle of @noble/post-quantum SLH-DSA-SHA2-128f (FIPS 205)',
      upstream: '@noble/post-quantum',
    },
    {
      bomRef: 'vendor:noble-ml-dsa',
      name: 'noble-post-quantum-ml-dsa-bundle',
      file: 'protocol/vendor/ml-dsa.mjs',
      typesFile: 'protocol/vendor/ml-dsa.d.mts',
      description: 'Vendored ESM bundle of @noble/post-quantum 0.7.1, ML-DSA-65 (FIPS 204)',
      upstream: '@noble/post-quantum, @noble/hashes, @noble/curves',
    },
    {
      bomRef: 'vendor:noble-fn-dsa',
      name: 'noble-post-quantum-fn-dsa-bundle',
      file: 'protocol/vendor/fn-dsa.mjs',
      typesFile: 'protocol/vendor/fn-dsa.d.mts',
      description: 'Vendored ESM bundle of @noble/post-quantum FN-DSA-512 / Falcon-512 (FIPS 206 draft) with @noble/curves and @noble/ciphers',
      upstream: '@noble/post-quantum, @noble/curves, @noble/ciphers',
    },
  ];

  return specs.map((spec) => {
    const absPath = join(rootDir, spec.file);
    const digest = sha256File(absPath);
    return {
      type: 'library',
      'bom-ref': spec.bomRef,
      group: 'noble',
      name: spec.name,
      version: `vendored-sha256-${digest.slice(0, 12)}`,
      description: spec.description,
      author: 'Paul Miller (paulmillr.com)',
      scope: 'required',
      licenses: [{ expression: 'MIT' }],
      hashes: [{ alg: 'SHA-256', content: digest }],
      externalReferences: [
        { type: 'vcs', url: 'https://github.com/paulmillr/noble-post-quantum' },
        { type: 'license', url: `${REPO_URL}/blob/main/protocol/vendor/noble-post-quantum-LICENSE.txt` },
      ],
      evidence: {
        occurrences: [
          { location: spec.file },
          { location: spec.typesFile },
          { location: 'protocol/vendor/noble-post-quantum-LICENSE.txt' },
        ],
      },
      properties: [
        { name: 'send:ecosystem', value: 'vendored-js' },
        { name: 'send:upstream-packages', value: spec.upstream },
      ],
    };
  });
}

function parseDockerfileBaseImages(rootDir) {
  const dockerfiles = ['deploy/container/Dockerfile', 'deploy/rust/Dockerfile'];
  const images = new Map();

  for (const relPath of dockerfiles) {
    const content = readFileSync(join(rootDir, relPath), 'utf8');
    const lines = content.split(/\r?\n/);
    lines.forEach((line, idx) => {
      const m = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)(?:\s+AS\s+\S+)?/i);
      if (!m) return;
      const ref = m[1];
      const [nameAndTag, digestPart] = ref.split('@');
      const [imageName, tag] = nameAndTag.split(':');
      const digestHex = digestPart?.startsWith('sha256:') ? digestPart.slice('sha256:'.length) : null;
      const bomRef = `container:${imageName}:${tag || 'latest'}${digestHex ? `@sha256:${digestHex.slice(0, 12)}` : ''}`;

      const occ = { location: relPath, line: idx + 1, additionalContext: line.trim() };
      if (images.has(bomRef)) {
        images.get(bomRef).evidence.occurrences.push(occ);
        return;
      }

      const purl = digestHex
        ? `pkg:oci/${encodeURIComponent(imageName)}@sha256:${digestHex}?repository_url=docker.io/library&tag=${encodeURIComponent(tag || 'latest')}`
        : `pkg:oci/${encodeURIComponent(imageName)}@${encodeURIComponent(tag || 'latest')}?repository_url=docker.io/library`;

      const comp = {
        type: 'container',
        'bom-ref': bomRef,
        name: imageName,
        version: tag || 'latest',
        purl,
        ...(digestHex ? { hashes: [{ alg: 'SHA-256', content: digestHex }] } : {}),
        evidence: { occurrences: [occ] },
        properties: [
          { name: 'send:ecosystem', value: 'oci-base-image' },
          { name: 'send:digest-pinned', value: String(Boolean(digestHex)) },
        ],
      };
      images.set(bomRef, comp);
    });
  }

  return Array.from(images.values());
}


function buildMetadata(rootMeta, bomKind, timestamp) {
  const metadata = {
    ...(timestamp ? { timestamp } : {}),
    lifecycles: [{ phase: 'build' }],
    tools: {
      components: [
        {
          type: 'application',
          'bom-ref': 'tool:sorane-send-bom-generator',
          group: '@sorane-dev',
          name: 'send-bom-generator',
          version: GENERATOR_VERSION,
          description: 'Deterministic CycloneDX 1.6 SBOM/CBOM generator for soraneSend',
        },
      ],
    },
    component: {
      type: 'application',
      'bom-ref': `pkg:github/sorane-dev/send@${rootMeta.version}`,
      group: '@sorane-dev',
      name: 'send',
      version: rootMeta.version,
      description: 'Distributed document delivery relay and client protocol',
      purl: `pkg:github/sorane-dev/send@${rootMeta.version}`,
      licenses: [{ expression: rootMeta.license }],
      externalReferences: [
        { type: 'vcs', url: REPO_URL },
        { type: 'website', url: 'https://send.sorane.dev' },
      ],
      properties: [
        { name: 'send:bom-kind', value: bomKind },
      ],
    },
  };
  return metadata;
}

function finalizeBom(bomKind, metadata, components, dependencies) {
  const sortedComponents = [...components].sort((a, b) => a['bom-ref'].localeCompare(b['bom-ref']));
  const depMap = new Map();
  for (const dep of dependencies) {
    const existing = depMap.get(dep.ref) || { ref: dep.ref, dependsOn: new Set(), provides: new Set() };
    for (const d of dep.dependsOn || []) existing.dependsOn.add(d);
    for (const p of dep.provides || []) existing.provides.add(p);
    depMap.set(dep.ref, existing);
  }
  const sortedDependencies = Array.from(depMap.values())
    .sort((a, b) => a.ref.localeCompare(b.ref))
    .map((entry) => {
      const out = { ref: entry.ref };
      if (entry.dependsOn.size > 0) out.dependsOn = Array.from(entry.dependsOn).sort();
      if (entry.provides.size > 0) out.provides = Array.from(entry.provides).sort();
      return out;
    });

  // Compute deterministic UUIDv5 serialNumber from canonical content (ignoring timestamp)
  const metaWithoutTs = { ...metadata };
  delete metaWithoutTs.timestamp;
  const canonicalForUuid = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    bomKind,
    metadata: metaWithoutTs,
    components: sortedComponents,
    dependencies: sortedDependencies,
  });

  return {
    $schema: CYCLONEDX_SCHEMA,
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: `urn:uuid:${deterministicUuidV5(canonicalForUuid)}`,
    version: 1,
    metadata,
    components: sortedComponents,
    dependencies: sortedDependencies,
  };
}

export function generateBoms(rootDir = REPO_ROOT, options = {}) {
  const timestamp = options.timestamp || null;
  const npm = parsePackageLock(rootDir);
  const cargo = parseCargoLock(rootDir);
  const vendored = buildVendoredPqcComponents(rootDir);
  const containers = parseDockerfileBaseImages(rootDir);

  const rootRef = `pkg:github/sorane-dev/send@${npm.rootMeta.version}`;

  // 1. SBOM (Software + Vendored + Container Base Images)
  const sbomComponents = [
    ...npm.components,
    ...cargo.components,
    ...vendored,
    ...containers,
  ];
  const sbomDeps = [
    {
      ref: rootRef,
      dependsOn: [
        ...npm.rootDirectRefs,
        ...cargo.workspaceRefs,
        ...vendored.map((c) => c['bom-ref']),
        ...containers.map((c) => c['bom-ref']),
      ],
    },
    ...Array.from(npm.depGraph.entries()).map(([ref, set]) => ({ ref, dependsOn: Array.from(set) })),
    ...Array.from(cargo.depGraph.entries()).map(([ref, set]) => ({ ref, dependsOn: Array.from(set) })),
  ];
  const sbom = finalizeBom('sbom', buildMetadata(npm.rootMeta, 'sbom', timestamp), sbomComponents, sbomDeps);

  // 2. CBOM (Cryptographic Assets + First-Party Crypto Modules + Vendored PQC)
  const cbomData = buildCbomPayload(rootDir, npm.rootMeta, vendored);
  const cbom = finalizeBom('cbom', buildMetadata(npm.rootMeta, 'cbom', timestamp), cbomData.components, cbomData.dependencies);

  // 3. Unified BOM (SBOM + CBOM merged without duplicate bom-refs)
  const mergedByRef = new Map();
  for (const comp of sbomComponents) {
    mergedByRef.set(comp['bom-ref'], comp);
  }
  for (const comp of cbomData.components) {
    const existing = mergedByRef.get(comp['bom-ref']);
    if (!existing) {
      mergedByRef.set(comp['bom-ref'], comp);
    } else {
      // Enrich Cargo workspace component with CBOM evidence/description while keeping SBOM hashes/purl
      mergedByRef.set(comp['bom-ref'], {
        ...existing,
        ...(comp.description ? { description: comp.description } : {}),
        ...(comp.evidence ? { evidence: comp.evidence } : {}),
      });
    }
  }
  const unifiedDeps = [...sbomDeps, ...cbomData.dependencies];
  const bom = finalizeBom(
    'sbom+cbom',
    buildMetadata(npm.rootMeta, 'sbom+cbom', timestamp),
    Array.from(mergedByRef.values()),
    unifiedDeps,
  );

  // 4. EU CRA CycloneDX 1.6 VEX (Vulnerability Exploitability eXchange)
  const vexAdvisoriesPath = join(rootDir, 'docs/security/vex-advisories.json');
  let vexVulnerabilities = [];
  if (existsSync(vexAdvisoriesPath)) {
    const parsed = JSON.parse(readFileSync(vexAdvisoriesPath, 'utf8'));
    if (Array.isArray(parsed?.vulnerabilities)) {
      vexVulnerabilities = parsed.vulnerabilities;
    }
  }
  const vexMeta = {
    ...(timestamp ? { timestamp } : {}),
    lifecycles: [{ phase: 'operations' }],
    supplier: {
      name: 'sorane.dev',
      url: ['https://send.sorane.dev'],
      contact: [
        { name: 'Security Disclosure', email: 'security@sorane.dev' },
        { name: 'Legal & Compliance', email: 'legal@sorane.dev' },
      ],
    },
    tools: buildMetadata(npm.rootMeta, 'vex', timestamp).tools,
    component: {
      ...buildMetadata(npm.rootMeta, 'vex', timestamp).component,
      externalReferences: [
        { type: 'vcs', url: REPO_URL },
        { type: 'website', url: 'https://send.sorane.dev' },
        { type: 'security-contact', url: 'https://send.sorane.dev/.well-known/security.txt' },
      ],
      properties: [
        { name: 'send:bom-kind', value: 'vex' },
        { name: 'send:sbom-serial-number', value: sbom.serialNumber },
        { name: 'send:eu-cra-security-contact', value: 'security@sorane.dev' },
        { name: 'send:eu-cra-legal-contact', value: 'legal@sorane.dev' },
      ],
    },
  };
  const vexMetaForUuid = { ...vexMeta };
  delete vexMetaForUuid.timestamp;
  const vexCanonical = JSON.stringify({
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    bomKind: 'vex',
    metadata: vexMetaForUuid,
    vulnerabilities: vexVulnerabilities,
  });
  const vex = {
    $schema: CYCLONEDX_SCHEMA,
    bomFormat: 'CycloneDX',
    specVersion: CYCLONEDX_SPEC_VERSION,
    serialNumber: `urn:uuid:${deterministicUuidV5(vexCanonical)}`,
    version: 1,
    metadata: vexMeta,
    vulnerabilities: vexVulnerabilities,
  };

  return { sbom, cbom, bom, vex };
}


function main() {
  const args = process.argv.slice(2);
  let outDir = 'bom-out';
  let writeCbom = false;
  let checkOnly = false;
  let timestamp = null;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--out-dir' && args[i + 1]) {
      outDir = args[++i];
    } else if (args[i] === '--write-cbom') {
      writeCbom = true;
    } else if (args[i] === '--check') {
      checkOnly = true;
    } else if (args[i] === '--timestamp' && args[i + 1]) {
      timestamp = args[++i];
    }
  }

  if (!timestamp && process.env.SOURCE_DATE_EPOCH) {
    const secs = Number(process.env.SOURCE_DATE_EPOCH);
    if (Number.isFinite(secs)) timestamp = new Date(secs * 1000).toISOString();
  }

  const { sbom, cbom, bom, vex } = generateBoms(REPO_ROOT, { timestamp });

  const errors = [
    ...validateCycloneDx16(sbom, REPO_ROOT).map((e) => `[sbom] ${e}`),
    ...validateCycloneDx16(cbom, REPO_ROOT).map((e) => `[cbom] ${e}`),
    ...validateCycloneDx16(bom, REPO_ROOT).map((e) => `[bom] ${e}`),
    ...validateCycloneDx16(vex, REPO_ROOT).map((e) => `[vex] ${e}`),
    ...checkCryptoAndSlsaHygiene(REPO_ROOT).map((e) => `[hygiene] ${e}`),
    ...checkCbomSourceCoverage(REPO_ROOT, cbom).map((e) => `[cbom-coverage] ${e}`),
  ];

  // Deterministic canonical CBOM (without timestamp) for checked-in drift comparison
  const canonicalCbom = timestamp ? generateBoms(REPO_ROOT, { timestamp: null }).cbom : cbom;
  const canonicalCbomJson = JSON.stringify(canonicalCbom, null, 2) + '\n';
  const checkedInCbomPath = join(REPO_ROOT, CHECKED_IN_CBOM_REL);

  if (checkOnly) {
    if (!existsSync(checkedInCbomPath)) {
      errors.push(`[drift] Checked-in CBOM missing: ${CHECKED_IN_CBOM_REL}`);
    } else {
      const actual = readFileSync(checkedInCbomPath, 'utf8');
      if (actual !== canonicalCbomJson) {
        errors.push(`[drift] ${CHECKED_IN_CBOM_REL} is out of date; run "npm run bom:update-cbom"`);
      }
    }
  }

  if (errors.length > 0) {
    console.error('BOM/CBOM/SLSA compliance check failed:');
    for (const err of errors) console.error(`  - ${err}`);
    process.exit(1);
  }

  if (!checkOnly) {
    const absOut = resolve(REPO_ROOT, outDir);
    mkdirSync(absOut, { recursive: true });
    writeFileSync(join(absOut, 'sbom.cdx.json'), JSON.stringify(sbom, null, 2) + '\n', 'utf8');
    writeFileSync(join(absOut, 'cbom.cdx.json'), JSON.stringify(cbom, null, 2) + '\n', 'utf8');
    writeFileSync(join(absOut, 'bom.cdx.json'), JSON.stringify(bom, null, 2) + '\n', 'utf8');
    writeFileSync(join(absOut, 'vex.cdx.json'), JSON.stringify(vex, null, 2) + '\n', 'utf8');
    console.log(
      `Generated CycloneDX 1.6 BOMs in ${outDir}/: ` +
      `sbom (${sbom.components.length} components), ` +
      `cbom (${cbom.components.length} components), ` +
      `bom (${bom.components.length} components), ` +
      `vex (${vex.vulnerabilities.length} vulnerabilities)`,
    );
  }

  if (writeCbom) {
    mkdirSync(dirname(checkedInCbomPath), { recursive: true });
    writeFileSync(checkedInCbomPath, canonicalCbomJson, 'utf8');
    console.log(`Updated checked-in CBOM: ${CHECKED_IN_CBOM_REL}`);
  }

  if (checkOnly) {
    const algoCount = cbom.components.filter((c) => c.cryptoProperties?.assetType === 'algorithm').length;
    const protoCount = cbom.components.filter((c) => c.cryptoProperties?.assetType === 'protocol').length;
    const matCount = cbom.components.filter((c) => c.cryptoProperties?.assetType === 'related-crypto-material').length;
    console.log(
      `OK: CycloneDX 1.6 SBOM (${sbom.components.length} components), ` +
      `CBOM (${algoCount} algorithms, ${protoCount} protocols, ${matCount} key materials), ` +
      `and SLSA workflow/Dockerfile hygiene checks passed.`,
    );
  }
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main();
}
