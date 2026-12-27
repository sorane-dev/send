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

function buildCbomPayload(rootDir, rootMeta, vendoredComponents) {
  const version = rootMeta.version;

  // First-party software modules that implement or consume cryptography
  const implComponents = [
    {
      type: 'library',
      'bom-ref': 'module:ts-protocol',
      group: '@sorane-dev',
      name: 'send-protocol-ts',
      version,
      description: 'TypeScript/WebCrypto Delivery v2 client protocol (COSE Sign-then-Encrypt, X-Wing/P-256 KEM, SLH-DSA/FN-DSA/ES256, chunked AEAD, Passkey PRF vault, OID4VP mDOC/X.509, Social Graph, Profile E delegation, alias normalization)',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts' },
          { location: 'protocol/ds5x1-profile.ts' },
          { location: 'protocol/sandbox-artifacts.ts' },
          { location: 'protocol/crypto-primitives-pure.ts' },
          { location: 'protocol/pqc-migration.ts' },
          { location: 'protocol/ml-dsa.ts' },
          { location: 'protocol/delivery-envelope.ts' },
          { location: 'protocol/delivery-verify.ts' },
          { location: 'protocol/cose-envelope.ts' },
          { location: 'protocol/delivery-receipt.ts' },
          { location: 'protocol/alias-resolver.ts' },
          { location: 'protocol/alias-vault.ts' },
          { location: 'protocol/findability.ts' },
          { location: 'protocol/oid4vp-mdoc.ts' },
          { location: 'protocol/mdoc-issuer.ts' },
          { location: 'protocol/sdjwt-issuer.ts' },
          { location: 'protocol/status-list.ts' },
          { location: 'protocol/mynumber-compliance.ts' },
          { location: 'protocol/b2b-vendor-screening.ts' },
          { location: 'protocol/bunsen-font.ts' },
          { location: 'protocol/spot-intake.ts' },
          { location: 'protocol/social-graph.ts' },
          { location: 'protocol/agent-delegation.ts' },
          { location: 'protocol/agent-oid4vp.ts' },
          { location: 'protocol/ai-assistant.ts' },
          { location: 'protocol/knowledge-pack.ts' },
          { location: 'protocol/roster.ts' },
        ],
      },
      properties: [{ name: 'send:runtime', value: 'typescript-webcrypto' }],
    },
    {
      type: 'application',
      'bom-ref': 'module:ts-worker',
      group: '@sorane-dev',
      name: 'send-relay-worker-ts',
      version,
      description: 'Cloudflare Workers / Node.js relay (receipt issuance, AWS SigV4 presign, OID4VP/SD-JWT & OIDC JWT verification, PQC/ECIES compliance audit, VAPID/HMAC webhook notifications)',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [
          { location: 'worker/delivery-relay.ts' },
          { location: 'worker/crypto-audit.ts' },
          { location: 'worker/compliance.ts' },
          { location: 'worker/s3-presign.ts' },
          { location: 'worker/vc-verifier.ts' },
          { location: 'worker/oidc-provider.ts' },
          { location: 'worker/oidc-registration.ts' },
          { location: 'worker/notification-dispatcher.ts' },
          { location: 'worker/azure-blob-store.ts' },
          { location: 'worker/cosmos-kv.ts' },
          { location: 'worker/custom-storage.ts' },
          { location: 'worker/index.ts' },
        ],
      },
      properties: [{ name: 'send:runtime', value: 'typescript-webcrypto' }],
    },
    {
      type: 'library',
      'bom-ref': `pkg:cargo/send-crypto@${version}`,
      name: 'send-crypto',
      version,
      purl: `pkg:cargo/send-crypto@${version}`,
      description: 'Rust cryptography crate (COSE_Sign1/COSE_Encrypt, X-Wing ML-KEM-768+X25519, ML-KEM-1024, ML-DSA-65/87, SLH-DSA, FN-DSA-512, Camellia/ChaCha20/AES-GCM, KMAC256, chunked AEAD, VC receipts, AWS SigV4, ISO 18013-5 mDOC, X.509 x5chain, Social Graph, Profile E delegation, agile encrypted vault)',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [
          { location: 'crates/send-crypto/src/agility.rs' },
          { location: 'crates/send-crypto/src/ds5x1_profile.rs' },
          { location: 'crates/send-crypto/src/cose.rs' },
          { location: 'crates/send-crypto/src/chunked.rs' },
          { location: 'crates/send-crypto/src/receipt.rs' },
          { location: 'crates/send-crypto/src/sigv4.rs' },
          { location: 'crates/send-crypto/src/mdoc.rs' },
          { location: 'crates/send-crypto/src/x509.rs' },
          { location: 'crates/send-crypto/src/social_graph.rs' },
          { location: 'crates/send-crypto/src/delegation.rs' },
          { location: 'crates/send-crypto/src/vault.rs' },
        ],
      },
      properties: [
        { name: 'send:ecosystem', value: 'cargo' },
        { name: 'send:runtime', value: 'rust' },
      ],
    },
    {
      type: 'library',
      'bom-ref': 'module:go-interop',
      group: '@sorane-dev',
      name: 'send-interop-go',
      version,
      description: 'Go interoperability SDK (COSE_Sign1/COSE_Encrypt, X-Wing, Camellia-256-GCM, ChaCha20-Poly1305, AESxCamellia Cascade, KMAC256, chunked AEAD, VC receipts, delegation, social graph)',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [
          { location: 'interop/go/send/agility.go' },
          { location: 'interop/go/send/cose.go' },
          { location: 'interop/go/send/chunked.go' },
          { location: 'interop/go/send/xwing.go' },
          { location: 'interop/go/send/receipt.go' },
          { location: 'interop/go/send/delegation.go' },
          { location: 'interop/go/send/social_graph.go' },
          { location: 'interop/go/send/oid4vp.go' },
          { location: 'interop/go/send/storage.go' },
          { location: 'interop/go/send/tofu.go' },
          { location: 'interop/go/send/types.go' },
        ],
      },
      properties: [
        { name: 'send:ecosystem', value: 'go' },
        { name: 'send:runtime', value: 'go' },
      ],
    },
    {
      type: 'library',
      'bom-ref': `pkg:cargo/send-crypto-ffi@${version}`,
      name: 'send-crypto-ffi',
      version,
      purl: `pkg:cargo/send-crypto-ffi@${version}`,
      description: 'UniFFI mobile cryptography bindings for iOS (Swift) and Android (Kotlin), exposing send-crypto plus ICAO 9303 NFC passport PACE/BAC reader',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [
          { location: 'crates/send-crypto-ffi/src/lib.rs' },
          { location: 'crates/send-crypto-ffi/src/passport.rs' },
        ],
      },
      properties: [
        { name: 'send:ecosystem', value: 'cargo' },
        { name: 'send:runtime', value: 'rust-uniffi' },
      ],
    },
    {
      type: 'application',
      'bom-ref': `pkg:cargo/send-relay-bin@${version}`,
      name: 'send-relay-bin',
      version,
      purl: `pkg:cargo/send-relay-bin@${version}`,
      description: 'Rust Axum relay server (COSE verification, HMAC-SHA256 webhooks, S3 SigV4, OID4VP SD-JWT verification, WebSocket/SSE)',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [{ location: 'crates/send-relay-bin/src/router.rs' }],
      },
      properties: [
        { name: 'send:ecosystem', value: 'cargo' },
        { name: 'send:runtime', value: 'rust' },
      ],
    },
    {
      type: 'application',
      'bom-ref': `pkg:cargo/send-client@${version}`,
      name: 'send-client',
      version,
      purl: `pkg:cargo/send-client@${version}`,
      description: 'Rust eDelivery CLI & client library with rustls TLS 1.3 transport',
      licenses: [{ expression: 'MIT OR Apache-2.0' }],
      evidence: {
        occurrences: [{ location: 'crates/send-client/src/lib.rs' }],
      },
      properties: [
        { name: 'send:ecosystem', value: 'cargo' },
        { name: 'send:runtime', value: 'rust' },
      ],
    },
  ];

  // Cryptographic Algorithms (CycloneDX 1.6 cryptographic-asset / algorithm)
  const algorithms = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:x-wing',
      name: 'X-Wing (ML-KEM-768 + X25519 + SHA3-256)',
      description: 'Post-quantum hybrid Key Encapsulation Mechanism combining ML-KEM-768 and X25519 via SHA3-256 combiner (COSE alg -65537). Exclusive recipient wrapping enforces Harvest-Now-Decrypt-Later (HNDL) protection.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'combiner',
          parameterSetIdentifier: 'ML-KEM-768+X25519',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 3,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-envelope.ts', symbol: 'ENCRYPTION_ALG_XWING' },
          { location: 'protocol/delivery-verify.ts', symbol: 'COSE_ALG_XWING' },
          { location: 'protocol/vendor/xwing.mjs', symbol: 'ml_kem768_x25519' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'xwing_combine' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65537' },
        { name: 'send:pqc-category', value: 'hybrid-kem' },
        { name: 'send:hndl-resistant', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ml-kem-768',
      name: 'ML-KEM-768',
      description: 'NIST FIPS 203 Module-Lattice Key Encapsulation Mechanism (parameter set 768), used as the post-quantum component of X-Wing.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.4.2',
        algorithmProperties: {
          primitive: 'kem',
          parameterSetIdentifier: '768',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/vendor/xwing.mjs', symbol: 'ml_kem768_x25519' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'MlKem768' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'FIPS-203' },
        { name: 'send:pqc-category', value: 'pqc-kem' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ml-kem-1024',
      name: 'ML-KEM-1024',
      description: 'NIST FIPS 203 / NSA CNSA 2.0 Module-Lattice Key Encapsulation Mechanism (parameter set 1024, Category 5, COSE alg -65542). Preferred over X-Wing when present in recipient manifest.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.4.3',
        algorithmProperties: {
          primitive: 'kem',
          parameterSetIdentifier: '1024',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'encapsulate', 'decapsulate'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-envelope.ts', symbol: 'ENCRYPTION_ALG_ML_KEM_1024' },
          { location: 'protocol/vendor/xwing.mjs', symbol: 'ml_kem1024' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'MlKem1024' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65542' },
        { name: 'send:standard', value: 'FIPS-203, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'pqc-kem' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:slh-dsa-sha2-128f',
      name: 'SLH-DSA-SHA2-128f',
      description: 'NIST FIPS 205 Stateless Hash-Based Digital Signature Algorithm (COSE alg -65538). Optional PQC signing algorithm supported in TypeScript protocol.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.21',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHA2-128f',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 1,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_SLH_DSA_SHA2_128F' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_SLH_DSA_SHA2_128F' },
          { location: 'protocol/vendor/slh-dsa.mjs', symbol: 'slh_dsa_sha2_128f' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'SlhDsaSha2_128fKeyPair' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65538' },
        { name: 'send:standard', value: 'FIPS-205' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:slh-dsa-shake-128f',
      name: 'SLH-DSA-SHAKE-128f',
      description: 'NIST FIPS 205 Stateless Hash-Based Digital Signature Algorithm (SHAKE256, SHA-2-free, COSE alg -65543).',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.27',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHAKE-128f',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 1,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_SLH_DSA_SHAKE_128F' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_SLH_DSA_SHAKE_128F' },
          { location: 'protocol/vendor/slh-dsa.mjs', symbol: 'slh_dsa_shake_128f' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'SlhDsaShake128fKeyPair' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65543' },
        { name: 'send:standard', value: 'FIPS-205' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:slh-dsa-sha2-256f',
      name: 'SLH-DSA-SHA2-256f',
      description: 'NIST FIPS 205 Category 5 Stateless Hash-Based Digital Signature Algorithm (SHA-256/SHA-512, COSE alg -65544). Non-lattice Cat. 5 backup and release artifact signing.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.25',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHA2-256f',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_SLH_DSA_SHA2_256F' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_SLH_DSA_SHA2_256F' },
          { location: 'protocol/vendor/slh-dsa.mjs', symbol: 'slh_dsa_sha2_256f' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'SlhDsaSha2_256fKeyPair' },
          { location: 'scripts/release-pqc-sign.mjs', symbol: 'slh_dsa_sha2_256f' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65544' },
        { name: 'send:standard', value: 'FIPS-205' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:slh-dsa-shake-256f',
      name: 'SLH-DSA-SHAKE-256f',
      description: 'NIST FIPS 205 Category 5 SHA-2-free Stateless Hash-Based Digital Signature Algorithm (SHAKE256, COSE alg -65545). Non-lattice Cat. 5 backup and release artifact signing.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.31',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'SHAKE-256f',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_SLH_DSA_SHAKE_256F' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_SLH_DSA_SHAKE_256F' },
          { location: 'protocol/vendor/slh-dsa.mjs', symbol: 'slh_dsa_shake_256f' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'SlhDsaShake256fKeyPair' },
          { location: 'scripts/release-pqc-sign.mjs', symbol: 'slh_dsa_shake_256f' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65545' },
        { name: 'send:standard', value: 'FIPS-205' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ml-dsa-65',
      name: 'ML-DSA-65',
      description: 'FIPS 204 Module-Lattice-Based Digital Signature Standard (Category 3) with RFC 9964 seed and COSE encoding (-49). Supported in both TypeScript and Rust.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.18',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '65',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 3,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/ml-dsa.ts', symbol: 'COSE_ALG_ML_DSA_65' },
          { location: 'protocol/vendor/ml-dsa.mjs', symbol: 'ml_dsa65' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'SigningKeyPair::MlDsa65' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-49' },
        { name: 'send:standard', value: 'FIPS-204, RFC 9964' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ml-dsa-87',
      name: 'ML-DSA-87',
      description: 'FIPS 204 / NSA CNSA 2.0 Module-Lattice-Based Digital Signature Standard (Category 5) with RFC 9964 32-byte seed and COSE encoding (-50). Supported in TypeScript, Cloudflare Worker relay, and Rust.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.3.19',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '87',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/ml-dsa.ts', symbol: 'COSE_ALG_ML_DSA_87' },
          { location: 'protocol/vendor/ml-dsa.mjs', symbol: 'ml_dsa87' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'SigningKeyPair::MlDsa87' },
          { location: 'worker/delivery-relay.ts', symbol: 'parseRelaySigningKeyEnv' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-50' },
        { name: 'send:standard', value: 'FIPS-204, RFC 9964, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:fn-dsa-512',
      name: 'FN-DSA-512 (Falcon-512)',
      description: 'NIST FIPS 206 (draft) FFT over NTRU-Lattice Digital Signature Algorithm (COSE alg -65539). TypeScript uses Falcon Round 3 (1281B sk, compressed variable-length sig) while Rust fn-dsa 0.4.0 uses FIPS 206 draft (1345B sk, 666B padded sig, domain separation); cross-language wire interop awaits final FIPS 206.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: '512',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 1,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_FN_DSA_512' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_FN_DSA_512' },
          { location: 'protocol/vendor/fn-dsa.mjs', symbol: 'falcon512' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'FnDsa512KeyPair' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65539' },
        { name: 'send:standard', value: 'FIPS-206-draft' },
        { name: 'send:pqc-category', value: 'pqc-signature' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'experimental-draft-divergence' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:x25519',
      name: 'X25519',
      description: 'RFC 7748 Curve25519 Diffie-Hellman key agreement, used exclusively as the classical component within X-Wing hybrid KEM.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.3.101.110',
        algorithmProperties: {
          primitive: 'key-agree',
          curve: 'Curve25519',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'keyderive'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/vendor/xwing.mjs', symbol: 'ml_kem768_x25519' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'X25519StaticSecret' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-7748' },
        { name: 'send:pqc-category', value: 'classical-hybrid-component' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:bbs-bls12-381-sha256',
      name: 'BBS-BLS12-381-SHA-256',
      description: 'W3C bbs-2023 signatures and randomized selective disclosure proofs for the synthetic age CLI.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'BBS-BLS12381-SHA-256',
          curve: 'BLS12-381',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
        },
      },
      evidence: { occurrences: [{ location: 'deploy/bbs-age/age.mjs', symbol: 'issueSyntheticBbsAge' }] },
      properties: [{ name: 'send:standard', value: 'W3C-CRD-vc-di-bbs' }],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ecdsa-p256-sha256',
      name: 'ECDSA-P256-SHA256 (ES256)',
      description: 'NIST P-256 ECDSA with SHA-256 (COSE alg -7 / JWS ES256). Default signing algorithm for COSE_Sign1 envelopes, manifests, KeySuccessionCert, W3C VC receipts, VAPID JWT, and SD-JWT key binding.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.10045.4.3.2',
        algorithmProperties: {
          primitive: 'signature',
          parameterSetIdentifier: 'P-256',
          curve: 'secp256r1',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'sign', 'verify'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-verify.ts', symbol: 'SIGNING_ALG_ES256' },
          { location: 'protocol/delivery-receipt.ts', symbol: 'signCoseSign1WithP256' },
          { location: 'protocol/oid4vp-mdoc.ts', symbol: 'verifyMdocDeviceResponse' },
          { location: 'protocol/social-graph.ts', symbol: 'signChannelInvitation' },
          { location: 'worker/delivery-relay.ts', symbol: 'ECDSA' },
          { location: 'worker/notification-dispatcher.ts', symbol: 'buildVapidAuthorization' },
          { location: 'worker/vc-verifier.ts', symbol: 'ES256' },
          { location: 'worker/oidc-provider.ts', symbol: 'ES256' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'Es256SigningKeyPair' },
          { location: 'crates/send-crypto/src/receipt.rs', symbol: 'issue_receipt_credential' },
          { location: 'crates/send-crypto/src/mdoc.rs', symbol: 'verify_mdoc_device_response' },
          { location: 'crates/send-crypto/src/x509.rs', symbol: 'verify_x5chain_to_iaca' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-7' },
        { name: 'send:pqc-category', value: 'classical-migration-candidate' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:ecdh-es-p256',
      name: 'ECDH-ES-P256 (ECDH-ES+HKDF-256)',
      description: 'NIST P-256 Ephemeral-Static ECDH key agreement (COSE alg -29). Legacy/fallback KEM used only when recipient manifest lacks an X-Wing key; never co-wrapped with X-Wing to preserve HNDL security.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.10045.3.1.7',
        algorithmProperties: {
          primitive: 'key-agree',
          parameterSetIdentifier: 'P-256',
          curve: 'secp256r1',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'keyderive'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/cose-envelope.ts', symbol: 'ALG_ECDH_ES_HKDF_256' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'ENCRYPTION_ALG_ECDH_P256' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'COSE_ALG_ECDH_ES_HKDF_256' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-29' },
        { name: 'send:pqc-category', value: 'classical-fallback-only' },
        { name: 'send:hndl-resistant', value: 'false' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:rsassa-pkcs1v15-sha256',
      name: 'RSASSA-PKCS1-v1_5-SHA256 (RS256)',
      description: 'RSA PKCS#1 v1.5 with SHA-256 signature verification (verify-only) for external OIDC Identity Providers and Verifiable Credential issuers.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.113549.1.1.11',
        algorithmProperties: {
          primitive: 'signature',
          padding: 'pkcs1v15',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['verify'],
          classicalSecurityLevel: 112,
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: {
        occurrences: [
          { location: 'worker/oidc-provider.ts', symbol: 'RSASSA-PKCS1-v1_5' },
          { location: 'worker/vc-verifier.ts', symbol: 'RSASSA-PKCS1-v1_5' },
        ],
      },
      properties: [
        { name: 'send:usage-scope', value: 'external-issuer-verify-only' },
        { name: 'send:pqc-category', value: 'classical-external-compat' },
        { name: 'send:rust-parity', value: 'typescript-only' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:aes-256-gcm',
      name: 'AES-256-GCM',
      description: '256-bit AES in Galois/Counter Mode AEAD (COSE alg 3, 96-bit IV, 128-bit authentication tag). Used for COSE content encryption, KEK wrapping, single & chunked blob encryption, and local vault wrapping.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.1.46',
        algorithmProperties: {
          primitive: 'ae',
          parameterSetIdentifier: '256',
          mode: 'gcm',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keygen', 'encrypt', 'decrypt', 'tag'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/cose-envelope.ts', symbol: 'AES-GCM' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'COSE_ALG_A256GCM' },
          { location: 'protocol/findability.ts', symbol: 'wrapVaultWithPrfSecret' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'Aes256Gcm' },
          { location: 'crates/send-crypto/src/chunked.rs', symbol: 'ChunkEncryptor' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '3' },
        { name: 'send:pqc-category', value: 'quantum-safe-symmetric' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:sha-256',
      name: 'SHA-256',
      description: 'NIST FIPS 180-4 SHA-256 hash function. Used for did:jwk key_hash, envelope_id content addressing, blob_id / plain_sha256 integrity, SD-JWT disclosure & sd_hash, AWS SigV4 payload hashing, and rate-limit IP hashing.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.1',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/cose-envelope.ts', symbol: 'sha256Hex' },
          { location: 'protocol/delivery-client.ts', symbol: 'SHA-256' },
          { location: 'protocol/receipt-bundle.ts', symbol: 'computeReceiptBundleSha256' },
          { location: 'worker/s3-presign.ts', symbol: 'sha256Hex' },
          { location: 'worker/vc-verifier.ts', symbol: 'sd_hash' },
          { location: 'worker/index.ts', symbol: 'SHA-256' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'key_hash_from_did' },
          { location: 'crates/send-crypto/src/chunked.rs', symbol: 'Sha256' },
          { location: 'crates/send-crypto/src/sigv4.rs', symbol: 'Sha256' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'FIPS-180-4' },
        { name: 'send:pqc-category', value: 'quantum-safe-hash' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:sha-384',
      name: 'SHA-384',
      description: 'NIST FIPS 180-4 / NSA CNSA 2.0 SHA-384 hash function for CNSA 2.0 TaggedDigest and HKDF-SHA384 key derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.2',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '384',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 192,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'HASH_ALG_SHA384' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'HashAlg::Sha384' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'FIPS-180-4, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'quantum-safe-hash' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:sha-512',
      name: 'SHA-512',
      description: 'NIST FIPS 180-4 / NSA CNSA 2.0 SHA-512 hash function for CNSA 2.0 TaggedDigest and HKDF-SHA512 key derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.3',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '512',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'HASH_ALG_SHA512' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'HashAlg::Sha512' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'FIPS-180-4, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'quantum-safe-hash' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:sha3-256',
      name: 'SHA3-256',
      description: 'NIST FIPS 202 Keccak SHA3-256 hash function used as the X-Wing KEM combiner with domain label "\\./^\\\\".',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.8',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 128,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/vendor/xwing.mjs', symbol: 'ml_kem768_x25519' },
          { location: 'protocol/crypto-agility.ts', symbol: 'sha3_256' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'Sha3_256' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'FIPS-202' },
        { name: 'send:pqc-category', value: 'quantum-safe-hash' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:camellia-256-gcm',
      name: 'Camellia-256-GCM',
      description: 'RFC 3713 / ISO/IEC 18033-3 / CRYPTREC 256-bit Camellia Feistel block cipher in NIST SP 800-38D GCM mode (COSE private-use alg -65540, and SPN x Feistel cascade -65541). PoC software implementation providing structural diversity alongside AES-256-GCM.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.392.200011.61.1.1.1.4',
        algorithmProperties: {
          primitive: 'ae',
          parameterSetIdentifier: '256',
          mode: 'gcm',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'camellia256GcmEncrypt' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'camellia256_gcm_encrypt' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '-65540' },
        { name: 'send:standard', value: 'RFC-3713' },
        { name: 'send:pqc-category', value: 'quantum-safe-symmetric' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:chacha20-poly1305',
      name: 'ChaCha20-Poly1305',
      description: 'RFC 8439 ChaCha20-Poly1305 ARX stream AEAD (COSE alg 24). Non-block-cipher alternative for symmetric cryptographic agility.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.113549.1.9.16.3.18',
        algorithmProperties: {
          primitive: 'ae',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['encrypt', 'decrypt', 'tag'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'chacha20Poly1305Encrypt' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'AeadAlg::ChaCha20Poly1305' },
        ],
      },
      properties: [
        { name: 'send:cose-alg', value: '24' },
        { name: 'send:standard', value: 'RFC-8439' },
        { name: 'send:pqc-category', value: 'quantum-safe-symmetric' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:kmac256',
      name: 'KMAC256',
      description: 'NIST SP 800-185 KMAC256 Keccak-based PRF/KDF used for SHA-3-only KEK derivation and AES x Camellia cascade subkey expansion.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '2.16.840.1.101.3.4.2.20',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive', 'tag'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'kmac256' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'kmac256' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'NIST-SP-800-185' },
        { name: 'send:pqc-category', value: 'quantum-safe-kdf' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:hkdf-sha3-256',
      name: 'HKDF-SHA3-256',
      description: 'RFC 5869 HKDF instantiated with HMAC-SHA3-256 for SHA-3-only KEK derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'hkdfSha3_256' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'KdfAlg::HkdfSha3_256' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-5869' },
        { name: 'send:pqc-category', value: 'quantum-safe-kdf' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:rust-parity', value: 'primitive-verified' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:hmac-sha256',
      name: 'HMAC-SHA256',
      description: 'RFC 2104 HMAC with SHA-256. Used for AWS SigV4 request/URL signing, CloudEvents webhook HMAC signatures, and tenant-peppered blind person alias derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.113549.2.9',
        algorithmProperties: {
          primitive: 'mac',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['tag', 'verify'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/alias-resolver.ts', symbol: 'derivePersonBlindAlias' },
          { location: 'worker/s3-presign.ts', symbol: 'hmacSha256' },
          { location: 'worker/notification-dispatcher.ts', symbol: 'signWebhookHmac' },
          { location: 'crates/send-crypto/src/sigv4.rs', symbol: 'HmacSha256' },
          { location: 'crates/send-relay-bin/src/router.rs', symbol: 'Hmac::<Sha256>' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-2104' },
        { name: 'send:pqc-category', value: 'quantum-safe-mac' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:hkdf-sha256',
      name: 'HKDF-SHA256',
      description: 'RFC 5869 HKDF with SHA-256. Used for COSE KEK derivation (info: "sorane.delivery.kek.v2") and WebAuthn Passkey PRF vault key derivation (info: "sorane.send.vault.wrap.v1").',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '256',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/cose-envelope.ts', symbol: 'HKDF' },
          { location: 'protocol/delivery-envelope.ts', symbol: 'HKDF' },
          { location: 'protocol/findability.ts', symbol: 'deriveAesKeyFromPrf' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'derive_kek' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-5869' },
        { name: 'send:pqc-category', value: 'quantum-safe-kdf' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:hkdf-sha384',
      name: 'HKDF-SHA384',
      description: 'RFC 5869 / NSA CNSA 2.0 HKDF with SHA-384 (COSE KDF ID 4) for CNSA 2.0 KEK derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '384',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'KDF_ALG_HKDF_SHA384' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'KdfAlg::HkdfSha384' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-5869, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'quantum-safe-kdf' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:hkdf-sha512',
      name: 'HKDF-SHA512',
      description: 'RFC 5869 / NSA CNSA 2.0 HKDF with SHA-512 (COSE KDF ID 5) for CNSA 2.0 KEK derivation.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '512',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/crypto-agility.ts', symbol: 'KDF_ALG_HKDF_SHA512' },
          { location: 'crates/send-crypto/src/agility.rs', symbol: 'KdfAlg::HkdfSha512' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-5869, CNSA-2.0' },
        { name: 'send:pqc-category', value: 'quantum-safe-kdf' },
        { name: 'send:agility-scope', value: 'protocol-agile' },
        { name: 'send:cnsa2-approved', value: 'true' },
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:pbkdf2-hmac-sha256',
      name: 'PBKDF2-HMAC-SHA256',
      description: 'RFC 8018 PBKDF2 with HMAC-SHA256 (310,000 iterations, 128-bit random salt). Fallback passphrase KDF for PWA local vault wrapping when WebAuthn PRF is unavailable.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.2.840.113549.1.5.12',
        algorithmProperties: {
          primitive: 'kdf',
          parameterSetIdentifier: '310000',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['keyderive'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 2,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/findability.ts', symbol: 'deriveAesKeyFromPassphrase' },
        ],
      },
      properties: [
        { name: 'send:standard', value: 'RFC-8018' },
        { name: 'send:iterations', value: '310000' },
        { name: 'send:usage-scope', value: 'webauthn-prf-fallback-only' },
        { name: 'send:rust-parity', value: 'typescript-only' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:os-csprng',
      name: 'OS-CSPRNG (WebCrypto getRandomValues / Rust OsRng)',
      description: 'Platform cryptographic random number generator used for key generation, 256-bit CEK/blob keys, 96-bit GCM nonces, 64-bit chunk nonce prefixes, salts, and auth challenges.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive: 'drbg',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['generate'],
          classicalSecurityLevel: 256,
          nistQuantumSecurityLevel: 5,
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/cose-envelope.ts', symbol: 'crypto.getRandomValues' },
          { location: 'protocol/delivery-client.ts', symbol: 'crypto.getRandomValues' },
          { location: 'protocol/findability.ts', symbol: 'crypto.getRandomValues' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'OsRng' },
          { location: 'crates/send-crypto/src/chunked.rs', symbol: 'OsRng' },
        ],
      },
      properties: [
        { name: 'send:rust-parity', value: 'full' },
      ],
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:alg:sha-1-websocket-rfc6455',
      name: 'SHA-1 (RFC 6455 WebSocket Handshake Only)',
      description: 'Non-security SHA-1 used by the RFC 6455 Sec-WebSocket-Accept handshake inside transitive WebSocket libraries (tungstenite / ws). Prohibited in all first-party soraneSend cryptographic code.',
      cryptoProperties: {
        assetType: 'algorithm',
        oid: '1.3.14.3.2.26',
        algorithmProperties: {
          primitive: 'hash',
          parameterSetIdentifier: '160',
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          cryptoFunctions: ['digest'],
          classicalSecurityLevel: 61,
          nistQuantumSecurityLevel: 0,
        },
      },
      evidence: {
        occurrences: [
          { location: 'Cargo.lock', symbol: 'tungstenite -> sha1' },
          { location: 'package-lock.json', symbol: 'ws' },
        ],
      },
      properties: [
        { name: 'send:usage-scope', value: 'transitive-rfc6455-non-security' },
        { name: 'send:first-party-prohibited', value: 'true' },
      ],
    },
    ...[
      ['sha-1', 'SHA-1', 'hash', ['digest'], {}],
      ['tdes-cbc', 'Two-key Triple DES-CBC', 'block-cipher', ['encrypt', 'decrypt'], { mode: 'cbc' }],
      ['retail-mac', 'ISO 9797-1 Retail MAC', 'mac', ['tag', 'verify'], {}],
      ['aes-cbc', 'AES-CBC (128/192/256)', 'block-cipher', ['encrypt', 'decrypt'], { mode: 'cbc' }],
      ['aes-cmac', 'AES-CMAC (128/192/256)', 'mac', ['tag', 'verify'], {}],
      ['dh', 'PACE DH (RFC 5114 groups)', 'key-agree', ['keygen', 'keyderive'], {}],
      ['ecdh', 'PACE ECDH (NIST and Brainpool curves)', 'key-agree', ['keygen', 'keyderive'], {}],
    ].map(([id, name, primitive, cryptoFunctions, properties]) => ({
      type: 'cryptographic-asset',
      'bom-ref': `crypto:alg:passport-${id}`,
      name,
      description: 'ICAO Doc 9303 Part 11 passport chip access and secure messaging via passauf.',
      cryptoProperties: {
        assetType: 'algorithm',
        algorithmProperties: {
          primitive,
          cryptoFunctions,
          executionEnvironment: 'software-plain-ram',
          implementationPlatform: 'generic',
          ...properties,
        },
      },
      evidence: { occurrences: [{ location: 'crates/vendor/passauf/src' }] },
    })),
  ];

  // Cryptographic Protocols (CycloneDX 1.6 cryptographic-asset / protocol)
  const protocols = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:icao-9303-passport-access',
      name: 'ICAO 9303 Passport BAC / PACE and Secure Messaging',
      description: 'MRZ-based access to DG1 on an NFC passport chip. BAC is available when EF.CardAccess is absent.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          cryptoRefArray: [
            'crypto:alg:passport-sha-1',
            'crypto:alg:sha-256',
            'crypto:alg:passport-tdes-cbc',
            'crypto:alg:passport-retail-mac',
            'crypto:alg:passport-aes-cbc',
            'crypto:alg:passport-aes-cmac',
            'crypto:alg:passport-dh',
            'crypto:alg:passport-ecdh',
          ],
        },
      },
      evidence: {
        occurrences: [{ location: 'crates/send-crypto-ffi/src/passport.rs', symbol: 'read_passport_dg1' }],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:cose-sign-then-encrypt-v2',
      name: 'soraneSend COSE Sign-then-Encrypt v2 (RFC 9052)',
      description: 'End-to-end authenticated encryption combining COSE_Sign1 (tag 18) inside COSE_Encrypt (tag 96) with X-Wing exclusive HNDL-safe CEK wrapping or P-256 classical fallback.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '2.0',
          cryptoRefArray: [
            'crypto:alg:x-wing',
            'crypto:alg:ml-kem-768',
            'crypto:alg:x25519',
            'crypto:alg:sha3-256',
            'crypto:alg:ecdh-es-p256',
            'crypto:alg:ecdsa-p256-sha256',
            'crypto:alg:slh-dsa-sha2-128f',
            'crypto:alg:fn-dsa-512',
            'crypto:alg:hkdf-sha256',
            'crypto:alg:aes-256-gcm',
            'crypto:alg:sha-256',
            'crypto:alg:os-csprng',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-envelope.ts' },
          { location: 'protocol/delivery-verify.ts' },
          { location: 'crates/send-crypto/src/cose.rs' },
          { location: 'docs/design/distributed-document-delivery.md' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:chunked-streaming-aead-v1',
      name: 'Send Chunked Streaming AEAD Blob Protocol v1',
      description: 'Constant-memory chunked AES-256-GCM encryption with deterministic (nonce_prefix || chunk_index) IVs, per-chunk AAD binding (doc_id, chunk_index, is_last), and dual SHA-256 ciphertext/plaintext verification.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '1.0',
          cryptoRefArray: [
            'crypto:alg:aes-256-gcm',
            'crypto:alg:sha-256',
            'crypto:alg:os-csprng',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-client.ts' },
          { location: 'crates/send-crypto/src/chunked.rs' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:w3c-vc-cose-receipt-v2',
      name: 'W3C Verifiable Credentials v2.0 (CoseSign1Proof2024)',
      description: 'Three-tier eDelivery receipt credentials (SubmissionReceipt, RelayDeliveryReceipt, RecipientReceipt) signed with COSE_Sign1 over canonical JSON.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '2.0',
          cryptoRefArray: [
            'crypto:alg:ecdsa-p256-sha256',
            'crypto:alg:sha-256',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-receipt.ts' },
          { location: 'crates/send-crypto/src/receipt.rs' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:oid4vp-sd-jwt-oidc',
      name: 'OID4VP / SD-JWT VC & OIDC ID Token Verification',
      description: 'Verification of external OIDC ID tokens and OID4VP SD-JWT / JWT-VC presentations with kb+jwt holder binding, replay/audience/nonce validation, and disclosure SHA-256 digests.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '1.0',
          cryptoRefArray: [
            'crypto:alg:ecdsa-p256-sha256',
            'crypto:alg:rsassa-pkcs1v15-sha256',
            'crypto:alg:sha-256',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/oid4vp-mdoc.ts' },
          { location: 'worker/vc-verifier.ts' },
          { location: 'worker/oidc-provider.ts' },
          { location: 'crates/send-crypto/src/mdoc.rs' },
          { location: 'crates/send-crypto/src/x509.rs' },
          { location: 'crates/send-relay-core/src/directory.rs' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:webauthn-prf-vault-v1',
      name: 'WebAuthn Passkey PRF / Passphrase Vault Wrapping v1',
      description: 'Client-side local key vault encryption using WebAuthn PRF secret + HKDF-SHA256 (preferred) or PBKDF2-HMAC-SHA256 (310,000 iterations fallback) with AES-256-GCM.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '1.0',
          cryptoRefArray: [
            'crypto:alg:hkdf-sha256',
            'crypto:alg:pbkdf2-hmac-sha256',
            'crypto:alg:aes-256-gcm',
            'crypto:alg:os-csprng',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/findability.ts', symbol: 'WrappedVaultEnvelope' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:aws-sigv4',
      name: 'AWS Signature Version 4 (AWS4-HMAC-SHA256)',
      description: 'Zero-dependency S3/R2/MinIO/GCS/OCI presigned URL and authenticated request signer.',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'other',
          version: '4',
          cryptoRefArray: [
            'crypto:alg:hmac-sha256',
            'crypto:alg:sha-256',
          ],
        },
      },
      evidence: {
        occurrences: [
          { location: 'worker/s3-presign.ts' },
          { location: 'crates/send-crypto/src/sigv4.rs' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:proto:tls-1.3',
      name: 'TLS 1.3 Transport Security (rustls / Web Fetch)',
      description: 'Transport-layer encryption for relay HTTP/WebSocket endpoints, outbound webhooks, S3 presigned transfers, and WebFinger/Well-Known discovery (rustls in Rust client/relay, platform TLS in Workers/Node/Browser).',
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          version: '1.3',
        },
      },
      evidence: {
        occurrences: [
          { location: 'crates/send-client/Cargo.toml', symbol: 'rustls-tls' },
          { location: 'crates/send-relay-bin/Cargo.toml', symbol: 'rustls-tls' },
          { location: 'crates/send-relay-core/src/ssrf.rs', symbol: 'validate_notification_url' },
        ],
      },
    },
  ];

  // Related Cryptographic Material classes (CycloneDX 1.6 cryptographic-asset / related-crypto-material)
  const cryptoMaterials = [
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:material:root-signing-key',
      name: 'Root Identity Signing Private Key (did:jwk)',
      description: 'User/organization long-term identity private key (ES256 P-256 default, optional SLH-DSA-SHA2-128f or FN-DSA-512), rotatable via KeySuccessionCert and encrypted at rest by WebAuthn PRF/PBKDF2 vault.',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'private-key',
          state: 'active',
          algorithmRef: 'crypto:alg:ecdsa-p256-sha256',
          size: 256,
          format: 'JWK',
          securedBy: {
            mechanism: 'Software-Wrapped-Vault (WebAuthn PRF HKDF-SHA256 / PBKDF2-SHA256 + AES-256-GCM)',
            algorithmRef: 'crypto:alg:aes-256-gcm',
          },
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-envelope.ts' },
          { location: 'protocol/findability.ts' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'Es256SigningKeyPair' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:material:recipient-encryption-key',
      name: 'Recipient Encryption Private Key (X-Wing / P-256)',
      description: 'Per-device/recipient decapsulation private key (X-Wing ML-KEM-768+X25519 preferred, P-256 fallback). Zeroized on drop in Rust.',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'private-key',
          state: 'active',
          algorithmRef: 'crypto:alg:x-wing',
          format: 'JWK',
          securedBy: {
            mechanism: 'Software-Wrapped-Vault + Rust ZeroizeOnDrop',
            algorithmRef: 'crypto:alg:aes-256-gcm',
          },
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-envelope.ts' },
          { location: 'crates/send-crypto/src/cose.rs', symbol: 'EncryptionPrivateKey' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:material:cek-and-blob-key',
      name: 'Ephemeral Content Encryption Key (CEK) & Blob Symmetric Key',
      description: 'Freshly generated 256-bit random AES-256-GCM symmetric key per COSE envelope and per encrypted blob, wrapped to recipients via X-Wing/ECDH KEK and zeroized after use in Rust.',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'secret-key',
          state: 'active',
          algorithmRef: 'crypto:alg:aes-256-gcm',
          size: 256,
          format: 'raw',
        },
      },
      evidence: {
        occurrences: [
          { location: 'protocol/delivery-client.ts' },
          { location: 'crates/send-crypto/src/chunked.rs', symbol: 'BlobSymmetricKey' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:material:relay-receipt-issuer-key',
      name: 'Relay Receipt Issuer Signing Key (ES256 / ML-DSA-65 / ML-DSA-87)',
      description: 'Relay-managed signing private key (ES256, ML-DSA-65, or CNSA 2.0 ML-DSA-87) persisted in Cloudflare Durable Object / SQLite storage or injected via RELAY_SIGNING_KEY_JWK for issuing SubmissionReceiptCredential and RelayDeliveryReceiptCredential.',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'private-key',
          state: 'active',
          algorithmRef: 'crypto:alg:ecdsa-p256-sha256',
          size: 256,
          format: 'JWK',
        },
      },
      evidence: {
        occurrences: [
          { location: 'worker/delivery-relay.ts' },
          { location: 'crates/send-crypto/src/receipt.rs' },
        ],
      },
    },
    {
      type: 'cryptographic-asset',
      'bom-ref': 'crypto:material:hmac-and-s3-secrets',
      name: 'S3 SigV4 / Webhook / Alias Pepper Shared Secrets',
      description: 'Deployment-configured secrets for AWS SigV4 presigning, CloudEvents webhook HMAC-SHA256, and tenant blind alias pepper. Protected via Rust ZeroizeOnDrop.',
      cryptoProperties: {
        assetType: 'related-crypto-material',
        relatedCryptoMaterialProperties: {
          type: 'secret-key',
          state: 'active',
          algorithmRef: 'crypto:alg:hmac-sha256',
          format: 'raw',
        },
      },
      evidence: {
        occurrences: [
          { location: 'crates/send-crypto/src/sigv4.rs', symbol: 'S3PresignConfig' },
          { location: 'worker/s3-presign.ts' },
          { location: 'worker/notification-dispatcher.ts' },
          { location: 'protocol/alias-resolver.ts' },
        ],
      },
    },
  ];

  // CycloneDX 1.6 dependency + provides relationships
  const dependencies = [
    {
      ref: `pkg:github/sorane-dev/send@${version}`,
      dependsOn: [
        'module:ts-protocol',
        'module:ts-worker',
        `pkg:cargo/send-crypto@${version}`,
        `pkg:cargo/send-crypto-ffi@${version}`,
        `pkg:cargo/send-relay-bin@${version}`,
        `pkg:cargo/send-client@${version}`,
        'crypto:proto:cose-sign-then-encrypt-v2',
        'crypto:proto:chunked-streaming-aead-v1',
        'crypto:proto:w3c-vc-cose-receipt-v2',
        'crypto:proto:oid4vp-sd-jwt-oidc',
        'crypto:alg:bbs-bls12-381-sha256',
        'crypto:proto:webauthn-prf-vault-v1',
        'crypto:proto:icao-9303-passport-access',
        'crypto:proto:aws-sigv4',
        'crypto:proto:tls-1.3',
      ],
    },
    {
      ref: 'module:ts-protocol',
      dependsOn: [
        'vendor:noble-xwing',
        'vendor:noble-slh-dsa',
        'vendor:noble-fn-dsa',
        'vendor:noble-ml-dsa',
        'crypto:alg:ml-dsa-65',
        'crypto:alg:ml-dsa-87',
        'crypto:alg:ml-kem-1024',
        'crypto:alg:x-wing',
        'crypto:alg:slh-dsa-sha2-128f',
        'crypto:alg:fn-dsa-512',
        'crypto:alg:ecdsa-p256-sha256',
        'crypto:alg:ecdh-es-p256',
        'crypto:alg:aes-256-gcm',
        'crypto:alg:sha-256',
        'crypto:alg:sha-384',
        'crypto:alg:sha-512',
        'crypto:alg:hmac-sha256',
        'crypto:alg:hkdf-sha256',
        'crypto:alg:hkdf-sha384',
        'crypto:alg:hkdf-sha512',
        'crypto:alg:pbkdf2-hmac-sha256',
        'crypto:alg:os-csprng',
        'crypto:material:root-signing-key',
        'crypto:material:recipient-encryption-key',
        'crypto:material:cek-and-blob-key',
      ],
      provides: [
        'crypto:proto:cose-sign-then-encrypt-v2',
        'crypto:proto:chunked-streaming-aead-v1',
        'crypto:proto:w3c-vc-cose-receipt-v2',
        'crypto:proto:webauthn-prf-vault-v1',
      ],
    },
    {
      ref: 'module:ts-worker',
      dependsOn: [
        'module:ts-protocol',
        'crypto:alg:ml-dsa-65',
        'crypto:alg:ml-dsa-87',
        'crypto:alg:ecdsa-p256-sha256',
        'crypto:alg:rsassa-pkcs1v15-sha256',
        'crypto:alg:sha-256',
        'crypto:alg:hmac-sha256',
        'crypto:alg:os-csprng',
        'crypto:alg:sha-1-websocket-rfc6455',
        'crypto:material:relay-receipt-issuer-key',
        'crypto:material:hmac-and-s3-secrets',
      ],
      provides: [
        'crypto:proto:oid4vp-sd-jwt-oidc',
        'crypto:proto:aws-sigv4',
        'crypto:proto:tls-1.3',
      ],
    },
    {
      ref: 'vendor:noble-xwing',
      provides: ['crypto:alg:x-wing', 'crypto:alg:ml-kem-768', 'crypto:alg:ml-kem-1024', 'crypto:alg:x25519', 'crypto:alg:sha3-256'],
    },
    {
      ref: 'vendor:noble-slh-dsa',
      provides: [
        'crypto:alg:slh-dsa-sha2-128f',
        'crypto:alg:slh-dsa-shake-128f',
        'crypto:alg:slh-dsa-sha2-256f',
        'crypto:alg:slh-dsa-shake-256f',
      ],
    },
    {
      ref: 'vendor:noble-ml-dsa',
      provides: ['crypto:alg:ml-dsa-65', 'crypto:alg:ml-dsa-87'],
    },
    {
      ref: 'vendor:noble-fn-dsa',
      provides: ['crypto:alg:fn-dsa-512'],
    },
    {
      ref: `pkg:cargo/send-crypto@${version}`,
      dependsOn: [
        'crypto:alg:ml-dsa-65',
        'crypto:alg:ml-dsa-87',
        'crypto:alg:ml-kem-1024',
        'crypto:alg:x-wing',
        'crypto:alg:ml-kem-768',
        'crypto:alg:x25519',
        'crypto:alg:sha3-256',
        'crypto:alg:ecdsa-p256-sha256',
        'crypto:alg:ecdh-es-p256',
        'crypto:alg:aes-256-gcm',
        'crypto:alg:sha-256',
        'crypto:alg:sha-384',
        'crypto:alg:sha-512',
        'crypto:alg:hmac-sha256',
        'crypto:alg:hkdf-sha256',
        'crypto:alg:hkdf-sha384',
        'crypto:alg:hkdf-sha512',
        'crypto:alg:os-csprng',
        'crypto:material:root-signing-key',
        'crypto:material:recipient-encryption-key',
        'crypto:material:cek-and-blob-key',
        'crypto:material:hmac-and-s3-secrets',
      ],
      provides: [
        'crypto:proto:cose-sign-then-encrypt-v2',
        'crypto:proto:chunked-streaming-aead-v1',
        'crypto:proto:w3c-vc-cose-receipt-v2',
        'crypto:proto:aws-sigv4',
      ],
    },
    {
      ref: `pkg:cargo/send-crypto-ffi@${version}`,
      dependsOn: [
        `pkg:cargo/send-crypto@${version}`,
        'crypto:proto:icao-9303-passport-access',
      ],
      provides: [
        'crypto:proto:icao-9303-passport-access',
      ],
    },
    {
      ref: `pkg:cargo/send-relay-bin@${version}`,
      dependsOn: [
        `pkg:cargo/send-crypto@${version}`,
        'crypto:alg:hmac-sha256',
        'crypto:alg:sha-256',
        'crypto:alg:sha-1-websocket-rfc6455',
        'crypto:material:relay-receipt-issuer-key',
        'crypto:material:hmac-and-s3-secrets',
        'crypto:proto:tls-1.3',
      ],
    },
    {
      ref: `pkg:cargo/send-client@${version}`,
      dependsOn: [
        `pkg:cargo/send-crypto@${version}`,
        'crypto:proto:cose-sign-then-encrypt-v2',
        'crypto:proto:chunked-streaming-aead-v1',
        'crypto:proto:tls-1.3',
      ],
    },
    {
      ref: 'crypto:alg:x-wing',
      dependsOn: ['crypto:alg:ml-kem-768', 'crypto:alg:x25519', 'crypto:alg:sha3-256'],
    },
    {
      ref: 'crypto:alg:hmac-sha256',
      dependsOn: ['crypto:alg:sha-256'],
    },
    {
      ref: 'crypto:alg:hkdf-sha256',
      dependsOn: ['crypto:alg:hmac-sha256', 'crypto:alg:sha-256'],
    },
    {
      ref: 'crypto:alg:pbkdf2-hmac-sha256',
      dependsOn: ['crypto:alg:hmac-sha256', 'crypto:alg:sha-256'],
    },
    {
      ref: 'crypto:alg:ecdsa-p256-sha256',
      dependsOn: ['crypto:alg:sha-256'],
    },
    {
      ref: 'crypto:alg:rsassa-pkcs1v15-sha256',
      dependsOn: ['crypto:alg:sha-256'],
    },
  ];

  const allComponents = [
    ...implComponents,
    ...vendoredComponents,
    ...algorithms,
    ...protocols,
    ...cryptoMaterials,
  ].map(enrichDs5x1CbomComponent);

  return { components: allComponents, dependencies };
}

function mergeProps(existing, additions) {
  const map = new Map();
  for (const p of existing || []) map.set(p.name, p.value);
  for (const [k, v] of Object.entries(additions)) {
    if (!map.has(k) && v !== undefined && v !== null) {
      map.set(k, String(v));
    }
  }
  return Array.from(map.entries()).map(([name, value]) => ({ name, value }));
}

const PROFILE_ALG_TO_CBOM_REF = {
  'X-Wing': 'crypto:alg:x-wing',
  'ML-KEM-1024': 'crypto:alg:ml-kem-1024',
  'ML-DSA-65': 'crypto:alg:ml-dsa-65',
  'ML-DSA-87': 'crypto:alg:ml-dsa-87',
  'AES-256-GCM': 'crypto:alg:aes-256-gcm',
  'ChaCha20-Poly1305': 'crypto:alg:chacha20-poly1305',
  'Camellia-256-GCM': 'crypto:alg:camellia-256-gcm',
  ES256: 'crypto:alg:ecdsa-p256-sha256',
  'ECDH-ES+HKDF-256': 'crypto:alg:ecdh-es-p256',
  RS256: 'crypto:alg:rsassa-pkcs1v15-sha256',
  'SLH-DSA-SHA2-128f': 'crypto:alg:slh-dsa-sha2-128f',
  'FN-DSA-512': 'crypto:alg:fn-dsa-512',
};

const CBOM_REF_TO_PROFILE_ALG = Object.fromEntries(
  Object.entries(PROFILE_ALG_TO_CBOM_REF).map(([alg, ref]) => [ref, alg]),
);

const COMPAT_PROFILE_JSON = JSON.parse(
  readFileSync(join(REPO_ROOT, 'docs/schemas/crypto-profile-compat-default.json'), 'utf8'),
);
const GOV_PROFILE_JSON = JSON.parse(
  readFileSync(join(REPO_ROOT, 'docs/schemas/crypto-profile-gov-pqc-2027.json'), 'utf8'),
);

function enrichDs5x1CbomComponent(comp) {
  const ref = comp['bom-ref'] || '';
  if (comp.type !== 'cryptographic-asset') {
    if (comp.properties?.some((p) => p.name === 'send:ecosystem' && p.value === 'vendored-js')) {
      return {
        ...comp,
        properties: mergeProps(comp.properties, { 'ca:vendored-library': 'true' }),
      };
    }
    return comp;
  }

  const cp = comp.cryptoProperties || {};
  const assetType = cp.assetType;

  // Common CA-INV-02(4)/(5)/(6) defaults overridable per asset
  const commonDefaults = {
    'ca:data-confidentiality-period': 'medium-term-10y',
    'ca:data-retention-period': '7-years',
    'ca:post-hoc-verification': 'true',
    'ca:modifiability': 'profile-configurable',
    'ca:externally-fixed': 'false',
    'ca:exception-candidate': 'false',
    'ca:impl-status:ts-web': 'supported',
    'ca:impl-status:ts-worker': 'supported',
    'ca:impl-status:rust': 'supported',
    'ca:impl-status:mobile-ffi': 'supported',
    'ca:key-lifecycle-owner': '情報システム統括部門 暗号プロファイル管理者',
  };

  if (assetType === 'protocol') {
    const out = structuredClone(comp);
    if (ref === 'crypto:proto:tls-1.3') {
      if (!out.cryptoProperties.protocolProperties.cryptoRefArray?.length) {
        out.cryptoProperties.protocolProperties.cryptoRefArray = [
          'crypto:alg:aes-256-gcm',
          'crypto:alg:chacha20-poly1305',
          'crypto:alg:ml-kem-768',
          'crypto:alg:x25519',
        ];
      }
      out.properties = mergeProps(out.properties, {
        ...commonDefaults,
        'ca:externally-fixed': 'true',
        'ca:external-standard-ref': 'RFC 8446 / Cloudflare TLS 1.3 + X25519MLKEM768',
        'ca:tls-min-version': '1.3',
        'ca:tls-key-exchange-groups': 'X25519MLKEM768:X25519:P-256',
      });
      return out;
    }
    if (ref === 'crypto:proto:icao-9303-passport-access') {
      out.properties = mergeProps(out.properties, {
        ...commonDefaults,
        'ca:modifiability': 'fixed-by-external-spec',
        'ca:externally-fixed': 'true',
        'ca:external-standard-ref': 'ICAO Doc 9303 Part 11',
        'ca:exception-candidate': 'true',
        'ca:impl-status:ts-web': 'not-applicable',
        'ca:impl-status:ts-worker': 'not-applicable',
        'ca:impl-status:rust': 'supported',
      });
      return out;
    }
    out.properties = mergeProps(out.properties, {
      ...commonDefaults,
      'ca:data-confidentiality-period': ref === 'crypto:proto:cose-sign-then-encrypt-v2' || ref === 'crypto:proto:chunked-streaming-aead-v1'
        ? 'long-term-hndl-sensitive'
        : 'medium-term-10y',
    });
    return out;
  }

  if (assetType === 'related-crypto-material' || assetType === 'certificate') {
    const materialSpecific = {
      'crypto:material:root-signing-key': {
        'ca:storage-location': 'WebAuthn PRF / PBKDF2 WrappedVault (client) + OS keyring',
        'ca:expiration-policy': 'rotatable via KeySuccessionCert; gov-pqc-2027 annual review',
      },
      'crypto:material:recipient-encryption-key': {
        'ca:storage-location': 'WrappedVault + client RAM (zeroized on drop)',
        'ca:expiration-policy': 'rotatable per manifest seq; retiring key cutoffSupported',
      },
      'crypto:material:cek-and-blob-key': {
        'ca:storage-location': 'ephemeral per-envelope/per-blob RAM only',
        'ca:expiration-policy': 'ephemeral single-use; bounded by envelope TTL',
      },
      'crypto:material:relay-receipt-issuer-key': {
        'ca:storage-location': 'Cloudflare Worker Secret / Rust relay KMS/keystore',
        'ca:expiration-policy': '90-365d scheduled rotation',
      },
      'crypto:material:hmac-and-s3-secrets': {
        'ca:storage-location': 'Cloudflare Secret / env secret (ZeroizeOnDrop)',
        'ca:expiration-policy': '90d operator secret rotation',
      },
    }[ref] || {
      'ca:storage-location': 'client/server managed keystore (non-plaintext)',
      'ca:expiration-policy': 'policy-managed lifecycle',
    };

    return {
      ...comp,
      properties: mergeProps(comp.properties, {
        ...commonDefaults,
        ...materialSpecific,
      }),
    };
  }

  // Algorithm asset enrichment
  const DEFAULT_PARAM_SET = {
    'crypto:alg:os-csprng': '256',
    'crypto:alg:passport-aes-cbc': '128/256',
    'crypto:alg:passport-aes-cmac': '128',
    'crypto:alg:passport-dh': '2048',
    'crypto:alg:passport-ecdh': 'P-256',
    'crypto:alg:passport-retail-mac': '112',
    'crypto:alg:passport-sha-1': '160',
    'crypto:alg:passport-tdes-cbc': '112',
    'crypto:alg:rsassa-pkcs1v15-sha256': '2048+',
    'crypto:alg:x25519': 'Curve25519',
  };
  const enrichedAlgComp =
    !cp.algorithmProperties?.parameterSetIdentifier && DEFAULT_PARAM_SET[ref]
      ? {
          ...comp,
          cryptoProperties: {
            ...cp,
            algorithmProperties: {
              ...cp.algorithmProperties,
              parameterSetIdentifier: DEFAULT_PARAM_SET[ref],
            },
          },
        }
      : comp;

  const ap = enrichedAlgComp.cryptoProperties?.algorithmProperties || {};
  const nist = ap.nistQuantumSecurityLevel ?? 0;
  const isPassport = ref.startsWith('crypto:alg:passport-');
  const isSha1Ws = ref === 'crypto:alg:sha-1-websocket-rfc6455';
  const profileAlg = CBOM_REF_TO_PROFILE_ALG[ref];
  const derivedCompatState = profileAlg ? COMPAT_PROFILE_JSON.algorithm_states?.[profileAlg] : undefined;
  const derivedGovState = profileAlg ? GOV_PROFILE_JSON.algorithm_states?.[profileAlg] : undefined;
  const isExperimental =
    derivedCompatState === 'experimental'
    || ref.includes('slh-dsa')
    || ref === 'crypto:alg:fn-dsa-512'
    || ref === 'crypto:alg:bbs-bls12-381-sha256';

  let registryState = derivedCompatState ?? 'production';
  let govState = derivedGovState ?? 'production';
  let cryptrecCat = nist >= 1 ? 'pqc-list' : 'e-gov-recommended';
  let threatModel = nist >= 1 ? 'quantum-safe' : 'tnfl';
  let hndlPriority = 'none';
  let targetDate = (profileAlg && GOV_PROFILE_JSON.sunset?.[profileAlg]) || 'none';
  let exceptionCandidate = 'false';
  let externallyFixed = 'false';
  let extRef = null;
  let modifiability = 'profile-configurable';
  let implWeb = 'supported';
  let implWorker = 'supported';
  let implRust = 'supported';
  let implFfi = 'supported';
  let cert = 'unvalidated-oss-ts-and-rust';

  if (isPassport) {
    registryState = 'exception-only';
    govState = 'exception-only';
    cryptrecCat = 'monitored-or-unlisted';
    threatModel = 'tnfl';
    targetDate = 'exception-external';
    exceptionCandidate = 'true';
    externallyFixed = 'true';
    extRef = 'ICAO Doc 9303 Part 11';
    modifiability = 'fixed-by-external-spec';
    implWeb = 'not-applicable';
    implWorker = 'not-applicable';
  } else if (isSha1Ws) {
    registryState = 'exception-only';
    govState = 'exception-only';
    cryptrecCat = 'monitored-or-unlisted';
    threatModel = 'none-integrity-handshake';
    targetDate = 'exception-external';
    exceptionCandidate = 'true';
    externallyFixed = 'true';
    extRef = 'RFC 6455 WebSocket Sec-WebSocket-Accept';
    modifiability = 'fixed-by-external-spec';
    implWeb = 'not-applicable';
  } else if (isExperimental) {
    registryState = derivedCompatState ?? 'experimental';
    govState = derivedGovState ?? 'experimental';
    cryptrecCat = ref === 'crypto:alg:camellia-256-gcm' ? 'e-gov-recommended' : 'candidate-or-draft';
    threatModel = 'quantum-safe';
    targetDate = ref === 'crypto:alg:camellia-256-gcm' ? 'none' : '2027-03-31';
    exceptionCandidate = ref === 'crypto:alg:camellia-256-gcm' ? 'false' : 'true';
    implWeb = 'experimental';
    implWorker = 'experimental';
    implRust = 'experimental';
    implFfi = 'not-applicable';
    if (ref === 'crypto:alg:bbs-bls12-381-sha256') {
      threatModel = 'tnfl';
      implWorker = 'not-applicable';
      implRust = 'not-applicable';
      implFfi = 'not-applicable';
    }
  } else if (ref === 'crypto:alg:ecdh-es-p256') {
    threatModel = 'HNDL';
    hndlPriority = 'high';
    exceptionCandidate = 'true';
  } else if (ref === 'crypto:alg:ecdsa-p256-sha256') {
    threatModel = 'tnfl';
    exceptionCandidate = 'true';
  } else if (ref === 'crypto:alg:rsassa-pkcs1v15-sha256') {
    threatModel = 'tnfl';
    exceptionCandidate = 'true';
    externallyFixed = 'true';
    extRef = 'External OIDC IdP / g-BizID JWKS';
    cert = 'platform-webcrypto';
    implWeb = 'not-applicable';
    implFfi = 'not-applicable';
  } else if (ref === 'crypto:alg:x25519') {
    cryptrecCat = 'monitored-or-unlisted';
    threatModel = 'quantum-safe'; // hybrid component inside X-Wing
  } else if (ref === 'crypto:alg:aes-256-gcm' || ref === 'crypto:alg:os-csprng' || ref === 'crypto:alg:sha-256' || ref === 'crypto:alg:sha-384' || ref === 'crypto:alg:sha-512') {
    cert = 'platform-webcrypto-and-oss-rust';
  }

  return {
    ...enrichedAlgComp,
    properties: mergeProps(enrichedAlgComp.properties, {
      ...commonDefaults,
      'ca:modifiability': modifiability,
      'ca:externally-fixed': externallyFixed,
      ...(extRef ? { 'ca:external-standard-ref': extRef } : {}),
      'ca:exception-candidate': exceptionCandidate,
      'ca:registry-state': registryState,
      'ca:profile-gov-pqc-2027-state': govState,
      'ca:cryptrec-category': cryptrecCat,
      'ca:threat-model': threatModel,
      'ca:hndl-priority': hndlPriority,
      'ca:target-migration-date': targetDate,
      'ca:module-certification': cert,
      'ca:impl-status:ts-web': implWeb,
      'ca:impl-status:ts-worker': implWorker,
      'ca:impl-status:rust': implRust,
      'ca:impl-status:mobile-ffi': implFfi,
    }),
  };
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

// --- Validation & SLSA / Crypto Hygiene Checks ---

const VALID_COMPONENT_TYPES = new Set([
  'application', 'framework', 'library', 'container', 'platform',
  'operating-system', 'device', 'device-driver', 'firmware', 'file',
  'machine-learning-model', 'data', 'cryptographic-asset',
]);
const VALID_ASSET_TYPES = new Set(['algorithm', 'certificate', 'protocol', 'related-crypto-material']);
const VALID_PRIMITIVES = new Set([
  'drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash',
  'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown',
]);
const VALID_MODES = new Set(['cbc', 'ecb', 'ccm', 'gcm', 'cfb', 'ofb', 'ctr', 'other', 'unknown']);
const VALID_PADDINGS = new Set(['pkcs5', 'pkcs7', 'pkcs1v15', 'oaep', 'raw', 'other', 'unknown']);
const VALID_CRYPTO_FUNCS = new Set([
  'generate', 'keygen', 'encrypt', 'decrypt', 'digest', 'tag',
  'keyderive', 'sign', 'verify', 'encapsulate', 'decapsulate', 'other', 'unknown',
]);
const VALID_EXEC_ENVS = new Set([
  'software-plain-ram', 'software-encrypted-ram', 'software-tee', 'hardware', 'other', 'unknown',
]);
const VALID_PROTO_TYPES = new Set(['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown']);
const VALID_MATERIAL_TYPES = new Set([
  'private-key', 'public-key', 'secret-key', 'key', 'ciphertext', 'signature', 'digest',
  'initialization-vector', 'nonce', 'seed', 'salt', 'shared-secret', 'tag', 'additional-data',
  'password', 'credential', 'token', 'other', 'unknown',
]);
const VALID_MATERIAL_STATES = new Set([
  'pre-activation', 'active', 'suspended', 'deactivated', 'compromised', 'destroyed',
]);
const VALID_HASH_ALGS = new Set([
  'MD5', 'SHA-1', 'SHA-256', 'SHA-384', 'SHA-512', 'SHA3-256', 'SHA3-384', 'SHA3-512',
  'BLAKE2b-256', 'BLAKE2b-384', 'BLAKE2b-512', 'BLAKE3',
]);

export function validateCycloneDx16(doc, rootDir = REPO_ROOT) {
  const errors = [];
  if (doc.bomFormat !== 'CycloneDX') errors.push(`bomFormat must be CycloneDX, got ${doc.bomFormat}`);
  if (doc.specVersion !== '1.6') errors.push(`specVersion must be 1.6, got ${doc.specVersion}`);
  if (!/^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(doc.serialNumber || '')) {
    errors.push(`invalid serialNumber: ${doc.serialNumber}`);
  }
  if (!doc.metadata?.component?.['bom-ref']) errors.push('metadata.component.bom-ref missing');

  const knownRefs = new Set();
  if (doc.metadata?.component?.['bom-ref']) knownRefs.add(doc.metadata.component['bom-ref']);

  for (const comp of doc.components || []) {
    const ref = comp['bom-ref'];
    if (!ref || ref.startsWith('urn:cdx:')) errors.push(`invalid bom-ref: ${ref}`);
    if (knownRefs.has(ref)) errors.push(`duplicate bom-ref: ${ref}`);
    knownRefs.add(ref);

    if (!VALID_COMPONENT_TYPES.has(comp.type)) {
      errors.push(`${ref}: invalid component type ${comp.type}`);
    }
    for (const h of comp.hashes || []) {
      if (!VALID_HASH_ALGS.has(h.alg)) errors.push(`${ref}: invalid hash alg ${h.alg}`);
      if (!/^([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}|[a-fA-F0-9]{96}|[a-fA-F0-9]{128})$/.test(h.content || '')) {
        errors.push(`${ref}: invalid hash content ${h.content}`);
      }
    }
    for (const occ of comp.evidence?.occurrences || []) {
      if (!occ.location) {
        errors.push(`${ref}: occurrence missing location`);
      } else if (!existsSync(join(rootDir, occ.location))) {
        errors.push(`${ref}: evidence location does not exist: ${occ.location}`);
      }
    }

    if (comp.type === 'cryptographic-asset') {
      const cp = comp.cryptoProperties;
      if (!cp || !VALID_ASSET_TYPES.has(cp.assetType)) {
        errors.push(`${ref}: missing or invalid cryptoProperties.assetType`);
      } else if (cp.assetType === 'algorithm') {
        const ap = cp.algorithmProperties;
        if (!ap || !VALID_PRIMITIVES.has(ap.primitive)) {
          errors.push(`${ref}: invalid algorithmProperties.primitive`);
        }
        if (ap?.mode && !VALID_MODES.has(ap.mode)) errors.push(`${ref}: invalid mode ${ap.mode}`);
        if (ap?.padding && !VALID_PADDINGS.has(ap.padding)) errors.push(`${ref}: invalid padding ${ap.padding}`);
        if (ap?.executionEnvironment && !VALID_EXEC_ENVS.has(ap.executionEnvironment)) {
          errors.push(`${ref}: invalid executionEnvironment ${ap.executionEnvironment}`);
        }
        for (const fn of ap?.cryptoFunctions || []) {
          if (!VALID_CRYPTO_FUNCS.has(fn)) errors.push(`${ref}: invalid cryptoFunction ${fn}`);
        }
        if (ap?.nistQuantumSecurityLevel !== undefined) {
          if (!Number.isInteger(ap.nistQuantumSecurityLevel) || ap.nistQuantumSecurityLevel < 0 || ap.nistQuantumSecurityLevel > 6) {
            errors.push(`${ref}: nistQuantumSecurityLevel out of 0..6 range`);
          }
        }
      } else if (cp.assetType === 'protocol') {
        const pp = cp.protocolProperties;
        if (!pp || !VALID_PROTO_TYPES.has(pp.type)) errors.push(`${ref}: invalid protocolProperties.type`);
      } else if (cp.assetType === 'related-crypto-material') {
        const mp = cp.relatedCryptoMaterialProperties;
        if (!mp || !VALID_MATERIAL_TYPES.has(mp.type)) errors.push(`${ref}: invalid relatedCryptoMaterialProperties.type`);
        if (mp?.state && !VALID_MATERIAL_STATES.has(mp.state)) errors.push(`${ref}: invalid material state ${mp.state}`);
      }
    }
  }

  // Verify internal bom-ref integrity across cryptoProperties & dependencies
  for (const comp of doc.components || []) {
    const cp = comp.cryptoProperties;
    if (!cp) continue;
    for (const target of cp.protocolProperties?.cryptoRefArray || []) {
      if (!knownRefs.has(target)) errors.push(`${comp['bom-ref']}: dangling cryptoRefArray target ${target}`);
    }
    const algRef = cp.relatedCryptoMaterialProperties?.algorithmRef;
    if (algRef && !knownRefs.has(algRef)) {
      errors.push(`${comp['bom-ref']}: dangling algorithmRef ${algRef}`);
    }
    const secAlgRef = cp.relatedCryptoMaterialProperties?.securedBy?.algorithmRef;
    if (secAlgRef && !knownRefs.has(secAlgRef)) {
      errors.push(`${comp['bom-ref']}: dangling securedBy.algorithmRef ${secAlgRef}`);
    }
  }

  for (const dep of doc.dependencies || []) {
    if (!knownRefs.has(dep.ref)) errors.push(`dependencies: dangling ref ${dep.ref}`);
    for (const d of dep.dependsOn || []) {
      if (!knownRefs.has(d)) errors.push(`dependencies[${dep.ref}]: dangling dependsOn ${d}`);
    }
    for (const p of dep.provides || []) {
      if (!knownRefs.has(p)) errors.push(`dependencies[${dep.ref}]: dangling provides ${p}`);
    }
  }

  return errors;
}

function walkSourceFiles(dir, result = []) {
  if (!existsSync(dir)) return result;
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (
        entry === 'node_modules' ||
        entry === 'target' ||
        entry === 'vendor' ||
        entry === '.git' ||
        entry === 'build' ||
        entry === '.build' ||
        entry === '.gradle' ||
        entry === 'Generated' ||
        entry === 'DerivedData'
      ) continue;
      walkSourceFiles(full, result);
    } else if (/\.(ts|mts|js|mjs|rs|go|kt|swift)$/.test(entry)) {
      result.push(full);
    }
  }
  return result;
}

export function checkCryptoAndSlsaHygiene(rootDir = REPO_ROOT) {
  const errors = [];

  // 1. Scan first-party source code for prohibited weak crypto primitives
  const prohibitedPatterns = [
    { name: 'MD5', re: /\b(?:createHash\s*\(\s*['"]md5['"]\)|md5::Md5|Md5::new|['"]MD5['"]|crypto\/md5|Insecure\.MD5|CC_MD5|MessageDigest\.getInstance\s*\(\s*["']MD5["']\s*\))/i },
    { name: 'SHA-1 (first-party)', re: /\b(?:subtle\.digest\s*\(\s*['"]SHA-1['"]|createHash\s*\(\s*['"]sha1['"]\)|sha1::Sha1|Sha1::new|crypto\/sha1|Insecure\.SHA1|CC_SHA1|MessageDigest\.getInstance\s*\(\s*["']SHA-?1["']\s*\))/i },
    { name: 'RC4', re: /\b(?:rc4|arcfour)\b/i },
    { name: 'DES/3DES', re: /\b(?:des-ede3|3des|des-cbc|des-ecb|DESede)\b/i },
    { name: 'AES-ECB', re: /\b(?:aes-(?:128|192|256)-ecb|AES-ECB|AES\/ECB)\b/i },
  ];

  // Exclude scripts/generate-bom.mjs itself (it defines the regexes above and RFC 4122 UUIDv5 non-security serial number).
  const excludedRelPaths = new Set(['scripts/generate-bom.mjs']);
  const sourceDirs = [
    'protocol',
    'worker',
    'crates',
    'deploy',
    'site',
    'mcp',
    'interop/go',
    'sdk',
    'scripts',
  ].map((d) => join(rootDir, d));
  for (const dir of sourceDirs) {
    for (const file of walkSourceFiles(dir)) {
      const rel = relative(rootDir, file).replaceAll('\\', '/');
      if (excludedRelPaths.has(rel)) continue;
      const content = readFileSync(file, 'utf8');
      for (const pat of prohibitedPatterns) {
        if (pat.re.test(content)) {
          errors.push(`Prohibited weak cryptographic primitive (${pat.name}) detected in ${rel}`);
        }
      }
    }
  }

  // 2. Verify all Dockerfile FROM directives are pinned by @sha256: digest
  for (const df of ['deploy/container/Dockerfile', 'deploy/rust/Dockerfile']) {
    const text = readFileSync(join(rootDir, df), 'utf8');
    text.split(/\r?\n/).forEach((line, idx) => {
      const m = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?([^\s]+)/i);
      if (!m) return;
      const imageRef = m[1];
      if (imageRef === 'scratch') return;
      if (!/@sha256:[0-9a-f]{64}$/.test(imageRef)) {
        errors.push(`${df}:${idx + 1}: FROM image is not pinned by @sha256 digest: ${imageRef}`);
      }
    });
  }

  // 3. Verify GitHub Actions workflows pin all external uses: to 40-char commit SHAs and set top-level permissions
  const wfDir = join(rootDir, '.github', 'workflows');
  if (existsSync(wfDir)) {
    for (const file of readdirSync(wfDir).filter((f) => /\.ya?ml$/.test(f))) {
      const rel = join('.github', 'workflows', file);
      const text = readFileSync(join(rootDir, rel), 'utf8');
      if (!/^permissions:/m.test(text)) {
        errors.push(`${rel}: missing explicit top-level permissions declaration`);
      }
      text.split(/\r?\n/).forEach((line, idx) => {
        const m = line.match(/^\s*(?:-\s*)?uses:\s*([^\s#]+)/);
        if (!m) return;
        const target = m[1].replace(/^['"]|['"]$/g, '');
        if (target.startsWith('./')) return; // local composite action
        if (!/@[0-9a-f]{40}$/.test(target)) {
          errors.push(`${rel}:${idx + 1}: external action/workflow is not pinned to a 40-char commit SHA: ${target}`);
        }
      });
    }
  }

  return errors;
}

export function checkCbomSourceCoverage(rootDir, cbom) {
  const errors = [];
  const trackedLocations = new Set();
  for (const comp of cbom.components || []) {
    for (const occ of comp.evidence?.occurrences || []) {
      if (occ?.location) trackedLocations.add(occ.location);
    }
  }
  const scanSpecs = [
    {
      dir: 'protocol',
      ext: '.ts',
      re: /\b(?:crypto\.subtle\.(?:digest|encrypt|decrypt|sign|verify|deriveBits|deriveKey|generateKey)|ml_kem768_x25519|ml_kem1024|ml_dsa65|ml_dsa87|slh_dsa|camellia256GcmEncrypt|chacha20Poly1305Encrypt|kmac256)\b/,
    },
    {
      dir: 'worker',
      ext: '.ts',
      re: /\b(?:crypto\.subtle\.(?:digest|encrypt|decrypt|sign|verify|deriveBits|deriveKey|generateKey)|ml_kem768_x25519|ml_kem1024)\b/,
    },
    {
      dir: 'crates/send-crypto/src',
      ext: '.rs',
      re: /\b(?:Aes256Gcm|ChaCha20Poly1305|Camellia256|ml_kem|ml_dsa|slh_dsa|fn_dsa|Sha256|Sha384|Sha512|Sha3_256|Hkdf|Hmac)\b/,
    },
    {
      dir: 'interop/go/send',
      ext: '.go',
      re: /"(?:crypto\/aes|crypto\/ecdsa|crypto\/ecdh|crypto\/hkdf|crypto\/hmac|crypto\/sha256|crypto\/sha3|crypto\/sha512)"/,
    },
  ];
  for (const spec of scanSpecs) {
    const absDir = join(rootDir, spec.dir);
    if (!existsSync(absDir)) continue;
    for (const entry of readdirSync(absDir)) {
      if (!entry.endsWith(spec.ext)) continue;
      if (entry.endsWith('_test.go') || entry.endsWith('.d.ts')) continue;
      const rel = `${spec.dir}/${entry}`;
      const abs = join(absDir, entry);
      if (!statSync(abs).isFile()) continue;
      const content = readFileSync(abs, 'utf8');
      if (spec.re.test(content) && !trackedLocations.has(rel)) {
        errors.push(`Undiscovered cryptographic source file not inventoried in CBOM: ${rel}`);
      }
    }
  }
  return errors;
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
