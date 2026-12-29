// SPDX-License-Identifier: MIT OR Apache-2.0
// CycloneDX 1.6 schema validation, SLSA workflow hygiene, and CBOM source coverage checks.

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url));
const CYCLONEDX_SCHEMA = 'http://cyclonedx.org/schema/bom-1.6.schema.json';
const CYCLONEDX_SPEC_VERSION = '1.6';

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

  // Exclude the BOM generator/validation modules themselves (they define the regexes above and CBOM metadata).
  const excludedRelPaths = new Set([
    'scripts/generate-bom.mjs',
    'scripts/bom-cbom-inventory.mjs',
    'scripts/bom-validation.mjs',
  ]);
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

