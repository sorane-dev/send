#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Offline CycloneDX 1.6 CBOM acceptance inspection CLI for DS-5x1 CA-INV-02
 * and pqc-da SBOM/CBOM tooling requirements (R2-1 to R2-5).
 *
 * Usage:
 *   node scripts/check-cbom-acceptance.mjs --cbom docs/security/cbom.cdx.json --check-files
 *   node scripts/check-cbom-acceptance.mjs --cbom cbom.json --baseline prev.json --json --lang en
 */

import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { REPO_ROOT, validateCycloneDx16 } from './generate-bom.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

export const CA_INV_02_REQUIRED_COMMON_PROPS = Object.freeze([
  'ca:data-confidentiality-period',
  'ca:data-retention-period',
  'ca:post-hoc-verification',
  'ca:modifiability',
  'ca:externally-fixed',
  'ca:exception-candidate',
  'ca:impl-status:ts-web',
  'ca:impl-status:ts-worker',
  'ca:impl-status:rust',
  'ca:impl-status:mobile-ffi',
]);

export const CA_INV_02_REQUIRED_MATERIAL_PROPS = Object.freeze([
  'ca:storage-location',
]);

export const CA_INV_02_REQUIRED_ALGO_PROPS = Object.freeze([
  'ca:registry-state',
  'ca:profile-gov-pqc-2027-state',
  'ca:cryptrec-category',
  'ca:threat-model',
  'ca:hndl-priority',
  'ca:target-migration-date',
  'ca:module-certification',
]);

const VALID_IMPL_STATUSES = new Set([
  'supported',
  'verify-only',
  'experimental',
  'not-applicable',
  'planned',
]);

function propMap(comp) {
  const map = new Map();
  for (const p of comp?.properties || []) {
    if (p && typeof p.name === 'string') {
      map.set(p.name, typeof p.value === 'string' ? p.value : String(p.value ?? ''));
    }
  }
  return map;
}

function collectDependencyRefs(doc) {
  const referenced = new Set();
  for (const dep of doc?.dependencies || []) {
    if (dep?.ref) referenced.add(dep.ref);
    for (const d of dep?.dependsOn || []) referenced.add(d);
    for (const p of dep?.provides || []) referenced.add(p);
  }
  return referenced;
}

/**
 * R2-3: Deterministic diff of cryptographic assets between baseline and current CBOM.
 */
export function compareCbomAssets(baselineDoc, currentDoc) {
  const extractAssets = (doc) => {
    const out = new Map();
    for (const c of doc?.components || []) {
      if (c?.type === 'cryptographic-asset' && c['bom-ref']) {
        out.set(c['bom-ref'], c);
      }
    }
    return out;
  };
  const baseMap = extractAssets(baselineDoc);
  const currMap = extractAssets(currentDoc);
  const added = [];
  const removed = [];
  const changed = [];

  for (const ref of Array.from(currMap.keys()).sort()) {
    if (!baseMap.has(ref)) {
      added.push(ref);
    } else if (JSON.stringify(baseMap.get(ref)) !== JSON.stringify(currMap.get(ref))) {
      changed.push(ref);
    }
  }
  for (const ref of Array.from(baseMap.keys()).sort()) {
    if (!currMap.has(ref)) {
      removed.push(ref);
    }
  }
  return { added, removed, changed };
}

function addError(errors, rule, bomRef, message, messageJa) {
  errors.push({ rule, bomRef, message, messageJa });
}

/**
 * Inspects a CycloneDX 1.6 CBOM document against R2-1..R2-4 and DS-5x1 CA-INV-02 (1)..(7).
 */
export function inspectCbomAcceptance(doc, options = {}) {
  const rootDir = options.rootDir ?? REPO_ROOT;
  const checkEvidenceFiles = Boolean(options.checkEvidenceFiles);
  const baselineDoc = options.baselineDoc ?? null;
  const failOnFindings = Boolean(options.failOnFindings);

  const schemaErrors = validateCycloneDx16(doc || {}, rootDir, { checkEvidenceFiles });
  const errors = [];
  const findings = [];

  const depRefs = collectDependencyRefs(doc);
  const components = Array.isArray(doc?.components) ? doc.components : [];
  const cryptoAssets = components.filter((c) => c?.type === 'cryptographic-asset');
  const vendoredLibs = components.filter((c) => {
    const props = propMap(c);
    return props.get('ca:vendored-library') === 'true' || props.get('send:ecosystem') === 'vendored-js';
  });

  if (cryptoAssets.length === 0) {
    addError(
      errors,
      'CA-INV-02(1)',
      '<cbom>',
      'CBOM contains no cryptographic-asset components',
      'CBOM に cryptographic-asset コンポーネントが存在しません',
    );
  }

  let totalAlgorithms = 0;
  let pqcOrQuantumSafe = 0;
  let quantumVulnerable = 0;
  let hndlHighPriority = 0;
  let exceptionCandidates = 0;
  let experimentalCount = 0;
  let protocols = 0;
  let cryptoMaterials = 0;

  for (const comp of cryptoAssets) {
    const ref = comp['bom-ref'] || '<unknown>';
    const cp = comp.cryptoProperties;
    const assetType = cp?.assetType;
    const props = propMap(comp);

    if (assetType === 'algorithm') {
      totalAlgorithms += 1;
      const ap = cp.algorithmProperties || {};
      if (!ap.primitive || typeof ap.primitive !== 'string') {
        addError(errors, 'CA-INV-02(1)', ref, 'missing algorithmProperties.primitive', 'algorithmProperties.primitive が欠落しています');
      }
      if (!ap.parameterSetIdentifier || !String(ap.parameterSetIdentifier).trim()) {
        addError(
          errors,
          'CA-INV-02(1)',
          ref,
          'missing algorithmProperties.parameterSetIdentifier',
          'algorithmProperties.parameterSetIdentifier（鍵長/パラメーター識別子）が欠落しています',
        );
      }
      if (!Array.isArray(ap.cryptoFunctions) || ap.cryptoFunctions.length === 0) {
        addError(errors, 'CA-INV-02(1)', ref, 'missing algorithmProperties.cryptoFunctions', 'algorithmProperties.cryptoFunctions が欠落しています');
      }
      const hasOccurrence = Array.isArray(comp.evidence?.occurrences) && comp.evidence.occurrences.length > 0;
      if (!hasOccurrence && !depRefs.has(ref)) {
        addError(
          errors,
          'CA-INV-02(1)',
          ref,
          'algorithm has neither evidence.occurrences nor dependency linkage',
          '実装ライブラリ/箇所への紐付け（evidence.occurrences または dependencies）がありません',
        );
      }

      for (const reqProp of CA_INV_02_REQUIRED_ALGO_PROPS) {
        if (!props.get(reqProp)) {
          addError(errors, 'CA-INV-02(1)', ref, `missing property ${reqProp}`, `必須プロパティ ${reqProp} が欠落しています`);
        }
      }

      const nistLevel = ap.nistQuantumSecurityLevel;
      const cryptrecCat = props.get('ca:cryptrec-category');
      const regState = props.get('ca:registry-state');
      const hndlPriority = props.get('ca:hndl-priority');
      const targetDate = props.get('ca:target-migration-date');
      const isException = props.get('ca:exception-candidate') === 'true';

      if (typeof nistLevel === 'number' && nistLevel >= 1) pqcOrQuantumSafe += 1;
      if (nistLevel === 0) quantumVulnerable += 1;
      if (hndlPriority === 'high') hndlHighPriority += 1;
      if (isException) exceptionCandidates += 1;
      if (regState === 'experimental') experimentalCount += 1;

      const isMonitoredOrCandidate =
        cryptrecCat === 'monitored-or-unlisted' || cryptrecCat === 'candidate-or-draft';
      if (nistLevel === 0 || isMonitoredOrCandidate || regState === 'experimental') {
        findings.push({
          bomRef: ref,
          name: comp.name || ref,
          nistQuantumSecurityLevel: nistLevel ?? null,
          cryptrecCategory: cryptrecCat || 'unknown',
          registryState: regState || 'unknown',
          hndlPriority: hndlPriority || 'unknown',
          targetMigrationDate: targetDate || null,
          exceptionCandidate: isException,
        });
      }
      if ((nistLevel === 0 || cryptrecCat === 'monitored-or-unlisted') && !targetDate && !isException) {
        addError(
          errors,
          'CA-INV-02(1)',
          ref,
          'quantum-vulnerable or monitored algorithm lacks ca:target-migration-date or ca:exception-candidate=true',
          '量子脆弱または運用監視/掲載なしアルゴリズムに移行予定時期または例外候補指定がありません',
        );
      }
    } else if (assetType === 'protocol') {
      protocols += 1;
      const pp = cp.protocolProperties || {};
      if (!pp.type || typeof pp.type !== 'string') {
        addError(errors, 'CA-INV-02(2)', ref, 'missing protocolProperties.type', 'protocolProperties.type が欠落しています');
      }
      if (!Array.isArray(pp.cryptoRefArray) || pp.cryptoRefArray.length === 0) {
        addError(
          errors,
          'CA-INV-02(2)',
          ref,
          'protocolProperties.cryptoRefArray must be non-empty',
          'protocolProperties.cryptoRefArray（利用暗号・鍵交換群）が空または欠落しています',
        );
      }
      if (pp.type === 'tls' && (!props.get('ca:tls-min-version') || !props.get('ca:tls-key-exchange-groups'))) {
        addError(
          errors,
          'CA-INV-02(2)',
          ref,
          'TLS protocol missing ca:tls-min-version or ca:tls-key-exchange-groups',
          'TLS プロトコルに ca:tls-min-version または ca:tls-key-exchange-groups が欠落しています',
        );
      }
    } else if (assetType === 'related-crypto-material' || assetType === 'certificate') {
      cryptoMaterials += 1;
      const mp = assetType === 'related-crypto-material' ? cp.relatedCryptoMaterialProperties || {} : cp.certificateProperties || {};
      if (typeof mp.value === 'string' && mp.value.length > 0) {
        addError(
          errors,
          'CA-INV-02(3)',
          ref,
          'secret/private key material value must never be embedded in CBOM',
          '鍵やシークレットの実値（value）を CBOM に埋め込むことは禁止されています',
        );
      }
      for (const reqProp of CA_INV_02_REQUIRED_MATERIAL_PROPS) {
        if (!props.get(reqProp)) {
          addError(errors, 'CA-INV-02(3)', ref, `missing property ${reqProp}`, `必須プロパティ ${reqProp}（保管場所）が欠落しています`);
        }
      }
      const hasExpiration = Boolean(props.get('ca:expiration-policy') || mp.expirationDate || mp.notValidAfter);
      if (!hasExpiration) {
        addError(
          errors,
          'CA-INV-02(3)',
          ref,
          'missing expiration metadata (ca:expiration-policy or expirationDate/notValidAfter)',
          '有効期限ポリシー（ca:expiration-policy または expirationDate）が欠落しています',
        );
      }
    }

    if (!props.get('ca:data-confidentiality-period')) {
      addError(errors, 'CA-INV-02(4)', ref, 'missing ca:data-confidentiality-period', 'データの秘匿期間（ca:data-confidentiality-period）が欠落しています');
    }
    if (!props.get('ca:data-retention-period')) {
      addError(errors, 'CA-INV-02(4)', ref, 'missing ca:data-retention-period', 'データの保存期間（ca:data-retention-period）が欠落しています');
    }
    const postHoc = props.get('ca:post-hoc-verification');
    if (postHoc !== 'true' && postHoc !== 'false') {
      addError(errors, 'CA-INV-02(4)', ref, 'ca:post-hoc-verification must be "true" or "false"', '事後の照会・検証の有無（ca:post-hoc-verification）が欠落または不正です');
    }

    if (!props.get('ca:modifiability')) {
      addError(errors, 'CA-INV-02(5)', ref, 'missing ca:modifiability', '変更可能性（ca:modifiability）が欠落しています');
    }
    const extFixed = props.get('ca:externally-fixed');
    if (extFixed !== 'true' && extFixed !== 'false') {
      addError(errors, 'CA-INV-02(5)', ref, 'ca:externally-fixed must be "true" or "false"', '外部規定固定フラグ（ca:externally-fixed）が欠落または不正です');
    } else if (extFixed === 'true' && !props.get('ca:external-standard-ref')) {
      addError(
        errors,
        'CA-INV-02(5)',
        ref,
        'externally-fixed asset missing ca:external-standard-ref',
        '外部規定で固定された資産に外部規定参照（ca:external-standard-ref）が欠落しています',
      );
    }

    for (const implKey of [
      'ca:impl-status:ts-web',
      'ca:impl-status:ts-worker',
      'ca:impl-status:rust',
      'ca:impl-status:mobile-ffi',
    ]) {
      const val = props.get(implKey);
      if (!val || !VALID_IMPL_STATUSES.has(val)) {
        addError(
          errors,
          'CA-INV-02(6)',
          ref,
          `invalid or missing ${implKey}`,
          `実装別対応状況（${implKey}）が欠落または不正です`,
        );
      }
    }
  }

  for (const lib of vendoredLibs) {
    const ref = lib['bom-ref'] || '<unknown-vendor>';
    const hasSha256 = Array.isArray(lib.hashes) && lib.hashes.some((h) => h.alg === 'SHA-256' && /^[0-9a-f]{64}$/i.test(h.content || ''));
    const hasOccOrPedigree =
      (Array.isArray(lib.evidence?.occurrences) && lib.evidence.occurrences.length > 0)
      || Boolean(lib.pedigree && typeof lib.pedigree === 'object');
    if (!hasSha256) {
      addError(errors, 'CA-INV-02(7)', ref, 'vendored library missing SHA-256 hash', '同梱ライブラリに SHA-256 ハッシュがありません');
    }
    if (!hasOccOrPedigree) {
      addError(
        errors,
        'CA-INV-02(7)',
        ref,
        'vendored library missing evidence.occurrences or pedigree',
        '同梱ライブラリに配置証跡（evidence.occurrences）または pedigree がありません',
      );
    }
    if (!depRefs.has(ref)) {
      addError(errors, 'CA-INV-02(7)', ref, 'vendored library missing from dependencies graph', '同梱ライブラリが dependencies グラフに接続されていません');
    }
  }

  // Cross-check CBOM states against checked-in DS-5x1 crypto profiles when available
  const profileChecks = [
    { file: 'docs/schemas/crypto-profile-compat-default.json', prop: 'ca:registry-state' },
    { file: 'docs/schemas/crypto-profile-gov-pqc-2027.json', prop: 'ca:profile-gov-pqc-2027-state' },
  ];
  const algRefOverrides = {
    ES256: 'crypto:alg:ecdsa-p256-sha256',
    RS256: 'crypto:alg:rsassa-pkcs1v15-sha256',
    'ECDH-ES+HKDF-256': 'crypto:alg:ecdh-es-p256',
  };
  const assetByRef = new Map(cryptoAssets.map((c) => [c['bom-ref'], propMap(c)]));
  for (const { file, prop } of profileChecks) {
    let profileDoc = null;
    try {
      profileDoc = JSON.parse(readFileSync(resolve(rootDir, file), 'utf8'));
    } catch {
      profileDoc = null;
    }
    if (!profileDoc?.algorithm_states) continue;
    for (const [alg, expectedState] of Object.entries(profileDoc.algorithm_states)) {
      const ref = algRefOverrides[alg] ?? `crypto:alg:${alg.toLowerCase()}`;
      const props = assetByRef.get(ref);
      if (!props) {
        addError(
          errors,
          'CA-INV-02(1)',
          ref,
          `algorithm ${alg} from ${file} is missing from CBOM`,
          `${file} のアルゴリズム ${alg} が CBOM に存在しません`,
        );
        continue;
      }
      const actualState = props.get(prop);
      if (actualState !== expectedState) {
        addError(
          errors,
          'CA-ALG-03',
          ref,
          `${prop}="${actualState}" mismatches ${file} state "${expectedState}"`,
          `${prop}="${actualState}" が ${file} の定義 "${expectedState}" と一致しません`,
        );
      }
    }
  }

  const diff = baselineDoc ? compareCbomAssets(baselineDoc, doc) : null;
  const passed =
    schemaErrors.length === 0
    && errors.length === 0
    && (!failOnFindings || findings.length === 0);

  return {
    passed,
    schemaErrors,
    errors,
    findings,
    summary: {
      totalAlgorithms,
      pqcOrQuantumSafe,
      quantumVulnerable,
      hndlHighPriority,
      exceptionCandidates,
      experimentalCount,
      protocols,
      cryptoMaterials,
      vendoredLibraries: vendoredLibs.length,
    },
    diff,
  };
}

function parseCliArgs(argv) {
  const opts = {
    cbomPath: 'docs/security/cbom.cdx.json',
    baselinePath: null,
    json: false,
    lang: 'ja',
    checkFiles: false,
    failOnFindings: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--cbom' && argv[i + 1]) opts.cbomPath = argv[++i];
    else if (a === '--baseline' && argv[i + 1]) opts.baselinePath = argv[++i];
    else if (a === '--json') opts.json = true;
    else if (a === '--lang' && argv[i + 1]) opts.lang = argv[++i] === 'en' ? 'en' : 'ja';
    else if (a === '--check-files') opts.checkFiles = true;
    else if (a === '--fail-on-findings') opts.failOnFindings = true;
  }
  return opts;
}

function formatTextReport(result, lang) {
  const lines = [];
  const ja = lang !== 'en';
  lines.push(
    ja
      ? `=== CBOM 受入れ検査結果: ${result.passed ? '合格 (PASS)' : '不合格 (FAIL)'} ===`
      : `=== CBOM Acceptance Inspection: ${result.passed ? 'PASS' : 'FAIL'} ===`,
  );
  const s = result.summary;
  lines.push(
    ja
      ? `要約: アルゴリズム=${s.totalAlgorithms} (耐量子/安全=${s.pqcOrQuantumSafe}, 量子脆弱=${s.quantumVulnerable}, HNDL高=${s.hndlHighPriority}, 例外候補=${s.exceptionCandidates}, 実験=${s.experimentalCount}), プロトコル=${s.protocols}, 鍵資材=${s.cryptoMaterials}, 同梱ライブラリ=${s.vendoredLibraries}`
      : `Summary: algorithms=${s.totalAlgorithms} (quantum-safe=${s.pqcOrQuantumSafe}, vulnerable=${s.quantumVulnerable}, hndl-high=${s.hndlHighPriority}, exception-candidates=${s.exceptionCandidates}, experimental=${s.experimentalCount}), protocols=${s.protocols}, materials=${s.cryptoMaterials}, vendored=${s.vendoredLibraries}`,
  );
  if (result.schemaErrors.length > 0) {
    lines.push(ja ? `[CycloneDX 1.6 スキーマエラー (${result.schemaErrors.length})]` : `[CycloneDX 1.6 Schema Errors (${result.schemaErrors.length})]`);
    for (const err of result.schemaErrors) lines.push(`  - ${err}`);
  }
  if (result.errors.length > 0) {
    lines.push(ja ? `[CA-INV-02 不適合事項 (${result.errors.length})]` : `[CA-INV-02 Errors (${result.errors.length})]`);
    for (const err of result.errors) {
      lines.push(`  - [${err.rule}] ${err.bomRef}: ${ja ? err.messageJa : err.message}`);
    }
  }
  lines.push(
    ja
      ? `[R2-4 注意・移行対象アルゴリズム (${result.findings.length})]`
      : `[R2-4 Findings: Vulnerable / Monitored / Experimental (${result.findings.length})]`,
  );
  for (const f of result.findings) {
    lines.push(
      `  - ${f.bomRef}: nistLevel=${f.nistQuantumSecurityLevel}, category=${f.cryptrecCategory}, state=${f.registryState}, target=${f.targetMigrationDate}, exception=${f.exceptionCandidate}`,
    );
  }
  if (result.diff) {
    lines.push(
      ja
        ? `[R2-3 前回比差分] 追加=${result.diff.added.length}, 削除=${result.diff.removed.length}, 変更=${result.diff.changed.length}`
        : `[R2-3 Diff] added=${result.diff.added.length}, removed=${result.diff.removed.length}, changed=${result.diff.changed.length}`,
    );
  }
  return lines.join('\n');
}

function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  const rootDir = resolve(__dirname, '..');
  const cbomDoc = JSON.parse(readFileSync(resolve(process.cwd(), opts.cbomPath), 'utf8'));
  const baselineDoc = opts.baselinePath
    ? JSON.parse(readFileSync(resolve(process.cwd(), opts.baselinePath), 'utf8'))
    : null;
  const result = inspectCbomAcceptance(cbomDoc, {
    rootDir,
    checkEvidenceFiles: opts.checkFiles,
    baselineDoc,
    lang: opts.lang,
    failOnFindings: opts.failOnFindings,
  });
  if (opts.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(formatTextReport(result, opts.lang));
  }
  if (!result.passed) {
    process.exit(1);
  }
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main();
}
