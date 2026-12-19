// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline live cryptography audit JSONL vs CycloneDX 1.6 CBOM reconciliation CLI (DS-5x1 CA-GOV-04, CA-INV-04).

import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const ALG_TO_CBOM_REF = {
  'ML-DSA-65': 'crypto:alg:ml-dsa-65',
  'ML-DSA-87': 'crypto:alg:ml-dsa-87',
  ES256: 'crypto:alg:ecdsa-p256-sha256',
  RS256: 'crypto:alg:rsassa-pkcs1v15-sha256',
  'X-Wing': 'crypto:alg:x-wing',
  'ML-KEM-1024': 'crypto:alg:ml-kem-1024',
  'ECDH-ES+HKDF-256': 'crypto:alg:ecdh-es-p256',
  'SLH-DSA-SHA2-128f': 'crypto:alg:slh-dsa-sha2-128f',
  'SLH-DSA-SHAKE-128f': 'crypto:alg:slh-dsa-shake-128f',
  'SLH-DSA-SHA2-256f': 'crypto:alg:slh-dsa-sha2-256f',
  'SLH-DSA-SHAKE-256f': 'crypto:alg:slh-dsa-shake-256f',
  'FN-DSA-512': 'crypto:alg:fn-dsa-512',
  'AES-256-GCM': 'crypto:alg:aes-256-gcm',
  'Camellia-256-GCM': 'crypto:alg:camellia-256-gcm',
  'ChaCha20-Poly1305': 'crypto:alg:chacha20-poly1305',
};

const PQC_ALGS = new Set([
  'ML-DSA-65',
  'ML-DSA-87',
  'X-Wing',
  'ML-KEM-1024',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHAKE-128f',
  'SLH-DSA-SHA2-256f',
  'SLH-DSA-SHAKE-256f',
  'FN-DSA-512',
  'AES-256-GCM',
  'Camellia-256-GCM',
  'ChaCha20-Poly1305',
]);

export function parseAuditJsonl(rawText) {
  return String(rawText || '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

export function reconcileAuditWithCbom({
  events = [],
  cbom,
  maxClassicalRatio = 1.0,
}) {
  const components = Array.isArray(cbom?.components) ? cbom.components : [];
  const cbomRefs = new Set(components.map((c) => c['bom-ref']).filter(Boolean));
  const cbomNames = new Map(
    components
      .filter((c) => c['bom-ref'] && c.name)
      .map((c) => [String(c.name).toUpperCase(), c['bom-ref']]),
  );

  let pqcEvents = 0;
  let classicalEvents = 0;
  let deniedCount = 0;
  const byAlg = {};
  const byError = {};
  const uninventoriedSet = new Set();

  for (const ev of events) {
    if (ev.outcome === 'denied') deniedCount++;
    if (ev.error_code) {
      byError[ev.error_code] = (byError[ev.error_code] ?? 0) + 1;
    }
    if (ev.alg) {
      byAlg[ev.alg] = (byAlg[ev.alg] ?? 0) + 1;
      if (PQC_ALGS.has(ev.alg)) pqcEvents++;
      else classicalEvents++;

      const mappedRef = ALG_TO_CBOM_REF[ev.alg] ?? cbomNames.get(String(ev.alg).toUpperCase());
      if (!mappedRef || !cbomRefs.has(mappedRef)) {
        uninventoriedSet.add(ev.alg);
      }
    }
  }

  const totalAlgEvents = pqcEvents + classicalEvents;
  const classicalRatio = totalAlgEvents > 0
    ? Number((classicalEvents / totalAlgEvents).toFixed(4))
    : 0;
  const uninventoriedAlgs = [...uninventoriedSet].sort();
  const passed = uninventoriedAlgs.length === 0 && classicalRatio <= maxClassicalRatio;

  return {
    passed,
    totalEvents: events.length,
    pqcEvents,
    classicalEvents,
    classicalRatio,
    maxClassicalRatio,
    deniedCount,
    uninventoriedAlgs,
    byAlg,
    byError,
  };
}

function parseCliArgs(argv) {
  const args = {
    logPath: null,
    cbomPath: 'docs/security/cbom.cdx.json',
    maxClassicalRatio: 1.0,
    json: false,
    lang: 'ja',
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--log' && argv[i + 1]) args.logPath = argv[++i];
    else if (a === '--cbom' && argv[i + 1]) args.cbomPath = argv[++i];
    else if (a === '--max-classical-ratio' && argv[i + 1]) args.maxClassicalRatio = Number(argv[++i]);
    else if (a === '--json') args.json = true;
    else if (a === '--lang' && argv[i + 1]) args.lang = argv[++i];
    else if (a === '--help' || a === '-h') {
      console.log(
        'Usage: node scripts/check-live-crypto-audit.mjs --log <audit.jsonl> [--cbom docs/security/cbom.cdx.json] [--max-classical-ratio 1.0] [--json] [--lang ja|en]',
      );
      process.exit(0);
    }
  }
  return args;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const args = parseCliArgs(process.argv.slice(2));
  const cbom = JSON.parse(readFileSync(resolve(args.cbomPath), 'utf8'));
  const events = args.logPath ? parseAuditJsonl(readFileSync(resolve(args.logPath), 'utf8')) : [];
  const result = reconcileAuditWithCbom({
    events,
    cbom,
    maxClassicalRatio: args.maxClassicalRatio,
  });

  if (args.json) {
    console.log(JSON.stringify(result, null, 2));
  } else if (args.lang === 'en') {
    console.log(`=== Live Crypto Audit Reconciliation: ${result.passed ? 'PASS' : 'FAIL'} ===`);
    console.log(
      `Events=${result.totalEvents}, PQC=${result.pqcEvents}, Classical=${result.classicalEvents} (ratio=${result.classicalRatio}), Denied=${result.deniedCount}, Uninventoried=${result.uninventoriedAlgs.length}`,
    );
  } else {
    console.log(`=== ライブ暗号監査突合結果: ${result.passed ? '合格 (PASS)' : '不合格 (FAIL)'} ===`);
    console.log(
      `総イベント=${result.totalEvents}, PQC=${result.pqcEvents}, 古典=${result.classicalEvents} (比率=${result.classicalRatio}), 拒否=${result.deniedCount}, CBOM未登録=${result.uninventoriedAlgs.length}`,
    );
  }
  process.exit(result.passed ? 0 : 1);
}
