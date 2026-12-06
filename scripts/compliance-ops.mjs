#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Compliance Operations CLI for soraneSend relay operators:
//   - keygen              Generate Write-Only P-256 ECIES keypair for access audit sealing
//   - decrypt-audit       Offline decryption of sealed access audit logs (for court disclosure orders)
//   - verify-chain        Verify tamper-evident SHA-256 hash chain of admin audit logs
//   - transparency-report Render Markdown/JSON transparency report (JP / US DMCA / NCMEC / EU DSA)

import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  openAccessNetworkInfoWithPrivateJwk,
  verifyAdminAuditChain,
} from '../worker/compliance.js';

const __filename = fileURLToPath(import.meta.url);

export async function generateAuditKeyPair() {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  );
  const publicJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  // Strip optional key_ops/ext for minimal, portable JWK representation
  const cleanPublic = {
    kty: publicJwk.kty,
    crv: publicJwk.crv,
    x: publicJwk.x,
    y: publicJwk.y,
  };
  const cleanPrivate = {
    kty: privateJwk.kty,
    crv: privateJwk.crv,
    x: privateJwk.x,
    y: privateJwk.y,
    d: privateJwk.d,
  };
  return { publicJwk: cleanPublic, privateJwk: cleanPrivate };
}

export async function decryptAccessAuditRecords(records, privateJwk) {
  const out = [];
  for (const rec of records) {
    let networkInfo = null;
    let decryptError = null;
    const sealed = rec.sealed_network_info ?? rec.network_info_sealed;
    if (sealed) {
      try {
        networkInfo = await openAccessNetworkInfoWithPrivateJwk(sealed, privateJwk);
      } catch (err) {
        decryptError = err instanceof Error ? err.message : String(err);
      }
    }
    out.push({
      event_id: rec.event_id,
      occurred_at_ms: rec.occurred_at_ms,
      occurred_at_utc: typeof rec.occurred_at_ms === 'number'
        ? new Date(rec.occurred_at_ms).toISOString()
        : null,
      action: rec.event_type ?? rec.action,
      actor_bucket: rec.actor_bucket ?? null,
      target_id: rec.target_id,
      network_info: networkInfo,
      ...(decryptError ? { decrypt_error: decryptError } : {}),
    });
  }
  return out;
}

export function renderTransparencyReportMarkdown(stats, options = {}) {
  const period = options.period || new Date().toISOString().slice(0, 7);
  const operator = options.operator || 'soraneSend Relay Operator';
  const lines = [
    `# soraneSend Transparency Report (${period})`,
    '',
    `- **Operator**: ${operator}`,
    `- **Generated (UTC)**: ${new Date(stats.generated_at_ms ?? Date.now()).toISOString()}`,
    `- **Architecture**: Zero-Knowledge End-to-End Encrypted (E2EE) delivery relay (content is never readable by the relay; enforcement acts on verified abuse reports, metadata, and statutory orders).`,
    '',
    '## 1. Enforcement Actions (Takedown / Dispute Hold / Repeat Infringer)',
    '',
    `- **Active Suspensions / Holds**: ${stats.active_suspensions ?? 0}`,
    `- **Total Admin Audit Actions**: ${stats.total_admin_actions ?? 0}`,
    '',
    '| Reason | Count |',
    '| --- | ---: |',
  ];

  const byReason = stats.enforcement_by_reason || {};
  const reasonKeys = Object.keys(byReason).sort();
  if (reasonKeys.length === 0) {
    lines.push('| _(none)_ | 0 |');
  } else {
    for (const k of reasonKeys) {
      lines.push(`| \`${k}\` | ${byReason[k]} |`);
    }
  }

  lines.push(
    '',
    '## 2. Verified E2EE Abuse Reports (Message Franking & EU DSA Art. 22 Trusted Flaggers)',
    '',
    `- **Total Abuse Reports Received**: ${stats.abuse_report_count ?? 0}`,
    `- **Trusted Flagger Reports (EU DSA Art. 22)**: ${stats.trusted_flagger_report_count ?? 0}`,
    '',
    '| Category | Reports |',
    '| --- | ---: |',
  );

  const abuseByReason = stats.abuse_reports_by_reason || {};
  const abuseKeys = Object.keys(abuseByReason).sort();
  if (abuseKeys.length === 0) {
    lines.push('| _(none)_ | 0 |');
  } else {
    for (const k of abuseKeys) {
      lines.push(`| \`${k}\` | ${abuseByReason[k]} |`);
    }
  }

  lines.push(
    '',
    '## 3. Statutory Contact & Compliance Posture',
    '',
    '- **Legal & Statutory Orders (JP / US DMCA / EU DSA)**: `legal@sorane.dev`',
    '- **Security & EU CRA Vulnerability Disclosure**: `security@sorane.dev` (`/.well-known/security.txt`)',
    '- **Access Audit Retention**: Automatic expiry (default 90 days), Write-Only P-256 ECIES sealed; plaintext network metadata is never readable by the relay runtime.',
    '',
  );

  return lines.join('\n');
}

function parseFlags(argv) {
  const flags = {};
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg.startsWith('--')) {
      const key = arg.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith('--')) {
        flags[key] = next;
        i++;
      } else {
        flags[key] = true;
      }
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional };
}

async function loadJsonSource(flags, endpointPath) {
  if (flags.input) {
    return JSON.parse(readFileSync(resolve(flags.input), 'utf8'));
  }
  const relay = (flags.relay || process.env.DELIVERY_RELAY_URL || '').replace(/\/+$/, '');
  const token = flags.token || process.env.DELIVERY_ADMIN_TOKEN || '';
  if (!relay || !token) {
    throw new Error('Provide either --input <file.json> or both --relay <url> (or DELIVERY_RELAY_URL) and --token <token> (or DELIVERY_ADMIN_TOKEN).');
  }
  const res = await fetch(`${relay}${endpointPath}`, {
    headers: { authorization: `Bearer ${token}` },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${relay}${endpointPath}`);
  }
  return res.json();
}

function printUsage() {
  console.log(`Usage: node scripts/compliance-ops.mjs <command> [options]

Commands:
  keygen --private-out <path> [--public-out <path>]
      Generate a Write-Only P-256 ECIES keypair for DELIVERY_AUDIT_PUBLIC_KEY_JWK.
      Private key is written with mode 0600 (keep offline in HSM/KMS).

  decrypt-audit --private-key <path> --input <audit.json> [--out <disclosure.json>]
      Offline-decrypt sealed access audit records (eciesp256v1:...) for statutory disclosure.

  verify-chain [--input <admin-audit.json> | --relay <url> --token <token>]
      Verify tamper-evident SHA-256 hash chain of admin audit entries.

  transparency-report [--input <stats.json> | --relay <url> --token <token>] [--period YYYY-MM] [--format md|json] [--out <file>]
      Render a transparency report from /internal/admin/transparency-stats.
`);
}

async function main() {
  const [cmd, ...rest] = process.argv.slice(2);
  if (!cmd || cmd === '-h' || cmd === '--help') {
    printUsage();
    return;
  }
  const { flags } = parseFlags(rest);

  if (cmd === 'keygen') {
    if (!flags['private-out'] && !flags.stdout) {
      throw new Error('keygen requires --private-out <path> (mode 0600) to avoid leaking the private key to terminal scrollback.');
    }
    const { publicJwk, privateJwk } = await generateAuditKeyPair();
    const pubStr = JSON.stringify(publicJwk);
    if (flags['private-out']) {
      const privPath = resolve(String(flags['private-out']));
      writeFileSync(privPath, JSON.stringify(privateJwk, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
      console.error(`Private JWK written (mode 0600): ${privPath}`);
    }
    if (flags['public-out']) {
      const pubPath = resolve(String(flags['public-out']));
      writeFileSync(pubPath, pubStr + '\n', 'utf8');
      console.error(`Public JWK written: ${pubPath}`);
    }
    console.log(`DELIVERY_AUDIT_PUBLIC_KEY_JWK='${pubStr}'`);
    if (flags.stdout) {
      console.log(JSON.stringify({ publicJwk, privateJwk }, null, 2));
    }
    return;
  }

  if (cmd === 'decrypt-audit') {
    if (!flags['private-key'] || !flags.input) {
      throw new Error('decrypt-audit requires --private-key <path> and --input <audit.json>');
    }
    const privateJwk = JSON.parse(readFileSync(resolve(String(flags['private-key'])), 'utf8'));
    const raw = JSON.parse(readFileSync(resolve(String(flags.input)), 'utf8'));
    const records = Array.isArray(raw) ? raw : raw?.access_audit_records ?? raw?.records ?? raw?.events;
    if (!Array.isArray(records)) throw new Error('Input does not contain access audit records');
    const decrypted = await decryptAccessAuditRecords(records, privateJwk);
    const jsonOut = JSON.stringify({ count: decrypted.length, records: decrypted }, null, 2) + '\n';
    if (flags.out) {
      writeFileSync(resolve(String(flags.out)), jsonOut, { encoding: 'utf8', mode: 0o600 });
      console.error(`Decrypted ${decrypted.length} record(s) to ${resolve(String(flags.out))} (mode 0600)`);
    } else {
      process.stdout.write(jsonOut);
    }
    return;
  }

  if (cmd === 'verify-chain') {
    const raw = await loadJsonSource(flags, '/internal/admin/audit-log');
    const entries = Array.isArray(raw) ? raw : Array.isArray(raw.entries) ? raw.entries : [];
    const ok = await verifyAdminAuditChain(entries);
    if (!ok) {
      console.error(`FAIL: Admin audit hash chain verification failed (${entries.length} entries)`);
      process.exit(1);
    }
    const lastSeq = entries.length > 0 ? entries[entries.length - 1].seq : 0;
    console.log(`OK: Admin audit hash chain verified (${entries.length} entries, head seq=${lastSeq})`);
    return;
  }

  if (cmd === 'transparency-report') {
    const stats = await loadJsonSource(flags, '/internal/admin/transparency-stats');
    const format = String(flags.format || 'md').toLowerCase();
    const output = format === 'json'
      ? JSON.stringify(stats, null, 2) + '\n'
      : renderTransparencyReportMarkdown(stats, {
          period: typeof flags.period === 'string' ? flags.period : undefined,
          operator: typeof flags.operator === 'string' ? flags.operator : undefined,
        });
    if (flags.out) {
      writeFileSync(resolve(String(flags.out)), output, 'utf8');
      console.error(`Transparency report written to ${resolve(String(flags.out))}`);
    } else {
      process.stdout.write(output);
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

if (process.argv[1] && resolve(process.argv[1]) === __filename) {
  main().catch((err) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
