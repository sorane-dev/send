// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  createMemoryComplianceStore,
  sealAccessNetworkInfoWithPublicJwk,
} from '../worker/compliance.js';
import {
  decryptAccessAuditRecords,
  generateAuditKeyPair,
  renderTransparencyReportMarkdown,
} from '../scripts/compliance-ops.mjs';

test('compliance-ops: Write-Only P-256 ECIES keygen -> seal -> offline decrypt roundtrip', async () => {
  const { publicJwk, privateJwk } = await generateAuditKeyPair();
  assert.equal(publicJwk.crv, 'P-256');
  assert.equal('d' in publicJwk, false, 'public JWK must not contain private scalar d');
  assert.ok(privateJwk.d, 'private JWK must contain scalar d');

  const sealed = await sealAccessNetworkInfoWithPublicJwk(
    { ip: '203.0.113.42', port: 54321, userAgent: 'sorane-client/1.0' },
    publicJwk,
  );
  assert.ok(sealed.startsWith('eciesp256v1:'));

  const decrypted = await decryptAccessAuditRecords(
    [
      {
        event_id: 'evt-1',
        occurred_at_ms: 1_760_000_000_000,
        action: 'submit',
        actor_bucket: 'a'.repeat(64),
        target_id: 'b'.repeat(64),
        network_info_sealed: sealed,
      },
    ],
    privateJwk,
  );
  assert.equal(decrypted.length, 1);
  assert.equal(decrypted[0].network_info?.ip, '203.0.113.42');
  assert.equal(decrypted[0].network_info?.port, 54321);
  assert.equal(decrypted[0].occurred_at_utc, new Date(1_760_000_000_000).toISOString());
});

test('compliance-ops CLI: keygen (0600), decrypt-audit, verify-chain, and transparency-report', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-ops-test-'));
  try {
    const privPath = join(dir, 'audit-priv.jwk.json');
    const pubPath = join(dir, 'audit-pub.jwk.json');
    const auditInPath = join(dir, 'audit-sealed.json');
    const auditOutPath = join(dir, 'disclosure.json');
    const chainPath = join(dir, 'admin-chain.json');
    const statsPath = join(dir, 'stats.json');
    const reportPath = join(dir, 'report.md');

    // 1. keygen
    const keygenStdout = execFileSync(
      process.execPath,
      ['scripts/compliance-ops.mjs', 'keygen', '--private-out', privPath, '--public-out', pubPath],
      { encoding: 'utf8' },
    );
    assert.match(keygenStdout, /^DELIVERY_AUDIT_PUBLIC_KEY_JWK='/);
    assert.equal(statSync(privPath).mode & 0o777, 0o600, 'private key file must have 0600 permissions');
    const pubJwk = JSON.parse(readFileSync(pubPath, 'utf8'));
    assert.equal('d' in pubJwk, false);

    // 2. decrypt-audit
    const sealed = await sealAccessNetworkInfoWithPublicJwk({ ip: '198.51.100.7', port: 44310 }, pubJwk);
    writeFileSync(
      auditInPath,
      JSON.stringify({
        access_audit_records: [
          {
            event_id: 'evt-cli-1',
            occurred_at_ms: 1_760_000_123_456,
            event_type: 'submit',
            target_id: 'c'.repeat(64),
            sealed_network_info: sealed,
          },
        ],
      }),
    );
    execFileSync(
      process.execPath,
      ['scripts/compliance-ops.mjs', 'decrypt-audit', '--private-key', privPath, '--input', auditInPath, '--out', auditOutPath],
      { encoding: 'utf8' },
    );
    assert.equal(statSync(auditOutPath).mode & 0o777, 0o600);
    const disclosed = JSON.parse(readFileSync(auditOutPath, 'utf8'));
    assert.equal(disclosed.count, 1);
    assert.equal(disclosed.records[0].action, 'submit');
    assert.equal(disclosed.records[0].network_info.ip, '198.51.100.7');
    assert.equal(disclosed.records[0].network_info.port, 44310);

    // 3. verify-chain
    const cs = createMemoryComplianceStore();
    await cs.appendAdminAudit({
      occurred_at_ms: 1_760_000_000_000,
      operator_id: 'ops-1',
      action: 'takedown',
      target_id: 'd'.repeat(64),
      case_ref: 'CASE-1',
    });
    await cs.appendAdminAudit({
      occurred_at_ms: 1_760_000_001_000,
      operator_id: 'ops-1',
      action: 'legal_hold',
      target_id: 'd'.repeat(64),
      case_ref: 'CASE-1',
    });
    const entries = await cs.listAdminAudit();
    writeFileSync(chainPath, JSON.stringify({ entries }));
    const verifyOut = execFileSync(
      process.execPath,
      ['scripts/compliance-ops.mjs', 'verify-chain', '--input', chainPath],
      { encoding: 'utf8' },
    );
    assert.match(verifyOut, /OK: Admin audit hash chain verified \(2 entries, head seq=2\)/);

    // 4. transparency-report
    const sampleStats = {
      generated_at_ms: 1_760_000_000_000,
      active_suspensions: 2,
      total_admin_actions: 5,
      enforcement_by_reason: { dmca_takedown: 1, malware_distribution: 1 },
      abuse_report_count: 3,
      trusted_flagger_report_count: 1,
      abuse_reports_by_reason: { phishing: 2, malware: 1 },
    };
    writeFileSync(statsPath, JSON.stringify(sampleStats));
    execFileSync(
      process.execPath,
      ['scripts/compliance-ops.mjs', 'transparency-report', '--input', statsPath, '--period', '2026-Q4', '--out', reportPath],
      { encoding: 'utf8' },
    );
    const md = readFileSync(reportPath, 'utf8');
    assert.match(md, /soraneSend Transparency Report \(2026-Q4\)/);
    assert.match(md, /`dmca_takedown` \| 1/);
    assert.match(md, /Trusted Flagger Reports \(EU DSA Art\. 22\)\*\*: 1/);

    const directMd = renderTransparencyReportMarkdown(sampleStats, { period: '2026-Q4' });
    assert.equal(md, directMd);

    // 5. --help and --format json stdout paths
    const helpOut = execFileSync(process.execPath, ['scripts/compliance-ops.mjs', '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /Usage: node scripts\/compliance-ops\.mjs/);
    const jsonOut = execFileSync(
      process.execPath,
      ['scripts/compliance-ops.mjs', 'transparency-report', '--input', statsPath, '--format', 'json'],
      { encoding: 'utf8' },
    );
    assert.equal(JSON.parse(jsonOut).abuse_report_count, 3);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

