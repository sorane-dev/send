// SPDX-License-Identifier: MIT OR Apache-2.0
// Phase 4 integration & unit tests: Cross-domain e-application suite unification.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { buildB2bAuditChain, buildB2bRecipientManifest } from '../protocol/b2b-vendor-screening.js';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import {
  EAPP_DOMAIN_CATALOG,
  formatAnyEappAuditNdjson,
  inspectProcedureReadiness,
  parseExternalRoleKeysJson,
  parsePublicEncryptionJwk,
  validateRoleKeyIsolation,
  verifyAnyEappAuditChain,
} from '../protocol/eapp-suite.js';
import { buildMunicipalAuditChain } from '../protocol/municipal-audit.js';
import { buildMyNumberAuditChain } from '../protocol/mynumber-compliance.js';
import { parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import { createSignedRosterEvent, HQ_ESCROW_ROLE } from '../protocol/roster.js';
import { handleRosterToolCall, ROSTER_MCP_TOOLS, saveProfileRoster } from '../mcp/roster-tools.js';

const execFileAsync = promisify(execFile);
const RELAY_BASE = 'https://eapp.example.co.jp/api/delivery/v1';

// ============================================================================
// Group 1: Public encryption JWK & multi-role external key map parser
// ============================================================================

test('Group 1: parsePublicEncryptionJwk and parseExternalRoleKeysJson validate inputs and reject private keys', async () => {
  const xwing = await generateEncryptionKeyPair('#x', 'X-Wing');
  const p256 = await generateEncryptionKeyPair('#p', 'ECDH-ES+HKDF-256');

  assert.equal(parsePublicEncryptionJwk(xwing.publicJwk).alg, 'X-Wing');
  assert.equal(parsePublicEncryptionJwk(JSON.stringify(xwing.publicJwk)).alg, 'X-Wing');
  assert.equal(parsePublicEncryptionJwk({ kty: 'OKP', crv: 'X-Wing', x: 'abc' }).alg, 'X-Wing');
  assert.equal(parsePublicEncryptionJwk({ kty: 'AKP', alg: 'ML-KEM-1024', pub: 'abc' }).alg, 'ML-KEM-1024');
  assert.equal(parsePublicEncryptionJwk(p256.publicJwk).alg, 'ECDH-ES+HKDF-256');
  assert.equal(parsePublicEncryptionJwk({ alg: 'ML-KEM-1024', pub: 'abc' }).alg, 'ML-KEM-1024');

  // Error paths
  assert.throws(() => parsePublicEncryptionJwk('   ', 'テスト鍵'), /空です/);
  assert.throws(() => parsePublicEncryptionJwk('{bad', 'テスト鍵'), /JSON 形式/);
  assert.throws(() => parsePublicEncryptionJwk([], 'テスト鍵'), /JWK オブジェクト/);
  assert.throws(() => parsePublicEncryptionJwk({ kty: 'EC', crv: 'P-256', d: 'secret' }, 'テスト鍵'), /秘密鍵/);
  assert.throws(() => parsePublicEncryptionJwk({ kty: 'AKP', alg: 'X-Wing', seed: 'secret' }, 'テスト鍵'), /秘密鍵/);
  assert.throws(() => parsePublicEncryptionJwk({ kty: 'RSA', n: 'abc' }, 'テスト鍵'), /X-Wing/);

  // Multi-role JSON map
  assert.deepEqual(parseExternalRoleKeysJson('   '), {});
  const parsed = parseExternalRoleKeysJson(JSON.stringify({
    compliance_officer: xwing.publicJwk,
    finance_officer: { id: '#fin_custom', alg: 'ECDH-ES+HKDF-256', publicKeyJwk: p256.publicJwk },
  }));
  assert.equal(parsed.compliance_officer.id, '#role_compliance_officer');
  assert.equal(parsed.compliance_officer.alg, 'X-Wing');
  assert.equal(parsed.finance_officer.id, '#fin_custom');
  assert.equal(parsed.finance_officer.alg, 'ECDH-ES+HKDF-256');

  assert.throws(() => parseExternalRoleKeysJson('{bad'), /JSON の形式/);
  assert.throws(() => parseExternalRoleKeysJson('[]'), /JSON オブジェクト/);
  assert.throws(() => parseExternalRoleKeysJson(JSON.stringify({ BAD_ROLE: xwing.publicJwk })), /Invalid external role name/);
  assert.throws(() => parseExternalRoleKeysJson(JSON.stringify({ general: xwing.publicJwk })), /Reserved role/);
  assert.throws(() => parseExternalRoleKeysJson(JSON.stringify({ [HQ_ESCROW_ROLE]: xwing.publicJwk })), /Reserved role/);
});

// ============================================================================
// Group 2: Pairwise role key-isolation validator
// ============================================================================

test('Group 2: validateRoleKeyIsolation enforces distinct IDs and key material across all roles', async () => {
  const g = await generateEncryptionKeyPair('#g', 'X-Wing');
  const r1 = await generateEncryptionKeyPair('#r1', 'X-Wing');
  const r2 = await generateEncryptionKeyPair('#r2', 'X-Wing');
  const hq = await generateEncryptionKeyPair('#hq', 'X-Wing');

  assert.doesNotThrow(() => validateRoleKeyIsolation({
    generalKey: { id: g.id, publicKeyJwk: g.publicJwk },
    roleKeys: {
      compliance_officer: { id: r1.id, publicKeyJwk: r1.publicJwk },
      finance_officer: { id: r2.id, publicKeyJwk: r2.publicJwk },
    },
    hqEscrowKey: { id: hq.id, publicKeyJwk: hq.publicJwk },
  }));

  assert.throws(() => validateRoleKeyIsolation({
    generalKey: { id: '#dup', publicKeyJwk: g.publicJwk },
    roleKeys: { compliance_officer: { id: '#dup', publicKeyJwk: r1.publicJwk } },
  }), /id collision/);

  assert.throws(() => validateRoleKeyIsolation({
    generalKey: { id: g.id, publicKeyJwk: g.publicJwk },
    roleKeys: {
      compliance_officer: { id: r1.id, publicKeyJwk: r1.publicJwk },
      finance_officer: { id: r2.id, publicKeyJwk: r1.publicJwk },
    },
  }), /must be isolated/);

  assert.throws(() => validateRoleKeyIsolation({
    generalKey: { id: g.id, publicKeyJwk: g.publicJwk },
    roleKeys: { compliance_officer: { id: r1.id, publicKeyJwk: r1.publicJwk } },
    hqEscrowKey: { id: hq.id, publicKeyJwk: g.publicJwk },
  }), /must be isolated/);
});

// ============================================================================
// Group 3: Procedure readiness & restricted-field VC leak inspection
// ============================================================================

test('Group 3: inspectProcedureReadiness checks all 5 catalog templates and catches VC leaks', async () => {
  assert.equal(EAPP_DOMAIN_CATALOG.length, 5);

  for (const entry of EAPP_DOMAIN_CATALOG) {
    const md = await readFile(new URL(`../docs/templates/${entry.template_file}`, import.meta.url), 'utf8');
    const parsed = parseProcedureTemplateMarkdown(md);
    assert.equal(parsed.id, entry.template_id);

    const missingReport = inspectProcedureReadiness(parsed);
    assert.deepEqual(missingReport.vc_restricted_leak_fields, []);
    assert.equal(missingReport.fits_spot_v2, true);
    assert.equal(missingReport.ready_for_intake, false);
    assert.deepEqual(missingReport.missing_roles, [...entry.required_roles].sort());

    const readyReport = inspectProcedureReadiness(parsed, { configuredRoles: entry.required_roles });
    assert.equal(readyReport.ready_for_intake, true);
    assert.deepEqual(readyReport.missing_roles, []);
  }

  // Retiring manifest key MUST NOT satisfy required role
  const sign = await generateSigningKeyPair();
  const g = await generateEncryptionKeyPair('#g', 'X-Wing');
  const comp = await generateEncryptionKeyPair('#c', 'X-Wing');
  const fin = await generateEncryptionKeyPair('#f', 'X-Wing');
  const manifest = await buildB2bRecipientManifest({
    rootSigning: sign,
    procurementGeneralKey: { id: g.id, alg: g.alg, publicKeyJwk: g.publicJwk },
    complianceOfficerKey: { id: comp.id, alg: comp.alg, publicKeyJwk: comp.publicJwk },
    financeOfficerKey: { id: fin.id, alg: fin.alg, publicKeyJwk: fin.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });
  const b2bMd = await readFile(new URL('../docs/templates/b2b-vendor-screening.procedure.md', import.meta.url), 'utf8');
  const b2bParsed = parseProcedureTemplateMarkdown(b2bMd);
  assert.equal(inspectProcedureReadiness(b2bParsed, { manifest }).ready_for_intake, true);

  const retiringManifest = {
    ...manifest,
    encryption_keys: manifest.encryption_keys.map((k) => (k.role === 'finance_officer' ? { ...k, status: 'retiring' } : k)),
  };
  assert.deepEqual(inspectProcedureReadiness(b2bParsed, { manifest: retiringManifest }).missing_roles, ['finance_officer']);

  // Synthetic restricted-to-VC leak must be detected
  const leaky = {
    ...b2bParsed,
    credential: {
      ...b2bParsed.credential,
      claims: [{ name: 'leaked_bank', source_field: 'bank_account_number', selective_disclosure: false }],
    },
  };
  const leakReport = inspectProcedureReadiness(leaky, { manifest });
  assert.deepEqual(leakReport.vc_restricted_leak_fields, ['bank_account_number']);
  assert.equal(leakReport.ready_for_intake, false);
});

// ============================================================================
// Group 4: Unified cross-domain audit chain verification & NDJSON formatting
// ============================================================================

test('Group 4: verifyAnyEappAuditChain and formatAnyEappAuditNdjson work across all 3 domains', async () => {
  const auditor = await generateSigningKeyPair();
  const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
  const ev = await createSignedRosterEvent({
    rosterId: 'rst_uni',
    entryId: 'ent_1',
    actorSigning: auditor,
    hlc: 1000,
    body: { kind: 'entry.created', trust_level: 'staff_verified', general_values: { full_name: 'Test' } },
  });

  const municipal = await buildMunicipalAuditChain({
    roster: { roster_id: 'rst_uni', title: 'Municipal' },
    events: [ev],
    actorSigning: auditor,
  });
  const hr = await buildMyNumberAuditChain({
    roster: { roster_id: 'rst_uni', title: 'HR' },
    events: [ev],
    actorSigning: auditor,
  });
  const b2b = await buildB2bAuditChain({
    roster: { roster_id: 'rst_uni', title: 'B2B' },
    events: [ev],
    actorSigning: auditor,
  });

  assert.equal((await verifyAnyEappAuditChain(municipal, auditorDid)).domain, 'municipal_bcp');
  assert.equal((await verifyAnyEappAuditChain(hr, auditorDid)).domain, 'enterprise_hr');
  assert.equal((await verifyAnyEappAuditChain(b2b, auditorDid)).domain, 'b2b_procurement');

  assert.equal(formatAnyEappAuditNdjson(municipal).trim().split('\n').length, 2);
  assert.equal(formatAnyEappAuditNdjson(hr).trim().split('\n').length, 2);
  assert.equal(formatAnyEappAuditNdjson(b2b).trim().split('\n').length, 2);

  await assert.rejects(verifyAnyEappAuditChain(null, auditorDid), /JSON object/);
  await assert.rejects(verifyAnyEappAuditChain({ schema: 'unknown' }, auditorDid), /Unsupported/);
  assert.throws(() => formatAnyEappAuditNdjson({ schema: 'unknown' }), /Unsupported/);
});

// ============================================================================
// Group 5: MCP PII-free catalog & lifecycle tools
// ============================================================================

test('Group 5: MCP roster_eapp_catalog and roster_check_lifecycle return strictly PII-free results', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sorane-mcp-eapp-'));
  try {
    const signing = await generateSigningKeyPair();
    const ownerDid = didJwkFromPublicJwk(signing.publicJwk);
    const audits = [];
    const ctx = {
      baseDir: dir,
      profileName: 'testprof',
      principalDid: ownerDid,
      agentDid: ownerDid,
      delegationDigest: '0'.repeat(64),
      relayUrl: RELAY_BASE,
      appendAudit: async (action, outcome, detail) => {
        audits.push({ action, outcome, detail });
      },
    };

    const catTool = ROSTER_MCP_TOOLS.find((t) => t.name === 'roster_eapp_catalog');
    const lifeTool = ROSTER_MCP_TOOLS.find((t) => t.name === 'roster_check_lifecycle');
    assert.equal(catTool?.requiredScope, 'roster:read_summary');
    assert.equal(lifeTool?.requiredScope, 'roster:read_summary');

    const catRes = await handleRosterToolCall('roster_eapp_catalog', {}, ctx);
    assert.equal(catRes.structuredContent.domains.length, 5);

    // Save synthetic HR & B2B rosters
    const hrEv = await createSignedRosterEvent({
      rosterId: 'rst_hr_mcp',
      entryId: 'ent_hr_1',
      actorSigning: signing,
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'checked_out',
        general_values: { full_name: 'SECRET_NAME', termination_date: '2018-03-31' },
      },
    });
    saveProfileRoster(dir, 'testprof', {
      roster: { roster_id: 'rst_hr_mcp', title: 'HR' },
      events: [hrEv],
    });
    const hrRes = await handleRosterToolCall('roster_check_lifecycle', {
      roster_id: 'rst_hr_mcp',
      domain: 'enterprise_hr',
      as_of_date: '2026-12-26',
    }, ctx);
    assert.equal(hrRes.structuredContent.summary.due_for_shredding, 1);
    assert.ok(!JSON.stringify(hrRes.structuredContent).includes('SECRET_NAME'));

    const b2bEv = await createSignedRosterEvent({
      rosterId: 'rst_b2b_mcp',
      entryId: 'ent_b2b_1',
      actorSigning: signing,
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { company_name: 'SECRET_CORP', next_review_date: '2027-01-10' },
      },
    });
    saveProfileRoster(dir, 'testprof', {
      roster: { roster_id: 'rst_b2b_mcp', title: 'B2B' },
      events: [b2bEv],
    });
    const b2bRes = await handleRosterToolCall('roster_check_lifecycle', {
      roster_id: 'rst_b2b_mcp',
      domain: 'b2b_procurement',
      as_of_date: '2026-12-26',
      warning_days: 30,
    }, ctx);
    assert.equal(b2bRes.structuredContent.summary.renewal_due, 1);
    assert.ok(!JSON.stringify(b2bRes.structuredContent).includes('SECRET_CORP'));

    const badDomain = await handleRosterToolCall('roster_check_lifecycle', {
      roster_id: 'rst_b2b_mcp',
      domain: 'other',
      as_of_date: '2026-12-26',
    }, ctx);
    assert.equal(badDomain.isError, true);

    const badDate = await handleRosterToolCall('roster_check_lifecycle', {
      roster_id: 'rst_b2b_mcp',
      domain: 'b2b_procurement',
      as_of_date: '2026-02-30',
    }, ctx);
    assert.equal(badDate.isError, true);
    assert.equal(audits.length, 3);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

// ============================================================================
// Group 6: Unified verification CLI scripts/eapp-verify.mjs E2E
// ============================================================================

test('Group 6: scripts/eapp-verify.mjs catalog, verify-audit, and check-manifest E2E', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sorane-eapp-cli-'));
  try {
    const cli = new URL('../scripts/eapp-verify.mjs', import.meta.url).pathname;

    // 1) --mode catalog against real docs/templates/
    const catOut = await execFileAsync(process.execPath, [cli, '--mode', 'catalog']);
    const cat = JSON.parse(catOut.stdout);
    assert.equal(cat.failed, 0);
    assert.ok(cat.total >= 9);

    // 2) --mode verify-audit across Domain 1, 2, 3
    const auditor = await generateSigningKeyPair();
    const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
    const b2bAudit = await buildB2bAuditChain({
      roster: { roster_id: 'rst_cli_all', title: 'All' },
      actorSigning: auditor,
    });
    const auditPath = join(dir, 'b2b-audit.json');
    await writeFile(auditPath, JSON.stringify(b2bAudit), 'utf8');
    const verOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'verify-audit',
      '--verify', auditPath,
      '--signer-did', auditorDid,
    ]);
    assert.equal(JSON.parse(verOut.stdout).domain, 'b2b_procurement');

    // 3) --mode check-manifest (pass & missing role fail)
    const g = await generateEncryptionKeyPair('#g', 'X-Wing');
    const comp = await generateEncryptionKeyPair('#c', 'X-Wing');
    const fin = await generateEncryptionKeyPair('#f', 'X-Wing');
    const validManifest = await buildB2bRecipientManifest({
      rootSigning: auditor,
      procurementGeneralKey: { id: g.id, alg: g.alg, publicKeyJwk: g.publicJwk },
      complianceOfficerKey: { id: comp.id, alg: comp.alg, publicKeyJwk: comp.publicJwk },
      financeOfficerKey: { id: fin.id, alg: fin.alg, publicKeyJwk: fin.publicJwk },
      relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    });
    const validManifestPath = join(dir, 'manifest-valid.json');
    await writeFile(validManifestPath, JSON.stringify(validManifest), 'utf8');
    const b2bTpl = new URL('../docs/templates/b2b-vendor-screening.procedure.md', import.meta.url).pathname;
    const hrTpl = new URL('../docs/templates/hr-mynumber-onboarding.procedure.md', import.meta.url).pathname;

    const okManifestOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'check-manifest',
      '--manifest', validManifestPath,
      '--template', b2bTpl,
    ]);
    assert.equal(JSON.parse(okManifestOut.stdout).ready_for_intake, true);

    // Checking HR template against B2B manifest must exit non-zero (missing my_number_officer, payroll_officer)
    await assert.rejects(execFileAsync(process.execPath, [
      cli,
      '--mode', 'check-manifest',
      '--manifest', validManifestPath,
      '--template', hrTpl,
    ]));

    // Error exit codes
    await assert.rejects(execFileAsync(process.execPath, [cli]));
    await assert.rejects(execFileAsync(process.execPath, [cli, '--mode', 'unknown']));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
