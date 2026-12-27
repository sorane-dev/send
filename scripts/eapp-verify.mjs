#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Unified cross-domain electronic application verification CLI:
//   - catalog:        Validate all *.procedure.md templates (parse, compile, VC leak check, Spot v2 limit)
//   - verify-audit:   Verify any Domain 1 / 2 / 3 COSE_Sign1 hash-chained audit bundle
//   - check-manifest: Verify EndpointManifest signature, pairwise key isolation, and template readiness

import { readdir, readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { verifySignedManifest } from '../protocol/delivery-envelope.js';
import {
  EAPP_DOMAIN_CATALOG,
  inspectProcedureReadiness,
  validateRoleKeyIsolation,
  verifyAnyEappAuditChain,
} from '../protocol/eapp-suite.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import { HQ_ESCROW_ROLE } from '../protocol/roster.js';

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i++) {
    const key = argv[i];
    if (!key.startsWith('--')) continue;
    const val = argv[i + 1];
    if (!val || val.startsWith('--')) {
      args[key.slice(2)] = true;
    } else {
      args[key.slice(2)] = val;
      i++;
    }
  }
  return args;
}

function usage() {
  console.error([
    'Usage:',
    '  catalog:        node scripts/eapp-verify.mjs --mode catalog [--templates-dir <dir>]',
    '  verify-audit:   node scripts/eapp-verify.mjs --mode verify-audit --verify <audit.json> --signer-did <did>',
    '  check-manifest: node scripts/eapp-verify.mjs --mode check-manifest --manifest <manifest.json> --template <file.procedure.md>',
  ].join('\n'));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.mode) {
    usage();
    process.exit(args.help ? 0 : 1);
  }
  const mode = String(args.mode);

  if (mode === 'catalog') {
    const dir = args['templates-dir'] ? String(args['templates-dir']) : 'docs/templates';
    const files = (await readdir(dir)).filter((f) => f.endsWith('.procedure.md')).sort();
    const catalogByFile = new Map(EAPP_DOMAIN_CATALOG.map((c) => [c.template_file, c]));
    const results = [];
    let failed = 0;

    for (const file of files) {
      const md = await readFile(join(dir, file), 'utf8');
      const parsed = parseProcedureTemplateMarkdown(md);
      compileProcedureTemplate(parsed, {
        ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IjExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTEifQ',
        relayUrl: 'https://send.example.jp/api/delivery/v1',
      });
      const readiness = inspectProcedureReadiness(parsed);
      const ok = readiness.vc_restricted_leak_fields.length === 0 && readiness.fits_spot_v2;
      if (!ok) failed++;
      const catalogEntry = catalogByFile.get(file);
      results.push({
        file,
        template_id: parsed.id,
        domain: catalogEntry?.domain ?? 'sample',
        required_roles: readiness.required_roles,
        vc_restricted_leak_fields: readiness.vc_restricted_leak_fields,
        identity_verification_required: readiness.identity_verification_required,
        intake_field_count: readiness.intake_field_count,
        fits_spot_v2: readiness.fits_spot_v2,
        ok,
      });
    }

    console.log(JSON.stringify({ mode: 'catalog', total: results.length, failed, results }, null, 2));
    if (failed > 0) process.exit(1);
    return;
  }

  if (mode === 'verify-audit') {
    if (!args.verify || !args['signer-did']) {
      usage();
      process.exit(1);
    }
    const raw = JSON.parse(await readFile(String(args.verify), 'utf8'));
    const res = await verifyAnyEappAuditChain(raw, String(args['signer-did']));
    console.log(JSON.stringify({
      verified: res.valid,
      domain: res.domain,
      schema: res.schema,
      roster_id: res.rosterId,
      record_count: res.recordCount,
      chain_head_hash: res.chainHeadHash,
    }, null, 2));
    return;
  }

  if (mode === 'check-manifest') {
    if (!args.manifest || !args.template) {
      usage();
      process.exit(1);
    }
    const manifest = JSON.parse(await readFile(String(args.manifest), 'utf8'));
    await verifySignedManifest(manifest);

    let generalKey = null;
    let hqEscrowKey = null;
    const roleKeys = {};
    for (const key of manifest.encryption_keys ?? []) {
      if (key.status === 'retiring') continue;
      if (key.role === 'general' && !generalKey) {
        generalKey = { id: key.id, publicKeyJwk: key.publicKeyJwk };
      } else if (key.role === HQ_ESCROW_ROLE) {
        hqEscrowKey = { id: key.id, publicKeyJwk: key.publicKeyJwk };
      } else if (typeof key.role === 'string' && key.role.trim()) {
        roleKeys[key.role.trim()] = { id: key.id, publicKeyJwk: key.publicKeyJwk };
      }
    }
    if (!generalKey) {
      throw new Error('Manifest is missing an active "general" encryption key');
    }
    validateRoleKeyIsolation({ generalKey, roleKeys, hqEscrowKey });

    const md = await readFile(String(args.template), 'utf8');
    const parsed = parseProcedureTemplateMarkdown(md);
    const readiness = inspectProcedureReadiness(parsed, { manifest });
    console.log(JSON.stringify({ mode: 'check-manifest', ...readiness }, null, 2));
    if (readiness.missing_roles.length > 0 || readiness.vc_restricted_leak_fields.length > 0 || !readiness.fits_spot_v2) {
      process.exit(1);
    }
    return;
  }

  throw new Error(`Unsupported mode: ${mode}`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
