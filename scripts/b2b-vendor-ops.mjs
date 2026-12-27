#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline B2B Vendor Screening & Procurement Operations CLI:
//   - screen:          Air-gapped watchlist screening (opens compliance_officer envelope if key supplied) + audit chain
//   - verify-approval: Verify 2-person Separation-of-Duties COSE_Sign1 approval attestations
//   - check-renewal:   Annual re-screening expiry check (confidential-data-free JSON)
//   - export-master:   Formula-safe ERP vendor master CSV export (no restricted fields) + audit chain
//   - verify-audit:    Independent verification of COSE_Sign1 hash-chained B2B audit log

import { chmod, readFile, writeFile } from 'node:fs/promises';
import {
  COMPLIANCE_OFFICER_ROLE,
  buildB2bAuditChain,
  evaluateVendorReviewExpiry,
  exportB2bVendorMasterCsv,
  formatB2bAuditNdjson,
  screenVendorAgainstWatchlist,
  verifyB2bAuditChain,
  verifyDualVendorApproval,
} from '../protocol/b2b-vendor-screening.js';
import {
  importAnyRosterEventsBundle,
  materializeRosterEntries,
  openRestrictedRosterFields,
} from '../protocol/roster.js';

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
    '  screen:          node scripts/b2b-vendor-ops.mjs --mode screen --bundle <file> --roster-id <id> --roster-title <title> --sign-key <key.json> --watchlist <watchlist.json> [--compliance-key <jwk.json> --recipient-did <did>] [--enc-key <jwk.json>] [--prev-audit <audit.json>] [--out-report <report.json>] [--out-audit-json <audit.json>] [--out-audit-ndjson <audit.ndjson>]',
    '  verify-approval: node scripts/b2b-vendor-ops.mjs --mode verify-approval --approvals <approvals.json> --roster-id <id> --entry-id <id> --corporate-number <13digits> --review-sha256 <hex>',
    '  check-renewal:   node scripts/b2b-vendor-ops.mjs --mode check-renewal --bundle <file> --roster-id <id> --as-of <YYYY-MM-DD> [--warning-days <n>] [--enc-key <jwk.json> --recipient-did <did>]',
    '  export-master:   node scripts/b2b-vendor-ops.mjs --mode export-master --bundle <file> --roster-id <id> --roster-title <title> --sign-key <key.json> --operator-did <did> --reason <text> [--enc-key <jwk.json> --recipient-did <did>] [--include-inactive] [--prev-audit <audit.json>] [--out-csv <master.csv>] [--out-audit-json <audit.json>] [--out-audit-ndjson <audit.ndjson>]',
    '  verify-audit:    node scripts/b2b-vendor-ops.mjs --mode verify-audit --verify <audit.json> --signer-did <did>',
  ].join('\n'));
}

async function loadPreviousHeadHash(prevAuditPath) {
  if (!prevAuditPath) return undefined;
  const prev = JSON.parse(await readFile(String(prevAuditPath), 'utf8'));
  if (typeof prev?.chain_head_hash !== 'string' || !/^[0-9a-f]{64}$/.test(prev.chain_head_hash)) {
    throw new Error('--prev-audit JSON must contain a valid 64-char hex chain_head_hash');
  }
  return prev.chain_head_hash;
}

async function loadSigningPair(signKeyPath) {
  const pair = JSON.parse(await readFile(String(signKeyPath), 'utf8'));
  if (!pair?.privateJwk || !pair?.publicJwk) {
    throw new Error('--sign-key JSON must contain { privateJwk, publicJwk }');
  }
  return pair;
}

async function writeAuditOutputs(auditBundle, args) {
  if (args['out-audit-json']) {
    await writeFile(String(args['out-audit-json']), JSON.stringify(auditBundle, null, 2) + '\n', 'utf8');
  }
  if (args['out-audit-ndjson']) {
    await writeFile(String(args['out-audit-ndjson']), formatB2bAuditNdjson(auditBundle), 'utf8');
  }
}

function findComplianceEnvelope(entry) {
  if (Object.hasOwn(entry.restricted_envelopes, COMPLIANCE_OFFICER_ROLE)) {
    return entry.restricted_envelopes[COMPLIANCE_OFFICER_ROLE];
  }
  for (const [roleKey, env] of Object.entries(entry.restricted_envelopes)) {
    if (roleKey.split(',').includes(COMPLIANCE_OFFICER_ROLE)) {
      return env;
    }
  }
  return undefined;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.mode) {
    usage();
    process.exit(args.help ? 0 : 1);
  }

  const mode = String(args.mode);

  if (mode === 'verify-audit') {
    if (!args.verify || !args['signer-did']) {
      usage();
      process.exit(1);
    }
    const raw = JSON.parse(await readFile(String(args.verify), 'utf8'));
    const res = await verifyB2bAuditChain(raw, String(args['signer-did']));
    console.log(JSON.stringify({
      verified: res.valid,
      roster_id: raw.roster_id,
      record_count: res.recordCount,
      chain_head_hash: res.chainHeadHash,
    }, null, 2));
    return;
  }

  if (mode === 'verify-approval') {
    if (!args.approvals || !args['roster-id'] || !args['entry-id'] || !args['corporate-number'] || !args['review-sha256']) {
      usage();
      process.exit(1);
    }
    const attestations = JSON.parse(await readFile(String(args.approvals), 'utf8'));
    const res = await verifyDualVendorApproval({
      attestations,
      expectedRosterId: String(args['roster-id']),
      expectedEntryId: String(args['entry-id']),
      expectedCorporateNumber: String(args['corporate-number']),
      expectedReviewSha256: String(args['review-sha256']),
    });
    console.log(JSON.stringify({
      mode: 'verify-approval',
      approved: res.approved,
      roster_id: String(args['roster-id']),
      entry_id: String(args['entry-id']),
      approver_dids: res.approverDids,
      roles: res.roles,
    }, null, 2));
    return;
  }

  if (!args.bundle || !args['roster-id']) {
    usage();
    process.exit(1);
  }
  const bundleText = await readFile(String(args.bundle), 'utf8');
  const rosterId = String(args['roster-id']);

  if (mode === 'check-renewal') {
    if (!args['as-of']) {
      usage();
      process.exit(1);
    }
    const recipientPrivateJwk = args['enc-key']
      ? JSON.parse(await readFile(String(args['enc-key']), 'utf8'))
      : undefined;
    const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
      expectedRosterId: rosterId,
      recipientPrivateJwk,
      recipientDid: args['recipient-did'] ? String(args['recipient-did']) : undefined,
    });
    const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
    const warningDays = args['warning-days'] !== undefined ? Number(args['warning-days']) : 30;
    const report = evaluateVendorReviewExpiry(entries, {
      asOfDate: String(args['as-of']),
      warningDays,
    });
    console.log(JSON.stringify({
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      ...report,
    }, null, 2));
    return;
  }

  if (mode === 'screen') {
    if (!args['roster-title'] || !args['sign-key'] || !args.watchlist) {
      usage();
      process.exit(1);
    }
    const signingPair = await loadSigningPair(args['sign-key']);
    const watchlist = JSON.parse(await readFile(String(args.watchlist), 'utf8'));
    const compliancePrivateJwk = args['compliance-key']
      ? JSON.parse(await readFile(String(args['compliance-key']), 'utf8'))
      : undefined;
    const encPrivateJwk = args['enc-key']
      ? JSON.parse(await readFile(String(args['enc-key']), 'utf8'))
      : compliancePrivateJwk;
    const recipientDid = args['recipient-did'] ? String(args['recipient-did']) : undefined;
    const previousHeadHash = await loadPreviousHeadHash(args['prev-audit']);

    const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
      expectedRosterId: rosterId,
      recipientPrivateJwk: encPrivateJwk,
      recipientDid,
    });
    const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
    const results = [];
    const handlingRecords = [];

    for (const entry of entries) {
      if (entry.status === 'removed') continue;
      let beneficialOwners;
      const compEnv = findComplianceEnvelope(entry);
      if (compEnv && compliancePrivateJwk && recipientDid) {
        const opened = await openRestrictedRosterFields({
          envelope: compEnv,
          recipientPrivateJwk: compliancePrivateJwk,
          recipientDid,
          expectedRosterId: rosterId,
          expectedEntryId: entry.entry_id,
        });
        if (Array.isArray(opened.values.beneficial_owners)) {
          beneficialOwners = opened.values.beneficial_owners;
        }
      }
      const screened = screenVendorAgainstWatchlist({
        entryId: entry.entry_id,
        companyName: String(entry.general_values.company_name ?? ''),
        corporateNumber: typeof entry.general_values.corporate_number === 'string'
          ? entry.general_values.corporate_number
          : undefined,
        representativeName: typeof entry.general_values.representative_name === 'string'
          ? entry.general_values.representative_name
          : undefined,
        beneficialOwners,
        watchlist,
      });
      results.push(screened);
      handlingRecords.push({
        action: 'b2b.watchlist_screened',
        entry_id: entry.entry_id,
        operator_did: recipientDid ?? signingPair.publicJwk.kid ?? 'offline-screener',
        ...(screened.corporate_number ? { corporate_number: screened.corporate_number } : {}),
        screening_outcome: screened.outcome,
        reason: `offline_watchlist_screen_${screened.outcome}`,
      });
    }

    const summary = {
      total: results.length,
      clear: results.filter((r) => r.outcome === 'clear').length,
      hitl_review_required: results.filter((r) => r.outcome === 'hitl_review_required').length,
      blocked: results.filter((r) => r.outcome === 'blocked').length,
    };

    if (args['out-report']) {
      await writeFile(String(args['out-report']), JSON.stringify({ roster_id: rosterId, summary, results }, null, 2) + '\n', 'utf8');
    }

    const auditBundle = await buildB2bAuditChain({
      roster: { roster_id: rosterId, title: String(args['roster-title']) },
      events: accepted,
      handlingRecords,
      actorSigning: signingPair,
      ...(previousHeadHash ? { previousHeadHash } : {}),
    });
    await writeAuditOutputs(auditBundle, args);

    console.log(JSON.stringify({
      mode: 'screen',
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      summary,
      signer_did: auditBundle.signer_did,
      record_count: auditBundle.record_count,
      chain_head_hash: auditBundle.chain_head_hash,
    }, null, 2));
    return;
  }

  if (mode === 'export-master') {
    if (!args['roster-title'] || !args['sign-key'] || !args['operator-did'] || !args.reason) {
      usage();
      process.exit(1);
    }
    const signingPair = await loadSigningPair(args['sign-key']);
    const recipientPrivateJwk = args['enc-key']
      ? JSON.parse(await readFile(String(args['enc-key']), 'utf8'))
      : undefined;
    const previousHeadHash = await loadPreviousHeadHash(args['prev-audit']);

    const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
      expectedRosterId: rosterId,
      recipientPrivateJwk,
      recipientDid: args['recipient-did'] ? String(args['recipient-did']) : undefined,
    });
    const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
    const exported = await exportB2bVendorMasterCsv({
      entries,
      operatorDid: String(args['operator-did']),
      reason: String(args.reason),
      includeInactive: Boolean(args['include-inactive']),
    });

    if (args['out-csv']) {
      await writeFile(String(args['out-csv']), exported.csv, 'utf8');
      await chmod(String(args['out-csv']), 0o600);
    }

    const auditBundle = await buildB2bAuditChain({
      roster: { roster_id: rosterId, title: String(args['roster-title']) },
      events: accepted,
      handlingRecords: [exported.auditRecord],
      actorSigning: signingPair,
      ...(previousHeadHash ? { previousHeadHash } : {}),
    });
    await writeAuditOutputs(auditBundle, args);

    console.log(JSON.stringify({
      mode: 'export-master',
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      exported_count: exported.exportedCount,
      skipped_count: exported.skippedCount,
      export_sha256: exported.exportSha256,
      signer_did: auditBundle.signer_did,
      record_count: auditBundle.record_count,
      chain_head_hash: auditBundle.chain_head_hash,
    }, null, 2));
    return;
  }

  throw new Error(`Unsupported mode: ${mode}`);
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
