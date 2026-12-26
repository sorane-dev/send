#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline / Air-Gapped LGWAN reconciliation CLI for 罹災証明書 & shelter rosters.
//
// Reads a RosterCore event bundle (`.sroster.cose` encrypted or JSON plaintext) and a
// municipal resident-registry CSV export, runs `send-client match-identity` completely
// offline (zero network access), and outputs a JSON report + HITL review CSV worksheet.
//
// Usage:
//   node scripts/risai-reconcile.mjs \
//     --bundle <roster.sroster.cose | roster-events.json> \
//     --registry <juki.csv> \
//     --roster-id <roster_id> \
//     [--key-file <recipient-enc-private-jwk.json>] \
//     [--recipient-did <did:jwk:...>] \
//     [--out-json <report.json>] \
//     [--out-csv <worksheet.csv>] \
//     [--send-client <path/to/send-client>]

import { readFile, writeFile } from 'node:fs/promises';
import { createRustCliIdentityMatcher } from '../mcp/identity-match-bridge.js';
import {
  formatReconciliationWorksheetCsv,
  parseResidentRegistryCsv,
  reconcileRosterWithResidentRegistry,
} from '../protocol/lgwan-reconcile.js';
import { importAnyRosterEventsBundle, materializeRosterEntries } from '../protocol/roster.js';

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
    'Usage: node scripts/risai-reconcile.mjs --bundle <file> --registry <juki.csv> --roster-id <id>',
    '  [--key-file <enc-private-jwk.json> --recipient-did <did:jwk:...>]',
    '  [--out-json <report.json>] [--out-csv <worksheet.csv>] [--send-client <bin>]',
  ].join('\n'));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || !args.bundle || !args.registry || !args['roster-id']) {
    usage();
    process.exit(args.help ? 0 : 1);
  }

  const bundleText = await readFile(args.bundle, 'utf8');
  const registryCsv = await readFile(args.registry, 'utf8');
  const rosterId = String(args['roster-id']);

  let recipientPrivateJwk;
  if (args['key-file']) {
    recipientPrivateJwk = JSON.parse(await readFile(args['key-file'], 'utf8'));
  }

  const { accepted, encrypted, rejected } = await importAnyRosterEventsBundle(bundleText, {
    expectedRosterId: rosterId,
    recipientPrivateJwk,
    recipientDid: args['recipient-did'] ? String(args['recipient-did']) : undefined,
  });
  const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
  const registryRows = parseResidentRegistryCsv(registryCsv);

  const matcher = createRustCliIdentityMatcher({
    ...(args['send-client'] ? { binaryPath: String(args['send-client']) } : {}),
  });

  const report = await reconcileRosterWithResidentRegistry(entries, registryRows, matcher, { rosterId });

  if (args['out-json']) {
    await writeFile(String(args['out-json']), JSON.stringify(report, null, 2) + '\n', 'utf8');
  }
  if (args['out-csv']) {
    await writeFile(String(args['out-csv']), formatReconciliationWorksheetCsv(report), 'utf8');
  }

  // Print non-PII summary to stdout
  console.log(JSON.stringify({
    roster_id: rosterId,
    bundle_encrypted: encrypted,
    rejected_events: rejected,
    registry_rows: registryRows.length,
    variant_data_revision: report.variant_data_revision,
    summary: report.summary,
  }, null, 2));
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
