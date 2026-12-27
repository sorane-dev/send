#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline municipal audit log exporter & independent verifier CLI.
//
// Export mode:
//   node scripts/municipal-audit-export.mjs \
//     --bundle <roster.sroster.cose | events.json> \
//     --roster-id <roster_id> \
//     --roster-title <title> \
//     --sign-key <signing-key-pair.json> \
//     [--enc-key <recipient-enc-private-jwk.json> --recipient-did <did:jwk:...>] \
//     [--reconcile-report <report.json>] \
//     [--out-json <audit.json>] \
//     [--out-ndjson <audit.ndjson>]
//
// Verify mode:
//   node scripts/municipal-audit-export.mjs \
//     --verify <audit.json> \
//     --signer-did <did:jwk:...>

import { readFile, writeFile } from 'node:fs/promises';
import {
  buildMunicipalAuditChain,
  formatMunicipalAuditNdjson,
  verifyMunicipalAuditChain,
} from '../protocol/municipal-audit.js';
import { importAnyRosterEventsBundle } from '../protocol/roster.js';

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
    'Export: node scripts/municipal-audit-export.mjs --bundle <file> --roster-id <id> --roster-title <title> --sign-key <key.json> [--enc-key <jwk.json> --recipient-did <did>] [--reconcile-report <report.json>] [--out-json <audit.json>] [--out-ndjson <audit.ndjson>]',
    'Verify: node scripts/municipal-audit-export.mjs --verify <audit.json> --signer-did <did>',
  ].join('\n'));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help) {
    usage();
    return;
  }

  if (args.verify) {
    if (!args['signer-did']) {
      usage();
      process.exit(1);
    }
    const raw = JSON.parse(await readFile(String(args.verify), 'utf8'));
    const res = await verifyMunicipalAuditChain(raw, String(args['signer-did']));
    console.log(JSON.stringify({
      verified: res.valid,
      roster_id: raw.roster_id,
      record_count: res.recordCount,
      chain_head_hash: res.chainHeadHash,
    }, null, 2));
    return;
  }

  if (!args.bundle || !args['roster-id'] || !args['roster-title'] || !args['sign-key']) {
    usage();
    process.exit(1);
  }

  const bundleText = await readFile(String(args.bundle), 'utf8');
  const rosterId = String(args['roster-id']);
  const rosterTitle = String(args['roster-title']);
  const signingPair = JSON.parse(await readFile(String(args['sign-key']), 'utf8'));
  if (!signingPair?.privateJwk || !signingPair?.publicJwk) {
    throw new Error('--sign-key JSON must contain { privateJwk, publicJwk }');
  }

  let recipientPrivateJwk;
  if (args['enc-key']) {
    recipientPrivateJwk = JSON.parse(await readFile(String(args['enc-key']), 'utf8'));
  }

  const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
    expectedRosterId: rosterId,
    recipientPrivateJwk,
    recipientDid: args['recipient-did'] ? String(args['recipient-did']) : undefined,
  });

  let reconciliationSummary;
  if (args['reconcile-report']) {
    const rep = JSON.parse(await readFile(String(args['reconcile-report']), 'utf8'));
    if (rep?.summary) {
      reconciliationSummary = {
        ...rep.summary,
        ...(rep.variant_data_revision ? { variant_data_revision: rep.variant_data_revision } : {}),
      };
    }
  }

  const auditBundle = await buildMunicipalAuditChain({
    roster: { roster_id: rosterId, title: rosterTitle },
    events: accepted,
    actorSigning: signingPair,
    ...(reconciliationSummary ? { reconciliationSummary } : {}),
  });

  if (args['out-json']) {
    await writeFile(String(args['out-json']), JSON.stringify(auditBundle, null, 2) + '\n', 'utf8');
  }
  if (args['out-ndjson']) {
    await writeFile(String(args['out-ndjson']), formatMunicipalAuditNdjson(auditBundle), 'utf8');
  }

  console.log(JSON.stringify({
    roster_id: rosterId,
    bundle_encrypted: encrypted,
    rejected_events: rejected,
    signer_did: auditBundle.signer_did,
    record_count: auditBundle.record_count,
    chain_head_hash: auditBundle.chain_head_hash,
  }, null, 2));
}

main().catch((err) => {
  console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
