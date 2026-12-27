#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Offline Enterprise HR & My Number operations CLI:
//   - export:          Authorized payroll / tax CSV export + PII-free handling audit chain
//   - check-retention: Statutory retention period evaluation (strictly PII-free)
//   - shred-expired:   Crypto-shredding events + historical ciphertext purge + destruction audit chain
//   - verify-audit:    Independent verification of COSE_Sign1 hash-chained handling register

import { chmod, readFile, writeFile } from 'node:fs/promises';
import {
  buildMyNumberAuditChain,
  createCryptoShreddingEvents,
  evaluateEntryRetention,
  exportAuthorizedMyNumberCsv,
  formatMyNumberAuditNdjson,
  purgeShreddedRestrictedEnvelopes,
  verifyMyNumberAuditChain,
} from '../protocol/mynumber-compliance.js';
import {
  exportRosterEventsBundle,
  importAnyRosterEventsBundle,
  materializeRosterEntries,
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
    '  export:          node scripts/hr-mynumber-ops.mjs --mode export --bundle <file> --roster-id <id> --roster-title <title> --sign-key <key.json> --mynumber-key <jwk.json> --recipient-did <did> --purpose <purpose> --reason <text> [--enc-key <jwk.json>] [--mask] [--prev-audit <audit.json>] [--out-csv <out.csv>] [--out-audit-json <audit.json>] [--out-audit-ndjson <audit.ndjson>]',
    '  check-retention: node scripts/hr-mynumber-ops.mjs --mode check-retention --bundle <file> --roster-id <id> --as-of <YYYY-MM-DD> [--enc-key <jwk.json> --recipient-did <did>]',
    '  shred-expired:   node scripts/hr-mynumber-ops.mjs --mode shred-expired --bundle <file> --roster-id <id> --roster-title <title> --sign-key <key.json> --as-of <YYYY-MM-DD> [--enc-key <jwk.json> --recipient-did <did>] [--dek-id <id>] [--prev-audit <audit.json>] [--out-events <events.json>] [--out-audit-json <audit.json>] [--out-audit-ndjson <audit.ndjson>]',
    '  verify-audit:    node scripts/hr-mynumber-ops.mjs --mode verify-audit --verify <audit.json> --signer-did <did>',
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
    await writeFile(String(args['out-audit-ndjson']), formatMyNumberAuditNdjson(auditBundle), 'utf8');
  }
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
    const res = await verifyMyNumberAuditChain(raw, String(args['signer-did']));
    console.log(JSON.stringify({
      verified: res.valid,
      roster_id: raw.roster_id,
      record_count: res.recordCount,
      chain_head_hash: res.chainHeadHash,
    }, null, 2));
    return;
  }

  if (!args.bundle || !args['roster-id']) {
    usage();
    process.exit(1);
  }
  const bundleText = await readFile(String(args.bundle), 'utf8');
  const rosterId = String(args['roster-id']);

  if (mode === 'check-retention') {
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
    const report = evaluateEntryRetention(entries, { asOfDate: String(args['as-of']) });
    console.log(JSON.stringify({
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      ...report,
    }, null, 2));
    return;
  }

  if (mode === 'export') {
    if (!args['roster-title'] || !args['sign-key'] || !args['mynumber-key']
      || !args['recipient-did'] || !args.purpose || !args.reason) {
      usage();
      process.exit(1);
    }
    const rosterTitle = String(args['roster-title']);
    const signingPair = await loadSigningPair(args['sign-key']);
    const myNumberPrivateJwk = JSON.parse(await readFile(String(args['mynumber-key']), 'utf8'));
    const encPrivateJwk = args['enc-key']
      ? JSON.parse(await readFile(String(args['enc-key']), 'utf8'))
      : myNumberPrivateJwk;
    const recipientDid = String(args['recipient-did']);
    const previousHeadHash = await loadPreviousHeadHash(args['prev-audit']);

    const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
      expectedRosterId: rosterId,
      recipientPrivateJwk: encPrivateJwk,
      recipientDid,
    });
    const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
    const exported = await exportAuthorizedMyNumberCsv({
      roster: { roster_id: rosterId },
      entries,
      recipientPrivateJwk: myNumberPrivateJwk,
      recipientDid,
      statutoryPurpose: String(args.purpose),
      reason: String(args.reason),
      mask: Boolean(args.mask),
    });

    if (args['out-csv']) {
      await writeFile(String(args['out-csv']), exported.csv, 'utf8');
      await chmod(String(args['out-csv']), 0o600);
    }

    const auditBundle = await buildMyNumberAuditChain({
      roster: { roster_id: rosterId, title: rosterTitle },
      events: accepted,
      handlingRecords: exported.auditRecords,
      actorSigning: signingPair,
      ...(previousHeadHash ? { previousHeadHash } : {}),
    });
    await writeAuditOutputs(auditBundle, args);

    console.log(JSON.stringify({
      mode: 'export',
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      exported_count: exported.exportedCount,
      skipped_removed_count: exported.skippedRemovedCount,
      export_sha256: exported.exportSha256,
      masked: Boolean(args.mask),
      signer_did: auditBundle.signer_did,
      record_count: auditBundle.record_count,
      chain_head_hash: auditBundle.chain_head_hash,
    }, null, 2));
    return;
  }

  if (mode === 'shred-expired') {
    if (!args['roster-title'] || !args['sign-key'] || !args['as-of']) {
      usage();
      process.exit(1);
    }
    const rosterTitle = String(args['roster-title']);
    const signingPair = await loadSigningPair(args['sign-key']);
    const recipientPrivateJwk = args['enc-key']
      ? JSON.parse(await readFile(String(args['enc-key']), 'utf8'))
      : undefined;
    const previousHeadHash = await loadPreviousHeadHash(args['prev-audit']);
    const dekId = args['dek-id'] ? String(args['dek-id']) : `dek_${rosterId}`;

    const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(bundleText, {
      expectedRosterId: rosterId,
      recipientPrivateJwk,
      recipientDid: args['recipient-did'] ? String(args['recipient-did']) : undefined,
    });
    const entries = materializeRosterEntries({ roster_id: rosterId }, accepted);
    const retention = evaluateEntryRetention(entries, { asOfDate: String(args['as-of']) });
    const dueIds = retention.items
      .filter((item) => item.retention_status === 'due_for_shredding')
      .map((item) => item.entry_id);

    let shredEvents = [];
    let revokedCredentialCount = 0;
    const handlingRecords = [];
    if (dueIds.length > 0) {
      const shred = await createCryptoShreddingEvents({
        roster: { roster_id: rosterId, retention_policy: { crypto_shred_key_id: dekId } },
        entries,
        entryIdsToShred: dueIds,
        actorSigning: signingPair,
      });
      shredEvents = shred.events;
      revokedCredentialCount = shred.revokedCredentialCount;
      handlingRecords.push(shred.destructionAuditRecord);
    }

    const auditBundle = await buildMyNumberAuditChain({
      roster: { roster_id: rosterId, title: rosterTitle },
      events: [...accepted, ...shredEvents],
      handlingRecords,
      actorSigning: signingPair,
      ...(previousHeadHash ? { previousHeadHash } : {}),
    });
    await writeAuditOutputs(auditBundle, args);

    if (args['out-events']) {
      const purged = dueIds.length > 0
        ? purgeShreddedRestrictedEnvelopes([...accepted, ...shredEvents], dueIds)
        : accepted;
      await writeFile(String(args['out-events']), exportRosterEventsBundle(rosterId, purged), 'utf8');
    }

    console.log(JSON.stringify({
      mode: 'shred-expired',
      roster_id: rosterId,
      bundle_encrypted: encrypted,
      rejected_events: rejected,
      as_of_date: String(args['as-of']),
      shredded_entry_ids: dueIds,
      revoked_credential_count: revokedCredentialCount,
      destroyed_key_id: dueIds.length > 0 ? dekId : null,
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
