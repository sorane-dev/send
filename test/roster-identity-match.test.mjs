// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import { createRustCliIdentityMatcher, resolveSendClientBinary } from '../mcp/identity-match-bridge.js';
import { loadPrincipalProfile } from '../mcp/profile-store.js';
import { saveProfileRoster } from '../mcp/roster-tools.js';
import { createSendMcpHandler } from '../mcp/server.js';
import { generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import {
  createEvacueeRosterTemplate,
  createSignedRosterEvent,
  materializeRosterEntries,
} from '../protocol/roster.js';
import {
  detectRosterIdentityDuplicates,
  evaluatePreIssuanceMatch,
  reconcileSubjectAgainstRoster,
} from '../protocol/roster-identity-match.js';

function parseToolText(resp) {
  assert.ok(resp && resp.result, `Expected MCP result, got: ${JSON.stringify(resp)}`);
  return JSON.parse(resp.result.content[0].text);
}

test('RosterIdentityMatcher protocol layer: evaluatePreIssuanceMatch enforces HITL review on variant characters', async () => {
  const organizer = await generateSigningKeyPair();
  const roster = createEvacueeRosterTemplate({ title: 'テスト名簿', ownerAnchorDid: organizer.did });
  const ev = await createSignedRosterEvent({
    rosterId: roster.roster_id,
    entryId: 'row-1',
    actorSigning: organizer,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      status: 'active',
      general_values: { full_name: '高橋花子', birth_date: '1985-04-15' },
    },
  });
  const [entry] = materializeRosterEntries(roster, [ev]);

  const mockMatcher = {
    async compare() {
      return {
        variant_data_revision: 'dict20261129d/full',
        has_exact_core: false,
        comparison: {
          name: { status: 'review', reason: 'VariantCharacter' },
          kana: { status: 'unavailable', reason: 'Missing' },
          birth_date: { status: 'exact' },
          address: { status: 'unavailable', reason: 'Missing' },
        },
      };
    },
    async findCandidates() {
      return { variant_data_revision: 'dict20261129d/full', candidates: [] };
    },
  };

  const verdict = await evaluatePreIssuanceMatch(
    { name: '髙橋 花子', birth_date: '昭和60年4月15日' },
    entry,
    mockMatcher,
  );
  assert.equal(verdict.decision, 'hitl_review_required');
  assert.equal(verdict.has_exact_core, false);
  assert.deepEqual(verdict.review_reasons, ['VariantCharacter']);
});

test('End-to-end Rust send-identity-match wiring: GJS variant characters, Japanese eras, and MCP triage/reconcile', async (t) => {
  const bin = resolveSendClientBinary();
  if (!bin) {
    t.skip('send-client Rust binary not built; run `cargo build -p send-client` to enable live Rust matcher test');
    return;
  }

  const matcher = createRustCliIdentityMatcher({ binaryPath: bin });
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-idmatch-mcp-'));
  try {
    const relayBase = 'https://relay.example.jp/api/delivery/v1';
    assert.equal((await runSendCli(['principal', 'init', '--name', 'org', '--relay', relayBase], workDir)).code, 0);
    assert.equal((await runSendCli(['agent', 'init', '--profile', 'triage-bot', '--relay', relayBase], workDir)).code, 0);
    assert.equal((await runSendCli([
      'delegate', 'grant',
      '--principal', 'org',
      '--agent-profile', 'triage-bot',
      '--label', 'Triage Bot',
      '--scopes', 'roster:read_summary,roster:read_general',
      '--ttl-hours', '12',
    ], workDir)).code, 0);

    const org = loadPrincipalProfile('org', workDir);
    const roster = createEvacueeRosterTemplate({ title: '表記揺らぎ検証名簿', ownerAnchorDid: org.did });
    const signing = { privateJwk: org.signingPrivateJwk, publicJwk: org.signingPublicJwk };

    // Entry 1: 高橋花子 / 1985-04-15
    // Entry 2: 髙橋 花子 / 昭和60年4月15日 (variant character + Japanese era!)
    const ev1 = await createSignedRosterEvent({
      rosterId: roster.roster_id,
      entryId: 'ent-takahashi-1',
      actorSigning: signing,
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { full_name: '高橋花子', birth_date: '1985-04-15' },
      },
    });
    const ev2 = await createSignedRosterEvent({
      rosterId: roster.roster_id,
      entryId: 'ent-takahashi-2',
      actorSigning: signing,
      hlc: 2000,
      body: {
        kind: 'entry.created',
        trust_level: 'self_asserted',
        status: 'pending',
        general_values: { full_name: '髙橋 花子', birth_date: '昭和60年4月15日' },
      },
    });

    const entries = materializeRosterEntries(roster, [ev1, ev2]);

    // 1. Direct protocol-level duplicate detection via live Rust send-identity-match
    const dups = await detectRosterIdentityDuplicates(entries, matcher);
    assert.equal(dups.length, 1);
    assert.equal(dups[0].entry_id, 'ent-takahashi-1');
    assert.equal(dups[0].matched_entry_id, 'ent-takahashi-2');
    assert.equal(dups[0].decision, 'hitl_review_required');
    assert.deepEqual(dups[0].review_reasons, ['VariantCharacter']);
    assert.equal(dups[0].comparison.birth_date.status, 'exact');

    // 2. Direct pre-issuance check: exact core match (spacing + era) vs variant review
    const exactVerdict = await evaluatePreIssuanceMatch(
      { name: '高橋 花子', birth_date: '昭和60年4月15日' },
      entries[0],
      matcher,
    );
    assert.equal(exactVerdict.decision, 'exact');
    assert.equal(exactVerdict.has_exact_core, true);

    const reviewVerdict = await evaluatePreIssuanceMatch(
      { name: '髙橋 花子', birth_date: '1985-04-15' },
      entries[0],
      matcher,
    );
    assert.equal(reviewVerdict.decision, 'hitl_review_required');
    assert.deepEqual(reviewVerdict.review_reasons, ['VariantCharacter']);

    // 3. Reconcile subject against roster
    const rec = await reconcileSubjectAgainstRoster(
      { name: '髙橋 花子', birth_date: '昭和60年4月15日' },
      entries,
      matcher,
    );
    assert.equal(rec.variant_data_revision, 'dict20261129d/full');
    assert.equal(rec.candidates.length, 2);

    // 4. Live MCP server: roster_triage_entries + roster_reconcile_subject
    saveProfileRoster(workDir, 'triage-bot', { roster, events: [ev1, ev2] });
    const mcp = createSendMcpHandler({ profileName: 'triage-bot', baseDir: workDir });

    const triage = parseToolText(await mcp.handleMessage({
      jsonrpc: '2.0', id: 1, method: 'tools/call',
      params: { name: 'roster_triage_entries', arguments: { roster_id: roster.roster_id } },
    }));
    assert.equal(triage.identity_matcher_active, true);
    assert.equal(triage.identity_match_candidates.length, 1);
    assert.deepEqual(triage.identity_match_candidates[0].review_reasons, ['VariantCharacter']);

    const reconciled = parseToolText(await mcp.handleMessage({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: {
        name: 'roster_reconcile_subject',
        arguments: {
          roster_id: roster.roster_id,
          subject: { name: '髙橋 花子', birth_date: '昭和60年4月15日' },
        },
      },
    }));
    assert.equal(reconciled.pii_redacted_verdict, true);
    assert.equal(reconciled.candidates.length, 2);
    assert.equal(JSON.stringify(reconciled).includes('髙橋'), false);
    assert.equal(JSON.stringify(reconciled).includes('高橋'), false);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
