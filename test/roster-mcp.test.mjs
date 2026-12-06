// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import { loadPrincipalProfile } from '../mcp/profile-store.js';
import { loadProfileRoster, saveProfileRoster } from '../mcp/roster-tools.js';
import { createSendMcpHandler } from '../mcp/server.js';
import { issueApprovalAttestation } from '../protocol/agent-delegation.js';
import { computeDedupDigests, createSignedRosterEvent } from '../protocol/roster.js';

function parseToolText(resp) {
  assert.ok(resp && resp.result, `Expected MCP result, got: ${JSON.stringify(resp)}`);
  const text = resp.result.content?.[0]?.text;
  assert.equal(typeof text, 'string');
  return JSON.parse(text);
}

test('M4 Roster MCP: Profile E scope isolation, PII-free summary, untrusted triage, and HITL-gated commit', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-roster-mcp-'));
  try {
    const relayBase = 'https://relay.example.jp/api/delivery/v1';

    // 1. Principal & two agents: summary-only bot and full roster assistant bot
    const pInit = await runSendCli(['principal', 'init', '--name', 'mayor', '--relay', relayBase], workDir);
    assert.equal(pInit.code, 0);
    const principalDid = pInit.output.did;

    assert.equal((await runSendCli(['agent', 'init', '--profile', 'summary-bot', '--relay', relayBase], workDir)).code, 0);
    assert.equal((await runSendCli(['agent', 'init', '--profile', 'roster-bot', '--relay', relayBase], workDir)).code, 0);

    const summaryGrant = await runSendCli([
      'delegate', 'grant',
      '--principal', 'mayor',
      '--agent-profile', 'summary-bot',
      '--label', 'Summary Bot',
      '--scopes', 'roster:read_summary',
      '--ttl-hours', '12',
    ], workDir);
    assert.equal(summaryGrant.code, 0);

    const rosterGrant = await runSendCli([
      'delegate', 'grant',
      '--principal', 'mayor',
      '--agent-profile', 'roster-bot',
      '--label', 'Roster Bot',
      '--scopes', 'roster:read_summary,roster:read_general,roster:draft,roster:commit',
      '--require-approval', 'roster:commit',
      '--ttl-hours', '12',
    ], workDir);
    assert.equal(rosterGrant.code, 0);

    // 2. Verify dynamic tools/list scope enforcement on summary-bot
    const summaryMcp = createSendMcpHandler({ profileName: 'summary-bot', baseDir: workDir });
    const summaryToolsResp = await summaryMcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: {} });
    const summaryToolNames = summaryToolsResp.result.tools.map((t) => t.name);
    assert.ok(summaryToolNames.includes('roster_summarize'));
    assert.ok(!summaryToolNames.includes('roster_triage_entries'));
    assert.ok(!summaryToolNames.includes('roster_draft_form'));
    assert.ok(!summaryToolNames.includes('roster_commit_draft'));

    // Direct call to unauthorized tool is denied
    const deniedResp = await summaryMcp.handleMessage({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'roster_draft_form', arguments: { template_kind: 'evacuee', title: '不正作成' } },
    });
    assert.equal(deniedResp.result.isError, true);

    // 3. Roster bot drafts an evacuee form (pending HITL)
    const rosterMcp = createSendMcpHandler({ profileName: 'roster-bot', baseDir: workDir });
    const whoami = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 10, method: 'tools/call',
      params: { name: 'send_whoami', arguments: {} },
    }));
    const delegationDigest = whoami.delegation_digest;

    const draftResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 11, method: 'tools/call',
      params: {
        name: 'roster_draft_form',
        arguments: { template_kind: 'evacuee', title: '第二中学校 避難所名簿' },
      },
    }));
    assert.equal(draftResp.requires_hitl_approval, true);
    assert.ok(draftResp.draft_id.startsWith('rdft_'));

    // Attempting commit without valid HITL ApprovalAttestation MUST fail closed
    const badCommit = await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 12, method: 'tools/call',
      params: {
        name: 'roster_commit_draft',
        arguments: { draft_id: draftResp.draft_id, approval_attestation: {} },
      },
    });
    assert.equal(badCommit.result.isError, true);
    assert.equal(parseToolText(badCommit).error, 'hitl_approval_required');

    // Principal signs HITL ApprovalAttestation for draft_sha256 -> commit succeeds
    const mayorProfile = loadPrincipalProfile('mayor', workDir);
    const approval = await issueApprovalAttestation({
      principalPrivateJwk: mayorProfile.signingPrivateJwk,
      principalPublicJwk: mayorProfile.signingPublicJwk,
      recipientDid: principalDid,
      docSha256: draftResp.draft_sha256,
      delegationDigest,
    });
    const commitResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 13, method: 'tools/call',
      params: {
        name: 'roster_commit_draft',
        arguments: { draft_id: draftResp.draft_id, approval_attestation: approval },
      },
    }));
    assert.equal(commitResp.committed, true);

    // 4. Populate two entries (one duplicate candidate + one with opaque restricted medical envelope)
    const stored = loadProfileRoster(workDir, 'roster-bot', commitResp.roster_id);
    const d1 = await computeDedupDigests(stored.roster.dedup_salt, stored.roster.fields, { full_name: '田中 一郎', birth_date: '1970-01-01' });
    const d2 = await computeDedupDigests(stored.roster.dedup_salt, stored.roster.fields, { full_name: '　田中　一郎', birth_date: '1970-01-01' });
    const ev1 = await createSignedRosterEvent({
      rosterId: stored.roster.roster_id,
      entryId: 'ent-1',
      actorSigning: { privateJwk: mayorProfile.signingPrivateJwk, publicJwk: mayorProfile.signingPublicJwk },
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'self_asserted',
        status: 'active',
        household_id: 'hh-10',
        general_values: { full_name: '田中 一郎', birth_date: '1970-01-01', needs_assistance: true },
        restricted_envelopes: { medical_officer: 'sdd1:opaque_encrypted_medical_secret' },
        dedup_digests: d1,
      },
    });
    const ev2 = await createSignedRosterEvent({
      rosterId: stored.roster.roster_id,
      entryId: 'ent-2',
      actorSigning: { privateJwk: mayorProfile.signingPrivateJwk, publicJwk: mayorProfile.signingPublicJwk },
      hlc: 2000,
      body: {
        kind: 'entry.created',
        trust_level: 'self_asserted',
        status: 'pending',
        general_values: { full_name: '　田中　一郎', birth_date: '1970-01-01' },
        dedup_digests: d2,
      },
    });
    saveProfileRoster(workDir, 'roster-bot', { roster: stored.roster, events: [ev1, ev2] });

    // 5. PII-free summary contains counts only and NO PII
    const sumResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 14, method: 'tools/call',
      params: { name: 'roster_summarize', arguments: { roster_id: commitResp.roster_id } },
    }));
    assert.equal(sumResp.pii_redacted, true);
    assert.equal(sumResp.summary.total_entries, 2);
    assert.equal(sumResp.summary.entries_with_restricted_data, 1);
    assert.equal(JSON.stringify(sumResp).includes('田中'), false);
    assert.equal(JSON.stringify(sumResp).includes('opaque_encrypted_medical_secret'), false);

    // 6. Triage detects duplicates & assistance flag, marks untrusted, and NEVER exposes restricted ciphertext/plaintext
    const triageResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 15, method: 'tools/call',
      params: { name: 'roster_triage_entries', arguments: { roster_id: commitResp.roster_id } },
    }));
    assert.equal(triageResp.restricted_columns_redacted, true);
    assert.equal(triageResp.duplicate_candidates.length, 2);
    assert.deepEqual(triageResp.assistance_flagged_entry_ids, ['ent-1']);
    assert.equal(triageResp.entries[0].untrusted_external_input, true);
    assert.equal(triageResp.entries[0].restricted_columns_decrypted, false);
    assert.equal(JSON.stringify(triageResp).includes('opaque_encrypted_medical_secret'), false);

    // 7. Draft mdoc VC batch selects only active unissued entry (ent-1)
    const vcBatchResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 16, method: 'tools/call',
      params: { name: 'roster_draft_vc_batch', arguments: { roster_id: commitResp.roster_id, template_id: 'evacuee-pass-v1' } },
    }));
    assert.equal(vcBatchResp.format, 'mso_mdoc');
    assert.equal(vcBatchResp.candidate_count, 1);
    assert.equal(vcBatchResp.candidates[0].entry_id, 'ent-1');

    // 7b. Draft SD-JWT VC batch parity
    const sdJwtBatchResp = parseToolText(await rosterMcp.handleMessage({
      jsonrpc: '2.0', id: 17, method: 'tools/call',
      params: { name: 'roster_draft_vc_batch', arguments: { roster_id: commitResp.roster_id, template_id: 'evacuee-pass-v1', format: 'dc+sd-jwt' } },
    }));
    assert.equal(sdJwtBatchResp.format, 'dc+sd-jwt');
    assert.equal(sdJwtBatchResp.content_type, 'application/vnd.sorane.sd-jwt-vc-v1+json');
    assert.equal(sdJwtBatchResp.candidate_count, 1);
    assert.equal(vcBatchResp.requires_hitl_approval, true);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
