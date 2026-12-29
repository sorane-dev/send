// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import { loadPrincipalProfile } from '../mcp/profile-store.js';
import { createSendMcpHandler } from '../mcp/server.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

function parseToolText(resp) {
  assert.ok(resp && resp.result, `Expected MCP result, got: ${JSON.stringify(resp)}`);
  const text = resp.result.content?.[0]?.text;
  assert.equal(typeof text, 'string');
  return JSON.parse(text);
}

test('CLI + MCP Server end-to-end: dynamic scoped tools, HITL draft/approve/send, untrusted open, audit chain, and revocation', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-send-mcp-test-'));
  try {
    const relayBase = 'https://relay.example.jp/api/delivery/v1';
    const store = createMemoryDeliveryRelayStore();
    const blobStore = createMemoryBlobStore();
    const threadStore = createMemoryDeliveryThreadStore();
    const deliveryAuthzen = { endpoint: 'https://pdp.example.test/access/v1/evaluation', token: 'test-pep-token' };
    const evaluations = [];
    let evaluationResponse = () => Response.json({ decision: false });
    let submitted = 0;
    const callRelay = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      if (req.url === deliveryAuthzen.endpoint) {
        assert.equal(init.redirect, 'manual');
        assert.equal(req.headers.get('authorization'), 'Bearer ' + deliveryAuthzen.token);
        evaluations.push(await req.json());
        return evaluationResponse();
      }
      if (new URL(req.url).pathname.endsWith('/submit')) submitted++;
      const res = await dispatchDeliveryRelay(req, store, { blobStore, threadStore });
      assert.ok(res);
      return res;
    };

    // 1. Principal & Agents init via CLI
    const pInit = await runSendCli(['principal', 'init', '--name', 'alice', '--relay', relayBase], workDir);
    assert.equal(pInit.code, 0);
    const principalDid = pInit.output.did;
    const principalKeyHash = pInit.output.key_hash;

    const roInit = await runSendCli(['agent', 'init', '--profile', 'reader-bot', '--relay', relayBase], workDir);
    assert.equal(roInit.code, 0);

    const rwInit = await runSendCli(
      ['agent', 'init', '--profile', 'worker-bot', '--relay', relayBase, '--with-decrypt-key'],
      workDir,
    );
    assert.equal(rwInit.code, 0);

    // 2. Grant read-only delegation to reader-bot and HITL-gated delegation to worker-bot
    const roGrant = await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'alice',
        '--agent-profile', 'reader-bot',
        '--label', 'Reader Bot',
        '--scopes', 'inbox:read',
        '--ttl-hours', '12',
      ],
      workDir,
    );
    assert.equal(roGrant.code, 0);

    const rwGrant = await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'alice',
        '--agent-profile', 'worker-bot',
        '--label', 'Worker Bot',
        '--scopes', 'inbox:read,envelope:draft,envelope:send,inbox:ack',
        '--require-approval', 'envelope:send',
        '--allow-recipients', principalDid,
        '--grant-decrypt',
        '--ttl-hours', '24',
      ],
      workDir,
    );
    assert.equal(rwGrant.code, 0);

    // Publish Alice's manifest and alias to the in-memory relay
    const aliceProfile = loadPrincipalProfile('alice', workDir);
    const putM = await callRelay(`${relayBase}/manifests/${principalKeyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(aliceProfile.manifest),
    });
    assert.equal(putM.status, 200);
    const { buildChallengeHeaders } = await import('../protocol/delivery-client.js');
    const bindAliasHeaders = await buildChallengeHeaders(
      aliceProfile.signingPrivateJwk,
      aliceProfile.signingPublicJwk,
      relayBase,
      callRelay,
    );
    const bindAlias = await callRelay(`${relayBase}/aliases/bind`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...bindAliasHeaders },
      body: JSON.stringify({
        alias_key: 'local:alice',
        display_name: 'Alice Principal',
        manifest: aliceProfile.manifest,
      }),
    });
    assert.equal(bindAlias.status, 200);

    // 3. Verify reader-bot MCP dynamically hides write tools and blocks direct call
    const roMcp = createSendMcpHandler({ profileName: 'reader-bot', baseDir: workDir, fetchImpl: callRelay });
    const initResp = await roMcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
    assert.equal(initResp.result.serverInfo.name, 'sorane-send-mcp');

    const roToolsResp = await roMcp.handleMessage({ jsonrpc: '2.0', id: 2, method: 'tools/list' });
    const roToolNames = roToolsResp.result.tools.map((t) => t.name);
    assert.ok(roToolNames.includes('send_list_inbox'));
    assert.ok(!roToolNames.includes('send_deliver_document'));
    assert.ok(!roToolNames.includes('send_ack_envelope'));

    const roDenied = await roMcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: { name: 'send_ack_envelope', arguments: { envelope_id: 'a'.repeat(64) } },
    });
    assert.equal(roDenied.result.isError, true);
    assert.equal(parseToolText(roDenied).error_code, 'insufficient_delegation_scope');

    // 4. Worker-bot MCP end-to-end flow
    const mcp = createSendMcpHandler({ profileName: 'worker-bot', baseDir: workDir, fetchImpl: callRelay, deliveryAuthzen });
    const rwToolsResp = await mcp.handleMessage({ jsonrpc: '2.0', id: 10, method: 'tools/list' });
    const rwToolNames = rwToolsResp.result.tools.map((t) => t.name);
    assert.ok(rwToolNames.includes('send_create_draft'));
    assert.ok(rwToolNames.includes('send_deliver_document'));
    assert.ok(rwToolNames.includes('send_ack_envelope'));

    // Resolve recipient & TOFU pin
    const resolveResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 11,
      method: 'tools/call',
      params: { name: 'send_resolve_recipient', arguments: { alias_or_key_hash: 'local:alice' } },
    });
    const resolved = parseToolText(resolveResp);
    assert.equal(resolved.did, principalDid);
    assert.equal(resolved.tofu_status, 'new');
    assert.equal(resolved.preflight.selected_kem, 'X-Wing');
    assert.equal(resolved.preflight.requires_human_approval, true);
    assert.deepEqual(resolved.preflight.blocking_reasons, []);

    // Anti-misdelivery: mismatched markdown frontmatter recipient_did must fail
    const misdeliveryResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 12,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: principalDid,
          kind: 'document',
          document_markdown: `---\nrecipient_did: did:jwk:eyJrdHkiOiJFQyJ9\n---\nHello`,
        },
      },
    });
    assert.ok(misdeliveryResp.error);
    assert.match(misdeliveryResp.error.message, /mismatch/i);

    // Valid draft with matching frontmatter
    const draftResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 13,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: principalDid,
          recipient_alias: 'local:alice',
          kind: 'document',
          text: 'Quarterly compliance summary',
          document_markdown: `---\nrecipient_did: ${principalDid}\n---\nQuarterly compliance summary`,
          task_id: 'task-e2e-1',
        },
      },
    });
    const draft = parseToolText(draftResp);
    assert.equal(draft.requires_human_approval, true);

    // Attempting delivery without HITL approval is blocked and audited
    const unapprovedDeliver = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 14,
      method: 'tools/call',
      params: { name: 'send_deliver_document', arguments: { draft_id: draft.draft_id, task_id: 'task-e2e-1' } },
    });
    assert.equal(unapprovedDeliver.result.isError, true);
    assert.equal(parseToolText(unapprovedDeliver).error_code, 'human_approval_required');
    assert.equal(evaluations.length, 0);

    // Principal countersigns the draft via CLI
    const approved = await runSendCli(
      ['approve', '--principal', 'alice', '--agent-profile', 'worker-bot', '--draft', draft.draft_id],
      workDir,
    );
    assert.equal(approved.code, 0);
    assert.equal(approved.output.doc_sha256, draft.doc_sha256);

    const caller = { issuer: 'https://oauth.example.test', subject: 'verified-caller', clientId: 'send-client' };
    const sendDraft = {
      jsonrpc: '2.0', id: 15, method: 'tools/call',
      params: { name: 'send_deliver_document', arguments: { draft_id: draft.draft_id, task_id: 'task-e2e-1' } },
    };
    const denied = await mcp.handleMessage(sendDraft, { caller });
    assert.equal(parseToolText(denied).error_code, 'delivery_authorization_denied');
    assert.deepEqual(evaluations[0], {
      subject: { type: 'workload', id: rwInit.output.agent_did, properties: { principal_did: principalDid } },
      resource: { type: 'send-recipient', id: principalDid },
      action: { name: 'send_deliver_document' },
      context: {
        document_kind: 'document', oauth_issuer: caller.issuer, oauth_subject: caller.subject, oauth_client_id: caller.clientId,
      },
    });
    evaluationResponse = () => Response.json({ decision: 'true' });
    const unavailable = await mcp.handleMessage(sendDraft, { caller });
    assert.equal(parseToolText(unavailable).error_code, 'delivery_authorization_unavailable');
    assert.equal(submitted, 0);

    // A permit authorizes the approved draft and produces the normal submission receipt.
    evaluationResponse = () => Response.json({ decision: true });
    const deliverResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 15,
      method: 'tools/call',
      params: { name: 'send_deliver_document', arguments: { draft_id: draft.draft_id, task_id: 'task-e2e-1' } },
    });
    const delivered = parseToolText(deliverResp);
    assert.equal(delivered.human_approved, true);
    assert.match(delivered.envelope_id, /^[a-f0-9]{64}$/);
    assert.ok(delivered.submission_receipt);
    assert.equal(submitted, 1);
    evaluationResponse = () => Response.json({ decision: false });
    assert.equal(parseToolText(await mcp.handleMessage(sendDraft, { caller })).error_code, 'delivery_authorization_denied');
    assert.equal(submitted, 1, 'Retries obtain a new decision before sending a prepared envelope');

    // List inbox (redacted bodies) -> Open envelope (untrusted marker + verified_actor)
    const listResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 16,
      method: 'tools/call',
      params: { name: 'send_list_inbox', arguments: {} },
    });
    const inboxList = parseToolText(listResp);
    assert.equal(inboxList.items.length, 1);
    assert.equal(inboxList.items[0].body_redacted, true);

    const openResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 17,
      method: 'tools/call',
      params: { name: 'send_open_envelope', arguments: { envelope_id: delivered.envelope_id, task_id: 'task-e2e-1' } },
    });
    const opened = parseToolText(openResp);
    assert.equal(opened.untrusted_external_content, true);
    assert.equal(opened.verified_actor.kind, 'delegated_agent');
    assert.equal(opened.verified_actor.humanApproved, true);

    // ACK with delegated agent receipt VC
    const ackResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 18,
      method: 'tools/call',
      params: {
        name: 'send_ack_envelope',
        arguments: {
          envelope_id: delivered.envelope_id,
          doc_sha256: draft.doc_sha256,
          sender_did: principalDid,
          issue_agent_receipt: true,
          task_id: 'task-e2e-1',
        },
      },
    });
    const acked = parseToolText(ackResp);
    assert.equal(acked.removed, 1);
    assert.equal(acked.agent_recipient_receipt.credentialSubject.receipt_level, 'agent_intake');

    // A restarted MCP process retries with the persisted ciphertext. ACK stays effective.
    const restarted = createSendMcpHandler({ profileName: 'worker-bot', baseDir: workDir, fetchImpl: callRelay });
    const afterAck = parseToolText(await restarted.handleMessage({
      jsonrpc: '2.0', id: 181, method: 'tools/call',
      params: { name: 'send_deliver_document', arguments: { draft_id: draft.draft_id, task_id: 'task-e2e-1' } },
    }));
    assert.equal(afterAck.envelope_id, delivered.envelope_id);
    assert.deepEqual(afterAck.submission_receipt, delivered.submission_receipt);
    assert.deepEqual(parseToolText(await restarted.handleMessage({
      jsonrpc: '2.0', id: 182, method: 'tools/call',
      params: { name: 'send_list_inbox', arguments: {} },
    })).items, []);

    // Export complete audit bundle & verify via MCP tool and CLI
    const bundleResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 19,
      method: 'tools/call',
      params: { name: 'send_export_audit_bundle', arguments: { envelope_id: delivered.envelope_id } },
    });
    const bundle = parseToolText(bundleResp);
    assert.equal(bundle.audit_chain_verification.valid, true);
    assert.ok(bundle.audit_entries.length >= 5); // draft, policy_denied, send, open, ack
    assert.ok(bundle.relay_receipts.submission_receipt);
    assert.ok(bundle.relay_receipts.delivery_receipt);
    assert.ok(bundle.relay_receipts.recipient_receipt);

    const auditResource = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 20,
      method: 'resources/read',
      params: { uri: 'send://audit/recent' },
    });
    const auditResJson = JSON.parse(auditResource.result.contents[0].text);
    assert.equal(auditResJson.verification.valid, true);

    const cliAudit = await runSendCli(['audit', 'verify', '--profile', 'worker-bot'], workDir);
    assert.equal(cliAudit.code, 0);
    assert.equal(cliAudit.output.valid, true);

    // 5. Revoke worker-bot via CLI -> republish Manifest -> relay immediately rejects MCP inbox fetch
    const revokeRes = await runSendCli(
      ['delegate', 'revoke', '--principal', 'alice', '--kid', '#agent-worker-bot'],
      workDir,
    );
    assert.equal(revokeRes.code, 0);
    assert.equal(revokeRes.output.found, true);

    const revokedAlice = loadPrincipalProfile('alice', workDir);
    const putRevoked = await callRelay(`${relayBase}/manifests/${principalKeyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(revokedAlice.manifest),
    });
    assert.equal(putRevoked.status, 200);

    const revokedList = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 21,
      method: 'tools/call',
      params: { name: 'send_list_inbox', arguments: {} },
    });
    assert.ok(revokedList.error);
    assert.match(revokedList.error.message, /delegation_revoked/);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
