// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import test from 'node:test';
import {
  GENESIS_AUDIT_HASH,
  computeAuditEntryHash,
  computeDelegationDigest,
  createAuditEntryV2,
  issueAgentDelegationCredential,
  issueApprovalAttestation,
  verifyAgentDelegationCredential,
  verifyAuditChainV2,
} from '../protocol/agent-delegation.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  issueAgentRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import { exchangeDelegatedAuthSession } from '../protocol/delivery-client.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

test('AgentDelegationCredential enforces TTL, signature, and monotonic re-delegation attenuation', async () => {
  const nowMs = Date.now();
  const principal = await generateSigningKeyPair();
  const agentA = await generateSigningKeyPair();
  const agentB = await generateSigningKeyPair();

  const rootVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: nowMs - 1_000,
    validUntilMs: nowMs + 3_600_000,
    subject: {
      id: agentA.did,
      principal_did: principal.did,
      signing_key_id: '#agent-a',
      actor_type: 'ai_agent',
      agent_label: 'orchestrator-agent',
      scopes: ['inbox:read', 'envelope:draft', 'envelope:send'],
      constraints: {
        allowed_recipients: ['corp:jp:*'],
        allowed_payload_kinds: ['document', 'chat.message'],
        require_human_countersign_for: ['envelope:send'],
        max_delegation_depth: 2,
      },
    },
  });

  const verifiedRoot = await verifyAgentDelegationCredential(rootVc, {
    nowMs,
    expectedPrincipalDid: principal.did,
    expectedActorDid: agentA.did,
  });
  assert.equal(verifiedRoot.valid, true);
  assert.equal(verifiedRoot.depth, 0);

  // Expired VC must be rejected
  const expiredCheck = await verifyAgentDelegationCredential(rootVc, {
    nowMs: nowMs + 7_200_000,
  });
  assert.equal(expiredCheck.valid, false);
  assert.equal(expiredCheck.reason, 'delegation_expired');

  // Valid attenuated child delegation
  const childVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: agentA.privateJwk,
    issuerPublicJwk: agentA.publicJwk,
    validFromMs: nowMs,
    validUntilMs: nowMs + 1_800_000,
    subject: {
      id: agentB.did,
      principal_did: principal.did,
      signing_key_id: '#agent-b',
      actor_type: 'ai_agent',
      agent_label: 'sub-worker-agent',
      scopes: ['inbox:read', 'envelope:send'],
      constraints: {
        allowed_recipients: ['corp:jp:8000012010038'],
        allowed_payload_kinds: ['document'],
        require_human_countersign_for: ['envelope:send'],
        max_delegation_depth: 0,
      },
      parent_delegation: rootVc,
    },
  });

  const verifiedChild = await verifyAgentDelegationCredential(childVc, { nowMs });
  assert.equal(verifiedChild.valid, true);
  assert.equal(verifiedChild.depth, 1);

  // Scope escalation in re-delegation must be rejected
  const escalatedVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: agentA.privateJwk,
    issuerPublicJwk: agentA.publicJwk,
    validFromMs: nowMs,
    validUntilMs: nowMs + 1_800_000,
    subject: {
      id: agentB.did,
      principal_did: principal.did,
      signing_key_id: '#agent-b',
      actor_type: 'ai_agent',
      agent_label: 'escalated-agent',
      scopes: ['inbox:read', 'inbox:ack'], // inbox:ack was NOT in parent!
      constraints: {
        allowed_recipients: ['corp:jp:8000012010038'],
        allowed_payload_kinds: ['document'],
        require_human_countersign_for: ['envelope:send'],
        max_delegation_depth: 0,
      },
      parent_delegation: rootVc,
    },
  });
  const escalatedRes = await verifyAgentDelegationCredential(escalatedVc, { nowMs });
  assert.equal(escalatedRes.valid, false);
  assert.equal(escalatedRes.reason, 'redelegation_scope_escalation');

  // Dropping parent HITL requirement must be rejected
  const droppedHitlVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: agentA.privateJwk,
    issuerPublicJwk: agentA.publicJwk,
    validFromMs: nowMs,
    validUntilMs: nowMs + 1_800_000,
    subject: {
      id: agentB.did,
      principal_did: principal.did,
      signing_key_id: '#agent-b',
      actor_type: 'ai_agent',
      agent_label: 'no-hitl-agent',
      scopes: ['envelope:send'],
      constraints: {
        allowed_recipients: ['corp:jp:8000012010038'],
        allowed_payload_kinds: ['document'],
        require_human_countersign_for: [], // dropped envelope:send!
        max_delegation_depth: 0,
      },
      parent_delegation: rootVc,
    },
  });
  const droppedHitlRes = await verifyAgentDelegationCredential(droppedHitlVc, { nowMs });
  assert.equal(droppedHitlRes.valid, false);
  assert.equal(droppedHitlRes.reason, 'redelegation_dropped_hitl_requirement');

  // Re-delegation dropping or lowering parent min_manifest_seq must fail
  const parentWithFloor = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: nowMs - 1_000,
    validUntilMs: nowMs + 3_600_000,
    subject: {
      id: agentA.did,
      principal_did: principal.did,
      signing_key_id: '#agent-a',
      actor_type: 'ai_agent',
      agent_label: 'parent-floor-agent',
      scopes: ['envelope:send'],
      min_manifest_seq: 10,
      constraints: { max_delegation_depth: 1 },
    },
  });
  const loweredFloorVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: agentA.privateJwk,
    issuerPublicJwk: agentA.publicJwk,
    validFromMs: nowMs - 500,
    validUntilMs: nowMs + 1_800_000,
    subject: {
      id: agentB.did,
      principal_did: principal.did,
      signing_key_id: '#agent-b',
      actor_type: 'ai_agent',
      agent_label: 'lowered-floor-agent',
      scopes: ['envelope:send'],
      min_manifest_seq: 5,
      constraints: { max_delegation_depth: 0 },
      parent_delegation: parentWithFloor,
    },
  });
  const loweredRes = await verifyAgentDelegationCredential(loweredFloorVc, { nowMs });
  assert.equal(loweredRes.valid, false);
  assert.equal(loweredRes.reason, 'redelegation_min_manifest_seq_downgrade');
});

test('E2EE envelope verifies delegated AI agent act claim, prevents principal impersonation, and enforces HITL countersign', async () => {
  const nowMs = Date.now();
  const nowSec = Math.floor(nowMs / 1000);
  const principal = await generateSigningKeyPair();
  const principalEnc = await generateEncryptionKeyPair('#enc-p');
  const agent = await generateSigningKeyPair();
  const recipient = await generateSigningKeyPair();
  const recipientEnc = await generateEncryptionKeyPair('#enc-r');

  const senderManifest = await createSignedManifest({
    rootPrivateJwk: principal.privateJwk,
    rootPublicJwk: principal.publicJwk,
    encryptionKeys: [{ id: principalEnc.id, alg: principalEnc.alg, publicKeyJwk: principalEnc.publicJwk }],
    signingKeys: [
      {
        id: '#agent-intake-1',
        alg: agent.alg,
        actor_type: 'ai_agent',
        actor_did: agent.did,
        agent_label: 'intake-bot',
        scopes: ['inbox:read', 'envelope:send'],
        expires_at: nowSec + 3600,
        publicKeyJwk: agent.publicJwk,
      },
    ],
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 5,
    nowMs,
  });

  const recipientManifest = await createSignedManifest({
    rootPrivateJwk: recipient.privateJwk,
    rootPublicJwk: recipient.publicJwk,
    encryptionKeys: [{ id: recipientEnc.id, alg: recipientEnc.alg, publicKeyJwk: recipientEnc.publicJwk }],
    submissionPolicy: {
      allow_delegated_agents: true,
      require_human_countersign_for_agents: true,
    },
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    seq: 1,
    nowMs,
  });

  const delegationVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: nowMs - 1_000,
    validUntilMs: nowMs + 3_600_000,
    subject: {
      id: agent.did,
      principal_did: principal.did,
      signing_key_id: '#agent-intake-1',
      actor_type: 'ai_agent',
      agent_label: 'intake-bot',
      scopes: ['inbox:read', 'envelope:send'],
      constraints: {
        allowed_recipients: [recipient.did],
        allowed_payload_kinds: ['document'],
        require_human_countersign_for: ['envelope:send'],
        max_delegation_depth: 0,
      },
      min_manifest_seq: 5,
    },
  });
  const delegationDigest = await computeDelegationDigest(delegationVc);
  const docSha256 = 'a'.repeat(64);

  // 1. Agent trying to omit payload.act to impersonate principal must fail
  const impersonationEnv = await sealDeliveryEnvelope({
    senderPrivateJwk: agent.privateJwk,
    senderPublicJwk: agent.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: `${principal.did}#agent-intake-1`,
    recipientManifest,
    docId: 'doc-impersonate',
    contentType: 'application/json',
    docSha256,
    payload: { kind: 'document', text: 'pretending to be principal' },
    now: nowSec,
  });
  await assert.rejects(
    openDeliveryEnvelope(impersonationEnv.envelope, {
      recipientPrivateJwk: recipientEnc.privateJwk,
      recipientDid: recipient.did,
      senderManifest,
      recipientSubmissionPolicy: recipientManifest.submission_policy,
      docSha256,
      now: nowSec,
    }),
    /requires payload\.act ActorClaim/,
  );

  // 2. Agent sending without HITL human_approval when required must fail
  const noApprovalEnv = await sealDeliveryEnvelope({
    senderPrivateJwk: agent.privateJwk,
    senderPublicJwk: agent.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: `${principal.did}#agent-intake-1`,
    recipientManifest,
    docId: 'doc-no-approval',
    contentType: 'application/json',
    docSha256,
    payload: {
      kind: 'document',
      text: 'needs approval',
      act: {
        actor_type: 'ai_agent',
        actor_did: agent.did,
        on_behalf_of: principal.did,
        signing_key_id: '#agent-intake-1',
        delegation_digest: delegationDigest,
        delegation_vc: delegationVc,
      },
    },
    now: nowSec,
  });
  await assert.rejects(
    openDeliveryEnvelope(noApprovalEnv.envelope, {
      recipientPrivateJwk: recipientEnc.privateJwk,
      recipientDid: recipient.did,
      senderManifest,
      recipientSubmissionPolicy: recipientManifest.submission_policy,
      docSha256,
      now: nowSec,
    }),
    /Human ApprovalAttestation countersignature required/,
  );

  // 3. Agent sending with valid Principal ApprovalAttestation succeeds with verifiedActor
  const approval = await issueApprovalAttestation({
    principalPrivateJwk: principal.privateJwk,
    principalPublicJwk: principal.publicJwk,
    recipientDid: recipient.did,
    docSha256,
    delegationDigest,
    approvedAt: nowSec,
  });
  const approvedEnv = await sealDeliveryEnvelope({
    senderPrivateJwk: agent.privateJwk,
    senderPublicJwk: agent.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: `${principal.did}#agent-intake-1`,
    recipientManifest,
    docId: 'doc-approved',
    contentType: 'application/json',
    docSha256,
    payload: {
      kind: 'document',
      text: 'approved submission',
      act: {
        actor_type: 'ai_agent',
        actor_did: agent.did,
        on_behalf_of: principal.did,
        signing_key_id: '#agent-intake-1',
        delegation_digest: delegationDigest,
        delegation_vc: delegationVc,
        runtime: { client: 'send-mcp/0.1.0', skill: 'sorane-send-operator', task_id: 'task-1' },
        human_approval: approval,
      },
    },
    now: nowSec,
  });

  const opened = await openDeliveryEnvelope(approvedEnv.envelope, {
    recipientPrivateJwk: recipientEnc.privateJwk,
    recipientDid: recipient.did,
    senderManifest,
    recipientSubmissionPolicy: recipientManifest.submission_policy,
    docSha256,
    now: nowSec,
  });
  assert.equal(opened.verifiedActor?.kind, 'delegated_agent');
  if (opened.verifiedActor?.kind === 'delegated_agent') {
    assert.equal(opened.verifiedActor.principalDid, principal.did);
    assert.equal(opened.verifiedActor.actorDid, agent.did);
    assert.equal(opened.verifiedActor.agentLabel, 'intake-bot');
    assert.equal(opened.verifiedActor.delegationDigest, delegationDigest);
    assert.equal(opened.verifiedActor.humanApproved, true);
  }
});

test('Relay enforces delegated scopes, root-only ops, live Manifest revocation, and records actor metadata in 3-layer receipt VCs', async () => {
  let nowMs = Date.now();
  const nowSec = () => Math.floor(nowMs / 1000);
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const threadStore = createMemoryDeliveryThreadStore();
  const relayBase = 'https://relay.example.jp/api/delivery/v1';

  const callRelay = async (input, init) => {
    const req = input instanceof Request ? input : new Request(String(input), init);
    const res = await dispatchDeliveryRelay(req, store, {
      blobStore,
      threadStore,
      nowMs: () => nowMs,
      notificationHosts: ['hooks.example.jp'],
    });
    assert.ok(res);
    return res;
  };

  const principal = await generateSigningKeyPair();
  const principalEnc = await generateEncryptionKeyPair('#enc-p');
  const agentEnc = await generateEncryptionKeyPair('#enc-agent-1');
  const agent = await generateSigningKeyPair();
  const peer = await generateSigningKeyPair();
  const peerEnc = await generateEncryptionKeyPair('#enc-peer');

  const principalBucket = await keyHashFromDid(principal.did);
  const agentBucket = await keyHashFromDid(agent.did);
  const peerBucket = await keyHashFromDid(peer.did);

  // Publish Principal Manifest (seq 1) with read-only + send + ack agent subkey
  // Notice Manifest grants ['inbox:read', 'envelope:send', 'inbox:ack', 'thread:read']
  const manifestSeq1 = await createSignedManifest({
    rootPrivateJwk: principal.privateJwk,
    rootPublicJwk: principal.publicJwk,
    encryptionKeys: [
      { id: principalEnc.id, alg: principalEnc.alg, role: 'primary', publicKeyJwk: principalEnc.publicJwk },
      { id: agentEnc.id, alg: agentEnc.alg, role: 'agent_delegate', holder_label: 'triage-bot', publicKeyJwk: agentEnc.publicJwk },
    ],
    signingKeys: [
      {
        id: '#agent-1',
        alg: agent.alg,
        actor_type: 'ai_agent',
        actor_did: agent.did,
        agent_label: 'triage-bot',
        scopes: ['inbox:read', 'envelope:send', 'inbox:ack', 'thread:read'],
        expires_at: nowSec() + 3600,
        publicKeyJwk: agent.publicJwk,
      },
    ],
    relays: [{ priority: 1, url: relayBase, provider: 'cloudflare' }],
    seq: 1,
    nowMs,
  });
  const putM1 = await callRelay(`${relayBase}/manifests/${principalBucket}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifestSeq1),
  });
  assert.equal(putM1.status, 200);

  const peerManifest = await createSignedManifest({
    rootPrivateJwk: peer.privateJwk,
    rootPublicJwk: peer.publicJwk,
    encryptionKeys: [{ id: peerEnc.id, alg: peerEnc.alg, publicKeyJwk: peerEnc.publicJwk }],
    relays: [{ priority: 1, url: relayBase, provider: 'cloudflare' }],
    seq: 1,
    nowMs,
  });
  await callRelay(`${relayBase}/manifests/${peerBucket}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(peerManifest),
  });

  // Bind an alias for principal to verify DELETE /aliases/bind is forbidden for delegated sessions
  await callRelay(`${relayBase}/aliases/bind`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      alias_key: 'local:principal-test',
      display_name: 'Principal Test',
      manifest: manifestSeq1,
    }),
  });

  // Issue a read-only VC (inbox:read only, even though Manifest allows more -> intersection = ['inbox:read'])
  const readOnlyVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: nowMs - 1_000,
    validUntilMs: nowMs + 3_600_000,
    subject: {
      id: agent.did,
      principal_did: principal.did,
      signing_key_id: '#agent-1',
      actor_type: 'ai_agent',
      agent_label: 'triage-bot',
      scopes: ['inbox:read'],
    },
  });

  const roSession = await exchangeDelegatedAuthSession({
    principalDid: principal.did,
    agentPrivateJwk: agent.privateJwk,
    agentPublicJwk: agent.publicJwk,
    signingKeyId: '#agent-1',
    delegationVc: readOnlyVc,
    relayBaseUrl: relayBase,
    fetchImpl: callRelay,
  });
  assert.deepEqual(roSession.scopes, ['inbox:read']);

  // Read inbox succeeds (200)
  const inboxRes = await callRelay(`${relayBase}/inbox`, { headers: roSession.headers });
  assert.equal(inboxRes.status, 200);

  // ACK denied (403 insufficient_delegation_scope)
  const ackDenied = await callRelay(`${relayBase}/inbox/ack`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...roSession.headers },
    body: JSON.stringify({ envelope_ids: [] }),
  });
  assert.equal(ackDenied.status, 403);
  assert.equal((await ackDenied.json()).error, 'insufficient_delegation_scope');

  // Root-only ops denied (403 delegation_forbidden_for_root_operation)
  const delAliasDenied = await callRelay(`${relayBase}/aliases/bind?alias=local:principal-test`, {
    method: 'DELETE',
    headers: roSession.headers,
  });
  assert.equal(delAliasDenied.status, 403);
  assert.equal((await delAliasDenied.json()).error, 'delegation_forbidden_for_root_operation');

  const subDenied = await callRelay(`${relayBase}/notifications/subscriptions`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...roSession.headers },
    body: JSON.stringify({ channel: 'webhook', endpoint: 'https://hooks.example.jp/notify' }),
  });
  assert.equal(subDenied.status, 403);
  assert.equal((await subDenied.json()).error, 'delegation_forbidden_for_root_operation');

  // Full agent VC (inbox:read + inbox:ack + envelope:send; Manifest does NOT grant thread:post:acceptance)
  const fullAgentVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: nowMs - 1_000,
    validUntilMs: nowMs + 3_600_000,
    subject: {
      id: agent.did,
      principal_did: principal.did,
      signing_key_id: '#agent-1',
      actor_type: 'ai_agent',
      agent_label: 'triage-bot',
      scopes: ['inbox:read', 'inbox:ack', 'envelope:send', 'thread:post:acceptance'],
    },
  });
  const fullSession = await exchangeDelegatedAuthSession({
    principalDid: principal.did,
    agentPrivateJwk: agent.privateJwk,
    agentPublicJwk: agent.publicJwk,
    signingKeyId: '#agent-1',
    delegationVc: fullAgentVc,
    relayBaseUrl: relayBase,
    fetchImpl: callRelay,
  });
  // Intersection excludes thread:post:acceptance!
  assert.deepEqual(fullSession.scopes.sort(), ['envelope:send', 'inbox:ack', 'inbox:read']);

  // Agent submits envelope to principal's own inbox (or peer) using delegated session
  const env = await sealDeliveryEnvelope({
    senderPrivateJwk: agent.privateJwk,
    senderPublicJwk: agent.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: `${principal.did}#agent-1`,
    recipientManifest: manifestSeq1,
    docId: 'doc-self-agent',
    contentType: 'application/json',
    payload: {
      kind: 'document',
      text: 'agent delivered doc',
      act: {
        actor_type: 'ai_agent',
        actor_did: agent.did,
        on_behalf_of: principal.did,
        signing_key_id: '#agent-1',
        delegation_digest: fullSession.delegationDigest,
        delegation_vc: fullAgentVc,
      },
    },
    now: nowSec(),
  });
  const submitRes = await callRelay(`${relayBase}/submit`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...fullSession.headers },
    body: JSON.stringify({
      recipient_bucket: principalBucket,
      items: [{ envelope_id: env.envelopeId, envelope: env.envelope }],
    }),
  });
  assert.equal(submitRes.status, 200);
  const submitJson = await submitRes.json();
  assert.equal(submitJson.submission_receipt.credentialSubject.actor_key_hash, agentBucket);
  assert.equal(submitJson.submission_receipt.credentialSubject.delegation_digest, fullSession.delegationDigest);
  assert.equal((await verifyDeliveryReceiptCredential(submitJson.submission_receipt)).valid, true);

  // Agent decrypts envelope using its delegated encryption key, then ACKs with agent RecipientReceiptCredential
  const openedByAgent = await openDeliveryEnvelope(env.envelope, {
    recipientPrivateJwk: agentEnc.privateJwk,
    recipientDid: principal.did,
    senderManifest: manifestSeq1,
    now: nowSec(),
  });
  assert.equal(openedByAgent.verifiedActor?.kind, 'delegated_agent');

  const agentReceipt = await issueAgentRecipientReceiptCredential({
    envelopeId: env.envelopeId,
    docSha256: 'b'.repeat(64),
    senderDid: principal.did,
    principalDid: principal.did,
    delegationDigest: fullSession.delegationDigest,
    agentPrivateJwk: agent.privateJwk,
    agentPublicJwk: agent.publicJwk,
    verifiedAtMs: nowMs,
  });
  const ackRes = await callRelay(`${relayBase}/inbox/ack`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...fullSession.headers },
    body: JSON.stringify({
      envelope_ids: [env.envelopeId],
      recipient_receipt: agentReceipt,
    }),
  });
  assert.equal(ackRes.status, 200);
  const ackJson = await ackRes.json();
  assert.equal(ackJson.delivery_receipts[0].credentialSubject.acked_by_actor_key_hash, agentBucket);
  assert.equal(ackJson.delivery_receipts[0].credentialSubject.delegation_digest, fullSession.delegationDigest);

  // Verify stored 3-layer receipts
  const recRes = await callRelay(`${relayBase}/receipts/${env.envelopeId}`, { headers: fullSession.headers });
  assert.equal(recRes.status, 200);
  const recJson = await recRes.json();
  assert.equal(recJson.recipient_receipt.credentialSubject.receipt_level, 'agent_intake');
  assert.equal(recJson.recipient_receipt.credentialSubject.acted_on_behalf_of, principal.did);
  assert.equal((await verifyDeliveryReceiptCredential(recJson.recipient_receipt, agent.did)).valid, true);

  // Immediate revocation via Manifest seq=2 removing #agent-1
  nowMs += 1_000;
  const manifestSeq2 = await createSignedManifest({
    rootPrivateJwk: principal.privateJwk,
    rootPublicJwk: principal.publicJwk,
    encryptionKeys: [
      { id: principalEnc.id, alg: principalEnc.alg, role: 'primary', publicKeyJwk: principalEnc.publicJwk },
    ],
    signingKeys: [],
    relays: [{ priority: 1, url: relayBase, provider: 'cloudflare' }],
    seq: 2,
    nowMs,
  });
  const putM2 = await callRelay(`${relayBase}/manifests/${principalBucket}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifestSeq2),
  });
  assert.equal(putM2.status, 200);

  // Existing session is immediately revoked (401 delegation_revoked)
  const revokedInbox = await callRelay(`${relayBase}/inbox`, { headers: fullSession.headers });
  assert.equal(revokedInbox.status, 401);
  assert.equal((await revokedInbox.json()).error, 'delegation_revoked');

  // New session exchange is also rejected
  await assert.rejects(
    exchangeDelegatedAuthSession({
      principalDid: principal.did,
      agentPrivateJwk: agent.privateJwk,
      agentPublicJwk: agent.publicJwk,
      signingKeyId: '#agent-1',
      delegationVc: fullAgentVc,
      relayBaseUrl: relayBase,
      fetchImpl: callRelay,
    }),
    /401.*delegation_revoked/,
  );
});

test('OrgOpenAuditEntry v2 forms a tamper-evident signed hash chain and matches protocol schema', async () => {
  const schema = JSON.parse(readFileSync(resolve('docs/schemas/delivery-protocol-v2.schema.json'), 'utf8'));
  assert.ok(schema.$defs.AgentDelegationCredential);
  assert.ok(schema.$defs.ApprovalAttestation);
  assert.ok(schema.$defs.ActorClaim);
  assert.ok(schema.$defs.OrgOpenAuditEntryV2);

  const principal = await generateSigningKeyPair();
  const agent = await generateSigningKeyPair();
  const delegationDigest = 'c'.repeat(64);
  const envelopeId = 'd'.repeat(64);

  const e1 = await createAuditEntryV2({
    seq: 1,
    prevEntryHash: GENESIS_AUDIT_HASH,
    action: 'open',
    envelopeId,
    docId: 'doc-1',
    recipientDid: principal.did,
    openedByPrivateJwk: agent.privateJwk,
    openedByPublicJwk: agent.publicJwk,
    openedByKid: `${principal.did}#agent-1`,
    onBehalfOfDid: principal.did,
    actorType: 'ai_agent',
    delegationDigest,
    taskId: 'task-42',
  });
  const h1 = await computeAuditEntryHash(e1);

  const e2 = await createAuditEntryV2({
    seq: 2,
    prevEntryHash: h1,
    action: 'ack',
    envelopeId,
    docId: 'doc-1',
    recipientDid: principal.did,
    openedByPrivateJwk: agent.privateJwk,
    openedByPublicJwk: agent.publicJwk,
    openedByKid: `${principal.did}#agent-1`,
    onBehalfOfDid: principal.did,
    actorType: 'ai_agent',
    delegationDigest,
    taskId: 'task-42',
  });

  const validRes = await verifyAuditChainV2([e1, e2]);
  assert.equal(validRes.valid, true);

  // Tamper with e1.detail -> invalid signature at index 0
  const tamperedSig = { ...e1, detail: 'forged' };
  const sigFail = await verifyAuditChainV2([tamperedSig, e2]);
  assert.equal(sigFail.valid, false);
  assert.equal(sigFail.failedIndex, 0);
  assert.equal(sigFail.reason, 'invalid_entry_signature');

  // Re-sign a forged e1' -> e2's prev_entry_hash breaks at index 1!
  const reSignedE1 = await createAuditEntryV2({
    seq: 1,
    prevEntryHash: GENESIS_AUDIT_HASH,
    action: 'draft', // changed action!
    envelopeId,
    docId: 'doc-1',
    recipientDid: principal.did,
    openedByPrivateJwk: agent.privateJwk,
    openedByPublicJwk: agent.publicJwk,
    openedByKid: `${principal.did}#agent-1`,
    onBehalfOfDid: principal.did,
    actorType: 'ai_agent',
    delegationDigest,
    taskId: 'task-42',
  });
  const linkFail = await verifyAuditChainV2([reSignedE1, e2]);
  assert.equal(linkFail.valid, false);
  assert.equal(linkFail.failedIndex, 1);
  assert.equal(linkFail.reason, 'prev_entry_hash_mismatch');
});

test('PQC agent DIDs (ML-DSA-65 and SLH-DSA-SHA2-128f) work across agent-workflow, delegation VCs, and agent receipts', async () => {
  const { grantAgentDelegationInManifest } = await import('../protocol/agent-workflow.js');

  const principal = await generateSigningKeyPair('ML-DSA-65');
  const principalEnc = await generateEncryptionKeyPair('#enc-1');
  const baseManifest = await createSignedManifest({
    rootPrivateJwk: principal.privateJwk,
    rootPublicJwk: principal.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: principalEnc.id, alg: principalEnc.alg, publicKeyJwk: principalEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  for (const alg of ['ML-DSA-65', 'SLH-DSA-SHA2-128f']) {
    const agent = await generateSigningKeyPair(alg);
    const { manifest, delegationVc, signingKeyId } = await grantAgentDelegationInManifest({
      identity: {
        did: principal.did,
        signing: { did: principal.did, privateJwk: principal.privateJwk, publicJwk: principal.publicJwk },
        encryption: principalEnc,
        manifest: baseManifest,
        relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
      },
      agentDid: agent.did,
      agentLabel: `PQC Bot ${alg}`,
      scopes: ['inbox:read', 'envelope:send'],
      ttlHours: 24,
    });
    const addedKey = manifest.signing_keys?.find((sk) => sk.id === signingKeyId);
    assert.ok(addedKey, `signing key for ${alg} should be added to manifest`);
    assert.equal(addedKey.alg, alg);

    const vcVerify = await verifyAgentDelegationCredential(delegationVc, { principalManifest: manifest });
    assert.equal(vcVerify.valid, true, `delegation VC for ${alg} should verify: ${vcVerify.reason}`);

    const receipt = await issueAgentRecipientReceiptCredential({
      envelopeId: 'c'.repeat(64),
      docSha256: 'd'.repeat(64),
      senderDid: principal.did,
      principalDid: principal.did,
      delegationDigest: await computeDelegationDigest(delegationVc),
      agentPrivateJwk: agent.privateJwk,
      agentPublicJwk: agent.publicJwk,
    });
    const recVerify = await verifyDeliveryReceiptCredential(receipt, agent.did);
    assert.equal(recVerify.valid, true, `agent receipt signed with ${alg} should verify: ${recVerify.reason}`);
  }
});
