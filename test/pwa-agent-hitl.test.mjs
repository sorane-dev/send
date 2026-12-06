// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import {
  verifyAgentDelegationCredential,
  verifyApprovalAttestation,
} from '../protocol/agent-delegation.js';
import {
  approveAgentRequest,
  grantAgentDelegationInManifest,
  listDelegatedAgents,
  parseApprovalRequestPayload,
  revokeAgentDelegationInManifest,
} from '../protocol/agent-workflow.js';

async function createPrincipalIdentity() {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
    seq: 1,
  });
  return { did, signing, encryption, manifest, relayUrl: 'https://send.sorane.dev' };
}

test('PWA agent workflow: grant delegation -> HITL Passkey/root approval -> E2EE delivery -> revoke (seq++)', async () => {
  const principal = await createPrincipalIdentity();
  const recipient = await createPrincipalIdentity();
  const agentSign = await generateSigningKeyPair();
  const agentEnc = await generateEncryptionKeyPair('#enc-agent-1');
  const agentDid = didJwkFromPublicJwk(agentSign.publicJwk);

  // 1. Grant scoped agent delegation + register on Manifest (seq=2)
  const granted = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid,
    agentLabel: 'invoice-bot',
    scopes: ['inbox:read', 'envelope:draft', 'envelope:send'],
    ttlHours: 12,
    requireHumanCountersignFor: ['envelope:send'],
    allowedRecipients: [recipient.did],
    agentEncryptionKey: {
      id: agentEnc.id,
      alg: agentEnc.alg,
      publicKeyJwk: agentEnc.publicJwk,
    },
  });

  assert.equal(granted.manifest.seq, 2);
  await verifySignedManifest(granted.manifest);

  const listed = listDelegatedAgents(granted.manifest);
  assert.equal(listed.length, 1);
  assert.equal(listed[0].agentLabel, 'invoice-bot');
  assert.equal(listed[0].actorDid, agentDid);
  assert.deepEqual(listed[0].scopes, ['inbox:read', 'envelope:draft', 'envelope:send']);

  const vcCheck = await verifyAgentDelegationCredential(granted.delegationVc, {
    expectedPrincipalDid: principal.did,
    expectedActorDid: agentDid,
  });
  assert.equal(vcCheck.valid, true);
  assert.equal(vcCheck.digest, granted.delegationDigest);
  principal.manifest = granted.manifest;

  // 2. Agent sends an agent.approval.request to Principal; Principal parses & countersigns ApprovalAttestation
  const docBody = 'Invoice #2026-009: JPY 150,000';
  const docHashBuf = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(JSON.stringify({ body: docBody })),
  );
  const docSha256 = Array.from(new Uint8Array(docHashBuf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

  const parsedReq = parseApprovalRequestPayload({
    kind: 'agent.approval.request',
    draft_id: 'draft_009',
    agent_did: agentDid,
    agent_label: 'invoice-bot',
    recipient_did: recipient.did,
    recipient_label: 'Counterparty Corp',
    doc_sha256: docSha256,
    delegation_digest: granted.delegationDigest,
    summary: '請求書 #2026-009 の送付承認',
  });
  assert.ok(parsedReq);
  assert.equal(parsedReq.request_id, 'draft_009');

  const { attestation, responsePayload } = await approveAgentRequest({
    identity: principal,
    request: parsedReq,
  });
  assert.equal(responsePayload.kind, 'agent.approval.response');
  assert.equal(responsePayload.approved, true);

  const attCheck = await verifyApprovalAttestation(attestation, {
    principalDid: principal.did,
    recipientDid: recipient.did,
    docSha256,
    delegationDigest: granted.delegationDigest,
  });
  assert.equal(attCheck.valid, true);

  // 3. Agent delivers E2EE envelope with ActorClaim + ApprovalAttestation; recipient verifies humanApproved === true
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: agentSign.privateJwk,
    senderPublicJwk: agentSign.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: granted.signingKeyId,
    recipientManifest: recipient.manifest,
    docId: 'doc-invoice-009',
    contentType: 'application/json',
    payload: {
      body: docBody,
      doc_sha256: docSha256,
      act: {
        actor_type: 'ai_agent',
        actor_did: agentDid,
        on_behalf_of: principal.did,
        signing_key_id: granted.signingKeyId,
        delegation_digest: granted.delegationDigest,
        delegation_vc: granted.delegationVc,
        human_approval: attestation,
      },
    },
  });

  const opened = await openDeliveryEnvelope(sealed.envelope, {
    recipientPrivateJwk: recipient.encryption.privateJwk,
    recipientDid: recipient.did,
    senderManifest: principal.manifest,
  });
  assert.equal(opened.verifiedActor?.kind, 'delegated_agent');
  assert.equal(opened.verifiedActor?.principalDid, principal.did);
  assert.equal(opened.verifiedActor?.agentLabel, 'invoice-bot');
  assert.equal(opened.verifiedActor?.humanApproved, true);

  // 3b. Compromised agent cannot reuse ApprovalAttestation on tampered content by asserting old doc_sha256
  const tamperedSealed = await sealDeliveryEnvelope({
    senderPrivateJwk: agentSign.privateJwk,
    senderPublicJwk: agentSign.publicJwk,
    senderDid: principal.did,
    senderSigningKeyId: granted.signingKeyId,
    recipientManifest: recipient.manifest,
    docId: 'doc-invoice-009-tampered',
    contentType: 'application/json',
    payload: {
      body: 'Invoice #2026-009: JPY 999,999,999 (UNAPPROVED)',
      doc_sha256: docSha256,
      act: {
        actor_type: 'ai_agent',
        actor_did: agentDid,
        on_behalf_of: principal.did,
        signing_key_id: granted.signingKeyId,
        delegation_digest: granted.delegationDigest,
        delegation_vc: granted.delegationVc,
        human_approval: attestation,
      },
    },
  });
  await assert.rejects(
    () => openDeliveryEnvelope(tamperedSealed.envelope, {
      recipientPrivateJwk: recipient.encryption.privateJwk,
      recipientDid: recipient.did,
      senderManifest: principal.manifest,
    }),
    /doc_sha256 does not match computed document hash/,
  );

  // 4. Principal revokes agent via seq++ -> signing key and agent_delegate encryption key removed
  const revoked = await revokeAgentDelegationInManifest({
    identity: principal,
    signingKeyIdOrActorDid: granted.signingKeyId,
  });
  assert.equal(revoked.removedCount, 1);
  assert.equal(revoked.manifest.seq, 3);
  await verifySignedManifest(revoked.manifest);
  assert.equal(listDelegatedAgents(revoked.manifest).length, 0);
  assert.equal(
    revoked.manifest.encryption_keys.some((k) => k.role === 'agent_delegate'),
    false,
  );

  // Opening the envelope against the revoked Manifest fails actor verification
  await assert.rejects(
    () =>
      openDeliveryEnvelope(sealed.envelope, {
        recipientPrivateJwk: recipient.encryption.privateJwk,
        recipientDid: recipient.did,
        senderManifest: revoked.manifest,
      }),
    /Revoked or unknown sender signing subkey|agent_key_not_active_in_manifest|delegated_actor_verification_failed/,
  );
});

test('PWA HTML & JS expose Agent Delegation & HITL Approval UI elements', async () => {
  const html = await readFile(new URL('../site/app/index.html', import.meta.url), 'utf8');
  const js = await readFile(new URL('../site/app/app.js', import.meta.url), 'utf8');
  assert.match(html, /id="btn-open-agents"/);
  assert.match(html, /id="modal-agents"/);
  assert.match(html, /id="form-grant-agent"/);
  assert.match(html, /id="approval-list"/);
  assert.match(js, /grantAgentDelegationInManifest/);
  assert.match(js, /revokeAgentDelegationInManifest/);
  assert.match(js, /approveAgentRequest/);
  assert.match(js, /verifyPrincipalPresenceIfPasskeyProtected/);
});
