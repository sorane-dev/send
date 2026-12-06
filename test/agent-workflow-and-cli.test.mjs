// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { runSendCli } from '../mcp/cli.js';
import {
  agentAuditPath,
  appendAuditEntry,
  loadAgentProfile,
  loadPrincipalProfile,
  saveDraft,
  savePrincipalProfile,
} from '../mcp/profile-store.js';
import {
  approveAgentRequest,
  grantAgentDelegationInManifest,
  listDelegatedAgents,
  parseApprovalRequestPayload,
  revokeAgentDelegationInManifest,
} from '../protocol/agent-workflow.js';
import { deliverEnvelopeToRelays } from '../protocol/delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  sealDeliveryEnvelope,
  SIGNING_ALG_SLH_DSA_SHA2_128F,
  verifySignedManifest,
} from '../protocol/delivery-envelope.js';
import { base64UrlEncodeBytes } from '../protocol/delivery-verify.js';
import {
  createMemoryBlobStore,
  createMemoryDeliveryRelayStore,
  createMemoryDeliveryThreadStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';

async function makePrincipalIdentity(overrides = {}) {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair('#enc-primary');
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example', provider: 'custom' }],
    seq: 1,
  });
  return { did, signing, encryption, manifest, relayUrl: 'https://relay.example', ...overrides };
}

// ============================================================================
// protocol/agent-workflow.ts
// ============================================================================

test('listDelegatedAgents handles null/empty manifests, actor types, missing fields, and expiry', () => {
  assert.deepEqual(listDelegatedAgents(null), []);
  assert.deepEqual(listDelegatedAgents(undefined), []);
  assert.deepEqual(listDelegatedAgents({}), []);

  const nowSec = 1_750_000_000;
  const manifest = {
    signing_keys: [
      { id: '#root', actor_type: 'principal' },
      { id: '#no-type' },
      {
        id: '#bot-1',
        actor_type: 'service_bot',
        actor_did: 'did:jwk:abc',
        agent_label: 'Notifier',
        scopes: ['inbox:read', 'invalid:scope'],
        expires_at: nowSec - 10,
      },
      {
        id: '#agent-minimal',
        actor_type: 'ai_agent',
        // missing actor_did, agent_label, scopes, expires_at
      },
      {
        id: '#agent-live',
        actor_type: 'ai_agent',
        actor_did: 'did:jwk:live',
        agent_label: 'Live Agent',
        scopes: ['envelope:draft'],
        expires_at: nowSec + 1000,
      },
    ],
  };

  const listed = listDelegatedAgents(manifest, nowSec);
  assert.equal(listed.length, 3);
  assert.deepEqual(listed[0], {
    id: '#bot-1',
    actorDid: 'did:jwk:abc',
    agentLabel: 'Notifier',
    scopes: ['inbox:read'],
    expiresAt: nowSec - 10,
    expired: true,
  });
  assert.deepEqual(listed[1], {
    id: '#agent-minimal',
    actorDid: '',
    agentLabel: '#agent-minimal',
    scopes: [],
    expiresAt: undefined,
    expired: false,
  });
  assert.equal(listed[2].expired, false);
});

test('grantAgentDelegationInManifest covers validation errors, key-ID collisions, constraints, and manifest fallbacks', async () => {
  const principal = await makePrincipalIdentity();
  const agent1 = await generateSigningKeyPair();
  const agent2 = await generateSigningKeyPair();
  const agent3 = await generateSigningKeyPair();
  const agentEnc1 = await generateEncryptionKeyPair('#enc-a1');

  // 1. Validation error branches
  await assert.rejects(
    () => grantAgentDelegationInManifest({
      identity: principal,
      agentDid: 'did:web:not-jwk',
      agentLabel: 'bot',
      scopes: ['inbox:read'],
      ttlHours: 1,
    }),
    /did:jwk:/,
  );
  await assert.rejects(
    () => grantAgentDelegationInManifest({
      identity: principal,
      agentDid: agent1.did,
      agentLabel: '   ',
      scopes: ['inbox:read'],
      ttlHours: 1,
    }),
    /1〜128/,
  );
  await assert.rejects(
    () => grantAgentDelegationInManifest({
      identity: principal,
      agentDid: agent1.did,
      agentLabel: 'x'.repeat(129),
      scopes: ['inbox:read'],
      ttlHours: 1,
    }),
    /1〜128/,
  );
  await assert.rejects(
    () => grantAgentDelegationInManifest({
      identity: principal,
      agentDid: agent1.did,
      agentLabel: 'bot',
      scopes: ['not:a:scope'],
      ttlHours: 1,
    }),
    /少なくとも 1 つ/,
  );
  for (const badTtl of [0, -5, Number.NaN, 24 * 365 + 1]) {
    await assert.rejects(
      () => grantAgentDelegationInManifest({
        identity: principal,
        agentDid: agent1.did,
        agentLabel: 'bot',
        scopes: ['inbox:read'],
        ttlHours: badTtl,
      }),
      /1〜8760/,
    );
  }
  const pqcAgent = await generateSigningKeyPair(SIGNING_ALG_SLH_DSA_SHA2_128F);
  const pqcGrant = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid: pqcAgent.did,
    agentLabel: 'PQC agent',
    scopes: ['inbox:read'],
    ttlHours: 1,
  });
  const verifiedManifest = await verifySignedManifest(pqcGrant.manifest);
  const pqcKey = verifiedManifest.signing_keys.find((key) => key.id === pqcGrant.signingKeyId);
  assert.equal(pqcKey.alg, SIGNING_ALG_SLH_DSA_SHA2_128F);
  assert.equal(pqcKey.actor_did, pqcAgent.did);
  assert.deepEqual(pqcKey.publicKeyJwk, pqcAgent.publicJwk);

  // 2. Fallback when prevManifest lacks encryption_keys/relays/signing_keys, plus non-ASCII label slug fallback & all constraints
  const sparsePrincipal = {
    ...principal,
    relayUrl: undefined,
    manifest: { ...principal.manifest, encryption_keys: [], relays: [], signing_keys: undefined },
  };
  const g1 = await grantAgentDelegationInManifest({
    identity: sparsePrincipal,
    agentDid: agent1.did,
    agentLabel: '日本語!!!', // sanitizes to empty -> falls back to 'agent' -> #agent-agent
    scopes: ['inbox:read', 'oid4vp:request'],
    ttlHours: 2,
    allowedRecipients: ['  ', 'did:jwk:recipient1'],
    allowedPayloadKinds: ['document', ' '],
    allowedOid4vpClaims: ['org.iso.18013.5.1:family_name'],
    agentEncryptionKey: { id: agentEnc1.id, alg: agentEnc1.alg, publicKeyJwk: agentEnc1.publicJwk },
    nowMs: 1_750_000_000_000,
  });
  assert.equal(g1.signingKeyId, '#agent-agent');
  assert.equal(g1.manifest.relays[0].url, 'https://send.sorane.dev');
  assert.deepEqual(g1.delegationVc.credentialSubject.constraints?.allowed_payload_kinds, ['document']);
  assert.deepEqual(g1.delegationVc.credentialSubject.constraints?.allowed_oid4vp_claims, ['org.iso.18013.5.1:family_name']);
  assert.equal(g1.manifest.encryption_keys.find((k) => k.id === agentEnc1.id)?.holder_label, '日本語!!!');

  // 3. Key-ID collision loop (#agent-agent -> #agent-agent-2) + re-granting with explicit signingKeyId & empty constraints
  principal.manifest = g1.manifest;
  const g2 = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid: agent2.did,
    agentLabel: '日本語!!!', // collides with #agent-agent -> #agent-agent-2
    scopes: ['inbox:read'],
    ttlHours: 2,
    allowedRecipients: ['   '], // whitespace-only ignored -> constraints omitted
    allowedPayloadKinds: ['   '],
    allowedOid4vpClaims: ['   '],
  });
  assert.equal(g2.signingKeyId, '#agent-agent-2');
  assert.equal(g2.delegationVc.credentialSubject.constraints, undefined);

  // Explicit signingKeyId + replacing existing agentEnc1 with custom holder_label
  principal.manifest = g2.manifest;
  const g3 = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid: agent3.did,
    agentLabel: 'Custom Agent',
    signingKeyId: '#custom-kid',
    scopes: ['inbox:read'],
    ttlHours: 4,
    agentEncryptionKey: { id: agentEnc1.id, alg: agentEnc1.alg, holder_label: 'Explicit Holder', publicKeyJwk: agentEnc1.publicJwk },
  });
  assert.equal(g3.signingKeyId, '#custom-kid');
  assert.equal(g3.manifest.encryption_keys.filter((k) => k.id === agentEnc1.id).length, 1);
  assert.equal(g3.manifest.encryption_keys.find((k) => k.id === agentEnc1.id)?.holder_label, 'Explicit Holder');
});

test('revokeAgentDelegationInManifest covers error branch, actor_did match, explicit encryptionKeyId, encryption_key_id on key, and fallbacks', async () => {
  const principal = await makePrincipalIdentity();
  const agent1 = await generateSigningKeyPair();
  const agent2 = await generateSigningKeyPair();
  const enc1 = await generateEncryptionKeyPair('#enc-rev-1');
  const enc2 = await generateEncryptionKeyPair('#enc-rev-2');

  // Target not found throws
  await assert.rejects(
    () => revokeAgentDelegationInManifest({ identity: principal, signingKeyIdOrActorDid: '#missing' }),
    /見つかりません/,
  );

  // Grant two agents with delegate encryption keys
  const g1 = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid: agent1.did,
    agentLabel: 'Agent One',
    scopes: ['inbox:read'],
    ttlHours: 2,
    agentEncryptionKey: { id: enc1.id, alg: enc1.alg, publicKeyJwk: enc1.publicJwk },
  });
  principal.manifest = g1.manifest;
  const g2 = await grantAgentDelegationInManifest({
    identity: principal,
    agentDid: agent2.did,
    agentLabel: 'Agent Two',
    scopes: ['inbox:read'],
    ttlHours: 2,
    agentEncryptionKey: { id: enc2.id, alg: enc2.alg, publicKeyJwk: enc2.publicJwk },
  });
  principal.manifest = g2.manifest;

  // Revoke agent1 by actor_did with explicit encryptionKeyId
  const rev1 = await revokeAgentDelegationInManifest({
    identity: principal,
    signingKeyIdOrActorDid: agent1.did,
    encryptionKeyId: enc1.id,
  });
  assert.equal(rev1.removedCount, 1);
  assert.equal(rev1.manifest.encryption_keys.some((k) => k.id === enc1.id), false);
  assert.equal(rev1.manifest.encryption_keys.some((k) => k.id === enc2.id), true);

  // Revoke agent2 when manifest has empty relays and only agent_delegate enc key -> restores identity.encryption & default relay
  const sparsePrincipal = {
    ...principal,
    relayUrl: undefined,
    manifest: {
      ...rev1.manifest,
      relays: [],
      encryption_keys: rev1.manifest.encryption_keys.filter((k) => k.id === enc2.id),
      signing_keys: rev1.manifest.signing_keys.map((sk) => ({ ...sk, encryption_key_id: enc2.id })),
    },
  };
  const rev2 = await revokeAgentDelegationInManifest({
    identity: sparsePrincipal,
    signingKeyIdOrActorDid: g2.signingKeyId,
  });
  assert.equal(rev2.removedCount, 1);
  assert.equal(rev2.manifest.encryption_keys.length, 1);
  assert.equal(rev2.manifest.encryption_keys[0].id, principal.encryption.id);
  assert.equal(rev2.manifest.relays[0].url, 'https://send.sorane.dev');
});

test('parseApprovalRequestPayload and approveAgentRequest cover edge cases and fallback fields', async () => {
  const hash1 = 'a'.repeat(64);
  const hash2 = 'b'.repeat(64);
  const recipientDid = 'did:jwk:recipient';
  const senderDid = 'did:jwk:fallback-sender';

  // Invalid inputs -> null
  assert.equal(parseApprovalRequestPayload(null), null);
  assert.equal(parseApprovalRequestPayload('string'), null);
  assert.equal(parseApprovalRequestPayload({ foo: 'bar' }), null);
  assert.equal(parseApprovalRequestPayload({ kind: 'agent.approval.request', recipient_did: 'bad', doc_sha256: hash1, delegation_digest: hash2 }), null);
  assert.equal(parseApprovalRequestPayload({ kind: 'agent.approval.request', recipient_did: recipientDid, doc_sha256: 'short', delegation_digest: hash2 }), null);
  assert.equal(parseApprovalRequestPayload({ kind: 'agent.approval.request', recipient_did: recipientDid, doc_sha256: hash1, delegation_digest: 'short' }), null);

  // Valid without explicit `kind`, using core fields + fallbackSenderDid + auto request_id + auto requested_at
  const parsedMinimal = parseApprovalRequestPayload(
    {
      recipient_did: `  ${recipientDid}  `,
      doc_sha256: hash1.toUpperCase(),
      delegation_digest: hash2.toUpperCase(),
    },
    senderDid,
  );
  assert.ok(parsedMinimal);
  assert.equal(parsedMinimal.kind, 'agent.approval.request');
  assert.equal(parsedMinimal.request_id, `req_${hash1.slice(0, 12)}`);
  assert.equal(parsedMinimal.agent_did, senderDid);
  assert.equal(parsedMinimal.reply_to_did, senderDid);
  assert.equal(parsedMinimal.draft_id, undefined);
  assert.equal(typeof parsedMinimal.requested_at, 'number');

  // Explicit request_id, reply_to_did, requested_at, no fallbackSenderDid
  const parsedFull = parseApprovalRequestPayload({
    kind: 'agent.approval.request',
    request_id: 'req-explicit-1',
    recipient_did: recipientDid,
    doc_sha256: hash1,
    delegation_digest: hash2,
    requested_at: 1_750_000_123,
    reply_to_did: 'did:jwk:reply-target',
  });
  assert.equal(parsedFull?.request_id, 'req-explicit-1');
  assert.equal(parsedFull?.agent_did, '');
  assert.equal(parsedFull?.reply_to_did, 'did:jwk:reply-target');
  assert.equal(parsedFull?.requested_at, 1_750_000_123);

  // approveAgentRequest without draft_id & with custom nowSec
  const principal = await makePrincipalIdentity();
  const approved = await approveAgentRequest({
    identity: principal,
    request: parsedMinimal,
    nowSec: 1_750_000_500,
  });
  assert.equal(approved.responsePayload.approved, true);
  assert.equal('draft_id' in approved.responsePayload, false);
  assert.equal(approved.attestation.approved_at, 1_750_000_500);
});

// ============================================================================
// mcp/cli.ts
// ============================================================================

test('runSendCli covers help, unknown commands, principal/agent init, manifest publish, delegate grant/list/revoke, whoami, approve, audit verify, and oid4vp check-dcql', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-cli-cov-'));
  const origFetch = globalThis.fetch;
  try {
    // 1. Help & unknown command
    assert.equal((await runSendCli([], workDir)).code, 0);
    assert.equal((await runSendCli(['--help'], workDir)).code, 0);
    assert.equal((await runSendCli(['-h'], workDir)).code, 0);
    const unknownRes = await runSendCli(['bogus', 'cmd'], workDir);
    assert.equal(unknownRes.code, 2);
    assert.equal(unknownRes.output.error_code, 'unknown_command');

    // 2. principal init & agent init (defaults + explicit)
    const relayBase = 'https://cli-relay.example/api/delivery/v1';
    const pInit = await runSendCli(['principal', 'init', '--name', 'p1', '--relay', relayBase], workDir);
    assert.equal(pInit.code, 0);
    const p2Init = await runSendCli(['principal', 'init'], workDir); // default name 'default'
    assert.equal(p2Init.code, 0);

    const aNoEnc = await runSendCli(['agent', 'init', '--profile', 'a-no-enc', '--relay', relayBase], workDir);
    assert.equal(aNoEnc.code, 0);
    assert.equal(aNoEnc.output.has_encryption_key, false);

    const aWithEnc = await runSendCli(['agent', 'init', '--profile', 'a-enc', '--relay', relayBase, '--with-decrypt-key'], workDir);
    assert.equal(aWithEnc.code, 0);
    assert.equal(aWithEnc.output.has_encryption_key, true);

    // 3. whoami before delegation
    const whoBefore = await runSendCli(['whoami', '--profile', 'a-enc'], workDir);
    assert.equal(whoBefore.code, 0);
    assert.equal(whoBefore.output.delegation_valid, false);
    assert.deepEqual(whoBefore.output.scopes, []);

    // 4. manifest publish (with and without --relay override, and error when manifest missing)
    const publishedUrls = [];
    globalThis.fetch = async (url, init) => {
      publishedUrls.push({ url: String(url), method: init?.method });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    const pub1 = await runSendCli(['manifest', 'publish', '--principal', 'p1'], workDir);
    assert.equal(pub1.code, 0);
    assert.equal(pub1.output.ok, true);
    const pub2 = await runSendCli(['manifest', 'publish', '--principal', 'p1', '--relay', 'https://override.example/v1/'], workDir);
    assert.equal(pub2.code, 0);
    assert.ok(publishedUrls.some((p) => p.url.startsWith('https://override.example/v1/manifests/')));

    const p2Data = loadPrincipalProfile('default', workDir);
    delete p2Data.manifest;
    savePrincipalProfile(p2Data, workDir);
    await assert.rejects(() => runSendCli(['manifest', 'publish', '--principal', 'default'], workDir), /No manifest prepared/);

    // 5. delegate grant validation errors
    await assert.rejects(() => runSendCli(['delegate', 'grant', '--principal', 'p1'], workDir), /Missing --agent-profile/);
    await assert.rejects(
      () => runSendCli(['delegate', 'grant', '--principal', 'p1', '--agent-profile', 'a-no-enc', '--scopes', 'bad:scope'], workDir),
      /Invalid --scopes/,
    );
    await assert.rejects(
      () => runSendCli(['delegate', 'grant', '--principal', 'p1', '--agent-profile', 'a-no-enc', '--scopes', 'inbox:read', '--ttl-hours', '0'], workDir),
      /Invalid --ttl-hours/,
    );
    await assert.rejects(
      () => runSendCli(['delegate', 'grant', '--principal', 'p1', '--agent-profile', 'a-no-enc', '--scopes', 'inbox:read', '--require-approval', 'bad:scope'], workDir),
      /Invalid --require-approval/,
    );
    await assert.rejects(
      () => runSendCli(['delegate', 'grant', '--principal', 'p1', '--agent-profile', 'a-no-enc', '--scopes', 'inbox:read', '--grant-decrypt'], workDir),
      /has no encryption key/,
    );

    // 6. delegate grant full options including --publish, --allow-kinds, --allow-oid4vp-claims, --allow-statutory-mynumber
    const grantRes = await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'p1',
        '--agent-profile', 'a-enc',
        '--label', 'Full Agent',
        '--scopes', 'inbox:read,envelope:draft,envelope:send,oid4vp:request',
        '--ttl-hours', '8',
        '--allow-recipients', pInit.output.did,
        '--allow-kinds', 'document',
        '--allow-oid4vp-claims', 'org.iso.18013.5.1:family_name',
        '--allow-statutory-mynumber',
        '--require-approval', 'envelope:send',
        '--grant-decrypt',
        '--publish',
      ],
      workDir,
    );
    assert.equal(grantRes.code, 0);
    assert.equal(grantRes.output.publish_results.length, 1);

    // whoami after delegation
    const whoAfter = await runSendCli(['whoami', '--profile', 'a-enc'], workDir);
    assert.equal(whoAfter.code, 0);
    assert.equal(whoAfter.output.delegation_valid, true);
    assert.ok(whoAfter.output.scopes.includes('envelope:send'));

    // delegate list
    const listRes = await runSendCli(['delegate', 'list', '--principal', 'p1'], workDir);
    assert.equal(listRes.code, 0);
    assert.equal(listRes.output.delegated_signing_keys.length, 1);
    assert.equal(listRes.output.delegated_encryption_keys.length, 1);

    // 7. approve error paths and success (including missing doc_sha256 auto-compute)
    await assert.rejects(() => runSendCli(['approve', '--principal', 'p1'], workDir), /Missing --agent-profile or --draft/);

    const draftPayload = { body: 'hello world' };
    saveDraft('a-enc', {
      schema: 'sorane.send.draft.v1',
      draft_id: 'draft-bad-principal',
      created_at: 1_750_000_000,
      created_by_agent_did: aWithEnc.output.agent_did,
      on_behalf_of_did: p2Init.output.did,
      delegation_digest: grantRes.output.delegation_digest,
      recipient_did: pInit.output.did,
      doc_id: 'doc-1',
      doc_sha256: '',
      content_type: 'application/json',
      payload: draftPayload,
      requires_human_approval: true,
    }, workDir);
    await assert.rejects(
      () => runSendCli(['approve', '--principal', 'p1', '--agent-profile', 'a-enc', '--draft', 'draft-bad-principal'], workDir),
      /does not match selected principal/,
    );

    saveDraft('a-enc', {
      schema: 'sorane.send.draft.v1',
      draft_id: 'draft-bad-payload',
      created_at: 1_750_000_000,
      created_by_agent_did: aWithEnc.output.agent_did,
      on_behalf_of_did: pInit.output.did,
      delegation_digest: grantRes.output.delegation_digest,
      recipient_did: pInit.output.did,
      doc_id: 'doc-2',
      doc_sha256: '',
      content_type: 'application/json',
      payload: null,
      requires_human_approval: true,
    }, workDir);
    await assert.rejects(
      () => runSendCli(['approve', '--principal', 'p1', '--agent-profile', 'a-enc', '--draft', 'draft-bad-payload'], workDir),
      /payload is missing/,
    );

    saveDraft('a-enc', {
      schema: 'sorane.send.draft.v1',
      draft_id: 'draft-bad-hash',
      created_at: 1_750_000_000,
      created_by_agent_did: aWithEnc.output.agent_did,
      on_behalf_of_did: pInit.output.did,
      delegation_digest: grantRes.output.delegation_digest,
      recipient_did: pInit.output.did,
      doc_id: 'doc-3',
      doc_sha256: '0'.repeat(64),
      content_type: 'application/json',
      payload: draftPayload,
      requires_human_approval: true,
    }, workDir);
    await assert.rejects(
      () => runSendCli(['approve', '--principal', 'p1', '--agent-profile', 'a-enc', '--draft', 'draft-bad-hash'], workDir),
      /doc_sha256 mismatch/,
    );

    saveDraft('a-enc', {
      schema: 'sorane.send.draft.v1',
      draft_id: 'draft-ok-001',
      created_at: 1_750_000_000,
      created_by_agent_did: aWithEnc.output.agent_did,
      on_behalf_of_did: pInit.output.did,
      delegation_digest: grantRes.output.delegation_digest,
      recipient_did: pInit.output.did,
      doc_id: 'doc-4',
      doc_sha256: '',
      content_type: 'application/json',
      payload: draftPayload,
      requires_human_approval: true,
    }, workDir);
    const approveOk = await runSendCli(['approve', '--principal', 'p1', '--agent-profile', 'a-enc', '--draft', 'draft-ok-001'], workDir);
    assert.equal(approveOk.code, 0);
    assert.equal(approveOk.output.ok, true);

    // 8. audit verify: valid (code 0) and tampered (code 5)
    const aProfile = loadAgentProfile('a-enc', workDir);
    await appendAuditEntry(aProfile, { action: 'draft_created', recipientDid: pInit.output.did, docId: 'doc-4' }, workDir);
    const auditOk = await runSendCli(['audit', 'verify', '--profile', 'a-enc'], workDir);
    assert.equal(auditOk.code, 0);
    assert.equal(auditOk.output.valid, true);

    const auditFile = agentAuditPath('a-enc', workDir);
    const tampered = readFileSync(auditFile, 'utf8').replace('doc-4', 'doc-tampered');
    writeFileSync(auditFile, tampered, 'utf8');
    const auditBad = await runSendCli(['audit', 'verify', '--profile', 'a-enc'], workDir);
    assert.equal(auditBad.code, 5);
    assert.equal(auditBad.output.valid, false);

    // 9. delegate revoke error paths + corrupt agent dir entry + --publish + non-existent kid
    await assert.rejects(() => runSendCli(['delegate', 'revoke', '--principal', 'p1'], workDir), /Missing --kid/);
    await assert.rejects(
      () => runSendCli(['delegate', 'revoke', '--principal', 'default', '--kid', '#x'], workDir),
      /Principal has no manifest/,
    );
    // Create an unreadable/corrupt directory inside agents/ to hit the catch block in revoke
    mkdirSync(join(workDir, 'agents', 'corrupt-dir'), { recursive: true });
    writeFileSync(join(workDir, 'agents', 'corrupt-dir', 'agent.key.json'), '{bad-json', 'utf8');

    const revOk = await runSendCli(
      ['delegate', 'revoke', '--principal', 'p1', '--kid', '#agent-a-enc', '--publish'],
      workDir,
    );
    assert.equal(revOk.code, 0);
    assert.equal(revOk.output.found, true);
    assert.equal(revOk.output.publish_results.length, 1);

    const revMiss = await runSendCli(
      ['delegate', 'revoke', '--principal', 'p1', '--kid', '#nonexistent', '--enc-kid', '#enc-extra'],
      workDir,
    );
    assert.equal(revMiss.code, 0);
    assert.equal(revMiss.output.found, false);

    // 10. oid4vp check-dcql
    await assert.rejects(() => runSendCli(['oid4vp', 'check-dcql'], workDir), /Missing <dcql_or_request\.json>/);
    await assert.rejects(() => runSendCli(['oid4vp', 'check-dcql', '--signed'], workDir), /Missing <dcql_or_request\.json>/);

    const validDcqlPath = join(workDir, 'dcql-valid.json');
    const validDcql = {
      credentials: [
        {
          id: 'cred1',
          format: 'mso_mdoc',
          meta: { doctype_value: 'org.iso.18013.5.1.mDL' },
          claims: [{ path: ['org.iso.18013.5.1', 'family_name'] }],
        },
      ],
    };
    writeFileSync(validDcqlPath, JSON.stringify(validDcql), 'utf8');
    const dcqlRes1 = await runSendCli(['oid4vp', 'check-dcql', validDcqlPath, '--signed'], workDir);
    assert.equal(dcqlRes1.code, 0);
    assert.equal(dcqlRes1.output.valid, true);

    const wrappedDcqlPath = join(workDir, 'dcql-wrapped.json');
    const basisPath = join(workDir, 'basis.json');
    writeFileSync(basisPath, JSON.stringify({
      statute: 'マイナンバー法第9条',
      purpose_code: 'tax_withholding',
      purpose_description: '源泉徴収票作成',
    }), 'utf8');
    writeFileSync(wrappedDcqlPath, JSON.stringify({
      protocol: 'openid4vp-v1-signed',
      dcql_query_json: JSON.stringify(validDcql),
    }), 'utf8');
    const dcqlRes2 = await runSendCli(['oid4vp', 'check-dcql', wrappedDcqlPath, '--statutory-basis', basisPath], workDir);
    assert.equal(dcqlRes2.code, 0);
    assert.equal(dcqlRes2.output.has_statutory_basis, true);

    // Policy violation (individual_number without statutory basis / unsigned) -> code 4
    const badDcqlPath = join(workDir, 'dcql-bad.json');
    writeFileSync(badDcqlPath, JSON.stringify({
      dcqlQueryJson: JSON.stringify({
        credentials: [
          {
            id: 'cred-mynum',
            format: 'mso_mdoc',
            meta: { doctype_value: 'jp.go.digital.mynumber.1' },
            claims: [{ path: ['jp.go.digital.mynumber.1', 'individual_number'] }],
          },
        ],
      }),
    }), 'utf8');
    const dcqlFail = await runSendCli(['oid4vp', 'check-dcql', badDcqlPath], workDir);
    assert.equal(dcqlFail.code, 4);
    assert.equal(dcqlFail.output.valid, false);

    // 11. mcp serve missing --profile
    const origEnvProfile = process.env.SORANE_SEND_AGENT_PROFILE;
    delete process.env.SORANE_SEND_AGENT_PROFILE;
    try {
      await assert.rejects(() => runSendCli(['mcp', 'serve'], workDir), /Missing --profile/);
    } finally {
      if (origEnvProfile !== undefined) process.env.SORANE_SEND_AGENT_PROFILE = origEnvProfile;
    }
  } finally {
    globalThis.fetch = origFetch;
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('runSendCli covers storage (list/register/default/disable) and file (send/save blob + inline + error paths)', async () => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-cli-file-'));
  const origFetch = globalThis.fetch;
  try {
    const relayBase = 'https://file-relay.example/api/delivery/v1';
    const store = createMemoryDeliveryRelayStore();
    const blobStore = createMemoryBlobStore();
    const threadStore = createMemoryDeliveryThreadStore();
    const s3Presign = {
      endpoint: 'https://s3.cli-mock.example',
      region: 'auto',
      bucket: 'send-blobs',
      accessKeyId: 'cli-key',
      secretAccessKey: 'cli-secret',
    };
    const s3Objects = new Map();
    const multipartUploads = new Map();
    let uploadSeq = 0;

    await runSendCli(['principal', 'init', '--name', 'alice', '--relay', relayBase], workDir);
    await runSendCli(['principal', 'init', '--name', 'bob', '--relay', relayBase], workDir);
    await runSendCli(['principal', 'init', '--name', 'carol', '--relay', 'https://other-relay.example/api/delivery/v1'], workDir);
    const alice = loadPrincipalProfile('alice', workDir);
    const bob = loadPrincipalProfile('bob', workDir);
    const carol = loadPrincipalProfile('carol', workDir);

    // Publish Bob's and Carol's manifests into the in-memory relay
    for (const p of [bob, carol]) {
      const putRes = await dispatchDeliveryRelay(
        new Request(`${relayBase}/manifests/${p.keyHash}`, {
          method: 'PUT',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(p.manifest),
        }),
        store,
        { blobStore, threadStore },
      );
      assert.equal(putRes.status, 200);
    }

    const storageMethods = [];
    const mismatchRecipient = 'e'.repeat(64);
    const relayFetch = async (input, init) => {
      const req = input instanceof Request ? input : new Request(String(input), init);
      const url = new URL(req.url);
      if (url.origin === 'https://s3.cli-mock.example') {
        const key = url.pathname.replace(/^\/send-blobs\//, '');
        if (req.method === 'POST' && url.searchParams.has('uploads')) {
          const uploadId = `up-${++uploadSeq}`;
          multipartUploads.set(uploadId, { key, parts: new Map() });
          return new Response(
            `<InitiateMultipartUploadResult><UploadId>${uploadId}</UploadId></InitiateMultipartUploadResult>`,
            { status: 200, headers: { 'content-type': 'application/xml' } },
          );
        }
        if (req.method === 'PUT' && url.searchParams.has('uploadId')) {
          const up = multipartUploads.get(url.searchParams.get('uploadId'));
          up.parts.set(Number(url.searchParams.get('partNumber')), new Uint8Array(await req.arrayBuffer()));
          return new Response('', { status: 200, headers: { etag: `"etag-${url.searchParams.get('partNumber')}"` } });
        }
        if (req.method === 'POST' && url.searchParams.has('uploadId')) {
          const up = multipartUploads.get(url.searchParams.get('uploadId'));
          const ordered = Array.from(up.parts.entries()).sort((a, b) => a[0] - b[0]);
          const combined = new Uint8Array(ordered.reduce((s, [, b]) => s + b.byteLength, 0));
          let off = 0;
          for (const [, b] of ordered) {
            combined.set(b, off);
            off += b.byteLength;
          }
          s3Objects.set(up.key, combined);
          multipartUploads.delete(url.searchParams.get('uploadId'));
          return new Response('<CompleteMultipartUploadResult/>', { status: 200 });
        }
        if (req.method === 'GET') {
          const obj = s3Objects.get(key);
          return obj ? new Response(obj, { status: 200 }) : new Response('NoSuchKey', { status: 404 });
        }
      }
      if (url.pathname.includes('/storage/buckets')) {
        storageMethods.push(req.method);
        return new Response(JSON.stringify({ ok: true, buckets: [] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      if (url.pathname.endsWith(`/manifests/${mismatchRecipient}`)) {
        // Return Bob's valid manifest under a different recipient key hash to test key-mismatch guard
        return new Response(JSON.stringify(bob.manifest), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      const res = await dispatchDeliveryRelay(req, store, {
        blobStore,
        threadStore,
        s3Presign,
        fetchImpl: relayFetch,
      });
      assert.ok(res, `Unhandled route: ${req.url}`);
      return res;
    };
    globalThis.fetch = relayFetch;

    // 1. storage subcommands: list, register, default, disable, unknown, missing flags, no relay
    await assert.rejects(() => runSendCli(['storage', 'list'], workDir), /Missing --principal/);
    const regInputPath = join(workDir, 'bucket.json');
    writeFileSync(regInputPath, JSON.stringify({ storage_id: 's3-main', provider: 's3' }), 'utf8');

    assert.equal((await runSendCli(['storage', 'list', '--principal', 'alice'], workDir)).code, 0);
    assert.equal((await runSendCli(['storage', 'register', '--principal', 'alice', '--input', regInputPath], workDir)).code, 0);
    assert.equal((await runSendCli(['storage', 'default', '--principal', 'alice', '--storage', 's3-main'], workDir)).code, 0);
    assert.equal((await runSendCli(['storage', 'disable', '--principal', 'alice', '--storage', 's3-main'], workDir)).code, 0);
    assert.deepEqual(storageMethods, ['GET', 'POST', 'PATCH', 'DELETE']);
    await assert.rejects(() => runSendCli(['storage', 'unknown', '--principal', 'alice'], workDir), /Unknown storage command/);

    const noRelay = { ...alice, name: 'norelay', relays: [] };
    savePrincipalProfile(noRelay, workDir);
    await assert.rejects(() => runSendCli(['storage', 'list', '--principal', 'norelay'], workDir), /Principal has no relay/);

    // 2. file send error paths + valid multipart blob send
    const samplePath = join(workDir, 'sample.txt');
    writeFileSync(samplePath, 'hello-cli-file-payload', 'utf8');

    await assert.rejects(
      () => runSendCli(['file', 'send', '--principal', 'alice', '--recipient', 'not-hex', '--file', samplePath], workDir),
      /Invalid recipient key hash/,
    );
    await assert.rejects(
      () => runSendCli(['file', 'send', '--principal', 'alice', '--recipient', 'f'.repeat(64), '--file', samplePath], workDir),
      /Recipient manifest request failed: 404/,
    );
    await assert.rejects(
      () => runSendCli(['file', 'send', '--principal', 'alice', '--recipient', mismatchRecipient, '--file', samplePath], workDir),
      /Recipient manifest key mismatch/,
    );
    await assert.rejects(
      () => runSendCli(['file', 'send', '--principal', 'alice', '--recipient', carol.keyHash, '--file', samplePath], workDir),
      /Select the recipient relay before sending a file/,
    );
    await assert.rejects(
      () => runSendCli(['file', 'unknown', '--principal', 'alice'], workDir),
      /Unknown file command/,
    );

    const sendRes = await runSendCli(
      ['file', 'send', '--principal', 'alice', '--recipient', bob.keyHash, '--file', samplePath],
      workDir,
    );
    assert.equal(sendRes.code, 0);
    const sentEnvelopeId = sendRes.output.envelopeId;

    // 3. file save: download the blob_ref envelope via WritableStream!
    const blobOutPath = join(workDir, 'saved-blob.txt');
    const saveBlobRes = await runSendCli(
      ['file', 'save', '--principal', 'bob', '--envelope', sentEnvelopeId, '--output', blobOutPath],
      workDir,
    );
    assert.equal(saveBlobRes.code, 0);
    assert.equal(readFileSync(blobOutPath, 'utf8'), 'hello-cli-file-payload');

    // file save: envelope not found, inline attachment save, and no-attachment error
    await assert.rejects(
      () => runSendCli(['file', 'save', '--principal', 'bob', '--envelope', 'missing-env', '--output', join(workDir, 'out.bin')], workDir),
      /Envelope not found/,
    );

    const inlineSealed = await sealDeliveryEnvelope({
      senderPrivateJwk: alice.signingPrivateJwk,
      senderPublicJwk: alice.signingPublicJwk,
      senderDid: alice.did,
      recipientManifest: bob.manifest,
      docId: 'doc-inline-1',
      contentType: 'application/json',
      payload: { body_bytes: base64UrlEncodeBytes(new TextEncoder().encode('inline-file-bytes')) },
    });
    const inlineSubmit = await deliverEnvelopeToRelays(bob.manifest, inlineSealed, {
      fetchImpl: relayFetch,
      auth: { rootPrivateJwk: alice.signingPrivateJwk, rootPublicJwk: alice.signingPublicJwk },
    });
    assert.equal(inlineSubmit.succeeded.length, 1);

    const outPath = join(workDir, 'saved-inline.txt');
    const saveRes = await runSendCli(
      ['file', 'save', '--principal', 'bob', '--envelope', inlineSealed.envelopeId, '--output', outPath],
      workDir,
    );
    assert.equal(saveRes.code, 0);
    assert.equal(readFileSync(outPath, 'utf8'), 'inline-file-bytes');

    const noAttachSealed = await sealDeliveryEnvelope({
      senderPrivateJwk: alice.signingPrivateJwk,
      senderPublicJwk: alice.signingPublicJwk,
      senderDid: alice.did,
      recipientManifest: bob.manifest,
      docId: 'doc-no-attach',
      contentType: 'application/json',
      payload: { note: 'no attachment here' },
    });
    const noAttachSubmit = await deliverEnvelopeToRelays(bob.manifest, noAttachSealed, {
      fetchImpl: relayFetch,
      auth: { rootPrivateJwk: alice.signingPrivateJwk, rootPublicJwk: alice.signingPublicJwk },
    });
    assert.equal(noAttachSubmit.succeeded.length, 1);
    await assert.rejects(
      () => runSendCli(
        ['file', 'save', '--principal', 'bob', '--envelope', noAttachSealed.envelopeId, '--output', join(workDir, 'no-att.bin')],
        workDir,
      ),
      /Envelope has no attachment/,
    );
  } finally {
    globalThis.fetch = origFetch;
    rmSync(workDir, { recursive: true, force: true });
  }
});
