// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifyKeySuccessionCert,
} from '../protocol/delivery-envelope.js';
import {
  assessManifestPqcReadiness,
  assessPqcReadiness,
  migrateIdentityToPqc,
} from '../protocol/pqc-migration.js';

test('migrateIdentityToPqc rotates classical ES256/P-256 identity to ML-DSA-65 + X-Wing with verified KeySuccessionCert', async () => {
  const classicalRoot = await generateSigningKeyPair('ES256');
  const classicalEnc = await generateEncryptionKeyPair('#enc-p256-1', 'ECDH-ES+HKDF-256');
  const oldManifest = await createSignedManifest({
    rootPrivateJwk: classicalRoot.privateJwk,
    rootPublicJwk: classicalRoot.publicJwk,
    seq: 3,
    encryptionKeys: [{ id: classicalEnc.id, alg: classicalEnc.alg, publicKeyJwk: classicalEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  // Before migration: classical-only manifest scores F and is flagged as HNDL vulnerable
  const before = assessManifestPqcReadiness(oldManifest);
  assert.equal(before.root_signing_pqc, false);
  assert.equal(before.has_pqc_encryption, false);
  assert.equal(before.require_pqc_encryption, false);
  assert.equal(before.grade, 'F');
  assert.ok(before.risks.some((r) => r.startsWith('HNDL_VULNERABLE')));

  // One-click PQC migration
  const migrated = await migrateIdentityToPqc({
    oldPrivateJwk: classicalRoot.privateJwk,
    oldPublicJwk: classicalRoot.publicJwk,
    currentManifest: oldManifest,
  });

  assert.equal(migrated.oldDid, classicalRoot.did);
  assert.notEqual(migrated.newDid, migrated.oldDid);
  assert.equal(migrated.newManifest.subject_did, migrated.newDid);
  assert.equal(migrated.newManifest.submission_policy?.require_pqc_encryption, true);
  assert.equal(migrated.newManifest.encryption_keys[0].alg, 'X-Wing');

  // KeySuccessionCert verifies cryptographically from old ES256 DID -> new ML-DSA-65 DID
  const verifiedCert = await verifyKeySuccessionCert(
    migrated.successionCert,
    migrated.oldDid,
    migrated.newDid,
  );
  assert.equal(verifiedCert.old_did, migrated.oldDid);
  assert.equal(verifiedCert.new_did, migrated.newDid);

  // New manifest receives X-Wing encrypted envelopes end-to-end
  const sender = await generateSigningKeyPair('ML-DSA-65');
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: sender.privateJwk,
    senderPublicJwk: sender.publicJwk,
    recipientManifest: migrated.newManifest,
    docId: 'doc-pqc-migrated-1',
    contentType: 'application/json',
    payload: { msg: 'quantum-safe' },
  });
  const opened = await openDeliveryEnvelope(sealed.bytes, {
    recipientPrivateJwk: migrated.newEncryption.privateJwk,
    recipientDid: migrated.newDid,
  });
  assert.deepEqual(opened.payload, { msg: 'quantum-safe' });

  // After migration: scores 100 / Grade A with zero risks
  const after = assessManifestPqcReadiness(migrated.newManifest);
  assert.equal(after.score, 100);
  assert.equal(after.grade, 'A');
  assert.deepEqual(after.risks, []);

  // Organization readiness report across both manifests
  const report = assessPqcReadiness([oldManifest, migrated.newManifest]);
  assert.equal(report.total_manifests, 2);
  assert.equal(report.pqc_encryption_coverage_pct, 50);
  assert.equal(report.pqc_root_signing_coverage_pct, 50);
  assert.equal(report.pqc_policy_enforced_pct, 50);
  assert.equal(report.hndl_vulnerable_count, 1);
  assert.ok(report.recommendations.length > 0);
});

test('CLI pqc audit and pqc migrate rotate a principal profile to ML-DSA-65 + X-Wing', async () => {
  const { mkdtempSync, rmSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { runSendCli } = await import('../mcp/cli.js');

  const tmpBase = mkdtempSync(join(tmpdir(), 'send-pqc-cli-'));
  try {
    const init = await runSendCli(['principal', 'init', '--name', 'alice', '--relay', 'https://relay.example/api/delivery/v1'], tmpBase);
    assert.equal(init.code, 0);

    const beforeAudit = await runSendCli(['pqc', 'audit', '--principal', 'alice'], tmpBase);
    assert.equal(beforeAudit.code, 0);
    assert.equal(beforeAudit.output.root_signing_pqc, false);
    assert.equal(beforeAudit.output.has_pqc_encryption, true);

    const migrated = await runSendCli(['pqc', 'migrate', '--principal', 'alice', '--alg', 'ML-DSA-65'], tmpBase);
    assert.equal(migrated.code, 0);
    assert.equal(migrated.output.target_signing_alg, 'ML-DSA-65');
    assert.equal(migrated.output.readiness.grade, 'A');
    assert.equal(migrated.output.readiness.score, 100);
    assert.notEqual(migrated.output.old_did, migrated.output.new_did);

    const afterAudit = await runSendCli(['pqc', 'audit', '--principal', 'alice'], tmpBase);
    assert.equal(afterAudit.code, 0);
    assert.equal(afterAudit.output.grade, 'A');
    assert.equal(afterAudit.output.root_signing_pqc, true);
    assert.equal(afterAudit.output.require_pqc_encryption, true);

    // Also cover --publish, --keep-classical-fallback, and --relay override
    const origFetch = globalThis.fetch;
    const calls = [];
    globalThis.fetch = async (url, init) => {
      calls.push({ url: String(url), method: init?.method });
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    };
    try {
      const pub = await runSendCli([
        'pqc', 'migrate',
        '--principal', 'alice',
        '--alg', 'SLH-DSA-SHA2-128f',
        '--keep-classical-fallback',
        '--publish',
        '--relay', 'https://relay.example/api/delivery/v1/',
      ], tmpBase);
      assert.equal(pub.code, 0);
      assert.equal(pub.output.published.length, 1);
      assert.equal(pub.output.published[0].ok, true);
      assert.match(calls[0].url, /\/manifests\/[a-f0-9]{64}\/succeed$/);
    } finally {
      globalThis.fetch = origFetch;
    }
  } finally {
    rmSync(tmpBase, { recursive: true, force: true });
  }
});

test('PWA pqc-ui.js renders readiness states and executes one-click migration (online and offline)', async () => {
  const { initPqcUi } = await import('../dist/app/pqc-ui.js');
  const elements = new Map();
  const makeEl = (id) => {
    const listeners = new Map();
    const el = {
      id,
      value: id === 'pqc-target-alg' ? 'ML-DSA-65' : '',
      checked: false,
      disabled: false,
      textContent: '',
      children: [],
      appendChild(child) { this.children.push(child); },
      addEventListener(type, fn) { listeners.set(type, fn); },
      async trigger(type) { return listeners.get(type)?.(); },
    };
    return el;
  };
  const $ = (id) => {
    if (!elements.has(id)) elements.set(id, makeEl(id));
    return elements.get(id);
  };
  const origDoc = globalThis.document;
  globalThis.document = { createElement: () => ({ textContent: '' }) };

  const signing = await generateSigningKeyPair('ES256');
  const enc = await generateEncryptionKeyPair('#enc-p256', 'ECDH-ES+HKDF-256');
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const keyHash = await keyHashFromDid(did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1' }],
    seq: 1,
  });

  const toasts = [];
  let savedCount = 0;
  let renderedCount = 0;
  const state = { identity: null };
  const ui = initPqcUi({
    $,
    state,
    toast: (msg, kind) => toasts.push({ msg, kind }),
    saveState: async () => { savedCount += 1; },
    renderShell: () => { renderedCount += 1; },
    getRelayApiBase: (u) => u,
    defaultRelayUrl: 'https://relay.example/api/delivery/v1',
    verifyPrincipalPresenceIfPasskeyProtected: async () => {},
    ensureUnlockedPrivateKeys: () => {},
  });

  const origFetch = globalThis.fetch;
  try {
    // 1. No identity yet
    ui.refresh();
    assert.match($('pqc-readiness-summary').textContent, /No signed manifest/);
    assert.equal($('btn-pqc-migrate').disabled, true);
    await $('btn-pqc-migrate').trigger('click');
    assert.equal(toasts.at(-1).kind, 'err');

    // 2. Classical identity -> audit & online migration
    state.identity = { did, keyHash, signing, encryption: enc, manifest, relayUrl: 'https://relay.example/api/delivery/v1' };
    await $('btn-pqc-audit').trigger('click');
    assert.match($('pqc-readiness-summary').textContent, /Grade F \(15\/100\)/);
    assert.equal($('btn-pqc-migrate').disabled, false);

    globalThis.fetch = async () => new Response('{}', { status: 200 });
    await $('btn-pqc-migrate').trigger('click');
    assert.equal(savedCount, 1);
    assert.equal(renderedCount, 1);
    assert.match($('pqc-readiness-summary').textContent, /Grade A \(100\/100\)/);
    assert.match(toasts.at(-1).msg, /published succession cert/);

    // 3. Offline migration fallback
    $('pqc-keep-classical-fallback').checked = true;
    globalThis.fetch = async () => { throw new Error('offline'); };
    await $('btn-pqc-migrate').trigger('click');
    assert.equal(savedCount, 2);
    assert.match(toasts.at(-1).msg, /offline/);

    // 4. Error handling branch in runMigration (unsupported target algorithm)
    $('pqc-target-alg').value = 'INVALID-ALG';
    await $('btn-pqc-migrate').trigger('click');
    assert.equal(toasts.at(-1).kind, 'err');
    assert.match(toasts.at(-1).msg, /Unsupported PQC target signing algorithm/);

    // 5. Delegated classical agent + classical fallback recommendation + unknown DID edge cases
    const mixedReport = assessManifestPqcReadiness({
      ...manifest,
      subject_did: 'did:example:unknown',
      encryption_keys: [
        { id: '#xwing', alg: 'X-Wing', publicKeyJwk: { kty: 'AKP', alg: 'X-Wing', pub: 'AA' }, status: 'active' },
        { id: '#p256', alg: 'ECDH-ES+HKDF-256', publicKeyJwk: enc.publicJwk, status: 'active' },
      ],
      signing_keys: [
        { id: '#agent-1', alg: 'ES256', publicKeyJwk: signing.publicJwk },
      ],
    });
    assert.equal(mixedReport.root_signing_alg, 'unknown');
    assert.equal(mixedReport.delegated_agents_total, 1);
    assert.equal(mixedReport.delegated_agents_pqc, 0);
    assert.ok(mixedReport.risks.some((r) => r.startsWith('CLASSICAL_DELEGATED_AGENTS')));
    assert.ok(mixedReport.recommendations.some((r) => r.includes('Retire classical P-256')));
  } finally {
    globalThis.fetch = origFetch;
    globalThis.document = origDoc;
  }
});

test('MCP send_audit_pqc_readiness and CLI social invite-create/invite-verify work end-to-end', async () => {
  const { mkdtempSync, rmSync, writeFileSync } = await import('node:fs');
  const { tmpdir } = await import('node:os');
  const { join } = await import('node:path');
  const { runSendCli } = await import('../mcp/cli.js');
  const { createSendMcpHandler } = await import('../mcp/server.js');

  const tmpBase = mkdtempSync(join(tmpdir(), 'send-pqc-social-'));
  try {
    assert.equal((await runSendCli(['principal', 'init', '--name', 'alice', '--relay', 'https://relay.example/api/delivery/v1'], tmpBase)).code, 0);
    assert.equal((await runSendCli(['agent', 'init', '--profile', 'bot', '--relay', 'https://relay.example/api/delivery/v1'], tmpBase)).code, 0);
    assert.equal((await runSendCli([
      'delegate', 'grant',
      '--principal', 'alice',
      '--agent-profile', 'bot',
      '--label', 'Audit Bot',
      '--scopes', 'inbox:read',
    ], tmpBase)).code, 0);

    // 1. CLI social invite-create & invite-verify
    const created = await runSendCli(['social', 'invite-create', '--principal', 'alice', '--ttl-seconds', '600', '--max-uses', '3'], tmpBase);
    assert.equal(created.code, 0);
    assert.ok(created.output.channel_bucket);
    assert.ok(created.output.invitation);

    const invPath = join(tmpBase, 'invite.json');
    writeFileSync(invPath, JSON.stringify(created.output.invitation), 'utf8');
    const verified = await runSendCli(['social', 'invite-verify', '--input', invPath], tmpBase);
    assert.equal(verified.code, 0);
    assert.equal(verified.output.ok, true);

    // 2. MCP send_audit_pqc_readiness (inline manifests + relay fetch)
    const migrated = await runSendCli(['pqc', 'migrate', '--principal', 'alice', '--alg', 'ML-DSA-65'], tmpBase);
    assert.equal(migrated.code, 0);
    const { loadPrincipalProfile } = await import('../mcp/profile-store.js');
    const alice = loadPrincipalProfile('alice', tmpBase);

    const mcp = createSendMcpHandler({
      profileName: 'bot',
      baseDir: tmpBase,
      fetchImpl: async () => new Response(JSON.stringify(alice.manifest), { status: 200 }),
    });

    const inlineRes = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'send_audit_pqc_readiness', arguments: { manifests: [alice.manifest] } },
    });
    const inlineBody = JSON.parse(inlineRes.result.content[0].text);
    assert.equal(inlineBody.total_manifests, 1);
    assert.equal(inlineBody.overall_grade, 'A');

    const fetchedRes = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'send_audit_pqc_readiness', arguments: {} },
    });
    const fetchedBody = JSON.parse(fetchedRes.result.content[0].text);
    assert.equal(fetchedBody.grade, 'A');
    assert.equal(fetchedBody.score, 100);

    // 3. CLI alias resolve (protocol/alias-vault.ts wiring)
    const origFetch = globalThis.fetch;
    try {
      const invalidAlias = await runSendCli(['alias', 'resolve', '--query', '   ', '--relay', 'https://relay.example/api/delivery/v1'], tmpBase);
      assert.equal(invalidAlias.code, 4);
      assert.equal(invalidAlias.output.error, 'invalid_alias_query');

      globalThis.fetch = async () => new Response(JSON.stringify({ bindings: [] }), { status: 200 });
      const missingAlias = await runSendCli(['alias', 'resolve', '--query', 'github:nobody', '--relay', 'https://relay.example/api/delivery/v1'], tmpBase);
      assert.equal(missingAlias.code, 4);
      assert.equal(missingAlias.output.found, false);
    } finally {
      globalThis.fetch = origFetch;
    }
  } finally {
    rmSync(tmpBase, { recursive: true, force: true });
  }
});





