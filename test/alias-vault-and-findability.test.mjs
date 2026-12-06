// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  createAliasVaultStore,
  deriveBlindAliasFromCitizenVcClaims,
  formatTrustBadgeLabel,
  normalizeQueryToAliasKey,
  presentSdJwtWithKeyBinding,
  resolveAliasWithVaultCache,
  resolveReconcileCandidateToAlias,
  stripSdJwtDisclosures,
} from '../protocol/alias-vault.js';
import {
  createKeySuccessionCert,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { base64UrlEncodeBytes } from '../protocol/delivery-verify.js';
import {
  createPasskeyWithPrf,
  evaluatePasskeyPrf,
  formatSendUri,
  isValidKeyHashHex,
  isWebAuthnSupported,
  parseDnsTxtDescriptor,
  parseSendUri,
  resolveWebFingerAcct,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  WEBFINGER_SEND_REL,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from '../protocol/findability.js';
import { verifySdJwtCredential } from '../worker/vc-verifier.js';

const encoder = new TextEncoder();

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function makeSignedIdentity(seq = 1, nowSec = 1_750_000_000) {
  const signing = await generateSigningKeyPair();
  const enc = await generateEncryptionKeyPair('#enc-1');
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq,
    now: nowSec,
    encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay1.example', provider: 'custom' }],
  });
  return { signing, enc, did: signing.did, manifest };
}

// ============================================================================
// protocol/alias-vault.ts
// ============================================================================

test('createAliasVaultStore supports pin/get/list/remove, custom storage, corrupt JSON recovery, and quota errors', async () => {
  const id1 = await makeSignedIdentity(1);
  const id2 = await makeSignedIdentity(1);

  // In-memory store (storage = null)
  const mem = createAliasVaultStore(null);
  assert.equal(mem.get('github:alice'), null);
  assert.deepEqual(mem.list(), []);
  assert.equal(mem.remove('github:alice'), false);

  const entry1 = {
    aliasKey: 'github:alice',
    did: id1.did,
    manifest: id1.manifest,
    trustLevel: 'idp_verified',
    verifiedName: 'Alice',
    cachedAt: 1000,
    pinned: true,
    source: 'relay',
  };
  const entry2 = {
    aliasKey: 'github:bob',
    did: id2.did,
    manifest: id2.manifest,
    trustLevel: 'vc_attested',
    verifiedName: 'Bob',
    cachedAt: 2000,
    pinned: true,
    source: 'reconcile',
  };
  mem.pin(entry1);
  mem.pin(entry2);
  assert.equal(mem.get('github:alice')?.did, id1.did);
  assert.deepEqual(mem.list().map((e) => e.aliasKey), ['github:bob', 'github:alice']);
  assert.equal(mem.remove('github:alice'), true);
  assert.equal(mem.get('github:alice'), null);

  // Custom storage persistence and reload
  const backing = new Map();
  const mockStorage = {
    getItem: (k) => backing.get(k) ?? null,
    setItem: (k, v) => { backing.set(k, v); },
  };
  const persisted = createAliasVaultStore(mockStorage, 'custom.vault');
  persisted.pin(entry1);
  assert.ok(backing.has('custom.vault'));

  // Reload from custom storage, including malformed array elements that should be skipped
  const rawArr = JSON.parse(backing.get('custom.vault'));
  rawArr.push({ aliasKey: 'broken-no-did' }, null);
  backing.set('custom.vault', JSON.stringify(rawArr));
  const reloaded = createAliasVaultStore(mockStorage, 'custom.vault');
  assert.equal(reloaded.list().length, 1);
  assert.equal(reloaded.get('github:alice')?.verifiedName, 'Alice');
  assert.equal(reloaded.remove('github:alice'), true);
  assert.deepEqual(JSON.parse(backing.get('custom.vault')), []);

  // Corrupt JSON recovery
  const corruptStorage = {
    getItem: () => '{corrupt-json',
    setItem: () => { throw new Error('QuotaExceededError'); },
  };
  const recovered = createAliasVaultStore(corruptStorage);
  assert.deepEqual(recovered.list(), []);
  // Quota error during setItem is swallowed gracefully
  assert.doesNotThrow(() => recovered.pin(entry1));
  assert.equal(recovered.get('github:alice')?.did, id1.did);

  // Default storage argument (undefined in Node where localStorage is absent or present)
  const defaultStore = createAliasVaultStore();
  assert.equal(typeof defaultStore.get, 'function');
});

test('normalizeQueryToAliasKey normalizes all supported alias syntaxes and rejects invalid forms', () => {
  assert.equal(normalizeQueryToAliasKey(''), null);
  assert.equal(normalizeQueryToAliasKey('   '), null);
  assert.equal(normalizeQueryToAliasKey('did:jwk:eyJrdHkiOiJFQyJ9'), null);

  assert.equal(normalizeQueryToAliasKey('github:Alice'), 'github:alice');
  assert.equal(normalizeQueryToAliasKey('github:   '), null);

  assert.equal(normalizeQueryToAliasKey('gitlab:GitLab.Example:Alice'), 'gitlab:gitlab.example:alice');
  assert.equal(normalizeQueryToAliasKey('gitlab:nocolon'), null);
  assert.equal(normalizeQueryToAliasKey('gitlab::user'), null);
  assert.equal(normalizeQueryToAliasKey('gitlab:host:'), null);

  assert.equal(normalizeQueryToAliasKey('google:email:Alice@Example.COM'), 'google:email:alice@example.com');
  assert.equal(normalizeQueryToAliasKey('google:email:not-an-email'), null);

  assert.equal(normalizeQueryToAliasKey('google:hd:Corp.Example'), 'google:hd:corp.example');
  assert.equal(normalizeQueryToAliasKey('google:hd:   '), null);

  // 7000012050002 is a valid Japanese Corporate Number (National Tax Agency)
  assert.equal(normalizeQueryToAliasKey('corp:jp:7000012050002'), 'corp:jp:7000012050002');
  assert.equal(normalizeQueryToAliasKey('corp:jp:1234567890123'), null);
  assert.equal(normalizeQueryToAliasKey('70000-1205-0002'), 'corp:jp:7000012050002');

  const validBlindHex = 'a1'.repeat(32);
  assert.equal(normalizeQueryToAliasKey(`person:blind:${validBlindHex.toUpperCase()}`), `person:blind:${validBlindHex}`);
  assert.equal(normalizeQueryToAliasKey('person:blind:short'), null);

  assert.equal(normalizeQueryToAliasKey('Bob@Example.ORG'), 'google:email:bob@example.org');
  assert.equal(normalizeQueryToAliasKey('@OctoCat'), 'github:octocat');
  assert.equal(normalizeQueryToAliasKey('https://github.com/Octo-Cat/'), 'github:octo-cat');
  assert.equal(normalizeQueryToAliasKey('http://github.com/user.name'), 'github:user.name');

  assert.equal(normalizeQueryToAliasKey('local:custom-alias'), 'local:custom-alias');
});

test('resolveAliasWithVaultCache enforces TOFU pinning, seq rollback, equivocation, KeySuccessionCert migration, and multi-relay fallback', async () => {
  const nowSec = 1_750_000_000;
  const nowMs = () => nowSec * 1000;
  const alice = await makeSignedIdentity(2, nowSec);
  const aliceSeq1 = await createSignedManifest({
    rootPrivateJwk: alice.signing.privateJwk,
    rootPublicJwk: alice.signing.publicJwk,
    seq: 1,
    now: nowSec,
    encryptionKeys: [{ id: alice.enc.id, alg: alice.enc.alg, publicKeyJwk: alice.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay1.example', provider: 'custom' }],
  });
  const aliceSeq2Equiv = await createSignedManifest({
    rootPrivateJwk: alice.signing.privateJwk,
    rootPublicJwk: alice.signing.publicJwk,
    seq: 2,
    now: nowSec + 5, // different updated_at -> different proof at same seq!
    encryptionKeys: [{ id: alice.enc.id, alg: alice.enc.alg, publicKeyJwk: alice.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay1.example', provider: 'custom' }],
  });
  const aliceSeq3 = await createSignedManifest({
    rootPrivateJwk: alice.signing.privateJwk,
    rootPublicJwk: alice.signing.publicJwk,
    seq: 3,
    now: nowSec + 10,
    encryptionKeys: [{ id: alice.enc.id, alg: alice.enc.alg, publicKeyJwk: alice.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay1.example', provider: 'custom' }],
  });
  const bob = await makeSignedIdentity(1, nowSec);
  const vault = createAliasVaultStore(null);

  // Unnormalizable query returns null
  assert.equal(await resolveAliasWithVaultCache('did:jwk:abc', { vault }), null);

  // Multi-relay fallback: relay1 throws network error, relay2 succeeds + sends Authorization header
  const seenAuth = [];
  const res1 = await resolveAliasWithVaultCache('@alice', {
    vault,
    relayUrls: ['https://relay1.example/', 'https://relay2.example/'],
    tenantReadToken: 'tok-abc',
    nowMs,
    fetchImpl: async (url, init) => {
      if (url.startsWith('https://relay1.example')) throw new Error('ECONNRESET');
      seenAuth.push(init?.headers?.authorization);
      return jsonRes({
        alias_key: 'github:alice',
        did: alice.did,
        trust_level: 'idp_verified',
        verified_name: 'Alice',
        org_domain: 'alice.example',
        manifest: alice.manifest,
      });
    },
  });
  assert.equal(res1?.fromCache, false);
  assert.equal(res1?.did, alice.did);
  assert.deepEqual(seenAuth, ['Bearer tok-abc']);

  // Cached hit without forceRefresh does not invoke fetch
  const cached = await resolveAliasWithVaultCache('github:alice', {
    vault,
    fetchImpl: async () => { throw new Error('should not fetch'); },
  });
  assert.equal(cached?.fromCache, true);
  assert.equal(cached?.did, alice.did);

  // Mismatched manifest.subject_did !== data.did rejected (returns null when no other relay succeeds)
  const mismatched = await resolveAliasWithVaultCache('github:alice', {
    vault,
    forceRefresh: true,
    relayUrls: ['https://relay1.example'],
    nowMs,
    fetchImpl: async () => jsonRes({ did: bob.did, manifest: alice.manifest }),
  });
  assert.equal(mismatched, null);

  // forceRefresh with TOFU DID swap without KeySuccessionCert -> throws TOFU DID mismatch
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:alice', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://relay1.example', 'https://relay2.example'],
      nowMs,
      fetchImpl: async (url) => {
        if (url.startsWith('https://relay1.example')) {
          return jsonRes({ did: bob.did, manifest: bob.manifest });
        }
        return new Response('missing', { status: 404 });
      },
    }),
    /TOFU DID mismatch/,
  );

  // forceRefresh with seq rollback -> throws Manifest seq rollback
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:alice', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://relay1.example'],
      nowMs,
      fetchImpl: async () => jsonRes({ did: alice.did, manifest: aliceSeq1 }),
    }),
    /Manifest seq rollback/,
  );

  // forceRefresh with same seq and different proof -> throws Manifest equivocation
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:alice', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://relay1.example'],
      nowMs,
      fetchImpl: async () => jsonRes({ did: alice.did, manifest: aliceSeq2Equiv }),
    }),
    /Manifest equivocation/,
  );

  // forceRefresh with higher seq succeeds and updates pin
  const upgraded = await resolveAliasWithVaultCache('github:alice', {
    vault,
    forceRefresh: true,
    relayUrls: ['https://relay1.example'],
    nowMs,
    fetchImpl: async () => jsonRes({ did: alice.did, manifest: aliceSeq3 }),
  });
  assert.equal(upgraded?.manifest.seq, 3);

  // forceRefresh with valid KeySuccessionCert migrates pin from alice.did -> bob.did
  const cert = await createKeySuccessionCert({
    oldPrivateJwk: alice.signing.privateJwk,
    oldPublicJwk: alice.signing.publicJwk,
    newPrivateJwk: bob.signing.privateJwk,
    newPublicJwk: bob.signing.publicJwk,
    issuedAt: nowSec,
  });
  const bobWithCert = await createSignedManifest({
    rootPrivateJwk: bob.signing.privateJwk,
    rootPublicJwk: bob.signing.publicJwk,
    seq: 2,
    now: nowSec,
    successor: cert,
    encryptionKeys: [{ id: bob.enc.id, alg: bob.enc.alg, publicKeyJwk: bob.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay1.example', provider: 'custom' }],
  });
  const migrated = await resolveAliasWithVaultCache('github:alice', {
    vault,
    forceRefresh: true,
    relayUrls: ['https://relay1.example'],
    nowMs,
    fetchImpl: async () => jsonRes({ did: bob.did, manifest: bobWithCert }),
  });
  assert.equal(migrated?.did, bob.did);
  assert.equal(vault.get('github:alice')?.did, bob.did);

  // forceRefresh with allowDidChange: true switches back without cert
  const forced = await resolveAliasWithVaultCache('github:alice', {
    vault,
    forceRefresh: true,
    allowDidChange: true,
    relayUrls: ['https://relay1.example'],
    nowMs,
    fetchImpl: async () => jsonRes({ did: alice.did, manifest: aliceSeq3 }),
  });
  assert.equal(forced?.did, alice.did);
});

test('resolveAliasWithVaultCache handles legacy /accounts fallback and enforces TOFU/seq/equivocation on legacy endpoint', async () => {
  const nowSec = 1_750_000_000;
  const nowMs = () => nowSec * 1000;
  const alice = await makeSignedIdentity(2, nowSec);
  const aliceSeq1 = await createSignedManifest({
    rootPrivateJwk: alice.signing.privateJwk,
    rootPublicJwk: alice.signing.publicJwk,
    seq: 1,
    now: nowSec,
    encryptionKeys: [{ id: alice.enc.id, alg: alice.enc.alg, publicKeyJwk: alice.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://legacy.example', provider: 'custom' }],
  });
  const aliceSeq2Equiv = await createSignedManifest({
    rootPrivateJwk: alice.signing.privateJwk,
    rootPublicJwk: alice.signing.publicJwk,
    seq: 2,
    now: nowSec + 7,
    encryptionKeys: [{ id: alice.enc.id, alg: alice.enc.alg, publicKeyJwk: alice.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://legacy.example', provider: 'custom' }],
  });
  const bob = await makeSignedIdentity(1, nowSec);
  const vault = createAliasVaultStore(null);

  // Legacy /accounts succeeds when /aliases/resolve returns 404
  const legacyRes = await resolveAliasWithVaultCache('github:legacyuser', {
    vault,
    relayUrls: ['https://legacy.example'],
    nowMs,
    fetchImpl: async (url) => {
      if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
      return jsonRes({
        binding: { did: alice.did, display_name: 'Legacy Alice', org_domain: 'legacy.example' },
        manifest: alice.manifest,
      });
    },
  });
  assert.equal(legacyRes?.trustLevel, 'idp_verified');
  assert.equal(legacyRes?.verifiedName, 'Legacy Alice');
  assert.equal(legacyRes?.orgDomain, 'legacy.example');

  // Legacy binding.did mismatch ignored
  const badBinding = await resolveAliasWithVaultCache('github:legacyuser', {
    vault,
    forceRefresh: true,
    relayUrls: ['https://legacy.example'],
    nowMs,
    fetchImpl: async (url) => {
      if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
      return jsonRes({ binding: { did: bob.did }, manifest: alice.manifest });
    },
  });
  assert.equal(badBinding, null);

  // Legacy TOFU DID mismatch throws
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:legacyuser', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://legacy.example'],
      nowMs,
      fetchImpl: async (url) => {
        if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
        return jsonRes({ manifest: bob.manifest });
      },
    }),
    /TOFU DID mismatch/,
  );

  // Legacy seq rollback throws
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:legacyuser', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://legacy.example'],
      nowMs,
      fetchImpl: async (url) => {
        if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
        return jsonRes({ manifest: aliceSeq1 });
      },
    }),
    /Manifest seq rollback/,
  );

  // Legacy equivocation throws
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:legacyuser', {
      vault,
      forceRefresh: true,
      relayUrls: ['https://legacy.example'],
      nowMs,
      fetchImpl: async (url) => {
        if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
        return jsonRes({ manifest: aliceSeq2Equiv });
      },
    }),
    /Manifest equivocation/,
  );

  // Legacy succession cert migration succeeds
  const cert = await createKeySuccessionCert({
    oldPrivateJwk: alice.signing.privateJwk,
    oldPublicJwk: alice.signing.publicJwk,
    newPrivateJwk: bob.signing.privateJwk,
    newPublicJwk: bob.signing.publicJwk,
    issuedAt: nowSec,
  });
  const bobWithCert = await createSignedManifest({
    rootPrivateJwk: bob.signing.privateJwk,
    rootPublicJwk: bob.signing.publicJwk,
    seq: 2,
    now: nowSec,
    successor: cert,
    encryptionKeys: [{ id: bob.enc.id, alg: bob.enc.alg, publicKeyJwk: bob.enc.publicJwk }],
    relays: [{ priority: 1, url: 'https://legacy.example', provider: 'custom' }],
  });
  const legacyMigrated = await resolveAliasWithVaultCache('github:legacyuser', {
    vault,
    forceRefresh: true,
    relayUrls: ['https://legacy.example'],
    nowMs,
    fetchImpl: async (url) => {
      if (url.includes('/aliases/resolve')) return new Response('not found', { status: 404 });
      return jsonRes({ manifest: bobWithCert });
    },
  });
  assert.equal(legacyMigrated?.did, bob.did);

  // Legacy fallback is NOT called for corp:jp: or person:blind:
  let accountsCalled = false;
  await resolveAliasWithVaultCache('corp:jp:1000012010001', {
    relayUrls: ['https://legacy.example'],
    fetchImpl: async (url) => {
      if (url.includes('/accounts')) accountsCalled = true;
      return new Response('not found', { status: 404 });
    },
  });
  assert.equal(accountsCalled, false);
});

test('resolveAliasWithVaultCache rejects mismatched data.alias_key to prevent TOFU cache poisoning', async () => {
  const nowSec = 1_750_000_000;
  const victim = await makeSignedIdentity(1, nowSec);
  const attacker = await makeSignedIdentity(1, nowSec);
  const vault = createAliasVaultStore(null);

  // Pin legitimate victim alias first
  const pinned = await resolveAliasWithVaultCache('github:victim', {
    vault,
    relayUrls: ['https://relay.example'],
    nowMs: () => nowSec * 1000,
    fetchImpl: async () => jsonRes({
      alias_key: 'github:victim',
      did: victim.did,
      manifest: victim.manifest,
      trust_level: 'idp_verified',
    }),
  });
  assert.equal(pinned?.did, victim.did);

  // Malicious relay responds to an unpinned alias query with data.alias_key = 'github:victim'
  await assert.rejects(
    () => resolveAliasWithVaultCache('github:unrelated', {
      vault,
      relayUrls: ['https://evil-relay.example'],
      nowMs: () => nowSec * 1000,
      fetchImpl: async () => jsonRes({
        alias_key: 'github:victim',
        did: attacker.did,
        manifest: attacker.manifest,
        trust_level: 'idp_verified',
      }),
    }),
    /Alias response key mismatch/,
  );

  // Victim's pinned TOFU entry must remain untouched
  assert.equal(vault.get('github:victim')?.did, victim.did);
  assert.equal(vault.get('github:unrelated'), null);
});

test('resolveReconcileCandidateToAlias, formatTrustBadgeLabel, deriveBlindAliasFromCitizenVcClaims, stripSdJwtDisclosures, and presentSdJwtWithKeyBinding', async () => {
  const nowSec = 1_750_000_000;
  const alice = await makeSignedIdentity(1, nowSec);
  const vault = createAliasVaultStore(null);

  // 1. Reconcile corporate candidate (with and without orgName/address)
  const corpReconcile = await resolveReconcileCandidateToAlias(
    { corporateNumber: '70000-1205-0002', orgName: '株式会社ソラネ', address: '東京都千代田区１−１−１' },
    {
      vault,
      relayUrls: ['https://relay.example'],
      nowMs: () => nowSec * 1000,
      fetchImpl: async () => jsonRes({ did: alice.did, manifest: alice.manifest, trust_level: 'vc_attested' }),
    },
  );
  assert.equal(corpReconcile.aliasKey, 'corp:jp:7000012050002');
  assert.equal(corpReconcile.resolved?.source, 'reconcile');
  assert.ok(corpReconcile.normalizedAddress);

  const corpNoName = await resolveReconcileCandidateToAlias(
    { corporateNumber: '7000012050002' },
    { vault },
  );
  assert.equal(corpNoName.normalizedLabel, 'corp:jp:7000012050002');
  assert.equal(corpNoName.resolved?.fromCache, true);

  // 2. Reconcile person basic4Info + tenantPepper
  const personReconcile = await resolveReconcileCandidateToAlias(
    {
      basic4Info: { name: '山田 太郎', birthDate: '1990-01-02', address: '東京都渋谷区1-2-3', sex: '1' },
      tenantPepper: 'pepper-secret-v1',
    },
    {
      vault,
      relayUrls: ['https://relay.example'],
      fetchImpl: async () => new Response('not found', { status: 404 }),
    },
  );
  assert.ok(personReconcile.aliasKey.startsWith('person:blind:'));
  assert.equal(personReconcile.resolved, null);

  // 3. Invalid reconcile candidate throws
  await assert.rejects(
    () => resolveReconcileCandidateToAlias({}),
    /must include corporateNumber or/,
  );

  // 4. formatTrustBadgeLabel
  assert.equal(formatTrustBadgeLabel('vc_attested'), '公的VC検証済');
  assert.equal(formatTrustBadgeLabel('idp_verified'), 'IdP検証済');
  assert.equal(formatTrustBadgeLabel('self_asserted'), '自己署名・要注意');

  // 5. deriveBlindAliasFromCitizenVcClaims (both name and surname+given_names variants)
  const blind1 = await deriveBlindAliasFromCitizenVcClaims(
    { name: '山田太郎', birth_date: '1990-01-02', address: '東京都渋谷区1-2-3', gender: '1' },
    'tenant-pepper-secret-0123456789',
  );
  const blind2 = await deriveBlindAliasFromCitizenVcClaims(
    { surname: '山田', given_names: '太郎', birthDate: '1990-01-02', sex: '1' },
    'tenant-pepper-secret-0123456789',
    { fallbackAddress: '東京都渋谷区1-2-3' },
  );
  assert.equal(blind1.aliasKey, blind2.aliasKey);
  const blindDefaultSex = await deriveBlindAliasFromCitizenVcClaims(
    { name: '佐藤花子', birth_date: '1995-05-05', address: '大阪市北区1-1' },
    'tenant-pepper-secret-0123456789',
  );
  assert.ok(blindDefaultSex.aliasKey.startsWith('person:blind:'));

  // 6. stripSdJwtDisclosures strips sensitive claims, drops malformed disclosures, and removes trailing KB-JWT
  const dSensitive = base64UrlEncodeBytes(encoder.encode(JSON.stringify(['s1', 'name', 'Secret Name'])));
  const dKeep = base64UrlEncodeBytes(encoder.encode(JSON.stringify(['s2', 'alias_key', blind1.aliasKey])));
  const dMalformed = '!!!not-base64!!!';
  const stripped = stripSdJwtDisclosures(`h.p.s~${dSensitive}~${dKeep}~${dMalformed}~kbh.kbp.kbs`);
  assert.equal(stripped, `h.p.s~${dKeep}~`);

  // 7. presentSdJwtWithKeyBinding end-to-end verified by worker/vc-verifier.ts
  const issuer = await generateSigningKeyPair();
  const holder = await generateSigningKeyPair();
  const discDigest = base64UrlEncodeBytes(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(dKeep))));
  const hPart = base64UrlEncodeBytes(encoder.encode(JSON.stringify({ alg: 'ES256', typ: 'vc+sd-jwt' })));
  const pPart = base64UrlEncodeBytes(encoder.encode(JSON.stringify({
    iss: 'https://issuer.example',
    exp: nowSec + 600,
    cnf: { jwk: holder.publicJwk },
    _sd: [discDigest],
  })));
  const issKey = await crypto.subtle.importKey('jwk', issuer.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const issSig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, issKey, encoder.encode(`${hPart}.${pPart}`)));
  const sdJwtWithOldKb = `${hPart}.${pPart}.${base64UrlEncodeBytes(issSig)}~${dKeep}~old.kb.jwt`;

  const expectedBucket = await keyHashFromDid(holder.did);
  const presented = await presentSdJwtWithKeyBinding({
    sdJwt: sdJwtWithOldKb,
    holderDid: holder.did,
    holderPrivateJwk: holder.privateJwk,
    relayBaseUrl: 'https://relay.example/api/delivery/v1/',
    nowSec,
    fetchImpl: async (url) => {
      assert.equal(url, `https://relay.example/api/delivery/v1/challenge?recipient_bucket=${expectedBucket}`);
      return jsonRes({ nonce: 'challenge-nonce-xyz' });
    },
  });

  const verified = await verifySdJwtCredential(
    presented,
    holder.did,
    { 'https://issuer.example': issuer.publicJwk },
    { audience: 'https://relay.example' },
    nowSec,
  );
  assert.equal(verified.keyBindingNonce, 'challenge-nonce-xyz');
  assert.equal(verified.claims.alias_key, blind1.aliasKey);

  // Challenge failure throws
  await assert.rejects(
    () => presentSdJwtWithKeyBinding({
      sdJwt: sdJwtWithOldKb,
      holderDid: holder.did,
      holderPrivateJwk: holder.privateJwk,
      relayBaseUrl: 'https://relay.example/api/delivery/v1',
      fetchImpl: async () => jsonRes({ error: 'rate_limited' }, 429),
    }),
    /Relay challenge failed: rate_limited/,
  );
  await assert.rejects(
    () => presentSdJwtWithKeyBinding({
      sdJwt: sdJwtWithOldKb,
      holderDid: holder.did,
      holderPrivateJwk: holder.privateJwk,
      relayBaseUrl: 'https://relay.example/api/delivery/v1',
      fetchImpl: async () => jsonRes({}, 500),
    }),
    /Relay challenge failed: 500/,
  );
});

// ============================================================================
// protocol/findability.ts
// ============================================================================

test('send:// URI and DNS TXT encode/parse edge cases and validation errors', () => {
  const kh = '0123456789abcdef'.repeat(4);
  assert.equal(isValidKeyHashHex(kh), true);
  assert.equal(isValidKeyHashHex(kh.toUpperCase()), false);
  assert.equal(isValidKeyHashHex('abc'), false);

  // formatSendUri minimal (no query params) and invalid keyHash
  assert.throws(() => formatSendUri({ keyHash: 'bad', relays: [] }), /64 lowercase hex/);
  assert.equal(formatSendUri({ keyHash: kh, relays: [''] }), `send://v1/${kh}`);

  // parseSendUri edge cases
  const minimal = parseSendUri(`  send://v1/${kh}/  `);
  assert.equal(minimal.keyHash, kh);
  assert.equal(minimal.did, undefined);
  assert.deepEqual(minimal.relays, []);
  assert.equal(minimal.displayName, undefined);

  assert.throws(() => parseSendUri('https://example.com'), /expected send:\/\/v1/);
  assert.throws(() => parseSendUri('send://v1/nothex'), /invalid key_hash/);
  assert.throws(() => parseSendUri(`send://v1/${kh}?did=did:web:example.com`), /invalid did:jwk/);

  // parseDnsTxtDescriptor edge cases
  const dns = parseDnsTxtDescriptor(` ; ignored_no_eq ; unknown=1 ; v=sorane-send1 ; kh=${kh} ; r=https://r1.example, ,https://r2.example `);
  assert.equal(dns.keyHash, kh);
  assert.equal(dns.did, undefined);
  assert.deepEqual(dns.relays, ['https://r1.example', 'https://r2.example']);

  assert.throws(() => parseDnsTxtDescriptor(`kh=${kh}`), /missing v=sorane-send1/);
  assert.throws(() => parseDnsTxtDescriptor('v=sorane-send1; kh=bad'), /missing or invalid kh/);
  assert.throws(() => parseDnsTxtDescriptor(`v=sorane-send1; kh=${kh}; did=did:web:evil`), /invalid did:jwk in DNS TXT/);
});

test('resolveWebFingerAcct validates acct syntax, SSRF/HTTPS/port/userinfo guards, and HTTP failures', async () => {
  for (const badAcct of ['no-at', '@example.org', 'user@', 'user/path@example.org', 'user?q@example.org', 'user#h@example.org']) {
    await assert.rejects(() => resolveWebFingerAcct(badAcct), /invalid acct:user@domain/);
  }

  for (const ssrfDomain of ['localhost', 'a.localhost', 'printer.local', 'meta.internal', '127.0.0.1', 'singlelabel']) {
    await assert.rejects(
      () => resolveWebFingerAcct(`alice@${ssrfDomain}`, async () => { throw new Error('must not fetch'); }),
      /Blocked SSRF host/,
    );
  }

  // Non-OK webfinger fetch
  await assert.rejects(
    () => resolveWebFingerAcct('alice@example.org', async () => new Response('missing', { status: 404 })),
    /webfinger fetch failed: 404/,
  );

  // Missing send-endpoint link
  await assert.rejects(
    () => resolveWebFingerAcct('alice@example.org', async () => jsonRes({ subject: 'acct:alice@example.org', links: [] })),
    /missing sorane send-endpoint link/,
  );

  // Unsafe href targets in WebFinger response
  const unsafeHrefs = [
    ['http://example.org/desc.json', /must use https/],
    ['https://example.org:8443/desc.json', /must use default port 443/],
    ['https://user:pass@example.org/desc.json', /must not include credentials/],
    ['https://169.254.169.254/latest', /Blocked SSRF host/],
  ];
  for (const [href, re] of unsafeHrefs) {
    await assert.rejects(
      () => resolveWebFingerAcct('alice@example.org', async () => jsonRes({
        subject: 'acct:alice@example.org',
        links: [{ rel: WEBFINGER_SEND_REL, href }],
      })),
      re,
    );
  }

  // Descriptor fetch failure
  await assert.rejects(
    () => resolveWebFingerAcct('alice@example.org', async (url) => {
      if (url.includes('/.well-known/webfinger')) {
        return jsonRes({
          subject: 'acct:alice@example.org',
          links: [{ rel: WEBFINGER_SEND_REL, href: 'https://example.org:443/.well-known/send.json' }],
        });
      }
      return new Response('err', { status: 502 });
    }),
    /descriptor fetch failed: 502/,
  );
});

test('wrap/unwrap vault helpers reject wrong passphrase, wrong PRF secret, tampered ciphertext/IV, and mismatched KDF', async () => {
  const payload = JSON.stringify({ secret: 'top-secret', version: 1 });
  const prfSecret = crypto.getRandomValues(new Uint8Array(32));

  const prfEnv = await wrapVaultWithPrfSecret(prfSecret, payload);
  const passEnv = await wrapVaultWithPassphrase('s3cr3t-passphrase', payload);

  // Wrong KDF rejection
  await assert.rejects(() => unwrapVaultWithPrfSecret(prfSecret, passEnv), /unexpected kdf/);
  await assert.rejects(() => unwrapVaultWithPassphrase('s3cr3t-passphrase', prfEnv), /unexpected kdf/);

  // Wrong passphrase rejection
  await assert.rejects(() => unwrapVaultWithPassphrase('wrong-passphrase', passEnv));

  // Tampered ciphertext and tampered IV rejection (both PRF and Passphrase)
  const flipFirstChar = (s) => (s[0] === 'A' ? 'B' : 'A') + s.slice(1);
  await assert.rejects(() => unwrapVaultWithPrfSecret(prfSecret, { ...prfEnv, ciphertext: flipFirstChar(prfEnv.ciphertext) }));
  await assert.rejects(() => unwrapVaultWithPrfSecret(prfSecret, { ...prfEnv, iv: flipFirstChar(prfEnv.iv) }));
  await assert.rejects(() => unwrapVaultWithPassphrase('s3cr3t-passphrase', { ...passEnv, ciphertext: flipFirstChar(passEnv.ciphertext) }));
  await assert.rejects(() => unwrapVaultWithPassphrase('s3cr3t-passphrase', { ...passEnv, iv: flipFirstChar(passEnv.iv) }));
});

test('WebAuthn PRF helpers handle unsupported environments and mocked navigator.credentials flows', async () => {
  const origNavigatorDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origPkcDesc = Object.getOwnPropertyDescriptor(globalThis, 'PublicKeyCredential');

  const restoreGlobals = () => {
    if (origNavigatorDesc) Object.defineProperty(globalThis, 'navigator', origNavigatorDesc);
    else delete globalThis.navigator;
    if (origPkcDesc) Object.defineProperty(globalThis, 'PublicKeyCredential', origPkcDesc);
    else delete globalThis.PublicKeyCredential;
  };

  try {
    // 1. Unsupported environment
    delete globalThis.PublicKeyCredential;
    assert.equal(isWebAuthnSupported(), false);
    await assert.rejects(() => createPasskeyWithPrf('Alice'), /WebAuthn is not available/);
    await assert.rejects(() => evaluatePasskeyPrf(), /WebAuthn is not available/);

    // 2. Mocked WebAuthn environment
    const rawId = new Uint8Array([1, 2, 3, 4]).buffer;
    const prfBytes = new Uint8Array(32).fill(7);
    let createBehavior = 'direct';
    let getBehavior = 'success';
    let lastGetOpts = null;

    Object.defineProperty(globalThis, 'PublicKeyCredential', {
      value: function PublicKeyCredential() {},
      configurable: true,
      writable: true,
    });
    Object.defineProperty(globalThis, 'navigator', {
      value: {
        credentials: {
          create: async () => {
            if (createBehavior === 'cancel') return null;
            if (createBehavior === 'direct') {
              return { rawId, getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfBytes.buffer } } }) };
            }
            if (createBehavior === 'enabled-only') {
              return { rawId, getClientExtensionResults: () => ({ prf: { enabled: true } }) };
            }
            return { rawId, getClientExtensionResults: () => ({}) };
          },
          get: async (opts) => {
            lastGetOpts = opts;
            if (getBehavior === 'cancel') return null;
            if (getBehavior === 'no-prf') return { rawId, getClientExtensionResults: () => ({}) };
            return { rawId, getClientExtensionResults: () => ({ prf: { results: { first: prfBytes.buffer } } }) };
          },
        },
      },
      configurable: true,
      writable: true,
    });

    assert.equal(isWebAuthnSupported(), true);

    // Direct PRF output on create
    const createdDirect = await createPasskeyWithPrf('Alice');
    assert.equal(createdDirect.prfSupported, true);
    assert.deepEqual(createdDirect.prfSecret, prfBytes);

    // Enabled-only triggers evaluatePasskeyPrf
    createBehavior = 'enabled-only';
    const createdEval = await createPasskeyWithPrf('');
    assert.equal(createdEval.prfSupported, true);
    assert.deepEqual(createdEval.prfSecret, prfBytes);
    assert.equal(lastGetOpts.publicKey.allowCredentials?.length, 1);

    // PRF unsupported by authenticator
    createBehavior = 'no-prf';
    const createdNoPrf = await createPasskeyWithPrf('Alice');
    assert.equal(createdNoPrf.prfSupported, false);
    assert.equal(createdNoPrf.prfSecret, undefined);

    // Create cancelled
    createBehavior = 'cancel';
    await assert.rejects(() => createPasskeyWithPrf('Alice'), /Passkey creation cancelled/);

    // evaluatePasskeyPrf without credentialId, cancelled, and missing PRF output
    const evalNoId = await evaluatePasskeyPrf();
    assert.deepEqual(evalNoId.prfSecret, prfBytes);
    assert.equal(lastGetOpts.publicKey.allowCredentials, undefined);

    getBehavior = 'cancel';
    await assert.rejects(() => evaluatePasskeyPrf(), /Passkey authentication cancelled/);

    getBehavior = 'no-prf';
    await assert.rejects(() => evaluatePasskeyPrf(), /did not return WebAuthn PRF output/);
  } finally {
    restoreGlobals();
  }
});
