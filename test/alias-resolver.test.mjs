// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  corporateAliasKey,
  derivePersonBlindAlias,
  isValidCorporateNumber,
  normalizeAddress,
  normalizeBirthDate,
  normalizeJapaneseOrgName,
} from '../protocol/alias-resolver.js';

test('Japanese corporate number check-digit and org name normalization', () => {
  // Digital Agency: 8000012010038, National Tax Agency: 7000012050002
  assert.equal(isValidCorporateNumber('8000012010038'), true);
  assert.equal(isValidCorporateNumber('７００００−１２０５−０００２'), true);
  assert.equal(isValidCorporateNumber('8000012010039'), false);
  assert.equal(corporateAliasKey('８００００-１２０１-００３８'), 'corp:jp:8000012010038');

  assert.equal(normalizeJapaneseOrgName('（株）髙橋商事'), normalizeJapaneseOrgName('㈱高橋商事'));
  assert.equal(normalizeJapaneseOrgName('(有) 齋藤工業'), normalizeJapaneseOrgName('有限会社斉藤工業'));
});

test('Japanese era birthDate and address variant normalization', () => {
  assert.equal(normalizeBirthDate('昭和60年5月3日'), '1985-05-03');
  assert.equal(normalizeBirthDate('S60.05.03'), '1985-05-03');
  assert.equal(normalizeBirthDate('令和元年5月1日'), '2019-05-01');
  assert.equal(normalizeBirthDate('20190501'), '2019-05-01');
  assert.throws(() => normalizeBirthDate('2023-02-30'), /Invalid calendar date/);

  assert.equal(
    normalizeAddress('東京都千代田区霞が関一丁目２番３号'),
    normalizeAddress('東京都千代田区霞が関1-2-3'),
  );
  assert.equal(
    normalizeAddress('大阪府大阪市北区梅田二十三丁目四番五号'),
    '大阪府大阪市北区梅田23-4-5',
  );
});

test('derivePersonBlindAlias produces identical blind key across Basic 4 Info variants and isolates tenants', async () => {
  const pepperA = 'tenant-a-secret-pepper-256bit-key';
  const pepperB = 'tenant-b-secret-pepper-256bit-key';

  const v1 = await derivePersonBlindAlias(
    {
      name: '髙橋　太郎',
      birthDate: '昭和60年5月3日',
      address: '東京都千代田区霞が関一丁目２番３号',
      sex: '男',
    },
    pepperA,
  );
  const v2 = await derivePersonBlindAlias(
    {
      name: '高橋太郎',
      birthDate: 'S60.05.03',
      address: '東京都千代田区霞が関1-2-3',
      sex: 'M',
    },
    pepperA,
  );
  assert.ok(v1.aliasKey.startsWith('person:blind:'));
  assert.equal(v1.aliasKey, v2.aliasKey);

  // Different tenant pepper yields completely unrelated blind alias
  const vOtherTenant = await derivePersonBlindAlias(
    {
      name: '高橋太郎',
      birthDate: '1985-05-03',
      address: '東京都千代田区霞が関1-2-3',
      sex: '1',
    },
    pepperB,
  );
  assert.notEqual(v1.aliasKey, vOtherTenant.aliasKey);
});

import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { buildChallengeHeaders } from '../protocol/delivery-client.js';
import { base64UrlEncode } from '../protocol/cose-envelope.js';
import {
  createMemoryDeliveryRelayStore,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { createKvRelayBundle, createMemoryKvBackend } from '../worker/kvs-store.js';
import { createSqliteDeliveryRelayStore } from '../deploy/container/server.mjs';

async function signTestJwt(claims, privateJwk, kid = 'k1') {
  const header = { alg: 'ES256', typ: 'JWT', kid };
  const h = base64UrlEncode(new TextEncoder().encode(JSON.stringify(header)));
  const p = base64UrlEncode(new TextEncoder().encode(JSON.stringify(claims)));
  const privKey = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privKey, new TextEncoder().encode(`${h}.${p}`)),
  );
  return `${h}.${p}.${base64UrlEncode(sig)}`;
}

const RELAY_BASE = 'https://relay.example/api/delivery/v1';

/** Presents `sdJwt` as `holder` with a key-binding JWT over a challenge the relay issued. */
async function presentWithKb(sdJwt, holder, store, options, nowSec) {
  const { presentSdJwtWithKeyBinding } = await import('../protocol/alias-vault.js');
  return presentSdJwtWithKeyBinding({
    sdJwt,
    holderDid: holder.did,
    holderPrivateJwk: holder.privateJwk,
    relayBaseUrl: RELAY_BASE,
    fetchImpl: (url, init) => dispatchDeliveryRelay(new Request(url, init), store, options),
    nowSec,
  });
}

async function authHeadersFor(signer, store, options) {
  return buildChallengeHeaders(
    signer.privateJwk,
    signer.publicJwk,
    RELAY_BASE,
    (url, init) => dispatchDeliveryRelay(new Request(url, init), store, options),
  );
}

async function bindAuthed(signer, store, options, body) {
  const auth = signer ? await authHeadersFor(signer, store, options) : {};
  return dispatchDeliveryRelay(
    new Request(`${RELAY_BASE}/aliases/bind`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...auth },
      body: JSON.stringify(body),
    }),
    store,
    options,
  );
}

/** POSTs an `aliases/bind` with a vc_attested SD-JWT; returns the response. */
async function bindVc(store, options, body, signer) {
  return bindAuthed(signer, store, options, { trust_level: 'vc_attested', ...body });
}

test('Relay API /api/delivery/v1/aliases/* enforces trust levels, blind alias auth, and owner delete', async () => {
  const store = createMemoryDeliveryRelayStore();
  const alice = await generateSigningKeyPair();
  const aliceEnc = await generateEncryptionKeyPair('#enc-1');
  const bob = await generateSigningKeyPair();
  const idpKey = await generateSigningKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);

  const aliceManifest = await createSignedManifest({
    rootPrivateJwk: alice.privateJwk,
    rootPublicJwk: alice.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: aliceEnc.id, alg: aliceEnc.alg, publicKeyJwk: aliceEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const options = {
    nowMs: () => nowSec * 1000,
    tenantAuthTokens: { 'city-a': 'tenant-a-secret-token' },
    oidcJwks: { keys: [{ ...idpKey.publicJwk, kid: 'k1', alg: 'ES256' }] },
    oidcAudience: 'sorane-delivery',
    oidcIssuers: { gbizid: ['https://gbizid.go.jp'] },
    trustedIssuerJwks: { 'https://gbizid.go.jp': { ...idpKey.publicJwk, kid: 'k1', alg: 'ES256' } },
    fetchImpl: async (url) => {
      if (url === 'https://api.github.com/user') {
        return new Response(JSON.stringify({ id: 42, login: 'MasanorK', name: 'Masanori K' }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    },
    verifyVcAttestation: async ({ aliasKey, attestation }) => {
      if (aliasKey === 'corp:jp:7000012050002' && attestation.credential === 'valid-corp-vc') {
        return { verifiedName: '国税庁', credentialDigest: 'a'.repeat(64) };
      }
      return null;
    },
  };

  // 0. Reject unauthenticated replay of public manifest without root challenge/session auth
  const unauthReplayRes = await bindAuthed(null, store, options, {
    alias_key: 'local:unauth-replay',
    manifest: aliceManifest,
  });
  assert.equal(unauthReplayRes.status, 401);

  // 1. Reject self_asserted for corp:jp:* and github:*
  const selfCorpRes = await bindAuthed(alice, store, options, {
    alias_key: 'corp:jp:8000012010038',
    trust_level: 'self_asserted',
    manifest: aliceManifest,
  });
  assert.equal(selfCorpRes.status, 403);
  assert.equal((await selfCorpRes.json()).error, 'corp_requires_attestation');

  const selfGitRes = await bindAuthed(alice, store, options, {
    alias_key: 'github:masanork',
    trust_level: 'self_asserted',
    manifest: aliceManifest,
  });
  assert.equal(selfGitRes.status, 403);
  assert.equal((await selfGitRes.json()).error, 'idp_alias_requires_verification');

  for (const reserved of [
    'web:example.gov.jp', 'matrix:@alice:example.org',
    'oidc:sub:issuer:subject', 'digital-auth:sub:issuer:subject', 'gbizid:sub:issuer:subject',
  ]) {
    const res = await bindAuthed(alice, store, options, {
      alias_key: reserved,
      trust_level: 'self_asserted',
      manifest: aliceManifest,
    });
    assert.equal(res.status, 403);
    assert.equal((await res.json()).error, 'idp_alias_requires_verification');
  }

  // 2. GitHub OAuth bind & public resolve (case-insensitive normalization)
  const gitBindRes = await bindAuthed(alice, store, options, {
    provider: 'github',
    access_token: 'gho_test_token',
    manifest: aliceManifest,
  });
  assert.equal(gitBindRes.status, 200);
  const gitBindJson = await gitBindRes.json();
  assert.equal(gitBindJson.binding.alias_key, 'github:masanork');
  assert.equal(gitBindJson.binding.trust_level, 'idp_verified');

  const gitResolveRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/resolve?alias=github:MasanorK'),
    store,
    options,
  );
  assert.equal(gitResolveRes.status, 200);
  const gitResolveJson = await gitResolveRes.json();
  assert.equal(gitResolveJson.did, alice.did);
  assert.equal(gitResolveJson.trust_level, 'idp_verified');
  assert.equal(gitResolveJson.verified_name, 'Masanori K');

  // 3. g-Biz ID OIDC bind for corp:jp:* and Google hd bind
  const oidcBinding = async () => {
    const bucket = await keyHashFromDid(alice.did);
    const challenge = await dispatchDeliveryRelay(
      new Request(`${RELAY_BASE}/challenge?recipient_bucket=${bucket}&purpose=oidc`), store, options);
    const { nonce } = await challenge.json();
    const token = await signTestJwt(
    {
      iss: 'https://gbizid.go.jp',
      nonce,
      sub: 'gbiz-8000012010038',
      gbizid_account_type: 'prime',
      corporate_number: '8000012010038',
      aud: 'sorane-delivery',
      name: 'デジタル庁',
      iat: nowSec - 10,
      exp: nowSec + 300,
    },
    idpKey.privateJwk,
    );
    return { id_token: token, expected_nonce: nonce };
  };
  // Reject arbitrary alias takeover using an OIDC token (e.g. claiming github:* or another corp:jp:*)
  const takeoverRes = await bindAuthed(alice, store, options, {
    provider: 'gbizid',
    ...await oidcBinding(),
    expected_audience: 'sorane-delivery',
    accepted_issuers: ['https://gbizid.go.jp'],
    alias_key: 'github:victim',
    manifest: aliceManifest,
  });
  assert.equal(takeoverRes.status, 403);
  const wrongCorpRes = await bindAuthed(alice, store, options, {
    provider: 'gbizid',
    ...await oidcBinding(),
    expected_audience: 'sorane-delivery',
    accepted_issuers: ['https://gbizid.go.jp'],
    alias_key: 'corp:jp:7000012050002',
    manifest: aliceManifest,
  });
  assert.equal(wrongCorpRes.status, 403);
  const unprivilegedOrgRes = await bindAuthed(alice, store, options, {
    provider: 'gbizid',
    ...await oidcBinding(),
    alias_key: 'corp:jp:8000012010038',
    manifest: aliceManifest,
  });
  assert.equal(unprivilegedOrgRes.status, 403);
  assert.equal((await unprivilegedOrgRes.json()).error, 'organization_alias_authorization_required');
  options.oidcOrganizationAliasOwners = new Map([
    ['corp:jp:8000012010038', new Map([['https://gbizid.go.jp', new Set(['gbiz-8000012010038'])]])],
  ]);
  const corpOidcRes = await bindAuthed(alice, store, options, {
    provider: 'gbizid',
    ...await oidcBinding(),
    expected_audience: 'sorane-delivery',
    accepted_issuers: ['https://gbizid.go.jp'],
    alias_key: 'corp:jp:８００００-１２０１-００３８',
    manifest: aliceManifest,
  });
  assert.equal(corpOidcRes.status, 200);
  const corpResolveRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/resolve?alias=corp:jp:8000012010038'),
    store,
    options,
  );
  assert.equal(corpResolveRes.status, 200);
  assert.equal((await corpResolveRes.json()).verified_name, 'デジタル庁');

  // 4. VC-attested corporate number
  const vcBindRes = await bindAuthed(alice, store, options, {
    alias_key: 'corp:jp:7000012050002',
    trust_level: 'vc_attested',
    attestation: { format: 'corp-registry', credential: 'valid-corp-vc' },
    manifest: aliceManifest,
  });
  assert.equal(vcBindRes.status, 200);
  const vcResolveRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/resolve?alias=corp:jp:7000012050002'),
    store,
    options,
  );
  assert.equal(vcResolveRes.status, 200);
  const vcResolveJson = await vcResolveRes.json();
  assert.equal(vcResolveJson.trust_level, 'vc_attested');
  assert.equal(vcResolveJson.verified_name, '国税庁');

  // 5. Blind person alias requires tenant_id on bind and tenant auth on resolve
  const blind = await derivePersonBlindAlias(
    {
      name: '山田花子',
      birthDate: '平成2年3月4日',
      address: '東京都新宿区西新宿2-8-1',
      sex: '女',
    },
    'tenant-city-a-secret-pepper-256bit',
  );
  const blindBindRes = await bindAuthed(alice, store, options, {
    alias_key: blind.aliasKey,
    tenant_id: 'city-a',
    display_name: '住民窓口A',
    manifest: aliceManifest,
  });
  assert.equal(blindBindRes.status, 200);

  const blindUnauthRes = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/aliases/resolve?alias=${encodeURIComponent(blind.aliasKey)}`),
    store,
    options,
  );
  assert.equal(blindUnauthRes.status, 401);

  const blindAuthRes = await dispatchDeliveryRelay(
    new Request(`https://relay.example/api/delivery/v1/aliases/resolve?alias=${encodeURIComponent(blind.aliasKey)}`, {
      headers: { authorization: 'Bearer tenant-a-secret-token' },
    }),
    store,
    options,
  );
  assert.equal(blindAuthRes.status, 200);
  assert.equal((await blindAuthRes.json()).did, alice.did);

  // 6. DELETE /api/delivery/v1/aliases/bind requires root DID challenge & owner match
  const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), store, options);
  const bobHeaders = await buildChallengeHeaders(
    bob.privateJwk,
    bob.publicJwk,
    'https://relay.example/api/delivery/v1',
    relayFetch,
  );
  const badDeleteRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/bind?alias=github:masanork', {
      method: 'DELETE',
      headers: bobHeaders,
    }),
    store,
    options,
  );
  assert.equal(badDeleteRes.status, 403);

  const aliceHeaders = await buildChallengeHeaders(
    alice.privateJwk,
    alice.publicJwk,
    'https://relay.example/api/delivery/v1',
    relayFetch,
  );
  const okDeleteRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/bind?alias=github:masanork', {
      method: 'DELETE',
      headers: aliceHeaders,
    }),
    store,
    options,
  );
  assert.equal(okDeleteRes.status, 200);

  const afterDeleteRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/aliases/resolve?alias=github:masanork'),
    store,
    options,
  );
  assert.equal(afterDeleteRes.status, 404);
});

test('SQLite and Firestore DeliveryRelayStore adapters persist and delete alias bindings', async () => {
  const sampleRecord = {
    alias_key: 'corp:jp:8000012010038',
    did: 'did:jwk:eyJrdHkiOiJFQyJ9',
    key_hash: 'b'.repeat(64),
    trust_level: 'idp_verified',
    display_name: 'デジタル庁',
    attestation: { kind: 'oidc', provider: 'gbizid', verified_at: 1700000000000 },
    updated_at: 1700000000000,
  };

  const sqliteStore = createSqliteDeliveryRelayStore(':memory:');
  try {
    await sqliteStore.bindAlias(sampleRecord);
    const loaded = await sqliteStore.getAliasBinding(sampleRecord.alias_key);
    assert.deepEqual(loaded, sampleRecord);
    assert.equal(await sqliteStore.deleteAliasBinding(sampleRecord.alias_key, sampleRecord.did), true);
    assert.equal(await sqliteStore.getAliasBinding(sampleRecord.alias_key), null);
  } finally {
    sqliteStore.close();
  }

  const { store: kvsStore } = createKvRelayBundle(createMemoryKvBackend());
  await kvsStore.bindAlias(sampleRecord);
  const kvsLoaded = await kvsStore.getAliasBinding(sampleRecord.alias_key);
  assert.deepEqual(kvsLoaded, sampleRecord);
  assert.equal(await kvsStore.deleteAliasBinding(sampleRecord.alias_key, sampleRecord.did), true);
  assert.equal(await kvsStore.getAliasBinding(sampleRecord.alias_key), null);
});

import {
  createAliasVaultStore,
  formatTrustBadgeLabel,
  normalizeQueryToAliasKey,
  resolveAliasWithVaultCache,
} from '../protocol/alias-vault.js';


import { verifyAliasVcAttestation } from '../worker/vc-verifier.js';

test('Production VC verifier validates SD-JWT signatures, _sd disclosures, kb-jwt sd_hash, and holder-binding', async () => {
  const store = createMemoryDeliveryRelayStore();
  const alice = await generateSigningKeyPair();
  const aliceEnc = await generateEncryptionKeyPair('#enc-1');
  const thief = await generateSigningKeyPair();
  const thiefEnc = await generateEncryptionKeyPair('#enc-1');
  const trustedIssuer = await generateSigningKeyPair();
  const untrustedIssuer = await generateSigningKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);

  const aliceManifest = await createSignedManifest({
    rootPrivateJwk: alice.privateJwk,
    rootPublicJwk: alice.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: aliceEnc.id, alg: aliceEnc.alg, publicKeyJwk: aliceEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });
  const thiefManifest = await createSignedManifest({
    rootPrivateJwk: thief.privateJwk,
    rootPublicJwk: thief.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: thiefEnc.id, alg: thiefEnc.alg, publicKeyJwk: thiefEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const makeSdDisclosure = async (salt, key, val) => {
    const raw = base64UrlEncode(new TextEncoder().encode(JSON.stringify([salt, key, val])));
    const digest = base64UrlEncode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw))),
    );
    return { raw, digest };
  };

  const dCorp = await makeSdDisclosure('s1', 'corporate_number', '8000012010038');
  const dName = await makeSdDisclosure('s2', 'legal_name', 'デジタル庁');

  const issuerJwt = await signTestJwt(
    {
      iss: 'https://issuer.digital.go.jp',
      vct: 'urn:jp:corp:registry',
      cnf: { jwk: alice.publicJwk },
      _sd_alg: 'sha-256',
      _sd: [dCorp.digest, dName.digest],
      iat: nowSec - 10,
      exp: nowSec + 600,
    },
    trustedIssuer.privateJwk,
    'gov-k1',
  );

  const presentedWithoutKb = `${issuerJwt}~${dCorp.raw}~${dName.raw}~`;
  const sdHash = base64UrlEncode(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(presentedWithoutKb))),
  );
  const options = {
    nowMs: () => nowSec * 1000,
    trustedIssuerJwks: {
      'https://issuer.digital.go.jp': [{ ...trustedIssuer.publicJwk, kid: 'gov-k1', alg: 'ES256' }],
    },
  };
  const validSdJwtWithKb = await presentWithKb(presentedWithoutKb, alice, store, options, nowSec);
  assert.ok(sdHash.length > 0);
  const presentation = {
    aliasKey: 'corp:jp:8000012010038',
    did: alice.did,
    attestation: { credential: validSdJwtWithKb, format: 'sd-jwt' },
    trustedIssuerJwks: options.trustedIssuerJwks,
    keyBindingAudience: 'https://relay.example',
    nowSec,
  };
  await assert.rejects(
    verifyAliasVcAttestation({ ...presentation, acceptedVcTypes: ['urn:jp:passport'] }),
    /Credential type is not accepted/,
  );
  assert.ok((await verifyAliasVcAttestation({
    ...presentation, acceptedVcTypes: ['urn:jp:corp:registry'],
  })).keyBindingNonce);


  // 1. Valid SD-JWT + kb-jwt binds corp:jp:8000012010038 as vc_attested
  const okRes = await bindAuthed(alice, store, options, {
    alias_key: 'corp:jp:8000012010038',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: validSdJwtWithKb },
    manifest: aliceManifest,
  });
  assert.equal(okRes.status, 200);
  const okJson = await okRes.json();
  assert.equal(okJson.binding.trust_level, 'vc_attested');
  assert.equal(okJson.binding.display_name, 'デジタル庁');

  // 2. Rejects when no trustedIssuerJwks is configured
  const unconfiguredRes = await bindAuthed(alice, store, { nowMs: () => nowSec * 1000 }, {
    alias_key: 'corp:jp:8000012010038',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: validSdJwtWithKb },
    manifest: aliceManifest,
  });
  assert.equal(unconfiguredRes.status, 401);

  // 3. Rejects stolen VC (holder-binding mismatch against thief's manifest)
  const stolenRes = await bindAuthed(thief, store, options, {
    alias_key: 'corp:jp:8000012010038',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: validSdJwtWithKb },
    manifest: thiefManifest,
  });
  assert.equal(stolenRes.status, 401);

  // 4. Rejects corporate number mismatch
  const mismatchRes = await bindAuthed(alice, store, options, {
    alias_key: 'corp:jp:7000012050002',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: validSdJwtWithKb },
    manifest: aliceManifest,
  });
  assert.equal(mismatchRes.status, 401);

  // 5. Rejects untrusted issuer signature
  const forgedJwt = await signTestJwt(
    {
      iss: 'https://issuer.digital.go.jp',
      cnf: { jwk: alice.publicJwk },
      _sd: [dCorp.digest],
      iat: nowSec - 10,
      exp: nowSec + 600,
    },
    untrustedIssuer.privateJwk,
    'gov-k1',
  );
  const forgedRes = await bindAuthed(alice, store, options, {
    alias_key: 'corp:jp:8000012010038',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: `${forgedJwt}~${dCorp.raw}~` },
    manifest: aliceManifest,
  });
  assert.equal(forgedRes.status, 401);
});

import {
  deriveBlindAliasFromCitizenVcClaims,
  stripSdJwtDisclosures,
} from '../protocol/alias-vault.js';

test('My Number Card and ePassport SD-JWT VCs bind blind person and passport aliases without leaking PII', async () => {
  const store = createMemoryDeliveryRelayStore();
  const holder = await generateSigningKeyPair();
  const holderEnc = await generateEncryptionKeyPair('#enc-1');
  const jpkiIssuer = await generateSigningKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);

  const holderManifest = await createSignedManifest({
    rootPrivateJwk: holder.privateJwk,
    rootPublicJwk: holder.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: holderEnc.id, alg: holderEnc.alg, publicKeyJwk: holderEnc.publicJwk }],
    relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
  });

  const makeSdDisclosure = async (salt, key, val) => {
    const raw = base64UrlEncode(new TextEncoder().encode(JSON.stringify([salt, key, val])));
    const digest = base64UrlEncode(
      new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw))),
    );
    return { raw, digest };
  };

  // My Number Card SD-JWT (urn:jp:go:digital:mynumber-card:v1)
  const dName = await makeSdDisclosure('m1', 'name', '髙橋　太郎');
  const dAddr = await makeSdDisclosure('m2', 'address', '東京都千代田区霞が関一丁目２番３号');
  const dBirth = await makeSdDisclosure('m3', 'birth_date', '昭和60年5月3日');
  const dGender = await makeSdDisclosure('m4', 'gender', '男');
  const dProof = await makeSdDisclosure('m5', 'holder_binding_proof', { purpose: 'jpki-holder-passkey-binding' });

  // person:blind:* is derived from Basic 4 Info claims and the tenant's pepper; the relay cannot
  // recompute it, so the credential (issued with the tenant's pepper) must name it as alias_key.
  const blind = await deriveBlindAliasFromCitizenVcClaims(
    {
      name: '髙橋　太郎',
      address: '東京都千代田区霞が関一丁目２番３号',
      birth_date: '昭和60年5月3日',
      gender: '男',
    },
    'city-shelter-secret-pepper-256bit',
  );
  const mynaPayload = {
    iss: 'https://jpki-bridge.sorane.dev',
    vct: 'urn:jp:go:digital:mynumber-card:v1',
    cnf: { jwk: holder.publicJwk },
    _sd_alg: 'sha-256',
    _sd: [dName.digest, dAddr.digest, dBirth.digest, dGender.digest, dProof.digest],
    iat: nowSec - 10,
    exp: nowSec + 600,
  };
  const mynaIssuerJwt = await signTestJwt({ ...mynaPayload, alias_key: blind.aliasKey }, jpkiIssuer.privateJwk, 'jpki-1');
  const fullMynaSdJwt = `${mynaIssuerJwt}~${dName.raw}~${dAddr.raw}~${dBirth.raw}~${dGender.raw}~${dProof.raw}~`;
  const unboundMynaJwt = await signTestJwt(mynaPayload, jpkiIssuer.privateJwk, 'jpki-1');
  const strippedMynaSdJwt = stripSdJwtDisclosures(fullMynaSdJwt);
  assert.ok(!strippedMynaSdJwt.includes(dName.raw));
  assert.ok(!strippedMynaSdJwt.includes(dAddr.raw));
  assert.ok(strippedMynaSdJwt.includes(dProof.raw));

  const options = {
    nowMs: () => nowSec * 1000,
    tenantAuthTokens: { 'shelter-1': 'shelter-token-1' },
    trustedIssuerJwks: {
      'https://jpki-bridge.sorane.dev': [{ ...jpkiIssuer.publicJwk, kid: 'jpki-1', alg: 'ES256' }],
    },
  };

  // A credential that does not name the blind alias vouches for no blind alias.
  const unboundRes = await bindVc(store, options, {
    alias_key: blind.aliasKey,
    tenant_id: 'shelter-1',
    attestation: {
      format: 'sd-jwt',
      credential: await presentWithKb(stripSdJwtDisclosures(`${unboundMynaJwt}~${dProof.raw}~`), holder, store, options, nowSec),
    },
    manifest: holderManifest,
  }, holder);
  assert.equal(unboundRes.status, 401);
  assert.match((await unboundRes.json()).detail, /alias_key/);

  const bindBlindRes = await bindVc(store, options, {
    alias_key: blind.aliasKey,
    tenant_id: 'shelter-1',
    display_name: '避難所登録者',
    attestation: { format: 'sd-jwt', credential: await presentWithKb(strippedMynaSdJwt, holder, store, options, nowSec) },
    manifest: holderManifest,
  }, holder);
  assert.equal(bindBlindRes.status, 200);
  const bindBlindJson = await bindBlindRes.json();
  assert.equal(bindBlindJson.binding.trust_level, 'vc_attested');

  // ePassport SD-JWT (urn:icao:9303:epassport:v1) with surname + given_names
  const pSurname = await makeSdDisclosure('p1', 'surname', 'KUSUNOKI');
  const pGiven = await makeSdDisclosure('p2', 'given_names', 'MASANORI');
  const passportJwt = await signTestJwt(
    {
      iss: 'https://jpki-bridge.sorane.dev',
      vct: 'urn:icao:9303:epassport:v1',
      alias_key: 'local:passport-holder',
      cnf: { jwk: holder.publicJwk },
      _sd_alg: 'sha-256',
      _sd: [pSurname.digest, pGiven.digest],
      iat: nowSec - 10,
      exp: nowSec + 600,
    },
    jpkiIssuer.privateJwk,
    'jpki-1',
  );
  const passportRes = await bindAuthed(holder, store, options, {
    alias_key: 'local:passport-holder',
    trust_level: 'vc_attested',
    attestation: {
      format: 'sd-jwt',
      credential: await presentWithKb(`${passportJwt}~${pSurname.raw}~${pGiven.raw}~`, holder, store, options, nowSec),
    },
    manifest: holderManifest,
  });
  assert.equal(passportRes.status, 200);
  assert.equal((await passportRes.json()).binding.display_name, 'KUSUNOKI MASANORI');
});


import { createMemoryBlobStore } from '../worker/delivery-relay.js';








test('vc_attested binding requires a fresh, single-use SD-JWT key binding, an expiry, and does not take another DID\'s alias', async () => {
  const store = createMemoryDeliveryRelayStore();
  const nowSec = Math.floor(Date.now() / 1000);
  const issuer = await generateSigningKeyPair();
  const options = {
    nowMs: () => nowSec * 1000,
    trustedIssuerJwks: { 'https://issuer.example': [{ ...issuer.publicJwk, kid: 'i1', alg: 'ES256' }] },
  };
  const party = async () => {
    const keys = await generateSigningKeyPair();
    const enc = await generateEncryptionKeyPair('#enc-1');
    const manifest = await createSignedManifest({
      rootPrivateJwk: keys.privateJwk,
      rootPublicJwk: keys.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
      relays: [{ priority: 1, url: RELAY_BASE, provider: 'cloudflare' }],
    });
    return { ...keys, manifest };
  };
  const alice = await party();
  const bob = await party();
  const corp = 'corp:jp:8000012010038';
  const issue = (holder, extra = {}) => signTestJwt(
    { iss: 'https://issuer.example', cnf: { jwk: holder.publicJwk }, corporate_number: '8000012010038', iat: nowSec - 10, exp: nowSec + 600, ...extra },
    issuer.privateJwk,
    'i1',
  );
  const aliceVc = `${await issue(alice)}~`;
  const bind = (holder, credential, aliasKey = corp) => bindVc(store, options, {
    alias_key: aliasKey,
    attestation: { format: 'sd-jwt', credential },
    manifest: holder.manifest,
  }, holder);
  const detail = async (res) => (await res.json()).detail ?? '';

  // No key-binding JWT: a copied credential alone does not bind.
  let res = await bind(alice, aliceVc);
  assert.equal(res.status, 401);
  assert.match(await detail(res), /key-binding JWT is required/);

  // A key binding signed by the holder but with the wrong typ, audience, a stale iat, or a nonce
  // this relay never issued.
  const challenge = async () => (await (await dispatchDeliveryRelay(
    new Request(`${RELAY_BASE}/challenge?recipient_bucket=${await keyHashFromDid(alice.did)}`), store, options,
  )).json()).nonce;
  const kb = async (claims, typ = 'kb+jwt') => {
    const sdHash = base64UrlEncode(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(aliceVc))));
    const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: 'ES256', typ })));
    const payload = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ sd_hash: sdHash, ...claims })));
    const key = await crypto.subtle.importKey('jwk', alice.privateJwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(`${header}.${payload}`)));
    return `${aliceVc}${header}.${payload}.${base64UrlEncode(sig)}`;
  };
  const good = { aud: 'https://relay.example', iat: nowSec };
  res = await bind(alice, await kb({ ...good, nonce: await challenge() }, 'JWT'));
  assert.match(await detail(res), /typ kb\+jwt/);
  res = await bind(alice, await kb({ ...good, aud: 'https://evil.example', nonce: await challenge() }));
  assert.match(await detail(res), /aud mismatch/);
  res = await bind(alice, await kb({ ...good, iat: nowSec - 3600, nonce: await challenge() }));
  assert.match(await detail(res), /iat/);
  res = await bind(alice, await kb({ aud: good.aud, nonce: await challenge() }));
  assert.match(await detail(res), /iat/);
  res = await bind(alice, await kb({ ...good, nonce: 'n-never-issued' }));
  assert.equal(res.status, 401);
  assert.match(await detail(res), /invalid_or_expired_nonce/);

  // A proper presentation binds once; replaying it does not.
  const presented = await presentWithKb(aliceVc, alice, store, options, nowSec);
  res = await bind(alice, presented);
  assert.equal(res.status, 200);
  res = await bind(alice, presented);
  assert.equal(res.status, 401);
  assert.match(await detail(res), /invalid_or_expired_nonce/);

  // A credential without an expiry is refused.
  const noExp = await signTestJwt(
    { iss: 'https://issuer.example', cnf: { jwk: alice.publicJwk }, corporate_number: '8000012010038', iat: nowSec - 10 },
    issuer.privateJwk,
    'i1',
  );
  res = await bind(alice, await presentWithKb(`${noExp}~`, alice, store, options, nowSec));
  assert.equal(res.status, 401);
  assert.match(await detail(res), /no expiry/);

  // Bob's own valid credential for the same corporate number does not take Alice's binding.
  res = await bind(bob, await presentWithKb(`${await issue(bob)}~`, bob, store, options, nowSec));
  assert.equal(res.status, 409);
  assert.equal((await res.json()).error, 'alias_already_bound');
  const held = await store.getAliasBinding(corp);
  assert.equal(held.did, alice.did);

  // Alice may refresh her own binding.
  res = await bind(alice, await presentWithKb(aliceVc, alice, store, options, nowSec));
  assert.equal(res.status, 200);
});

test('Relay API /api/delivery/v1/aliases/bind does not let a caller vouch for itself or take another DID\'s alias', async () => {
  const store = createMemoryDeliveryRelayStore();
  const nowSec = Math.floor(Date.now() / 1000);
  const makeParty = async () => {
    const root = await generateSigningKeyPair();
    const enc = await generateEncryptionKeyPair('#enc-1');
    const manifest = await createSignedManifest({
      rootPrivateJwk: root.privateJwk,
      rootPublicJwk: root.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: enc.id, alg: enc.alg, publicKeyJwk: enc.publicJwk }],
      relays: [{ priority: 1, url: 'https://relay.example/api/delivery/v1', provider: 'cloudflare' }],
    });
    return { ...root, manifest };
  };
  const victim = await makeParty();
  const attacker = await makeParty();
  const victimManifest = victim.manifest;
  const attackerManifest = attacker.manifest;
  const attackerIdp = await generateSigningKeyPair();
  const fetched = [];
  const options = {
    nowMs: () => nowSec * 1000,
    fetchImpl: async (url) => {
      fetched.push(String(url));
      if (String(url) === 'https://attacker.example/jwks.json') {
        return new Response(JSON.stringify({ keys: [{ ...attackerIdp.publicJwk, kid: 'k1', alg: 'ES256' }] }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        });
      }
      return new Response('not found', { status: 404 });
    },
  };
  const bind = (signer, body) => bindAuthed(signer, store, options, body);

  // 1. Without a trusted issuer configured, an unchecked credential is not 'vc_attested'
  //    (the built-in verifier finds no key for it).
  const vcRes = await bind(attacker, {
    alias_key: 'github:masanork',
    trust_level: 'vc_attested',
    attestation: { format: 'sd-jwt', credential: 'anything' },
    manifest: attackerManifest,
  });
  assert.equal(vcRes.status, 401);
  assert.equal((await vcRes.json()).error, 'vc_verification_failed');
  assert.equal(await store.getAliasBinding('github:masanork'), null);

  // 2. The JWKS location and issuers sent by the caller are not trusted.
  const forged = await signTestJwt(
    {
      iss: 'https://attacker.example',
      sub: 'victim',
      aud: 'attacker-client',
      email: 'victim@city.example.lg.jp',
      email_verified: true,
      iat: nowSec - 10,
      exp: nowSec + 300,
    },
    attackerIdp.privateJwk,
  );
  for (const provider of ['oidc', 'gbizid']) {
    const res = await bind(attacker, {
      provider,
      id_token: forged,
      expected_audience: 'attacker-client',
      jwks_uri: 'https://attacker.example/jwks.json',
      accepted_issuers: ['https://attacker.example'],
      alias_key: 'corp:jp:8000012010038',
      manifest: attackerManifest,
    });
    assert.equal(res.status, 400);
    assert.equal((await res.json()).error, 'oidc_provider_not_configured');
  }
  const googleRes = await bind(attacker, {
    provider: 'google',
    id_token: forged,
    expected_audience: 'attacker-client',
    jwks_uri: 'https://attacker.example/jwks.json',
    accepted_issuers: ['https://attacker.example'],
    manifest: attackerManifest,
  });
  assert.equal(googleRes.status, 400);
  const accountRes = await dispatchDeliveryRelay(
    new Request('https://relay.example/api/delivery/v1/accounts/bind-oidc', {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...await authHeadersFor(attacker, store, options),
      },
      body: JSON.stringify({
        provider: 'oidc',
        id_token: forged,
        expected_audience: 'attacker-client',
        jwks_uri: 'https://attacker.example/jwks.json',
        manifest: attackerManifest,
      }),
    }),
    store,
    options,
  );
  assert.equal(accountRes.status, 400);
  assert.equal((await accountRes.json()).error, 'oidc_provider_not_configured');
  assert.ok(!fetched.includes('https://attacker.example/jwks.json'), `fetched: ${fetched.join(', ')}`);
  assert.equal(await store.getAliasBinding('google:email:victim@city.example.lg.jp'), null);
  assert.equal(await store.getAliasBinding('corp:jp:8000012010038'), null);

  // 3. A self-asserted bind cannot take an alias that another DID holds; the holder can re-bind.
  const victimBind = await bind(victim, { alias_key: 'note:shared-name', trust_level: 'self_asserted', manifest: victimManifest });
  assert.equal(victimBind.status, 200);
  const takeover = await bind(attacker, { alias_key: 'note:shared-name', trust_level: 'self_asserted', manifest: attackerManifest });
  assert.equal(takeover.status, 409);
  assert.equal((await takeover.json()).error, 'alias_already_bound');
  assert.equal((await store.getAliasBinding('note:shared-name')).did, victimManifest.subject_did);
  const rebind = await bind(victim, { alias_key: 'note:shared-name', trust_level: 'self_asserted', manifest: victimManifest });
  assert.equal(rebind.status, 200);
});

test('PQC ML-DSA-65 supports OID4VP JAR sign/verify and SD-JWT holder key-binding on relay aliases/bind', async () => {
  const { signOid4vpRequestJwt, verifyOid4vpRequestJwt } = await import('../protocol/agent-oid4vp.js');
  const { generateEphemeralP256JweKey } = await import('../protocol/oid4vp-mdoc.js');

  const pqcHolder = await generateSigningKeyPair('ML-DSA-65');
  const pqcEnc = await generateEncryptionKeyPair('#enc-1');
  const nowSec = Math.floor(Date.now() / 1000);

  // 1. ML-DSA-65 OID4VP JAR sign & verify (bound to did:jwk client_id)
  const eph = await generateEphemeralP256JweKey('eph-pqc-1');
  const dcql = JSON.stringify({ credentials: [{ id: 'mdl', format: 'mso_mdoc' }] });
  const jar = await signOid4vpRequestJwt({
    signerPrivateJwk: pqcHolder.privateJwk,
    signerPublicJwk: pqcHolder.publicJwk,
    clientId: pqcHolder.did,
    nonce: 'pqc-jar-nonce-1',
    dcqlQueryJson: dcql,
    ephemeralPublicJwk: eph.publicJwk,
    iatSec: nowSec,
    expSec: nowSec + 300,
  });
  const verifiedJar = await verifyOid4vpRequestJwt(jar, {
    expectedClientId: pqcHolder.did,
    expectedNonce: 'pqc-jar-nonce-1',
    nowSec: nowSec + 10,
  });
  assert.equal(verifiedJar.clientId, pqcHolder.did);
  assert.equal(verifiedJar.nonce, 'pqc-jar-nonce-1');
  assert.equal(verifiedJar.signerPublicJwk.kty, 'AKP');

  // 2. ML-DSA-65 SD-JWT key-binding JWT accepted by relay /aliases/bind
  const store = createMemoryDeliveryRelayStore();
  const issuer = await generateSigningKeyPair();
  const pqcManifest = await createSignedManifest({
    rootPrivateJwk: pqcHolder.privateJwk,
    rootPublicJwk: pqcHolder.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: pqcEnc.id, alg: pqcEnc.alg, publicKeyJwk: pqcEnc.publicJwk }],
    relays: [{ priority: 1, url: RELAY_BASE, provider: 'cloudflare' }],
  });
  const options = {
    nowMs: () => nowSec * 1000,
    trustedIssuerJwks: { 'https://issuer.example': [{ ...issuer.publicJwk, kid: 'i1', alg: 'ES256' }] },
  };
  const issuerJwt = await signTestJwt(
    {
      iss: 'https://issuer.example',
      cnf: { jwk: pqcHolder.publicJwk },
      corporate_number: '8000012010038',
      iat: nowSec - 10,
      exp: nowSec + 600,
    },
    issuer.privateJwk,
    'i1',
  );
  const presented = await presentWithKb(`${issuerJwt}~`, pqcHolder, store, options, nowSec);
  const res = await bindVc(store, options, {
    alias_key: 'corp:jp:8000012010038',
    attestation: { format: 'sd-jwt', credential: presented },
    manifest: pqcManifest,
  }, pqcHolder);
  assert.equal(res.status, 200);
  assert.equal((await res.json()).binding.did, pqcHolder.did);
});
