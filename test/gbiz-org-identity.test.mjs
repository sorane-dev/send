// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import test from 'node:test';

import {
  corporateAliasKey,
  formatCorporateAliasKey,
  parseCorporateAliasKey,
  validateCorporateDepartmentId,
} from '../protocol/alias-normalization.js';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { resolveOrganizationWellKnown } from '../protocol/findability.js';
import { extractGbizAccountType } from '../worker/oidc-provider.js';
import {
  normalizeAliasKeyInput,
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { base64UrlEncode } from '../protocol/cose-envelope.js';

function signRs256Jwt(payload, privateKey, kid = 'gbiz-k1') {
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid })));
  const body = base64UrlEncode(new TextEncoder().encode(JSON.stringify(payload)));
  const sig = nodeCrypto.sign('RSA-SHA256', Buffer.from(`${header}.${body}`), privateKey);
  return `${header}.${body}.${base64UrlEncode(new Uint8Array(sig))}`;
}

test('corp:jp corporate number + department normalization and validation', () => {
  assert.equal(validateCorporateDepartmentId(' PQC-Office_01 '), 'pqc-office_01');
  assert.throws(() => validateCorporateDepartmentId('../etc'));
  assert.equal(formatCorporateAliasKey('8000012010038', 'Procurement'), 'corp:jp:8000012010038#procurement');
  assert.deepEqual(parseCorporateAliasKey('corp:jp:８００００-１２０１-００３８#PQC-Office'), {
    corporateNumber: '8000012010038',
    department: 'pqc-office',
  });
  assert.deepEqual(parseCorporateAliasKey('corp:jp:8000012010038'), {
    corporateNumber: '8000012010038',
  });
  assert.equal(corporateAliasKey('8000012010038', 'sec'), 'corp:jp:8000012010038#sec');
  assert.equal(extractGbizAccountType({ gbizid_account_type: 'プライム' }), 'prime');
  assert.equal(extractGbizAccountType({ account_type: 'member' }), 'member');
  assert.equal(extractGbizAccountType({ account_type: 'entry' }), 'entry');
});

test('g-BizID role guards reject entry accounts and restrict member accounts to #dept bindings', async () => {
  const { publicKey: rsaPub, privateKey: rsaPriv } = nodeCrypto.generateKeyPairSync('rsa', {
    modulusLength: 2048,
  });
  const rsaJwk = { ...rsaPub.export({ format: 'jwk' }), kid: 'gbiz-k1', alg: 'RS256', use: 'sig' };

  const store = createMemoryDeliveryRelayStore();
  const issuer = 'https://gbizid.go.jp';
  const corp = '8000012010038';
  const options = {
    ...deliveryRelayOptionsFromEnv({}),
    oidcIssuers: { gbizid: [issuer] },
    oidcAudience: 'sorane-pqc-poc',
    trustedIssuerJwks: { [issuer]: rsaJwk },
    oidcOrganizationAliasOwners: new Map([
      [`corp:jp:${corp}`, new Map([[issuer, new Set(['prime-sub', 'member-sub', 'entry-sub'])]])],
    ]),
  };

  const orgRoot = await generateSigningKeyPair('ML-DSA-65');
  const orgEnc = await generateEncryptionKeyPair('#enc-1', 'X-Wing');
  const orgKh = await keyHashFromDid(orgRoot.did);
  const nowSec = Math.floor(Date.now() / 1000);
  const orgManifest = await createSignedManifest({
    rootPrivateJwk: orgRoot.privateJwk,
    rootPublicJwk: orgRoot.publicJwk,
    seq: 1,
    now: nowSec,
    ttlSeconds: 3600,
    relays: [{ priority: 1, url: 'https://relay.example.jp/api/delivery/v1', provider: 'cloudflare' }],
    encryptionKeys: [{ id: '#enc-1', alg: 'X-Wing', publicKeyJwk: orgEnc.publicJwk }],
  });

  const postBind = async (accountType, sub, aliasKey) => {
    const chRes = await dispatchDeliveryRelay(
      new Request(`https://relay.example.jp/api/delivery/v1/challenge?recipient_bucket=${orgKh}&purpose=oidc`),
      store,
      options,
    );
    const { nonce } = await chRes.json();
    const idToken = signRs256Jwt(
      {
        iss: issuer,
        sub,
        aud: 'sorane-pqc-poc',
        nonce,
        corporate_number: corp,
        gbizid_account_type: accountType,
        name: 'デジタル庁テスト法人',
        iat: nowSec - 5,
        exp: nowSec + 300,
      },
      rsaPriv,
    );
    const apiCh = await dispatchDeliveryRelay(
      new Request(`https://relay.example.jp/api/delivery/v1/challenge?recipient_bucket=${orgKh}`),
      store,
      options,
    );
    const { nonce: apiNonce } = await apiCh.json();
    const { signCoseSign1 } = await import('../protocol/delivery-envelope.js');
    const apiSig = await signCoseSign1(
      new TextEncoder().encode(`${apiNonce}:${orgKh}`),
      orgRoot.privateJwk,
      { kid: `${orgRoot.did}#root` },
    );
    return dispatchDeliveryRelay(
      new Request('https://relay.example.jp/api/delivery/v1/aliases/bind', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-delivery-did': orgRoot.did,
          'x-delivery-nonce': apiNonce,
          'x-delivery-sig': base64UrlEncode(apiSig),
        },
        body: JSON.stringify({
          provider: 'gbizid',
          id_token: idToken,
          expected_nonce: nonce,
          expected_audience: 'sorane-pqc-poc',
          alias_key: aliasKey,
          manifest: orgManifest,
        }),
      }),
      store,
      options,
    );
  };

  for (const role of [undefined, 'unknown']) {
    const denied = await postBind(role, 'prime-sub', `corp:jp:${corp}`);
    assert.equal(denied.status, 403);
    assert.equal((await denied.json()).error, 'gbizid_account_type_required');
    assert.ok(!await store.getAliasBinding(`corp:jp:${corp}`));
  }

  // 1. entry rejected (403 gbizid_entry_not_allowed)
  const entryRes = await postBind('entry', 'entry-sub', `corp:jp:${corp}#pqc-office`);
  assert.equal(entryRes.status, 403);
  assert.equal((await entryRes.json()).error, 'gbizid_entry_not_allowed');

  // 2. member binding org root without #dept rejected (403 gbizid_member_requires_department)
  const memberRootRes = await postBind('member', 'member-sub', `corp:jp:${corp}`);
  assert.equal(memberRootRes.status, 403);
  assert.equal((await memberRootRes.json()).error, 'gbizid_member_requires_department');

  // 3. member binding hierarchical department succeeds (200)
  const memberDeptRes = await postBind('member', 'member-sub', `corp:jp:${corp}#pqc-office`);
  assert.equal(memberDeptRes.status, 200);
  const deptResolve = await dispatchDeliveryRelay(
    new Request(`https://relay.example.jp/api/delivery/v1/aliases/resolve?alias=${encodeURIComponent(`corp:jp:${corp}#pqc-office`)}`),
    store,
    options,
  );
  assert.equal(deptResolve.status, 200);
  assert.equal((await deptResolve.json()).key_hash, orgKh);

  // 4. prime binding org root succeeds (200)
  const primeRootRes = await postBind('prime', 'prime-sub', `corp:jp:${corp}`);
  assert.equal(primeRootRes.status, 200);
});

test('Multi-department .well-known organization discovery parses department endpoints cleanly', async () => {
  const { readFile } = await import('node:fs/promises');
  const doc = JSON.parse(await readFile(new URL('./fixtures/organization-well-known.json', import.meta.url)));
  const resolve = data => resolveOrganizationWellKnown('agency.example.go.jp', {
    fetchImpl: async url => {
      assert.equal(String(url), 'https://agency.example.go.jp/.well-known/sorane-send.json');
      return Response.json(data);
    },
  });
  const result = await resolve(doc);
  assert.deepEqual(result.departments, doc.departments);
  await assert.rejects(resolve({ ...doc, proof: undefined }));
  await assert.rejects(resolve({ ...doc, departments: [...doc.departments, ...doc.departments] }));
  doc.departments[0].display_name = 'changed';
  await assert.rejects(resolve(doc));
});

test('shared g-BizID role contract', async () => {
  const { readFile } = await import('node:fs/promises');
  const vectors = JSON.parse(await readFile(new URL('./fixtures/gbiz-roles.json', import.meta.url), 'utf8'));
  for (const [claims, role] of vectors) assert.equal(extractGbizAccountType(claims) ?? null, role);
});

test('shared canonical directory names', async () => {
  const { readFile } = await import('node:fs/promises');
  const cases = JSON.parse(await readFile(new URL('./fixtures/alias-normalization.json', import.meta.url)));
  for (const [input, expected] of cases) assert.equal(normalizeAliasKeyInput(input), expected, input);
});
