// SPDX-License-Identifier: MIT OR Apache-2.0
import { deliveryBatch } from './relay-recovery.mjs';
import assert from 'node:assert/strict';
import { generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { createSignedManifest, generateEncryptionKeyPair, generateSigningKeyPair, keyHashFromDid } from '../../protocol/delivery-envelope.js';
import { buildChallengeHeaders } from '../../protocol/delivery-client.js';

export function identityFixture(alg) {
  const iss = 'https://issuer.example';
  const aud = 'relay-tests';
  const sub = 'test-owner';
  const alias = 'corp:jp:8000012010038';
  const { privateKey, publicKey } = alg === 'RS256'
    ? generateKeyPairSync('rsa', { modulusLength: 2048 })
    : generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const key = { ...publicKey.export({ format: 'jwk' }), alg, kid: 'idp', use: 'sig' };
  const env = {
    OIDC_AUDIENCE: aud, OIDC_TRUSTED_ISSUERS: JSON.stringify({ gbizid: [iss] }),
    VC_TRUSTED_ISSUER_JWKS: JSON.stringify({ [iss]: [key] }),
    DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS: JSON.stringify({ [alias]: { [iss]: [sub] } }),
    DELIVERY_SSF_RECEIVER: JSON.stringify({ issuer: iss, audience: 'signals', jwks: { keys: [key] } }),
  };
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jwt = (typ, claims, kid = 'idp') => {
    const data = encode({ alg, typ, kid }) + '.' + encode({ iss, ...claims });
    return data + '.' + sign('sha256', Buffer.from(data), { key: privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url');
  };
  return { env, async check(base, restart) {
    const owner = await generateSigningKeyPair('ML-DSA-65');
    const bucket = await keyHashFromDid(owner.did);
    const enc = await generateEncryptionKeyPair('#enc', 'X-Wing');
    const now = Math.floor(Date.now() / 1000);
    const manifest = await createSignedManifest({
      rootPrivateJwk: owner.privateJwk, rootPublicJwk: owner.publicJwk,
      seq: 1, now, ttlSeconds: 900, relays: [{ priority: 1, url: base, provider: 'custom' }],
      encryptionKeys: [{ id: '#enc', alg: 'X-Wing', publicKeyJwk: enc.publicJwk }],
    });
    const bind = async (kid = 'idp', exp = now + 300, role = 'prime', aliasKey, subject = sub) => {
      const { nonce } = await (await fetch(base + '/challenge?purpose=oidc&recipient_bucket=' + bucket)).json();
      const token = jwt('JWT', { sub: subject, aud, exp, nonce, corporate_number: alias.slice(8), account_type: role }, kid);
      const headers = await buildChallengeHeaders(owner.privateJwk, owner.publicJwk, base);
      return fetch(base + '/accounts/bind-oidc', { method: 'POST', headers: { ...headers, 'content-type': 'application/json' },
        body: JSON.stringify({ manifest, alias_key: aliasKey, provider: 'gbizid', id_token: token, expected_nonce: nonce }) });
    };
    const push = async (action, iat, kid) => {
      const event = 'https://schemas.openid.net/secevent/risc/event-type/account-' + action;
      const token = jwt('secevent+jwt', { aud: 'signals', iat, jti: randomUUID(),
        sub_id: { format: 'iss_sub', iss, sub }, events: { [event]: {} } }, kid);
      return fetch(base + '/ssf/push', { method: 'POST', headers: { 'content-type': 'application/secevent+jwt' }, body: token });
    };
    assert.equal((await bind('other')).status, 401);
    assert.equal((await bind('idp', now - 1)).status, 401);
    assert.equal((await bind('idp', now + 300, 'prime', alias, 'unassigned')).status, 403);
    for (const role of ['unknown', 'entry', 'member', null]) {
      assert.equal((await bind('idp', now + 300, role)).status, 403, role);
    }
    const department = await bind('idp', now + 300, 'member', alias + '#PQC');
    assert.equal(department.status, 200);
    assert.equal((await department.json()).binding.subject, alias + '#pqc');
    const bound = await bind();
    const result = await bound.json();
    assert.equal(bound.status, 200, result.error);
    const subject = result.binding.subject;
    assert.equal(subject, alias);
    const check = async status => {
      for (const path of ['/aliases/resolve?alias=', '/accounts?subject=']) {
        const response = await fetch(base + path + encodeURIComponent(subject));
        assert.equal(response.status, status, path);
        const text = await response.text();
        assert.equal(text.includes('oidc_subject'), false);
        if (status === 200 && path.startsWith('/aliases/resolve')) {
          const resolved = JSON.parse(text);
          assert.equal('display_name' in resolved, false);
          assert.equal(typeof resolved.verified_name, 'string');
        }
      }
    };
    await check(200);
    const verifyRestore = await deliveryBatch(base, owner, manifest, bucket);
    assert.equal((await push('disabled', now, 'other')).status, 400);
    await check(200);
    assert.equal((await push('disabled', now)).status, 202);
    await check(404);
    assert.equal((await bind()).status, 403);
    await restart();
    await check(404);
    for (const iat of [now - 1, now]) {
      assert.equal((await push('enabled', iat)).status, 202);
      await check(404);
    }
    assert.equal((await push('enabled', now + 1)).status, 202);
    await check(200);
    await verifyRestore();
  } };
}
