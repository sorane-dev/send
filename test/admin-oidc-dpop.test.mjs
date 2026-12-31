// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { createMemoryComplianceStore } from '../worker/compliance.js';
import {
  createMemoryDeliveryRelayStore,
  deliveryRelayOptionsFromEnv,
  dispatchDeliveryRelay,
} from '../worker/delivery-relay.js';
import { computeEcP256JwkThumbprint } from '../worker/oidc-provider.js';
import { base64UrlEncodeBytes } from '../protocol/delivery-verify.js';

function b64uJson(value) {
  return base64UrlEncodeBytes(new TextEncoder().encode(JSON.stringify(value)));
}

async function signEs256Jwt(privateKey, header, payload) {
  const input = `${b64uJson(header)}.${b64uJson(payload)}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      privateKey,
      new TextEncoder().encode(input),
    ),
  );
  return `${input}.${base64UrlEncodeBytes(sig)}`;
}

async function sha256B64u(text) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return base64UrlEncodeBytes(new Uint8Array(digest));
}

test('admin routes enforce OIDC + DPoP + AAL3 + <=15m TTL and derive actor from verified sub', async () => {
  const idpPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const idpPub = { ...(await crypto.subtle.exportKey('jwk', idpPair.publicKey)), kid: 'idp-1', alg: 'ES256', use: 'sig' };
  const dpopPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const dpopPub = await crypto.subtle.exportKey('jwk', dpopPair.publicKey);
  const dpopJkt = await computeEcP256JwkThumbprint(dpopPub);

  const otherDpopPair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const otherDpopPub = await crypto.subtle.exportKey('jwk', otherDpopPair.publicKey);

  const nowSec = 1_770_000_000;
  const issuer = 'https://auth.mikaki.org';
  const audience = 'https://relay.example/internal/admin';
  const replayCache = new Set();

  const adminOidc = {
    issuer,
    audience,
    jwks: { keys: [idpPub] },
    allowedSubjects: ['admin-sub-1'],
    requiredScope: 'relay:admin',
  };

  // Env helper ensures ADMIN_OIDC_CONFIG supersedes static ADMIN_AUTH_TOKEN.
  const fromEnv = deliveryRelayOptionsFromEnv({
    ADMIN_OIDC_CONFIG: JSON.stringify(adminOidc),
    ADMIN_AUTH_TOKEN: 'legacy-static-secret',
  });
  assert.ok(fromEnv.adminOidc);
  assert.equal(fromEnv.adminAuthToken, undefined);

  const store = createMemoryDeliveryRelayStore();
  const complianceStore = createMemoryComplianceStore();
  const opts = {
    complianceStore,
    adminOidc,
    adminDpopReplayCache: replayCache,
    adminAuthToken: 'legacy-static-secret', // Must be ignored when adminOidc is set.
    nowMs: () => nowSec * 1000,
  };

  const makeToken = (overrides = {}) =>
    signEs256Jwt(
      idpPair.privateKey,
      { alg: 'ES256', kid: 'idp-1', typ: 'JWT' },
      {
        iss: issuer,
        aud: audience,
        sub: 'admin-sub-1',
        iat: nowSec - 10,
        exp: nowSec + 600,
        scope: 'relay:admin',
        amr: ['hwk'],
        cnf: { jkt: dpopJkt },
        ...overrides,
      },
    );

  const makeDpop = async (token, method, htu, jti, pair = dpopPair, pub = dpopPub) =>
    signEs256Jwt(
      pair.privateKey,
      { typ: 'dpop+jwt', alg: 'ES256', jwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y } },
      { htm: method, htu, iat: nowSec, jti, ath: await sha256B64u(token) },
    );

  // 1. Valid short-lived AAL3 OIDC + DPoP token succeeds and ignores spoofed x-admin-actor.
  const validToken = await makeToken();
  const takedownUrl = 'https://relay.example/internal/admin/takedown';
  const validDpop = await makeDpop(validToken, 'POST', takedownUrl, 'jti-valid-0001');
  const okRes = await dispatchDeliveryRelay(
    new Request(takedownUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `DPoP ${validToken}`,
        dpop: validDpop,
        'x-admin-actor': 'spoofed-actor',
      },
      body: JSON.stringify({
        target_kind: 'alias_key',
        target_id: 'alias-1',
        reason_code: 'legal_takedown',
      }),
    }),
    store,
    opts,
  );
  assert.equal(okRes.status, 200);

  // Audit log must record verified `${issuer}#${sub}` instead of spoofed x-admin-actor.
  const auditUrl = 'https://relay.example/internal/admin/audit-log';
  const auditDpop = await makeDpop(validToken, 'GET', auditUrl, 'jti-audit-0002');
  const auditRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${validToken}`, dpop: auditDpop },
    }),
    store,
    opts,
  );
  assert.equal(auditRes.status, 200);
  const auditJson = await auditRes.json();
  assert.equal(auditJson.entries[0].actor, `${issuer}#admin-sub-1`);

  // 2. Replayed DPoP jti is rejected (401).
  const replayRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${validToken}`, dpop: auditDpop },
    }),
    store,
    opts,
  );
  assert.equal(replayRes.status, 401);

  // 3. Static legacy bearer token is rejected when adminOidc is configured (401).
  const staticRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: 'Bearer legacy-static-secret' },
    }),
    store,
    opts,
  );
  assert.equal(staticRes.status, 401);

  // 4. Long-lived token (TTL > 900s) is rejected (401).
  const longToken = await makeToken({ iat: nowSec, exp: nowSec + 3600 });
  const longDpop = await makeDpop(longToken, 'GET', auditUrl, 'jti-long-0003');
  const longRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${longToken}`, dpop: longDpop },
    }),
    store,
    opts,
  );
  assert.equal(longRes.status, 401);
  assert.equal((await longRes.json()).error, 'token_ttl_exceeded');

  // 5. Wrong DPoP holder key is rejected (401).
  const wrongKeyDpop = await makeDpop(validToken, 'GET', auditUrl, 'jti-wrong-0004', otherDpopPair, otherDpopPub);
  const wrongKeyRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${validToken}`, dpop: wrongKeyDpop },
    }),
    store,
    opts,
  );
  assert.equal(wrongKeyRes.status, 401);

  // 6. Missing DPoP header is rejected (401).
  const noDpopRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${validToken}` },
    }),
    store,
    opts,
  );
  assert.equal(noDpopRes.status, 401);

  // 7. Missing phishing-resistant MFA is rejected (403).
  const pwdToken = await makeToken({ amr: ['pwd'] });
  const pwdDpop = await makeDpop(pwdToken, 'GET', auditUrl, 'jti-pwd-0005');
  const pwdRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${pwdToken}`, dpop: pwdDpop },
    }),
    store,
    opts,
  );
  assert.equal(pwdRes.status, 403);
  assert.equal((await pwdRes.json()).error, 'phishing_resistant_mfa_required');

  // 8. Disallowed subject is rejected (403).
  const badSubToken = await makeToken({ sub: 'untrusted-sub' });
  const badSubDpop = await makeDpop(badSubToken, 'GET', auditUrl, 'jti-sub-0006');
  const badSubRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${badSubToken}`, dpop: badSubDpop },
    }),
    store,
    opts,
  );
  assert.equal(badSubRes.status, 403);
  assert.equal((await badSubRes.json()).error, 'admin_subject_not_allowed');

  // 9. Missing required scope is rejected (403).
  const noScopeToken = await makeToken({ scope: 'relay:read' });
  const noScopeDpop = await makeDpop(noScopeToken, 'GET', auditUrl, 'jti-scope-0007');
  const noScopeRes = await dispatchDeliveryRelay(
    new Request(auditUrl, {
      method: 'GET',
      headers: { authorization: `DPoP ${noScopeToken}`, dpop: noScopeDpop },
    }),
    store,
    opts,
  );
  assert.equal(noScopeRes.status, 403);
  assert.equal((await noScopeRes.json()).error, 'insufficient_scope');
});
