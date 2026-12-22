// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import { base64UrlEncodeBytes, canonicalPublicP256Jwk } from '../protocol/delivery-verify.js';
import {
  apiBaseForHost,
  buildGitAuthorizeUrl,
  exchangeGitOAuthCode,
  fetchGitAccountProfile,
  formatAccountSubject,
  normalizeGitHost,
} from '../worker/git-provider.js';
import {
  buildOidcAuthorizeUrl,
  GOOGLE_OIDC_PRESET,
  verifyOidcIdToken,
} from '../worker/oidc-provider.js';

const encoder = new TextEncoder();

function b64uJson(obj) {
  return base64UrlEncodeBytes(encoder.encode(JSON.stringify(obj)));
}

function jsonRes(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function generateEs256Key(kid) {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const pub = canonicalPublicP256Jwk(await crypto.subtle.exportKey('jwk', kp.publicKey));
  return { privateKey: kp.privateKey, jwk: kid ? { ...pub, kid } : { ...pub } };
}

async function generateRs256Key(kid) {
  const kp = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  );
  const exported = await crypto.subtle.exportKey('jwk', kp.publicKey);
  return {
    privateKey: kp.privateKey,
    jwk: { kty: 'RSA', n: exported.n, e: exported.e, ...(kid ? { kid } : {}) },
  };
}

async function signJwt(header, payload, privateKey, alg = 'ES256') {
  const signingInput = `${b64uJson(header)}.${b64uJson(payload)}`;
  const sig = alg === 'RS256'
    ? await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, encoder.encode(signingInput))
    : await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, encoder.encode(signingInput));
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sig))}`;
}

// ============================================================================
// worker/oidc-provider.ts
// ============================================================================

test('buildOidcAuthorizeUrl constructs authorize URLs with defaults and optional PKCE/hd params', () => {
  const minimal = new URL(buildOidcAuthorizeUrl(GOOGLE_OIDC_PRESET, {
    clientId: 'cid-1',
    redirectUri: 'https://relay.example/callback',
    state: 'st-1',
    nonce: 'nc-1',
  }));
  assert.equal(minimal.origin + minimal.pathname, GOOGLE_OIDC_PRESET.authorizeEndpoint);
  assert.equal(minimal.searchParams.get('response_type'), 'code');
  assert.equal(minimal.searchParams.get('scope'), 'openid email profile');
  assert.equal(minimal.searchParams.get('client_id'), 'cid-1');
  assert.equal(minimal.searchParams.get('code_challenge'), null);
  assert.equal(minimal.searchParams.get('hd'), null);

  const full = new URL(buildOidcAuthorizeUrl(GOOGLE_OIDC_PRESET, {
    clientId: 'cid-2',
    redirectUri: 'https://relay.example/callback',
    state: 'st-2',
    nonce: 'nc-2',
    scope: 'openid email',
    codeChallenge: 'pkce-challenge-123',
    hostedDomain: 'corp.example',
  }));
  assert.equal(full.searchParams.get('scope'), 'openid email');
  assert.equal(full.searchParams.get('code_challenge'), 'pkce-challenge-123');
  assert.equal(full.searchParams.get('code_challenge_method'), 'S256');
  assert.equal(full.searchParams.get('hd'), 'corp.example');
});

test('verifyOidcIdToken verifies Google, gBizID, digital-auth, and generic OIDC tokens (RS256 & ES256) and rejects invalid claims/signatures', async () => {
  const nowSec = 1_750_000_000;
  const rsKey = await generateRs256Key('rsa-k1');
  const rsKey2 = await generateRs256Key('rsa-k2');
  const esKey = await generateEs256Key('ec-k1');
  const otherEsKey = await generateEs256Key('ec-k2');

  const jwks = {
    keys: [
      // Malformed candidate first (same kid) to test try/catch fallback in verifyJwtSignature
      { kty: 'RSA', n: '!!!', e: 'AQAB', kid: 'rsa-k1' },
      rsKey.jwk,
      esKey.jwk,
    ],
  };

  // 1. Google RS256 with hd and name
  const googleTok = await signJwt(
    { alg: 'RS256', kid: 'rsa-k1' },
    {
      iss: 'https://accounts.google.com',
      aud: 'client-google',
      exp: nowSec + 300,
      nbf: nowSec - 10,
      nonce: 'nonce-g1',
      sub: 'g-sub-1',
      email: 'Alice@Corp.Example',
      email_verified: true,
      name: 'Alice Tanaka',
      hd: 'Corp.Example',
    },
    rsKey.privateKey,
    'RS256',
  );
  const gVerified = await verifyOidcIdToken(googleTok, {
    provider: 'google',
    expectedAudience: 'client-google',
    expectedNonce: 'nonce-g1',
    jwks,
    nowSec,
  });
  assert.deepEqual(gVerified, {
    provider: 'google',
    issuer: 'https://accounts.google.com',
    sub: 'g-sub-1',
    subject: 'google:email:alice@corp.example',
    username: 'alice@corp.example',
    displayName: 'Alice Tanaka',
    email: 'alice@corp.example',
    orgDomain: 'corp.example',
  });

  // Google without hd/name, array aud, alternate accepted issuer accounts.google.com
  const googleMinTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    {
      iss: 'accounts.google.com',
      aud: ['client-google'],
      exp: nowSec + 300,
      sub: 'g-sub-2',
      email: 'bob@gmail.com',
      email_verified: true,
    },
    esKey.privateKey,
    'ES256',
  );
  const gMinVerified = await verifyOidcIdToken(googleMinTok, {
    provider: 'google',
    expectedAudience: 'client-google',
    jwks,
    nowSec,
  });
  assert.equal(gMinVerified.displayName, 'bob@gmail.com');
  assert.equal(gMinVerified.orgDomain, undefined);

  // Google with unverified email rejected
  const unverifiedEmailTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    {
      iss: 'https://accounts.google.com',
      aud: 'client-google',
      exp: nowSec + 300,
      sub: 'g-sub-3',
      email: 'unverified@example.com',
      email_verified: false,
    },
    esKey.privateKey,
    'ES256',
  );
  await assert.rejects(
    () => verifyOidcIdToken(unverifiedEmailTok, { provider: 'google', expectedAudience: 'client-google', jwks, nowSec }),
    /requires verified email/,
  );

  // 2. gBizID with and without corporate_number
  const gbizTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    {
      iss: 'https://gbizid.go.jp',
      aud: 'client-gbiz',
      exp: nowSec + 300,
      sub: 'gbiz-1',
      name: 'Sorane Corp',
      email: 'admin@sorane.jp',
      corporate_number: '80000-1201-0038',
      hd: 'Sorane.JP',
    },
    esKey.privateKey,
  );
  const gbizVerified = await verifyOidcIdToken(gbizTok, {
    provider: 'gbizid',
    acceptedIssuers: ['https://gbizid.go.jp'],
    expectedAudience: 'client-gbiz',
    jwks,
    nowSec,
  });
  assert.equal(gbizVerified.subject, 'corp:jp:8000012010038');
  assert.equal(gbizVerified.corporateNumber, '8000012010038');
  assert.equal(gbizVerified.orgDomain, 'sorane.jp');

  // Generic OIDC / digital-auth without optional claims
  const genericTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    {
      iss: 'https://auth.digital.go.jp',
      aud: 'client-da',
      exp: nowSec + 300,
      sub: 'da-user-99',
    },
    esKey.privateKey,
  );
  const daVerified = await verifyOidcIdToken(genericTok, {
    provider: 'digital-auth',
    acceptedIssuers: ['https://auth.digital.go.jp'],
    expectedAudience: 'client-da',
    jwks,
    nowSec,
  });
  assert.equal(daVerified.subject.split(':')[3], Buffer.from('da-user-99').toString('base64url'));
  assert.equal(daVerified.username, 'da-user-99');
  assert.equal(daVerified.displayName, 'da-user-99');

  // 3. Error branches: malformed JWT, missing acceptedIssuers, invalid issuer, aud mismatch, expired, nbf, nonce, missing jwksUri, unsupported alg, kid miss, signature failure, missing sub
  await assert.rejects(
    () => verifyOidcIdToken('bad.jwt', { provider: 'google', expectedAudience: 'c', jwks, nowSec }),
    /Malformed JWT/,
  );

  await assert.rejects(
    () => verifyOidcIdToken(genericTok, { provider: 'oidc', expectedAudience: 'client-da', jwks, nowSec }),
    /Missing acceptedIssuers/,
  );

  await assert.rejects(
    () => verifyOidcIdToken(genericTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://other-idp.example'],
      expectedAudience: 'client-da',
      jwks,
      nowSec,
    }),
    /Invalid OIDC issuer/,
  );

  await assert.rejects(
    () => verifyOidcIdToken(genericTok, {
      provider: 'digital-auth',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'wrong-aud',
      jwks,
      nowSec,
    }),
    /OIDC audience mismatch/,
  );

  const expiredTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec - 60, sub: 'u' },
    esKey.privateKey,
  );
  await assert.rejects(
    () => verifyOidcIdToken(expiredTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks,
      nowSec,
    }),
    /has expired/,
  );

  const futureNbfTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec + 600, nbf: nowSec + 61, sub: 'u' },
    esKey.privateKey,
  );
  await assert.rejects(
    () => verifyOidcIdToken(futureNbfTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks,
      nowSec,
    }),
    /not yet valid/,
  );

  await assert.rejects(
    () => verifyOidcIdToken(genericTok, {
      provider: 'digital-auth',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'client-da',
      expectedNonce: 'expected-nonce',
      jwks,
      nowSec,
    }),
    /OIDC nonce mismatch/,
  );

  await assert.rejects(
    () => verifyOidcIdToken(genericTok, {
      provider: 'digital-auth',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'client-da',
      nowSec,
    }),
    /Missing JWKS or jwksUri/,
  );

  const hs256Tok = await signJwt(
    { alg: 'HS256', kid: 'ec-k1' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec + 300, sub: 'u' },
    esKey.privateKey,
  );
  await assert.rejects(
    () => verifyOidcIdToken(hs256Tok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks,
      nowSec,
    }),
    /Unsupported OIDC ID Token alg/,
  );

  const unknownKidTok = await signJwt(
    { alg: 'ES256', kid: 'no-such-kid' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec + 300, sub: 'u' },
    esKey.privateKey,
  );
  await assert.rejects(
    () => verifyOidcIdToken(unknownKidTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks,
      nowSec,
    }),
    /No matching JWKS key found/,
  );

  const wrongSigTok = await signJwt(
    { alg: 'ES256', kid: 'ec-k1' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec + 300, sub: 'u' },
    otherEsKey.privateKey,
  );
  await assert.rejects(
    () => verifyOidcIdToken(wrongSigTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks,
      nowSec,
    }),
    /signature verification failed/,
  );

  const noSubTok = await signJwt(
    { alg: 'RS256', kid: 'rsa-k2' },
    { iss: 'https://auth.digital.go.jp', aud: 'c', exp: nowSec + 300 },
    rsKey2.privateKey,
    'RS256',
  );
  await assert.rejects(
    () => verifyOidcIdToken(noSubTok, {
      provider: 'oidc',
      acceptedIssuers: ['https://auth.digital.go.jp'],
      expectedAudience: 'c',
      jwks: { keys: [rsKey2.jwk] },
      nowSec,
    }),
    /missing sub/,
  );
});

test('verifyOidcIdToken fetches JWKS via fetchImpl and caches/rotates JWKS via global fetch', async () => {
  const nowSec = 1_750_000_000;
  const k1 = await generateEs256Key('rot-1');
  const k2 = await generateEs256Key('rot-2');

  const tok1 = await signJwt(
    { alg: 'ES256', kid: 'rot-1' },
    {
      iss: 'https://accounts.google.com',
      aud: 'client-1',
      exp: nowSec + 3600,
      sub: 'u1',
      email: 'u1@example.com',
      email_verified: true,
    },
    k1.privateKey,
  );
  const tok2 = await signJwt(
    { alg: 'ES256', kid: 'rot-2' },
    {
      iss: 'https://accounts.google.com',
      aud: 'client-1',
      exp: nowSec + 3600,
      sub: 'u2',
      email: 'u2@example.com',
      email_verified: true,
    },
    k2.privateKey,
  );

  // 1. Custom fetchImpl (HTTP error + success)
  await assert.rejects(
    () => verifyOidcIdToken(tok1, {
      provider: 'google',
      expectedAudience: 'client-1',
      fetchImpl: async () => new Response('down', { status: 503 }),
      nowSec,
    }),
    /Failed to fetch JWKS: 503/,
  );

  let customCalls = 0;
  const vCustom = await verifyOidcIdToken(tok1, {
    provider: 'google',
    expectedAudience: 'client-1',
    fetchImpl: async (url) => {
      customCalls++;
      assert.equal(url, GOOGLE_OIDC_PRESET.jwksUri);
      return jsonRes({ keys: [k1.jwk] });
    },
    nowSec,
  });
  assert.equal(vCustom.sub, 'u1');
  assert.equal(customCalls, 1);

  // 2. Default globalThis.fetch exercises internal oidcJwksCache hit + TTL rotation
  const origFetch = globalThis.fetch;
  let globalCalls = 0;
  let serveRotated = false;
  try {
    globalThis.fetch = async (url) => {
      globalCalls++;
      assert.equal(url, 'https://idp-cache.example/jwks.json');
      return jsonRes({ keys: serveRotated ? [k2.jwk] : [k1.jwk] });
    };

    const optsBase = {
      provider: 'google',
      expectedAudience: 'client-1',
      jwksUri: 'https://idp-cache.example/jwks.json',
    };

    await verifyOidcIdToken(tok1, { ...optsBase, nowSec });
    assert.equal(globalCalls, 1);

    // Second call within 10-min cache window hits cache
    await verifyOidcIdToken(tok1, { ...optsBase, nowSec: nowSec + 60 });
    assert.equal(globalCalls, 1);

    // After cache expiry (> 10 min), refetches rotated JWKS containing rot-2
    serveRotated = true;
    const rotated = await verifyOidcIdToken(tok2, { ...optsBase, nowSec: nowSec + 700 });
    assert.equal(rotated.sub, 'u2');
    assert.equal(globalCalls, 2);
  } finally {
    globalThis.fetch = origFetch;
  }
});

// ============================================================================
// worker/git-provider.ts
// ============================================================================

test('formatAccountSubject and buildGitAuthorizeUrl handle GitHub, GitLab, self-hosted, and invalid inputs', () => {
  assert.equal(formatAccountSubject('github', 'github.com', 'Alice'), 'github:Alice');
  assert.equal(formatAccountSubject('github', 'ghe.example.com', 'Alice'), 'github:ghe.example.com:Alice');
  assert.equal(formatAccountSubject('gitlab', 'gitlab.com', 'bob'), 'gitlab:gitlab.com:bob');
  assert.equal(formatAccountSubject('gitlab', 'gitlab.example.lg.jp', ' carol '), 'gitlab:gitlab.example.lg.jp:carol');
  assert.throws(() => formatAccountSubject('github', 'github.com', '   '), /Empty username/);
  assert.throws(() => formatAccountSubject('github', '127.0.0.1', 'alice'), /Invalid or blocked git provider host/);

  assert.equal(apiBaseForHost('github', 'github.com'), 'https://api.github.com');
  assert.equal(apiBaseForHost('github', 'ghe.example.com'), 'https://ghe.example.com/api/v3');
  assert.equal(apiBaseForHost('gitlab', 'gitlab.example.lg.jp'), 'https://gitlab.example.lg.jp/api/v4');
  assert.equal(normalizeGitHost('gitlab', undefined), 'gitlab.com');

  const ghAuth = new URL(buildGitAuthorizeUrl({
    kind: 'github',
    host: 'github.com',
    clientId: 'gh-cid',
    clientSecret: 'gh-sec',
    redirectUri: 'https://relay.example/gh-cb',
  }, 'state-1'));
  assert.equal(ghAuth.origin + ghAuth.pathname, 'https://github.com/login/oauth/authorize');
  assert.equal(ghAuth.searchParams.get('scope'), 'read:user repo gist');
  assert.equal(ghAuth.searchParams.get('state'), 'state-1');

  const glAuth = new URL(buildGitAuthorizeUrl({
    kind: 'gitlab',
    host: 'gitlab.example.lg.jp',
    clientId: 'gl-cid',
    clientSecret: 'gl-sec',
    redirectUri: 'https://relay.example/gl-cb',
  }, 'state-2'));
  assert.equal(glAuth.origin + glAuth.pathname, 'https://gitlab.example.lg.jp/oauth/authorize');
  assert.equal(glAuth.searchParams.get('response_type'), 'code');
  assert.equal(glAuth.searchParams.get('scope'), 'read_user api');
});

test('exchangeGitOAuthCode handles GitHub & GitLab token exchange, HTTP errors, missing token, and malformed JSON', async () => {
  const ghConfig = {
    kind: 'github',
    host: 'github.com',
    clientId: 'gh-cid',
    clientSecret: 'gh-sec',
    redirectUri: 'https://relay.example/cb',
  };
  const glConfig = {
    kind: 'gitlab',
    host: 'gitlab.example.lg.jp',
    clientId: 'gl-cid',
    clientSecret: 'gl-sec',
    redirectUri: 'https://relay.example/cb',
  };

  // GitHub success (default tokenType = 'bearer' when omitted)
  const ghTok = await exchangeGitOAuthCode(ghConfig, 'code-1', async (url, init) => {
    assert.equal(url, 'https://github.com/login/oauth/access_token');
    assert.equal(init?.method, 'POST');
    assert.ok(!String(init?.body).includes('grant_type='));
    return jsonRes({ access_token: 'gho_12345' });
  });
  assert.deepEqual(ghTok, { accessToken: 'gho_12345', tokenType: 'bearer' });

  // GitLab success (includes grant_type=authorization_code and explicit token_type)
  const glTok = await exchangeGitOAuthCode(glConfig, 'code-2', async (url, init) => {
    assert.equal(url, 'https://gitlab.example.lg.jp/oauth/token');
    assert.ok(String(init?.body).includes('grant_type=authorization_code'));
    return jsonRes({ access_token: 'glpat_67890', token_type: 'Bearer' });
  });
  assert.deepEqual(glTok, { accessToken: 'glpat_67890', tokenType: 'Bearer' });

  // HTTP error statuses 401/403/429/500
  for (const status of [401, 403, 429, 500]) {
    await assert.rejects(
      () => exchangeGitOAuthCode(ghConfig, 'code-err', async () => new Response('fail', { status })),
      new RegExp(`OAuth token exchange failed \\(github\\): ${status}`),
    );
  }

  // Missing access_token
  await assert.rejects(
    () => exchangeGitOAuthCode(glConfig, 'code-empty', async () => jsonRes({ error: 'invalid_grant' })),
    /Missing access_token in gitlab OAuth response/,
  );

  // Malformed JSON
  await assert.rejects(
    () => exchangeGitOAuthCode(ghConfig, 'code-badjson', async () => new Response('{not-json', { status: 200 })),
  );
});

test('fetchGitAccountProfile handles GitHub & GitLab profiles, allowlisted hosts, HTTP errors, and invalid payloads', async () => {
  // GitHub with name
  const gh1 = await fetchGitAccountProfile('github', 'tok-1', undefined, async (url, init) => {
    assert.equal(url, 'https://api.github.com/user');
    assert.equal(init?.headers?.authorization, 'Bearer tok-1');
    return jsonRes({ id: 42, login: 'octocat', name: 'The Octocat' });
  });
  assert.deepEqual(gh1, {
    provider: 'github',
    host: 'github.com',
    accountId: '42',
    username: 'octocat',
    displayName: 'The Octocat',
    subject: 'github:octocat',
  });

  // GitHub Enterprise (allowlisted) without name (falls back to login)
  const ghe = await fetchGitAccountProfile(
    'github',
    'tok-2',
    'ghe.example.com',
    async (url) => {
      assert.equal(url, 'https://ghe.example.com/api/v3/user');
      return jsonRes({ id: 99, login: 'entuser', name: '' });
    },
    ['ghe.example.com'],
  );
  assert.equal(ghe.displayName, 'entuser');
  assert.equal(ghe.subject, 'github:ghe.example.com:entuser');

  // Untrusted host blocked before fetch
  await assert.rejects(
    () => fetchGitAccountProfile('github', 'tok-2', 'evil.example.com', async () => {
      throw new Error('must not fetch');
    }),
    /Untrusted git provider host/,
  );

  // GitHub invalid payloads (missing login or missing id)
  await assert.rejects(
    () => fetchGitAccountProfile('github', 'tok-1', undefined, async () => jsonRes({ id: 1 })),
    /Invalid GitHub user payload/,
  );
  await assert.rejects(
    () => fetchGitAccountProfile('github', 'tok-1', undefined, async () => jsonRes({ login: 'octocat' })),
    /Invalid GitHub user payload/,
  );

  // GitLab SaaS & self-hosted with/without name
  const gl1 = await fetchGitAccountProfile('gitlab', 'tok-gl', undefined, async (url) => {
    assert.equal(url, 'https://gitlab.com/api/v4/user');
    return jsonRes({ id: 7, username: 'gluser', name: 'GL User' });
  });
  assert.deepEqual(gl1, {
    provider: 'gitlab',
    host: 'gitlab.com',
    accountId: '7',
    username: 'gluser',
    displayName: 'GL User',
    subject: 'gitlab:gitlab.com:gluser',
  });

  const gl2 = await fetchGitAccountProfile(
    'gitlab',
    'tok-gl2',
    'gitlab.example.lg.jp',
    async (url) => {
      assert.equal(url, 'https://gitlab.example.lg.jp/api/v4/user');
      return jsonRes({ id: 8, username: 'govuser' });
    },
    ['gitlab.example.lg.jp'],
  );
  assert.equal(gl2.displayName, 'govuser');
  assert.equal(gl2.subject, 'gitlab:gitlab.example.lg.jp:govuser');

  // GitLab invalid payloads
  await assert.rejects(
    () => fetchGitAccountProfile('gitlab', 'tok-gl', undefined, async () => jsonRes({ id: 7 })),
    /Invalid GitLab user payload/,
  );
  await assert.rejects(
    () => fetchGitAccountProfile('gitlab', 'tok-gl', undefined, async () => jsonRes({ username: 'gluser' })),
    /Invalid GitLab user payload/,
  );

  // HTTP errors 401/403/429/500 & malformed JSON
  for (const status of [401, 403, 429, 500]) {
    await assert.rejects(
      () => fetchGitAccountProfile('gitlab', 'tok-gl', undefined, async () => new Response('err', { status })),
      new RegExp(`Failed to fetch gitlab user profile: ${status}`),
    );
  }
  await assert.rejects(
    () => fetchGitAccountProfile('github', 'tok-1', undefined, async () => new Response('bad-json', { status: 200 })),
  );
});
