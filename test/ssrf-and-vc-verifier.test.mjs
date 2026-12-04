// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';

import {
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import {
  base64UrlEncodeBytes,
  didJwkFromPublicJwk,
} from '../protocol/delivery-verify.js';
import { validateRelayTargetUri } from '../worker/relay-target.js';
import {
  clearIssuerKeyCache,
  createTenantJwtReplayCache,
  extractTenantDomainsAndIssuers,
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  resolveDidWebDocumentUrl,
  verifyAliasVcAttestation,
  verifyJwtVcCredential,
  verifySdJwtCredential,
  verifyTenantBearerJwt,
} from '../worker/vc-verifier.js';

function b64urlJson(obj) {
  return base64UrlEncodeBytes(new TextEncoder().encode(JSON.stringify(obj)));
}

async function signEs256Jwt(header, payload, privateJwk) {
  const key = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const input = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, new TextEncoder().encode(input)),
  );
  return `${input}.${base64UrlEncodeBytes(sig)}`;
}

async function generateRs256KeyPair() {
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
  const publicJwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
  const privateJwk = await crypto.subtle.exportKey('jwk', kp.privateKey);
  return { publicJwk, privateJwk };
}

async function signRs256Jwt(header, payload, privateJwk) {
  const key = await crypto.subtle.importKey(
    'jwk',
    privateJwk,
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const input = `${b64urlJson(header)}.${b64urlJson(payload)}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, key, new TextEncoder().encode(input)),
  );
  return `${input}.${base64UrlEncodeBytes(sig)}`;
}

async function makeDisclosure(salt, name, value) {
  const raw = b64urlJson([salt, name, value]);
  const digest = base64UrlEncodeBytes(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(raw))),
  );
  return { raw, digest };
}

async function makeSdJwt({
  issuerKey,
  issuerAlg = 'ES256',
  issuerKid = 'key-1',
  holderKey,
  claims,
  disclosures = [],
  kbClaims = {},
  kbHeader = { alg: 'ES256', typ: 'kb+jwt' },
  kbSignerKey = holderKey,
  omitKb = false,
}) {
  const signFn = issuerAlg === 'RS256' ? signRs256Jwt : signEs256Jwt;
  const issuerJwt = await signFn(
    { alg: issuerAlg, kid: issuerKid, typ: 'vc+sd-jwt' },
    claims,
    issuerKey.privateJwk,
  );
  const presented = `${[issuerJwt, ...disclosures].join('~')}~`;
  if (omitKb) return presented;

  const sdHash = base64UrlEncodeBytes(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(presented))),
  );
  const kbJwt = await signEs256Jwt(
    kbHeader,
    {
      sd_hash: sdHash,
      aud: 'https://relay.example.jp',
      iat: Math.floor(Date.now() / 1000),
      nonce: 'nonce-1234567890abcdef',
      ...kbClaims,
    },
    kbSignerKey.privateJwk,
  );
  return `${presented}${kbJwt}`;
}

test('validateRelayTargetUri enforces cross-language SSRF parity vectors', () => {
  const allowed = [
    'https://relay.example.jp/api/delivery/v1',
    'https://93.184.216.34/hook',
    'https://[2606:2800:220:1:248:1893:25c8:1946]/hook',
    'https://[64:ff9b::8.8.8.8]/hook',
    'https://[2002:0808:0808::]/hook',
  ];
  for (const uri of allowed) {
    const res = validateRelayTargetUri(uri);
    assert.equal(res.ok, true, `expected allowed: ${uri}`);
  }

  const blocked = [
    '',
    '   ',
    `https://relay.example.jp/${'a'.repeat(2050)}`,
    'https://relay.example.jp/has space',
    'https://relay.example.jp/"quote"',
    'https://relay.example.jp/<tag>',
    'not-a-valid-url',
    'http://relay.example.jp/hook',
    'javascript:alert(1)',
    'https://user:pass@relay.example.jp/hook',
    'https://localhost/hook',
    'https://sub.localhost./hook',
    'https://printer.local/hook',
    'https://metadata.google.internal/computeMetadata/v1/',
    'https://metadata/latest/meta-data',
    'https://0.0.0.0/hook',
    'https://10.0.0.1/hook',
    'https://100.64.0.1/hook',
    'https://100.127.255.254/hook',
    'https://127.0.0.1/hook',
    'https://169.254.169.254/latest/meta-data',
    'https://172.16.0.1/hook',
    'https://192.168.1.1/hook',
    'https://224.0.0.1/hook',
    'https://240.0.0.1/hook',
    'https://[::]/hook',
    'https://[::1]/hook',
    'https://[::127.0.0.1]/hook',
    'https://[::8.8.8.8]/hook',
    'https://[::ffff:127.0.0.1]/hook',
    'https://[::ffff:169.254.169.254]/hook',
    'https://[64:ff9b::127.0.0.1]/hook',
    'https://[64:ff9b::10.0.0.1]/hook',
    'https://[64:ff9b:1::1]/hook',
    'https://[2002:7f00:0001::]/hook',
    'https://[fc00::1]/hook',
    'https://[fe80::1]/hook',
    'https://[fec0::1]/hook',
    'https://[ff02::1]/hook',
  ];
  for (const uri of blocked) {
    const res = validateRelayTargetUri(uri);
    assert.equal(res.ok, false, `expected blocked: ${uri}`);
  }
});

test('vc-verifier env parsers, did:web URL resolution, and tenant issuer extraction', () => {
  assert.equal(parseTrustedIssuerJwksEnv(undefined), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('   '), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('not-json'), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('[1,2,3]'), undefined);
  assert.deepEqual(parseTrustedIssuerJwksEnv('{"https://iss.example":{"kty":"EC"}}'), {
    'https://iss.example': { kty: 'EC' },
  });

  assert.equal(parseTrustedIssuersEnv(''), undefined);
  assert.equal(parseTrustedIssuersEnv('[bad'), undefined);
  assert.equal(parseTrustedIssuersEnv('[]'), undefined);
  assert.deepEqual(parseTrustedIssuersEnv('["https://iss.example/","did:web:iss.example"]'), [
    'https://iss.example',
    'did:web:iss.example',
  ]);
  assert.deepEqual(parseTrustedIssuersEnv('https://a.example/ , did:web:b.example'), [
    'https://a.example',
    'did:web:b.example',
  ]);

  assert.equal(
    resolveDidWebDocumentUrl('did:web:issuer.example.jp'),
    'https://issuer.example.jp/.well-known/did.json',
  );
  assert.equal(
    resolveDidWebDocumentUrl('did:web:issuer.example.jp:org:team'),
    'https://issuer.example.jp/org/team/did.json',
  );
  assert.throws(() => resolveDidWebDocumentUrl('did:key:z123'), /Unsupported DID method/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:'), /Malformed did:web/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:127.0.0.1'), /Unsafe did:web target URL/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:localhost'), /Unsafe did:web target URL/);

  const t1 = extractTenantDomainsAndIssuers('did:web:corp.example.jp:unit', 'alt.example.jp');
  assert.ok(t1.domains.includes('corp.example.jp'));
  assert.ok(t1.domains.includes('alt.example.jp'));
  assert.ok(t1.issuers.includes('did:web:corp.example.jp:unit'));

  const t2 = extractTenantDomainsAndIssuers('https://idp.example.jp/tenant');
  assert.ok(t2.domains.includes('idp.example.jp'));
  assert.ok(t2.issuers.includes('https://idp.example.jp/tenant'));

  assert.ok(extractTenantDomainsAndIssuers('google:hd:example.com').domains.includes('example.com'));
  assert.ok(extractTenantDomainsAndIssuers('org:example.org').domains.includes('example.org'));
  assert.ok(extractTenantDomainsAndIssuers('bare.example.net').domains.includes('bare.example.net'));
});

test('verifySdJwtCredential validates ES256/RS256, disclosures, key-binding, and rejects tampering', async () => {
  const issuerEs = await generateSigningKeyPair();
  const issuerRs = await generateRs256KeyPair();
  const holder = await generateSigningKeyPair();
  const other = await generateSigningKeyPair();
  const holderDid = didJwkFromPublicJwk(holder.publicJwk);
  const nowSec = 1_760_000_000;
  const iss = 'https://issuer.example.jp';

  const jwks = {
    [iss]: [
      { ...issuerEs.publicJwk, kid: 'es-1' },
      { ...issuerRs.publicJwk, kid: 'rs-1' },
    ],
  };

  const corpDisc = await makeDisclosure('salt-1', 'corporate_number', '1010001008844');
  const nameDisc = await makeDisclosure('salt-2', 'legal_name', 'Example Corp');
  const baseClaims = {
    iss,
    exp: nowSec + 600,
    nbf: nowSec - 10,
    cnf: { jwk: holder.publicJwk },
    _sd: [corpDisc.digest],
    credentialSubject: {
      _sd: [nameDisc.digest],
      org_domain: 'example.jp',
    },
  };

  // Valid ES256 SD-JWT with top-level & credentialSubject disclosures
  const validEs = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: baseClaims,
    disclosures: [corpDisc.raw, nameDisc.raw],
    kbClaims: { iat: nowSec, aud: 'https://relay.example.jp', nonce: 'n-valid-1' },
  });
  const okEs = await verifySdJwtCredential(
    validEs,
    holderDid,
    jwks,
    { audience: 'https://relay.example.jp' },
    nowSec,
  );
  assert.equal(okEs.keyBindingNonce, 'n-valid-1');
  assert.equal(okEs.claims.corporate_number, '1010001008844');
  assert.equal(okEs.claims.legal_name, 'Example Corp');
  assert.equal(okEs.claims.org_domain, 'example.jp');

  // Valid RS256 SD-JWT
  const validRs = await makeSdJwt({
    issuerKey: issuerRs,
    issuerAlg: 'RS256',
    issuerKid: 'rs-1',
    holderKey: holder,
    claims: baseClaims,
    disclosures: [corpDisc.raw],
    kbClaims: { iat: nowSec, aud: 'https://relay.example.jp', nonce: 'n-rs-1' },
  });
  const okRs = await verifySdJwtCredential(
    validRs,
    holderDid,
    jwks,
    { audience: ['https://relay.example.jp'] },
    nowSec,
  );
  assert.equal(okRs.keyBindingNonce, 'n-rs-1');

  // Negative cases
  await assert.rejects(
    verifySdJwtCredential('not-a-jwt', holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /Malformed SD-JWT/,
  );

  // Unsupported alg
  const badAlg = `${b64urlJson({ alg: 'HS256' })}.${b64urlJson(baseClaims)}.sig~`;
  await assert.rejects(
    verifySdJwtCredential(badAlg, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /Unsupported VC alg/,
  );

  // Wrong kid / bad issuer signature
  const wrongKid = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'nonexistent-kid',
    holderKey: holder,
    claims: baseClaims,
    kbClaims: { iat: nowSec },
  });
  await assert.rejects(
    verifySdJwtCredential(wrongKid, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /issuer signature verification failed/,
  );

  // Missing exp / expired / not yet valid
  for (const [override, pattern] of [
    [{ exp: undefined }, /no expiry/],
    [{ exp: nowSec - 120 }, /expired/],
    [{ nbf: nowSec + 120 }, /not yet valid/],
    [{ cnf: undefined }, /missing holder-binding/],
    [{ cnf: { jwk: other.publicJwk } }, /holder-binding mismatch/],
  ]) {
    const token = await makeSdJwt({
      issuerKey: issuerEs,
      issuerKid: 'es-1',
      holderKey: holder,
      claims: { ...baseClaims, ...override },
      kbClaims: { iat: nowSec },
    });
    await assert.rejects(
      verifySdJwtCredential(token, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
      pattern,
    );
  }

  // Disclosure digest mismatch, duplicate disclosure, malformed disclosure, forbidden claim name
  const bogusDisc = await makeDisclosure('salt-x', 'extra', 'val');
  const mismatchToken = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: baseClaims,
    disclosures: [bogusDisc.raw],
    kbClaims: { iat: nowSec },
  });
  await assert.rejects(
    verifySdJwtCredential(mismatchToken, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /disclosure digest mismatch/,
  );

  const dupToken = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: baseClaims,
    disclosures: [corpDisc.raw, corpDisc.raw],
    kbClaims: { iat: nowSec },
  });
  await assert.rejects(
    verifySdJwtCredential(dupToken, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /Duplicate SD-JWT disclosure/,
  );

  const badShapeRaw = b64urlJson(['only-two']);
  const badShapeDigest = base64UrlEncodeBytes(
    new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(badShapeRaw))),
  );
  const badShapeToken = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: { ...baseClaims, _sd: [badShapeDigest] },
    disclosures: [badShapeRaw],
    kbClaims: { iat: nowSec },
  });
  await assert.rejects(
    verifySdJwtCredential(badShapeToken, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /Malformed SD-JWT disclosure/,
  );

  const protoDisc = await makeDisclosure('salt-p', '__proto__', 'polluted');
  const protoToken = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: { ...baseClaims, _sd: [protoDisc.digest] },
    disclosures: [protoDisc.raw],
    kbClaims: { iat: nowSec },
  });
  await assert.rejects(
    verifySdJwtCredential(protoToken, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /Forbidden SD-JWT disclosure claim name/,
  );

  // Key-binding negative checks
  const noKb = await makeSdJwt({
    issuerKey: issuerEs,
    issuerKid: 'es-1',
    holderKey: holder,
    claims: baseClaims,
    omitKb: true,
  });
  await assert.rejects(
    verifySdJwtCredential(noKb, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
    /key-binding JWT is required/,
  );

  for (const [opts, pattern] of [
    [{ kbHeader: { alg: 'ES256', typ: 'JWT' }, kbClaims: { iat: nowSec } }, /must have typ kb\+jwt/],
    [{ kbHeader: { alg: 'RS256', typ: 'kb+jwt' }, kbClaims: { iat: nowSec } }, /Unsupported key-binding alg/],
    [{ kbSignerKey: other, kbClaims: { iat: nowSec } }, /key-binding signature verification failed/],
    [{ kbClaims: { iat: nowSec, sd_hash: 'wrong-hash' } }, /sd_hash mismatch/],
    [{ kbClaims: { iat: nowSec, aud: 'https://evil.example' } }, /aud mismatch/],
    [{ kbClaims: { iat: nowSec - 600 } }, /iat is missing or not recent/],
    [{ kbClaims: { iat: nowSec + 120 } }, /iat is missing or not recent/],
    [{ kbClaims: { iat: nowSec, nonce: '' } }, /nonce is missing/],
  ]) {
    const token = await makeSdJwt({
      issuerKey: issuerEs,
      issuerKid: 'es-1',
      holderKey: holder,
      claims: baseClaims,
      ...opts,
    });
    await assert.rejects(
      verifySdJwtCredential(token, holderDid, jwks, { audience: 'https://relay.example.jp' }, nowSec),
      pattern,
    );
  }
});

test('verifyJwtVcCredential, dynamic issuer discovery (did:web & OIDC/JWKS), caching, and verifyAliasVcAttestation', async () => {
  clearIssuerKeyCache();
  const issuer = await generateSigningKeyPair();
  const holder = await generateSigningKeyPair();
  const other = await generateSigningKeyPair();
  const holderDid = didJwkFromPublicJwk(holder.publicJwk);
  const nowSec = 1_760_000_000;

  // 1. Dynamic did:web discovery with positive cache
  let fetchCount = 0;
  const didWebIss = 'did:web:trust.example.jp';
  const didFetch = async (url) => {
    fetchCount++;
    assert.equal(url, 'https://trust.example.jp/.well-known/did.json');
    return new Response(
      JSON.stringify({
        id: didWebIss,
        verificationMethod: [
          {
            id: '#key-1',
            type: 'JsonWebKey2020',
            controller: didWebIss,
            publicKeyJwk: issuer.publicJwk,
          },
        ],
        assertionMethod: ['#key-1'],
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    );
  };

  const jwtVc = await signEs256Jwt(
    { alg: 'ES256', kid: `${didWebIss}#key-1` },
    {
      iss: didWebIss,
      sub: holderDid,
      exp: nowSec + 600,
      vct: 'urn:sorane:corp-jp',
      vc: {
        credentialSubject: {
          id: holderDid,
          corporate_number: '80000-1201-0038',
          company_name: 'Sorane KK',
          org_domain: 'sorane.example.jp',
        },
      },
    },
    issuer.privateJwk,
  );

  const res1 = await verifyAliasVcAttestation({
    aliasKey: 'corp:jp:8000012010038',
    did: holderDid,
    attestation: { credential: jwtVc, format: 'jwt-vc' },
    trustedIssuers: ['trust.example.jp'],
    issuerFetch: didFetch,
    nowSec,
    acceptedVcTypes: ['urn:sorane:corp-jp'],
  });
  assert.equal(res1.verifiedName, 'Sorane KK');
  assert.equal(res1.orgDomain, 'sorane.example.jp');
  assert.equal(fetchCount, 1);

  // Second call hits positive cache (no refetch)
  await verifyJwtVcCredential(jwtVc, holderDid, {}, nowSec, {
    trustedIssuers: ['trust.example.jp'],
    fetchImpl: didFetch,
  });
  assert.equal(fetchCount, 1);

  // 2. Dynamic https:// discovery via openid-configuration + jwks_uri, and fallback to /.well-known/jwks.json
  clearIssuerKeyCache();
  const httpsIss = 'https://idp.example.jp';
  const oidcJwt = await signEs256Jwt(
    { alg: 'ES256', kid: 'idp-k1' },
    {
      iss: httpsIss,
      exp: nowSec + 600,
      cnf: { jwk: holder.publicJwk },
      hd: 'idp.example.jp',
      family_name: 'Yamada',
      given_name: 'Taro',
    },
    issuer.privateJwk,
  );
  const oidcFetch = async (url) => {
    if (url === 'https://idp.example.jp/.well-known/openid-configuration') {
      return new Response(
        JSON.stringify({ issuer: httpsIss, jwks_uri: 'https://idp.example.jp/keys' }),
        { status: 200 },
      );
    }
    if (url === 'https://idp.example.jp/keys') {
      return new Response(
        JSON.stringify({ keys: [{ ...issuer.publicJwk, kid: 'idp-k1' }] }),
        { status: 200 },
      );
    }
    return new Response('', { status: 404 });
  };
  const googleRes = await verifyAliasVcAttestation({
    aliasKey: 'google:hd:idp.example.jp',
    did: holderDid,
    attestation: { credential: oidcJwt },
    trustedIssuers: [httpsIss],
    issuerFetch: oidcFetch,
    nowSec,
  });
  assert.equal(googleRes.verifiedName, 'Yamada Taro');
  assert.equal(googleRes.orgDomain, 'idp.example.jp');

  // Fallback to /.well-known/jwks.json when openid-configuration returns 404
  clearIssuerKeyCache();
  const fallbackFetch = async (url) => {
    if (url.endsWith('/.well-known/jwks.json')) {
      return new Response(
        JSON.stringify({ keys: [{ ...issuer.publicJwk, kid: 'idp-k1' }] }),
        { status: 200 },
      );
    }
    return new Response('', { status: 404 });
  };
  await verifyJwtVcCredential(oidcJwt, holderDid, {}, nowSec, {
    trustedIssuers: [httpsIss],
    fetchImpl: fallbackFetch,
  });

  // Failure cache + discovery error branches (issuer mismatch, oversized document, missing assertionMethod)
  clearIssuerKeyCache();
  let badFetchCalls = 0;
  const badOidcFetch = async (url) => {
    badFetchCalls++;
    if (url.endsWith('/.well-known/openid-configuration')) {
      return new Response(
        JSON.stringify({ issuer: 'https://other.example.jp', jwks_uri: 'https://idp.example.jp/keys' }),
        { status: 200 },
      );
    }
    return new Response('', { status: 404 });
  };
  await assert.rejects(
    verifyJwtVcCredential(oidcJwt, holderDid, {}, nowSec, {
      trustedIssuers: [httpsIss],
      fetchImpl: badOidcFetch,
    }),
    /No JWKS keys discovered|issuer does not match/,
  );
  // Negative cache avoids redundant fetch on immediate retry
  const callsAfterFirst = badFetchCalls;
  await assert.rejects(
    verifyJwtVcCredential(oidcJwt, holderDid, {}, nowSec, {
      trustedIssuers: [httpsIss],
      fetchImpl: badOidcFetch,
    }),
  );
  assert.equal(badFetchCalls, callsAfterFirst);

  // Oversized discovery document (> 64 KiB)
  clearIssuerKeyCache();
  const hugeFetch = async () => new Response(JSON.stringify({ pad: 'x'.repeat(70_000) }), { status: 200 });
  await assert.rejects(
    verifyJwtVcCredential(jwtVc, holderDid, {}, nowSec, {
      trustedIssuers: [didWebIss],
      fetchImpl: hugeFetch,
    }),
    /too large/,
  );

  // Alias attestation negative checks (missing credential, unconfigured trust, wrong vct, corp mismatch, google:hd mismatch, person:blind mismatch)
  await assert.rejects(
    verifyAliasVcAttestation({ aliasKey: 'corp:jp:8000012010038', did: holderDid, attestation: {} }),
    /Missing VC credential/,
  );
  await assert.rejects(
    verifyAliasVcAttestation({ aliasKey: 'corp:jp:8000012010038', did: holderDid, attestation: { credential: jwtVc } }),
    /No trusted VC issuer/,
  );
  await assert.rejects(
    verifyAliasVcAttestation({
      aliasKey: 'corp:jp:7000012050002',
      did: holderDid,
      attestation: { credential: jwtVc },
      trustedIssuerJwks: { [didWebIss]: { ...issuer.publicJwk, kid: `${didWebIss}#key-1` } },
      nowSec,
    }),
    /corporate_number mismatch/,
  );
  await assert.rejects(
    verifyAliasVcAttestation({
      aliasKey: 'corp:jp:8000012010038',
      did: holderDid,
      attestation: { credential: jwtVc },
      trustedIssuerJwks: { [didWebIss]: { ...issuer.publicJwk, kid: `${didWebIss}#key-1` } },
      acceptedVcTypes: ['urn:other:type'],
      nowSec,
    }),
    /Credential type is not accepted/,
  );
  await assert.rejects(
    verifyAliasVcAttestation({
      aliasKey: 'person:blind:deadbeef',
      did: holderDid,
      attestation: { credential: jwtVc },
      trustedIssuerJwks: { [didWebIss]: { ...issuer.publicJwk, kid: `${didWebIss}#key-1` } },
      nowSec,
    }),
    /does not bind this person:blind alias/,
  );
  await assert.rejects(
    verifyAliasVcAttestation({
      aliasKey: 'google:hd:other.example.jp',
      did: holderDid,
      attestation: { credential: jwtVc },
      trustedIssuerJwks: { [didWebIss]: { ...issuer.publicJwk, kid: `${didWebIss}#key-1` } },
      nowSec,
    }),
    /domain claim mismatch/,
  );

  // JWT-VC subject mismatch and holder mismatch
  await assert.rejects(
    verifyJwtVcCredential(jwtVc, didJwkFromPublicJwk(other.publicJwk), {
      [didWebIss]: { ...issuer.publicJwk, kid: `${didWebIss}#key-1` },
    }, nowSec),
    /VC subject mismatch/,
  );
  await assert.rejects(
    verifyJwtVcCredential(oidcJwt, didJwkFromPublicJwk(other.publicJwk), {
      [httpsIss]: { ...issuer.publicJwk, kid: 'idp-k1' },
    }, nowSec),
    /holder-binding mismatch/,
  );
});

test('verifyTenantBearerJwt and createTenantJwtReplayCache enforce freshness, audience, signature, and replay protection', async () => {
  const issuer = await generateSigningKeyPair();
  const wrongIssuer = await generateSigningKeyPair();
  const nowSec = 1_760_000_000;
  const iss = 'https://tenant.example.jp';
  const jwks = { [iss]: { ...issuer.publicJwk, kid: 't-1' } };
  const cache = createTenantJwtReplayCache(2);

  // Replay cache eviction when full
  assert.equal(cache.claim('k1', nowSec + 10, nowSec), true);
  assert.equal(cache.claim('k1', nowSec + 10, nowSec), false);
  assert.equal(cache.claim('k2', nowSec + 10, nowSec), true);
  // Adding k3 evicts oldest live key k1
  assert.equal(cache.claim('k3', nowSec + 10, nowSec), true);
  assert.equal(cache.claim('k1', nowSec + 10, nowSec), true);

  const freshCache = createTenantJwtReplayCache(16);
  const validToken = await signEs256Jwt(
    { alg: 'ES256', kid: 't-1' },
    {
      iss,
      sub: 'user-42',
      aud: ['https://relay.example.jp', 'https://backup.example.jp'],
      iat: nowSec,
      exp: nowSec + 180,
      jti: 'jti-1234567890abcdef',
    },
    issuer.privateJwk,
  );
  const verified = await verifyTenantBearerJwt({
    token: validToken,
    tenantId: 'org:tenant.example.jp',
    audience: 'https://relay.example.jp',
    trustedIssuerJwks: jwks,
    nowSec,
    replayCache: freshCache,
  });
  assert.deepEqual(verified, { issuer: iss, sub: 'user-42' });

  // Replay of same token must return null
  const replayed = await verifyTenantBearerJwt({
    token: validToken,
    tenantId: 'org:tenant.example.jp',
    audience: 'https://relay.example.jp',
    trustedIssuerJwks: jwks,
    nowSec,
    replayCache: freshCache,
  });
  assert.equal(replayed, null);

  // Negative cases: malformed, untrusted iss, wrong aud, future iat, lifetime > 300s, short jti, bad signature
  assert.equal(
    await verifyTenantBearerJwt({ token: 'bad', tenantId: 'org:tenant.example.jp', audience: 'a', trustedIssuerJwks: jwks }),
    null,
  );

  for (const [override, signer] of [
    [{ iss: 'https://other.example.jp' }, issuer],
    [{ aud: 'https://wrong-relay.example.jp' }, issuer],
    [{ iat: nowSec + 120, exp: nowSec + 200 }, issuer],
    [{ iat: nowSec, exp: nowSec + 600 }, issuer],
    [{ jti: 'short' }, issuer],
    [{}, wrongIssuer],
  ]) {
    const tok = await signEs256Jwt(
      { alg: 'ES256', kid: 't-1' },
      {
        iss,
        aud: 'https://relay.example.jp',
        iat: nowSec,
        exp: nowSec + 120,
        jti: `jti-${Math.random().toString(16).slice(2)}000000000000`,
        ...override,
      },
      signer.privateJwk,
    );
    const r = await verifyTenantBearerJwt({
      token: tok,
      tenantId: 'org:tenant.example.jp',
      audience: 'https://relay.example.jp',
      trustedIssuerJwks: jwks,
      nowSec,
      replayCache: createTenantJwtReplayCache(16),
    });
    assert.equal(r, null);
  }
});
