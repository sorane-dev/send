// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';
import {
  base64UrlEncodeBytes,
  canonicalPublicP256Jwk,
  didJwkFromPublicJwk,
} from '../protocol/delivery-verify.js';
import {
  clearIssuerKeyCache,
  createTenantJwtReplayCache,
  extractTenantDomainsAndIssuers,
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  resolveDidWebDocumentUrl,
  TENANT_JWT_MAX_LIFETIME_SEC,
  verifyAliasVcAttestation,
  verifyJwtVcCredential,
  verifySdJwtCredential,
  verifyTenantBearerJwt,
} from '../worker/vc-verifier.js';

const encoder = new TextEncoder();

function b64uJson(obj) {
  return base64UrlEncodeBytes(encoder.encode(JSON.stringify(obj)));
}

async function sha256B64u(text) {
  const buf = await crypto.subtle.digest('SHA-256', encoder.encode(text));
  return base64UrlEncodeBytes(new Uint8Array(buf));
}

async function generateEs256KeyPair(kid) {
  const kp = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  );
  const publicJwk = canonicalPublicP256Jwk(await crypto.subtle.exportKey('jwk', kp.publicKey));
  const jwkWithKid = kid ? { ...publicJwk, kid } : { ...publicJwk };
  return {
    privateKey: kp.privateKey,
    publicKey: kp.publicKey,
    publicJwk,
    jwk: jwkWithKid,
    did: didJwkFromPublicJwk(publicJwk),
  };
}

async function generateRs256KeyPair(kid) {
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
  const jwk = {
    kty: 'RSA',
    n: exported.n,
    e: exported.e,
    ...(kid ? { kid } : {}),
  };
  return { privateKey: kp.privateKey, jwk };
}

async function signJwt(header, payload, privateKey, alg = 'ES256') {
  const h = b64uJson(header);
  const p = b64uJson(payload);
  const signingInput = `${h}.${p}`;
  const sigBuf = alg === 'RS256'
    ? await crypto.subtle.sign({ name: 'RSASSA-PKCS1-v1_5' }, privateKey, encoder.encode(signingInput))
    : await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, encoder.encode(signingInput));
  return `${signingInput}.${base64UrlEncodeBytes(new Uint8Array(sigBuf))}`;
}

async function makeDisclosure(salt, claimName, claimValue) {
  const raw = b64uJson([salt, claimName, claimValue]);
  const digest = await sha256B64u(raw);
  return { raw, digest };
}

async function buildSdJwt({
  issuerKey,
  issuerAlg = 'ES256',
  issuerHeaderExtra = {},
  holderKey,
  claims,
  disclosures = [],
  kbOptions = {},
  includeKb = true,
  nowSec = 1_750_000_000,
}) {
  const issuerJwt = await signJwt(
    { alg: issuerAlg, typ: 'vc+sd-jwt', ...issuerHeaderExtra },
    claims,
    issuerKey.privateKey,
    issuerAlg,
  );
  const presented = `${[issuerJwt, ...disclosures].join('~')}~`;
  if (!includeKb) return presented;
  const sdHash = kbOptions.sdHash ?? (await sha256B64u(presented));
  const kbHeader = {
    alg: kbOptions.alg ?? 'ES256',
    typ: kbOptions.typ ?? 'kb+jwt',
  };
  const kbPayload = {
    aud: 'aud' in kbOptions ? kbOptions.aud : 'https://relay.example',
    nonce: 'nonce' in kbOptions ? kbOptions.nonce : 'nonce-1234567890abcdef',
    iat: 'iat' in kbOptions ? kbOptions.iat : nowSec,
    sd_hash: sdHash,
  };
  const kbSigner = kbOptions.signerKey ?? holderKey.privateKey;
  const kbAlg = kbOptions.signAlg ?? (kbHeader.alg === 'RS256' ? 'RS256' : 'ES256');
  const kbJwt = await signJwt(kbHeader, kbPayload, kbSigner, kbAlg);
  return `${presented}${kbJwt}`;
}

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

test('parseTrustedIssuerJwksEnv and parseTrustedIssuersEnv handle valid, malformed, and empty inputs', () => {
  assert.equal(parseTrustedIssuerJwksEnv(undefined), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('   '), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('{not-json'), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('null'), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('[1,2,3]'), undefined);
  assert.equal(parseTrustedIssuerJwksEnv('"string"'), undefined);
  assert.deepEqual(
    parseTrustedIssuerJwksEnv('{"https://issuer.example":{"kty":"EC","crv":"P-256","x":"a","y":"b"}}'),
    { 'https://issuer.example': { kty: 'EC', crv: 'P-256', x: 'a', y: 'b' } },
  );

  assert.equal(parseTrustedIssuersEnv(undefined), undefined);
  assert.equal(parseTrustedIssuersEnv('   '), undefined);
  assert.equal(parseTrustedIssuersEnv('[bad-json'), undefined);
  assert.equal(parseTrustedIssuersEnv('["", "  ", 42]'), undefined);
  assert.deepEqual(
    parseTrustedIssuersEnv('["https://issuer.example///", " did:web:id.example ", "", 123]'),
    ['https://issuer.example', 'did:web:id.example'],
  );
  assert.deepEqual(
    parseTrustedIssuersEnv('https://a.example/, did:web:b.example/ , issuer.example'),
    ['https://a.example', 'did:web:b.example', 'issuer.example'],
  );
  assert.equal(parseTrustedIssuersEnv(' , , '), undefined);
});

test('resolveDidWebDocumentUrl resolves valid did:web URLs and rejects invalid or SSRF targets', () => {
  assert.equal(
    resolveDidWebDocumentUrl('did:web:issuer.example'),
    'https://issuer.example/.well-known/did.json',
  );
  assert.equal(
    resolveDidWebDocumentUrl('did:web:issuer.example:tenants:dept1'),
    'https://issuer.example/tenants/dept1/did.json',
  );
  assert.equal(
    resolveDidWebDocumentUrl('did:web:issuer.example%3A8443:org%20unit'),
    'https://issuer.example:8443/org%20unit/did.json',
  );

  assert.throws(() => resolveDidWebDocumentUrl('did:jwk:abc'), /Unsupported DID method/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:'), /Malformed did:web/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:::'), /Malformed did:web/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:localhost'), /Unsafe did:web target URL/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:127.0.0.1'), /Unsafe did:web target URL/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:169.254.169.254'), /Unsafe did:web target URL/);
  assert.throws(() => resolveDidWebDocumentUrl('did:web:secret.internal'), /Unsafe did:web target URL/);
});

test('verifySdJwtCredential validates disclosures, nested _sd scoping, KB-JWT policy, and rejects attacks', async () => {
  const nowSec = 1_750_000_000;
  const issuer = await generateEs256KeyPair('iss-ec-1');
  const otherIssuer = await generateEs256KeyPair('iss-ec-2');
  const rsaIssuer = await generateRs256KeyPair('iss-rsa-1');
  const holder = await generateEs256KeyPair();
  const attacker = await generateEs256KeyPair();

  const dName = await makeDisclosure('salt-1', 'legal_name', 'Sorane Corp');
  const dSubDomain = await makeDisclosure('salt-2', 'org_domain', 'sorane.example');
  const dNested = await makeDisclosure('salt-3', 'nested_secret', 'should-not-promote');
  const dForbidden = await makeDisclosure('salt-4', 'iss', 'https://evil.example');
  const dProto = await makeDisclosure('salt-5', '__proto__', { polluted: true });
  const dBadShapeRaw = b64uJson(['only-two-elements', 'name']);
  const dBadShapeDigest = await sha256B64u(dBadShapeRaw);

  const issuerId = 'https://issuer.example';
  const trustedJwks = {
    [issuerId]: [
      // Malformed candidate first to test fallback loop in verifyJwtWithKeys
      { kty: 'EC', crv: 'P-256', x: '!!!invalid!!!', y: '!!!invalid!!!', kid: 'iss-ec-1' },
      issuer.jwk,
      rsaIssuer.jwk,
    ],
  };

  // 1. Valid SD-JWT with top-level _sd, credentialSubject._sd, plain credentialSubject, and nested _sd
  const validClaims = {
    iss: issuerId,
    exp: nowSec + 600,
    nbf: nowSec - 10,
    cnf: { jwk: holder.publicJwk },
    _sd: [dName.digest],
    credentialSubject: {
      company_number: '1000012010001',
      iss: 'ignored-forbidden-key',
      _sd: [dSubDomain.digest],
    },
    nested: {
      _sd: [dNested.digest],
      arr: [{ _sd: [] }],
    },
  };
  const validSdJwt = await buildSdJwt({
    issuerKey: issuer,
    issuerHeaderExtra: { kid: 'iss-ec-1' },
    holderKey: holder,
    claims: validClaims,
    disclosures: [dName.raw, dSubDomain.raw, dNested.raw],
    nowSec,
  });

  const verified = await verifySdJwtCredential(
    validSdJwt,
    holder.did,
    trustedJwks,
    { audience: ['https://other.example', 'https://relay.example'], maxAgeSec: 120 },
    nowSec,
  );
  assert.equal(verified.claims.legal_name, 'Sorane Corp');
  assert.equal(verified.claims.org_domain, 'sorane.example');
  assert.equal(verified.claims.company_number, '1000012010001');
  assert.equal(verified.claims.iss, issuerId);
  // Nested _sd disclosure is validated against allSdDigests but MUST NOT promote to top-level claims
  assert.equal(verified.claims.nested_secret, undefined);
  assert.equal(verified.keyBindingNonce, 'nonce-1234567890abcdef');

  // 2. Valid RS256 SD-JWT
  const rsaSdJwt = await buildSdJwt({
    issuerKey: rsaIssuer,
    issuerAlg: 'RS256',
    issuerHeaderExtra: { kid: 'iss-rsa-1' },
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk }, _sd: [dName.digest] },
    disclosures: [dName.raw],
    nowSec,
  });
  const rsaVerified = await verifySdJwtCredential(
    rsaSdJwt,
    holder.did,
    trustedJwks,
    { audience: 'https://relay.example' },
    nowSec,
  );
  assert.equal(rsaVerified.claims.legal_name, 'Sorane Corp');

  // 3. Malformed compact string & invalid base64/JSON
  await assert.rejects(
    () => verifySdJwtCredential('not-a-jwt~', holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /Malformed SD-JWT compact string/,
  );
  await assert.rejects(
    () => verifySdJwtCredential('!!!.@@@.###~', holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
  );

  // 4. Unsupported alg, wrong kid, tampered signature
  const unsupportedAlgJwt = await signJwt({ alg: 'HS256' }, validClaims, issuer.privateKey);
  await assert.rejects(
    () => verifySdJwtCredential(`${unsupportedAlgJwt}~`, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /Unsupported VC alg/,
  );

  const wrongKidSdJwt = await buildSdJwt({
    issuerKey: issuer,
    issuerHeaderExtra: { kid: 'unknown-kid' },
    holderKey: holder,
    claims: validClaims,
    disclosures: [dName.raw],
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongKidSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /SD-JWT issuer signature verification failed/,
  );

  const badSigSdJwt = await buildSdJwt({
    issuerKey: otherIssuer,
    issuerHeaderExtra: { kid: 'iss-ec-1' },
    holderKey: holder,
    claims: validClaims,
    disclosures: [dName.raw],
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(badSigSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /SD-JWT issuer signature verification failed/,
  );

  // 5. Time claims: missing exp, expired, nbf in future
  const noExpSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, cnf: { jwk: holder.publicJwk } },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(noExpSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /VC has no expiry/,
  );

  const expiredSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec - 61, cnf: { jwk: holder.publicJwk } },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(expiredSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /VC has expired/,
  );

  const notYetValidSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, nbf: nowSec + 120, cnf: { jwk: holder.publicJwk } },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(notYetValidSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /VC is not yet valid/,
  );

  // 6. Missing cnf.jwk and holder mismatch
  const noCnfSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600 },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(noCnfSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /missing holder-binding cnf\.jwk/,
  );
  await assert.rejects(
    () => verifySdJwtCredential(validSdJwt, attacker.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /VC holder-binding mismatch/,
  );

  // 7. Disclosure errors: unknown digest, duplicate, malformed shape, forbidden claim names
  const unknownDisc = await makeDisclosure('salt-x', 'extra', 'val');
  const digestMismatchSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk }, _sd: [dName.digest] },
    disclosures: [unknownDisc.raw],
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(digestMismatchSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /disclosure digest mismatch/,
  );

  const dupDiscSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk }, _sd: [dName.digest] },
    disclosures: [dName.raw, dName.raw],
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(dupDiscSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /Duplicate SD-JWT disclosure/,
  );

  const badShapeSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk }, _sd: [dBadShapeDigest] },
    disclosures: [dBadShapeRaw],
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(badShapeSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /Malformed SD-JWT disclosure/,
  );

  for (const forbidden of [dForbidden, dProto]) {
    const forbiddenSdJwt = await buildSdJwt({
      issuerKey: issuer,
      holderKey: holder,
      claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk }, _sd: [forbidden.digest] },
      disclosures: [forbidden.raw],
      nowSec,
    });
    await assert.rejects(
      () => verifySdJwtCredential(forbiddenSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
      /Forbidden SD-JWT disclosure claim name/,
    );
  }

  // 8. KB-JWT failures: missing, wrong typ, unsupported alg, wrong signature, sd_hash mismatch, aud mismatch, iat invalid, nonce missing
  const noKbSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    includeKb: false,
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(noKbSdJwt, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /key-binding JWT is required/,
  );

  const wrongTypKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { typ: 'JWT' },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongTypKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /must have typ kb\+jwt/,
  );

  const wrongAlgKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { alg: 'RS256', signerKey: rsaIssuer.privateKey, signAlg: 'RS256' },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongAlgKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /Unsupported key-binding alg/,
  );

  const wrongSigKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { signerKey: attacker.privateKey },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongSigKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /key-binding signature verification failed/,
  );

  const wrongHashKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { sdHash: 'wrong-hash' },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongHashKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /sd_hash mismatch/,
  );

  const wrongAudKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { aud: 'https://evil-relay.example' },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(wrongAudKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /kb-jwt aud mismatch/,
  );

  for (const badIat of [undefined, nowSec - 301, nowSec + 61]) {
    const badIatKb = await buildSdJwt({
      issuerKey: issuer,
      holderKey: holder,
      claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
      kbOptions: { iat: badIat },
      nowSec,
    });
    await assert.rejects(
      () => verifySdJwtCredential(badIatKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
      /kb-jwt iat is missing or not recent/,
    );
  }

  const missingNonceKb = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: { iss: issuerId, exp: nowSec + 600, cnf: { jwk: holder.publicJwk } },
    kbOptions: { nonce: '' },
    nowSec,
  });
  await assert.rejects(
    () => verifySdJwtCredential(missingNonceKb, holder.did, trustedJwks, { audience: 'https://relay.example' }, nowSec),
    /kb-jwt nonce is missing/,
  );
});

test('verifyJwtVcCredential covers W3C vc.credentialSubject, cnf.jwk, sub binding, and error paths', async () => {
  const nowSec = 1_750_000_000;
  const issuer = await generateEs256KeyPair('jwt-vc-1');
  const other = await generateEs256KeyPair();
  const holder = await generateEs256KeyPair();
  const issuerId = 'https://vc-issuer.example';
  const trustedJwks = { [issuerId]: issuer.jwk };

  // Malformed JWT-VC
  await assert.rejects(
    () => verifyJwtVcCredential('only.two', holder.did, trustedJwks, nowSec),
    /Malformed JWT-VC string/,
  );

  // Missing iss
  const noIss = await signJwt({ alg: 'ES256' }, { exp: nowSec + 600, sub: holder.did }, issuer.privateKey);
  await assert.rejects(
    () => verifyJwtVcCredential(noIss, holder.did, trustedJwks, nowSec),
    /Missing VC issuer/,
  );

  // Untrusted iss
  const untrustedIss = await signJwt(
    { alg: 'ES256' },
    { iss: 'https://untrusted.example', exp: nowSec + 600, sub: holder.did },
    issuer.privateKey,
  );
  await assert.rejects(
    () => verifyJwtVcCredential(untrustedIss, holder.did, trustedJwks, nowSec),
    /Untrusted VC issuer/,
  );

  // Invalid signature
  const wrongSig = await signJwt(
    { alg: 'ES256' },
    { iss: issuerId, exp: nowSec + 600, sub: holder.did },
    other.privateKey,
  );
  await assert.rejects(
    () => verifyJwtVcCredential(wrongSig, holder.did, trustedJwks, nowSec),
    /JWT-VC issuer signature verification failed/,
  );

  // Valid with vc.credentialSubject + cnf.jwk
  const cnfVc = await signJwt(
    { alg: 'ES256', kid: 'jwt-vc-1' },
    {
      iss: `${issuerId}/`, // trailing slash normalized
      exp: nowSec + 600,
      cnf: { jwk: holder.publicJwk },
      vc: { credentialSubject: { name: 'Alice', org_domain: 'alice.example' } },
    },
    issuer.privateKey,
  );
  const cnfMerged = await verifyJwtVcCredential(cnfVc, holder.did, trustedJwks, nowSec);
  assert.equal(cnfMerged.name, 'Alice');
  assert.equal(cnfMerged.org_domain, 'alice.example');

  // cnf.jwk mismatch
  await assert.rejects(
    () => verifyJwtVcCredential(cnfVc, other.did, trustedJwks, nowSec),
    /VC holder-binding mismatch/,
  );

  // Valid without cnf.jwk, bound by credentialSubject.id
  const idBoundVc = await signJwt(
    { alg: 'ES256' },
    {
      iss: issuerId,
      exp: nowSec + 600,
      credentialSubject: { id: holder.did, display_name: 'Holder Sub' },
    },
    issuer.privateKey,
  );
  const idMerged = await verifyJwtVcCredential(idBoundVc, holder.did, trustedJwks, nowSec);
  assert.equal(idMerged.display_name, 'Holder Sub');

  // Valid without cnf.jwk or credentialSubject.id, bound by sub
  const subBoundVc = await signJwt(
    { alg: 'ES256' },
    { iss: issuerId, exp: nowSec + 600, sub: holder.did },
    issuer.privateKey,
  );
  const subMerged = await verifyJwtVcCredential(subBoundVc, holder.did, trustedJwks, nowSec);
  assert.equal(subMerged.sub, holder.did);

  // Subject mismatch & missing subject
  await assert.rejects(
    () => verifyJwtVcCredential(subBoundVc, other.did, trustedJwks, nowSec),
    /VC subject mismatch/,
  );
  const noSubVc = await signJwt(
    { alg: 'ES256' },
    { iss: issuerId, exp: nowSec + 600 },
    issuer.privateKey,
  );
  await assert.rejects(
    () => verifyJwtVcCredential(noSubVc, holder.did, trustedJwks, nowSec),
    /VC subject mismatch: expected .*, got none/,
  );
});

test('dynamic issuer discovery supports did:web, OIDC discovery, JWKS fallback, caching, and rejects spoofing/SSRF', async () => {
  clearIssuerKeyCache();
  const nowSec = 1_750_000_000;
  const issuer = await generateEs256KeyPair();
  const holder = await generateEs256KeyPair();

  // 1. did:web discovery with relative/absolute assertionMethod refs, inline method, external-DID filtering, and caching
  const didWebIss = 'did:web:gov.example';
  let fetchCount = 0;
  const didWebFetch = async (url) => {
    fetchCount++;
    assert.equal(url, 'https://gov.example/.well-known/did.json');
    return jsonResponse({
      id: didWebIss,
      verificationMethod: [
        { id: '#key-1', publicKeyJwk: issuer.publicJwk },
        { id: 'did:web:evil.example#stolen', publicKeyJwk: issuer.publicJwk },
        { id: '#bad-jwk', publicKeyJwk: { notKty: true } },
      ],
      assertionMethod: [
        'did:web:evil.example#stolen',
        '#bad-jwk',
        '#key-1',
        { id: `${didWebIss}#inline-1`, publicKeyJwk: { ...issuer.publicJwk, kid: 'inline-kid' } },
      ],
    });
  };
  const didWebVc = await signJwt(
    { alg: 'ES256', kid: `${didWebIss}#key-1` },
    { iss: didWebIss, exp: nowSec + 3600, sub: holder.did },
    issuer.privateKey,
  );
  // Bare hostname allowlist matches root did:web:gov.example
  await verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec, {
    trustedIssuers: ['', 'gov.example'],
    fetchImpl: didWebFetch,
    cacheTtlMs: 60_000,
  });
  assert.equal(fetchCount, 1);

  // Second verification within TTL hits cache
  await verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec + 10, {
    trustedIssuers: ['gov.example'],
    fetchImpl: didWebFetch,
    cacheTtlMs: 60_000,
  });
  assert.equal(fetchCount, 1);

  // After TTL expires, refetches
  await verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec + 120, {
    trustedIssuers: ['gov.example'],
    fetchImpl: didWebFetch,
    cacheTtlMs: 60_000,
  });
  assert.equal(fetchCount, 2);

  // Bare hostname allowlist must NOT match sub-tenant path did:web:gov.example:tenant or https://gov.example/tenant
  const tenantDidVc = await signJwt(
    { alg: 'ES256' },
    { iss: 'did:web:gov.example:tenant', exp: nowSec + 3600, sub: holder.did },
    issuer.privateKey,
  );
  await assert.rejects(
    () => verifyJwtVcCredential(tenantDidVc, holder.did, {}, nowSec, {
      trustedIssuers: ['gov.example'],
      fetchImpl: didWebFetch,
    }),
    /Untrusted VC issuer/,
  );

  // did:web error cases: 404, mismatched id, no assertion keys, oversized doc
  clearIssuerKeyCache();
  await assert.rejects(
    () => verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec, {
      trustedIssuers: [didWebIss],
      fetchImpl: async () => new Response('not found', { status: 404 }),
      cacheTtlMs: 0,
    }),
    /Failed to fetch did:web document/,
  );

  await assert.rejects(
    () => verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec, {
      trustedIssuers: [didWebIss],
      fetchImpl: async () => jsonResponse({ id: 'did:web:other.example' }),
      cacheTtlMs: 0,
    }),
    /did:web document id does not match/,
  );

  await assert.rejects(
    () => verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec, {
      trustedIssuers: [didWebIss],
      fetchImpl: async () => jsonResponse({ id: didWebIss, verificationMethod: [], assertionMethod: [] }),
      cacheTtlMs: 0,
    }),
    /No assertionMethod publicKeyJwk found/,
  );

  await assert.rejects(
    () => verifyJwtVcCredential(didWebVc, holder.did, {}, nowSec, {
      trustedIssuers: [didWebIss],
      fetchImpl: async () => new Response('{"pad":"' + 'a'.repeat(70_000) + '"}', { status: 200 }),
      cacheTtlMs: 0,
    }),
    /Issuer discovery document too large/,
  );

  // 2. HTTPS discovery via openid-configuration + jwks_uri, issuer mismatch, fallback to /.well-known/jwks.json, SSRF jwks_uri
  clearIssuerKeyCache();
  const httpsIss = 'https://idp.example';
  const httpsVc = await signJwt(
    { alg: 'ES256' },
    { iss: httpsIss, exp: nowSec + 3600, sub: holder.did },
    issuer.privateKey,
  );

  // openid-configuration -> jwks_uri
  const oidcCalls = [];
  await verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec, {
    trustedIssuers: ['idp.example'],
    cacheTtlMs: 0,
    fetchImpl: async (url) => {
      oidcCalls.push(url);
      if (url === `${httpsIss}/.well-known/openid-configuration`) {
        return jsonResponse({ issuer: `${httpsIss}/`, jwks_uri: 'https://keys.idp.example/jwks.json' });
      }
      if (url === 'https://keys.idp.example/jwks.json') {
        return jsonResponse({ keys: [issuer.publicJwk] });
      }
      return new Response('not found', { status: 404 });
    },
  });
  assert.deepEqual(oidcCalls, [
    `${httpsIss}/.well-known/openid-configuration`,
    'https://keys.idp.example/jwks.json',
  ]);

  // openid-configuration issuer mismatch
  await assert.rejects(
    () => verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec, {
      trustedIssuers: [httpsIss],
      cacheTtlMs: 0,
      fetchImpl: async () => jsonResponse({ issuer: 'https://evil.example', jwks_uri: 'https://evil.example/jwks' }),
    }),
    /OpenID configuration issuer does not match/,
  );

  // openid-configuration points to SSRF jwks_uri
  await assert.rejects(
    () => verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec, {
      trustedIssuers: [httpsIss],
      cacheTtlMs: 0,
      fetchImpl: async () => jsonResponse({ issuer: httpsIss, jwks_uri: 'http://127.0.0.1/jwks' }),
    }),
    /Unsafe issuer discovery URL/,
  );

  // Fallback to /.well-known/jwks.json when openid-configuration is 404
  await verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec, {
    trustedIssuers: [httpsIss],
    cacheTtlMs: 0,
    fetchImpl: async (url) => {
      if (url.endsWith('/.well-known/jwks.json')) {
        return jsonResponse({ keys: [issuer.publicJwk] });
      }
      return new Response('missing', { status: 404 });
    },
  });

  // Failure caching: when discovery fails with cacheTtlMs > 0, second call within 60s rethrows without calling fetch
  clearIssuerKeyCache();
  let failFetches = 0;
  const failFetch = async () => {
    failFetches++;
    return jsonResponse({ keys: [] });
  };
  await assert.rejects(
    () => verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec, {
      trustedIssuers: [httpsIss],
      fetchImpl: failFetch,
    }),
    /No JWKS keys discovered/,
  );
  assert.equal(failFetches, 2); // openid-configuration + jwks.json
  await assert.rejects(
    () => verifyJwtVcCredential(httpsVc, holder.did, {}, nowSec + 10, {
      trustedIssuers: [httpsIss],
      fetchImpl: failFetch,
    }),
    /No JWKS keys discovered/,
  );
  assert.equal(failFetches, 2); // served from failure cache!

  // Non-https / non-did:web issuer in allowlist
  const customIssVc = await signJwt(
    { alg: 'ES256' },
    { iss: 'urn:example:issuer', exp: nowSec + 600, sub: holder.did },
    issuer.privateKey,
  );
  await assert.rejects(
    () => verifyJwtVcCredential(customIssVc, holder.did, {}, nowSec, {
      trustedIssuers: ['urn:example:issuer'],
      fetchImpl: failFetch,
      cacheTtlMs: 0,
    }),
    /Issuer does not support dynamic discovery/,
  );

  clearIssuerKeyCache();
});

test('verifyAliasVcAttestation enforces alias bindings, acceptedVcTypes, and extracts verifiedName/orgDomain', async () => {
  const nowSec = 1_750_000_000;
  const issuer = await generateEs256KeyPair();
  const holder = await generateEs256KeyPair();
  const iss = 'https://gov.example';
  const trustedIssuerJwks = { [iss]: issuer.jwk };

  // Missing credential & missing trusted issuers
  await assert.rejects(
    () => verifyAliasVcAttestation({ aliasKey: 'corp:jp:7000012050002', did: holder.did, attestation: {} }),
    /Missing VC credential/,
  );
  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'corp:jp:7000012050002',
      did: holder.did,
      attestation: { credential: 'a.b.c' },
    }),
    /No trusted VC issuer JWKS or issuers configured/,
  );

  // SD-JWT missing keyBindingAudience
  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'corp:jp:7000012050002',
      did: holder.did,
      attestation: { format: 'sd-jwt', credential: 'a.b.c~' },
      trustedIssuerJwks,
      keyBindingAudience: [],
    }),
    /No key-binding audience configured/,
  );

  // 1. corp:jp with SD-JWT + corporate_number + acceptedVcTypes
  const corpDisc = await makeDisclosure('s1', 'corporate_number', '７００００−１２０５−０００２');
  const corpSdJwt = await buildSdJwt({
    issuerKey: issuer,
    holderKey: holder,
    claims: {
      iss,
      exp: nowSec + 600,
      vct: 'urn:sorane:corp:v1',
      legal_name: 'Sorane KK',
      org_domain: 'Sorane.Example',
      cnf: { jwk: holder.publicJwk },
      _sd: [corpDisc.digest],
    },
    disclosures: [corpDisc.raw],
    nowSec,
  });
  const corpRes = await verifyAliasVcAttestation({
    aliasKey: 'corp:jp:7000012050002',
    did: holder.did,
    attestation: { format: 'sd-jwt', credential: corpSdJwt },
    trustedIssuerJwks,
    keyBindingAudience: 'https://relay.example',
    acceptedVcTypes: ['urn:sorane:corp:v1'],
    nowSec,
  });
  assert.equal(corpRes.verifiedName, 'Sorane KK');
  assert.equal(corpRes.orgDomain, 'sorane.example');
  assert.equal(corpRes.keyBindingNonce, 'nonce-1234567890abcdef');
  assert.match(corpRes.credentialDigest, /^[a-f0-9]{64}$/);

  // Rejected acceptedVcTypes
  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'corp:jp:7000012050002',
      did: holder.did,
      attestation: { credential: corpSdJwt },
      trustedIssuerJwks,
      keyBindingAudience: 'https://relay.example',
      acceptedVcTypes: ['urn:other:v1'],
      nowSec,
    }),
    /Credential type is not accepted/,
  );

  // corp:jp mismatch & missing corporate_number (and alias_key fallback)
  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'corp:jp:3000012010001',
      did: holder.did,
      attestation: { credential: corpSdJwt },
      trustedIssuerJwks,
      keyBindingAudience: 'https://relay.example',
      nowSec,
    }),
    /VC corporate_number mismatch/,
  );

  const corpNoClaimVc = await signJwt(
    { alg: 'ES256' },
    { iss, exp: nowSec + 600, sub: holder.did, company_name: 'Fallback Co' },
    issuer.privateKey,
  );
  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'corp:jp:7000012050002',
      did: holder.did,
      attestation: { credential: corpNoClaimVc },
      trustedIssuerJwks,
      nowSec,
    }),
    /VC missing corporate_number claim/,
  );

  const corpAliasKeyVc = await signJwt(
    { alg: 'ES256' },
    { iss, exp: nowSec + 600, sub: holder.did, alias_key: 'corp:jp:7000012050002', company_name: 'AliasKey Co' },
    issuer.privateKey,
  );
  const corpAliasRes = await verifyAliasVcAttestation({
    aliasKey: 'corp:jp:7000012050002',
    did: holder.did,
    attestation: { credential: corpAliasKeyVc },
    trustedIssuerJwks,
    nowSec,
  });
  assert.equal(corpAliasRes.verifiedName, 'AliasKey Co');
  assert.equal(corpAliasRes.keyBindingNonce, undefined);

  // 2. google:hd binding + verifiedName precedence variants
  const hdVc = await signJwt(
    { alg: 'ES256' },
    { iss, exp: nowSec + 600, sub: holder.did, hd: 'Corp.Example', family_name: 'Yamada', given_name: 'Taro' },
    issuer.privateKey,
  );
  const hdRes = await verifyAliasVcAttestation({
    aliasKey: 'google:hd:corp.example',
    did: holder.did,
    attestation: { credential: hdVc },
    trustedIssuerJwks,
    nowSec,
  });
  assert.equal(hdRes.verifiedName, 'Yamada Taro');
  assert.equal(hdRes.orgDomain, 'corp.example');

  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: 'google:hd:other.example',
      did: holder.did,
      attestation: { credential: hdVc },
      trustedIssuerJwks,
      nowSec,
    }),
    /VC domain claim mismatch/,
  );

  // 3. person:blind binding + surname/given_names and no-name variants
  const blindAlias = `person:blind:${'a'.repeat(64)}`;
  const blindVc = await signJwt(
    { alg: 'ES256' },
    { iss, exp: nowSec + 600, sub: holder.did, alias_key: blindAlias, surname: 'Sato', given_names: 'Hanako' },
    issuer.privateKey,
  );
  const blindRes = await verifyAliasVcAttestation({
    aliasKey: blindAlias,
    did: holder.did,
    attestation: { credential: blindVc },
    trustedIssuerJwks,
    nowSec,
  });
  assert.equal(blindRes.verifiedName, 'Sato Hanako');
  assert.equal(blindRes.orgDomain, undefined);

  await assert.rejects(
    () => verifyAliasVcAttestation({
      aliasKey: `person:blind:${'b'.repeat(64)}`,
      did: holder.did,
      attestation: { credential: blindVc },
      trustedIssuerJwks,
      nowSec,
    }),
    /does not bind this alias/,
  );

  // Name & display_name & undefined verifiedName
  for (const [extra, expected] of [
    [{ name: 'Plain Name' }, 'Plain Name'],
    [{ display_name: 'Display Name' }, 'Display Name'],
    [{}, undefined],
  ]) {
    const vc = await signJwt({ alg: 'ES256' }, { iss, exp: nowSec + 600, sub: holder.did, alias_key: 'github:alice', ...extra }, issuer.privateKey);
    const res = await verifyAliasVcAttestation({
      aliasKey: 'github:alice',
      did: holder.did,
      attestation: { credential: vc },
      trustedIssuerJwks,
      nowSec,
    });
    assert.equal(res.verifiedName, expected);
  }
});

test('extractTenantDomainsAndIssuers handles all tenantId formats and malformed inputs', () => {
  assert.deepEqual(extractTenantDomainsAndIssuers(), { issuers: [], domains: [] });

  const fromOrg = extractTenantDomainsAndIssuers(undefined, '  Corp.Example/ ');
  assert.deepEqual(fromOrg.domains, ['corp.example']);
  assert.deepEqual(fromOrg.issuers, ['did:web:corp.example', 'https://corp.example']);

  // Invalid domain with space or slash ignored
  assert.deepEqual(extractTenantDomainsAndIssuers(undefined, 'bad domain/path'), { issuers: [], domains: [] });

  const fromDidWeb = extractTenantDomainsAndIssuers('did:web:gov.example:dept1/');
  assert.ok(fromDidWeb.issuers.includes('did:web:gov.example:dept1'));
  assert.ok(fromDidWeb.domains.includes('gov.example'));

  // Malformed percent-encoding in did:web falls back gracefully
  const fromBadPct = extractTenantDomainsAndIssuers('did:web:%ZZ.example');
  assert.ok(fromBadPct.domains.includes('%zz.example'));

  const fromHttps = extractTenantDomainsAndIssuers('https://tenant.example/sub/');
  assert.ok(fromHttps.issuers.includes('https://tenant.example/sub'));
  assert.ok(fromHttps.domains.includes('tenant.example'));

  // Malformed https URL does not throw
  const fromBadHttps = extractTenantDomainsAndIssuers('https://[bad');
  assert.ok(fromBadHttps.issuers.includes('https://[bad'));

  assert.ok(extractTenantDomainsAndIssuers('google:hd:g.example').domains.includes('g.example'));
  assert.ok(extractTenantDomainsAndIssuers('org:o.example').domains.includes('o.example'));
  assert.ok(extractTenantDomainsAndIssuers('plain.example').domains.includes('plain.example'));
  assert.deepEqual(extractTenantDomainsAndIssuers('nodot'), { issuers: [], domains: [] });
});

test('createTenantJwtReplayCache enforces single-use, expiry reuse, and bounded eviction', () => {
  const cache = createTenantJwtReplayCache(2);
  assert.equal(cache.claim('k1', 200, 100), true);
  assert.equal(cache.claim('k1', 200, 150), false); // still live
  assert.equal(cache.claim('k1', 300, 201), true); // expired, allowed again

  // Fill to maxEntries=2 with live tokens, then insert k3 -> evicts oldest (k1)
  assert.equal(cache.claim('k2', 400, 210), true);
  assert.equal(cache.claim('k3', 400, 210), true);
  assert.equal(cache.claim('k1', 400, 210), true); // k1 was evicted

  // Expired pruning before oldest eviction
  assert.equal(cache.claim('k4', 500, 450), true); // k2 and k3 expired at 400 < 450
});

test('verifyTenantBearerJwt verifies valid tokens, enforces replay/freshness/audience/issuer, and fails closed', async () => {
  const nowSec = 1_750_000_000;
  const issuer = await generateEs256KeyPair('t-1');
  const other = await generateEs256KeyPair();
  const iss = 'https://tenant.example';
  const trustedIssuerJwks = { [iss]: issuer.jwk };
  const replayCache = createTenantJwtReplayCache(10);

  const validJti = 'jti-0123456789abcdef';
  const validToken = await signJwt(
    { alg: 'ES256', kid: 't-1' },
    {
      iss,
      sub: 'service-account-1',
      aud: 'https://relay.example',
      iat: nowSec,
      exp: nowSec + TENANT_JWT_MAX_LIFETIME_SEC,
      jti: validJti,
    },
    issuer.privateKey,
  );

  // Valid first use
  const res = await verifyTenantBearerJwt({
    token: validToken,
    tenantId: 'org:tenant.example',
    audience: 'https://relay.example',
    trustedIssuerJwks,
    nowSec,
    replayCache,
  });
  assert.deepEqual(res, { issuer: iss, sub: 'service-account-1' });

  // Replay rejected
  const replay = await verifyTenantBearerJwt({
    token: validToken,
    tenantId: 'org:tenant.example',
    audience: 'https://relay.example',
    trustedIssuerJwks,
    nowSec: nowSec + 5,
    replayCache,
  });
  assert.equal(replay, null);

  // Array audience and missing sub
  const arrAudToken = await signJwt(
    { alg: 'ES256', kid: 't-1' },
    {
      iss,
      aud: ['https://other.example', 'https://relay.example'],
      iat: nowSec,
      exp: nowSec + 60,
      jti: 'jti-array-aud-0123456789',
    },
    issuer.privateKey,
  );
  const arrAudRes = await verifyTenantBearerJwt({
    token: arrAudToken,
    orgDomain: 'tenant.example',
    audience: ['https://relay.example'],
    trustedIssuerJwks,
    nowSec,
    replayCache,
  });
  assert.deepEqual(arrAudRes, { issuer: iss, sub: undefined });

  // Malformed / invalid base64 / missing iss / untrusted iss / aud mismatch
  assert.equal(
    await verifyTenantBearerJwt({ token: 'bad', orgDomain: 'tenant.example', audience: 'https://relay.example', trustedIssuerJwks, nowSec, replayCache }),
    null,
  );
  assert.equal(
    await verifyTenantBearerJwt({ token: '!!!.@@@.###', orgDomain: 'tenant.example', audience: 'https://relay.example', trustedIssuerJwks, nowSec, replayCache }),
    null,
  );

  const badCases = [
    { aud: 'https://relay.example', iat: nowSec, exp: nowSec + 60, jti: 'jti-missing-iss-0123456' }, // missing iss
    { iss: 'https://other.example', aud: 'https://relay.example', iat: nowSec, exp: nowSec + 60, jti: 'jti-wrong-iss-012345678' }, // untrusted iss
    { iss, aud: 'https://wrong-aud.example', iat: nowSec, exp: nowSec + 60, jti: 'jti-wrong-aud-012345678' }, // aud mismatch
    { iss, aud: 'https://relay.example', exp: nowSec + 60, jti: 'jti-missing-iat-0123456' }, // missing iat
    { iss, aud: 'https://relay.example', iat: nowSec + 61, exp: nowSec + 120, jti: 'jti-future-iat-01234567' }, // future iat
    { iss, aud: 'https://relay.example', iat: nowSec, exp: nowSec + 301, jti: 'jti-long-life-012345678' }, // lifetime > 300s
    { iss, aud: 'https://relay.example', iat: nowSec, exp: nowSec, jti: 'jti-zero-life-012345678' }, // exp <= iat
    { iss, aud: 'https://relay.example', iat: nowSec, exp: nowSec + 60, jti: 'short' }, // jti too short
  ];
  for (const claims of badCases) {
    const tok = await signJwt({ alg: 'ES256', kid: 't-1' }, claims, issuer.privateKey);
    assert.equal(
      await verifyTenantBearerJwt({
        token: tok,
        orgDomain: 'tenant.example',
        audience: 'https://relay.example',
        trustedIssuerJwks,
        nowSec,
        replayCache,
      }),
      null,
    );
  }

  // Bad signature returns null
  const badSigToken = await signJwt(
    { alg: 'ES256', kid: 't-1' },
    { iss, aud: 'https://relay.example', iat: nowSec, exp: nowSec + 60, jti: 'jti-bad-sig-01234567890' },
    other.privateKey,
  );
  assert.equal(
    await verifyTenantBearerJwt({
      token: badSigToken,
      orgDomain: 'tenant.example',
      audience: 'https://relay.example',
      trustedIssuerJwks,
      nowSec,
      replayCache,
    }),
    null,
  );

  // Dynamic discovery disabled prevents outbound fetch for unverified tenant_id
  let fetchCalled = 0;
  const noDiscovery = await verifyTenantBearerJwt({
    token: badSigToken,
    tenantId: 'https://tenant.example',
    audience: 'https://relay.example',
    allowDynamicDiscovery: false,
    fetchImpl: async () => {
      fetchCalled += 1;
      return new Response('{}', { status: 200 });
    },
    nowSec,
    replayCache,
  });
  assert.equal(noDiscovery, null);
  assert.equal(fetchCalled, 0);

  // Cross-origin jwks_uri in openid-configuration is rejected and never fetched
  const fetchedUrls = [];
  const crossOriginRes = await verifyTenantBearerJwt({
    token: badSigToken,
    tenantId: 'https://tenant.example',
    audience: 'https://relay.example',
    allowDynamicDiscovery: true,
    fetchImpl: async (u) => {
      const s = String(u);
      fetchedUrls.push(s);
      if (s.endsWith('/.well-known/openid-configuration')) {
        return new Response(JSON.stringify({
          issuer: 'https://tenant.example',
          jwks_uri: 'https://internal.other.example:8443/jwks.json',
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response('{}', { status: 404 });
    },
    nowSec,
    replayCache,
  });
  assert.equal(crossOriginRes, null);
  assert.ok(!fetchedUrls.some((u) => u.includes('internal.other.example')));
});
