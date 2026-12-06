// SPDX-License-Identifier: MIT OR Apache-2.0
// End-to-end tests for Profile D × Profile E:
// OpenID4VP over Digital Credentials API, ISO 18013-5 (mdoc) strict verification,
// X.509 x5chain IACA PKIX pinning, DCQL minimization, Japanese Individual Number
// Statutory Guard, Principal HITL approval, LLM PII vault isolation, and Holder triage.

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';

import {
  computeDelegationDigest,
  issueAgentDelegationCredential,
  issueApprovalAttestation,
  verifyAgentDelegationCredential,
} from '../protocol/agent-delegation.js';
import {
  base64UrlDecode,
  base64UrlEncode,
  toArrayBuffer,
} from '../protocol/cose-envelope.js';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  CborTag,
  buildOid4vpDcApiTranscript,
  buildOid4vpRedirectTranscript,
  buildOid4vpSessionTranscript,
  decodeMdocCborExact,
  encodeMdocCbor,
  encryptJweCompactEcdhEs,
} from '../protocol/oid4vp-mdoc.js';
import {
  computeP256JwkThumbprint,
  signOid4vpRequestJwt,
  triageIncomingOid4vpRequest,
  triageIncomingOid4vpRequestStrict,
  validateAgentOid4vpDcqlPolicy,
  verifyOid4vpRequestJwt,
} from '../protocol/agent-oid4vp.js';
import { runSendCli } from '../mcp/cli.js';
import {
  loadAgentProfile,
  loadIsolatedPiiRecord,
  loadPrincipalProfile,
  saveAgentProfile,
  verifyProfileAuditChain,
} from '../mcp/profile-store.js';
import { createSendMcpHandler, verifyX5ChainWithIacaPems } from '../mcp/server.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { createVerifier } from '../deploy/oid4vp-verifier/server.mjs';
import { prepareMdocPresentation } from '../deploy/oid4vci-wallet/presentation.mjs';
import { openIssuanceVault } from '../deploy/oid4vci-wallet/vault.mjs';

function createTempDir() {
  return mkdtempSync(join(tmpdir(), 'sorane-send-oid4vp-test-'));
}

function generateTestIacaAndDsCerts(workDir) {
  const rootKeyPath = join(workDir, 'iaca-root.key.pem');
  const rootCertPath = join(workDir, 'iaca-root.cert.pem');
  const dsKeyPath = join(workDir, 'ds-leaf.key.pem');
  const dsCsrPath = join(workDir, 'ds-leaf.csr.pem');
  const dsCertPemPath = join(workDir, 'ds-leaf.cert.pem');
  const dsCertDerPath = join(workDir, 'ds-leaf.cert.der');
  const rootCertDerPath = join(workDir, 'iaca-root.cert.der');
  const extPath = join(workDir, 'v3-root.ext');

  writeFileSync(
    extPath,
    'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n',
  );
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', rootKeyPath]);
  execFileSync('openssl', [
    'req', '-x509', '-new', '-key', rootKeyPath, '-sha256', '-days', '30',
    '-subj', '/C=JP/O=Sorane Test IACA/CN=Test IACA Root',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-out', rootCertPath,
  ]);
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', dsKeyPath]);
  execFileSync('openssl', [
    'req', '-new', '-key', dsKeyPath,
    '-subj', '/C=JP/O=Sorane Test Issuer/CN=Test Document Signer',
    '-out', dsCsrPath,
  ]);
  execFileSync('openssl', [
    'x509', '-req', '-in', dsCsrPath, '-CA', rootCertPath, '-CAkey', rootKeyPath,
    '-CAcreateserial', '-out', dsCertPemPath, '-days', '15', '-sha256',
  ]);
  execFileSync('openssl', ['x509', '-in', dsCertPemPath, '-outform', 'DER', '-out', dsCertDerPath]);
  execFileSync('openssl', ['x509', '-in', rootCertPath, '-outform', 'DER', '-out', rootCertDerPath]);

  const dsPrivKeyObj = createPrivateKey(readFileSync(dsKeyPath, 'utf8'));
  const dsPrivJwk = dsPrivKeyObj.export({ format: 'jwk' });
  const rootCertPem = readFileSync(rootCertPath, 'utf8');
  const dsCertDer = new Uint8Array(readFileSync(dsCertDerPath));
  const rootCertDer = new Uint8Array(readFileSync(rootCertDerPath));

  // Also generate an unrelated rogue root cert for negative trust anchor testing
  const rogueKeyPath = join(workDir, 'rogue-root.key.pem');
  const rogueCertPath = join(workDir, 'rogue-root.cert.pem');
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', rogueKeyPath]);
  execFileSync('openssl', [
    'req', '-x509', '-new', '-key', rogueKeyPath, '-sha256', '-days', '30',
    '-subj', '/C=JP/O=Untrusted CA/CN=Rogue Root',
    '-out', rogueCertPath,
  ]);
  const rogueRootPem = readFileSync(rogueCertPath, 'utf8');

  // Sanity check with Node X509Certificate
  assert.ok(new X509Certificate(dsCertDer).verify(new X509Certificate(rootCertPem).publicKey));

  return {
    rootCertPem,
    rogueRootPem,
    dsCertDer,
    rootCertDer,
    dsPrivateJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: dsPrivJwk.x,
      y: dsPrivJwk.y,
      d: dsPrivJwk.d,
    },
  };
}

function p256PublicJwkToCoseKeyMap(jwk) {
  return new Map([
    [1, 2],
    [-1, 1],
    [-2, base64UrlDecode(jwk.x)],
    [-3, base64UrlDecode(jwk.y)],
  ]);
}

async function signCoseSign1Es256({ privateJwk, payload, detachedPayload, unprotected }) {
  const prot = encodeMdocCbor(new Map([[1, -7]]));
  const toSign = payload ?? detachedPayload;
  const sigStruct = encodeMdocCbor(['Signature1', prot, new Uint8Array(0), toSign]);
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(sigStruct)),
  );
  return new CborTag(18, [prot, unprotected ?? new Map(), payload ?? null, sig]);
}

async function buildSignedMdocDeviceResponse({
  docType,
  namespace,
  disclosedClaims,
  issuerPrivateJwk,
  x5chainDer,
  devicePrivateJwk,
  devicePublicJwk,
  sessionTranscriptCbor,
  validFrom = '2025-01-01T00:00:00Z',
  validUntil = '2035-01-01T00:00:00Z',
}) {
  const taggedItems = [];
  const nsDigestMap = new Map();
  let digestId = 0;
  for (const [k, v] of Object.entries(disclosedClaims)) {
    const itemInner = encodeMdocCbor(
      new Map([
        ['digestID', digestId],
        ['random', randomBytes(16)],
        ['elementIdentifier', k],
        ['elementValue', v],
      ]),
    );
    const tagged = new CborTag(24, itemInner);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor(tagged))));
    nsDigestMap.set(digestId, digest);
    taggedItems.push(tagged);
    digestId++;
  }

  const msoBytes = encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['digestAlgorithm', 'SHA-256'],
      ['valueDigests', new Map([[namespace, nsDigestMap]])],
      ['deviceKeyInfo', new Map([['deviceKey', p256PublicJwkToCoseKeyMap(devicePublicJwk)]])],
      ['docType', docType],
      [
        'validityInfo',
        new Map([
          ['signed', new CborTag(0, validFrom)],
          ['validFrom', new CborTag(0, validFrom)],
          ['validUntil', new CborTag(0, validUntil)],
        ]),
      ],
    ]),
  );
  const msoTaggedBytes = encodeMdocCbor(new CborTag(24, msoBytes));
  const issuerUnprot = new Map([[33, x5chainDer]]);
  const issuerAuth = await signCoseSign1Es256({
    privateJwk: issuerPrivateJwk,
    payload: msoTaggedBytes,
    unprotected: issuerUnprot,
  });

  const deviceNs = new CborTag(24, encodeMdocCbor(new Map()));
  const transcriptVal = decodeMdocTranscriptForFixture(sessionTranscriptCbor);
  const deviceAuthInner = encodeMdocCbor(['DeviceAuthentication', transcriptVal, docType, deviceNs]);
  const deviceAuthBytes = encodeMdocCbor(new CborTag(24, deviceAuthInner));
  const deviceSignature = await signCoseSign1Es256({
    privateJwk: devicePrivateJwk,
    payload: null,
    detachedPayload: deviceAuthBytes,
  });

  const doc = new Map([
    ['docType', docType],
    [
      'issuerSigned',
      new Map([
        ['nameSpaces', new Map([[namespace, taggedItems]])],
        ['issuerAuth', issuerAuth],
      ]),
    ],
    [
      'deviceSigned',
      new Map([
        ['nameSpaces', deviceNs],
        ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
      ]),
    ],
  ]);

  return encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['documents', [doc]],
      ['status', 0],
    ]),
  );
}

function decodeMdocTranscriptForFixture(bytes) {
  return decodeMdocCborExact(bytes);
}

test('OpenID4VP 1.0 redirect transcript matches Appendix B.2.6.1', async () => {
  const cbor = await buildOid4vpRedirectTranscript(
    'x509_san_dns:example.com',
    'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA',
    { kty: 'EC', crv: 'P-256', x: 'DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0', y: 'XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc' },
    'https://example.com/response',
  );
  assert.equal(Buffer.from(cbor).toString('hex'),
    '83f6f682714f70656e494434565048616e646f7665725820048bc053c00442af9b8eed494cefdd9d95240d254b046b11b68013722aad38ac');
});

test('OpenID4VP 1.0 DC API transcript matches Appendix B.2.6.2', async () => {
  const transcript = await buildOid4vpDcApiTranscript(
    'https://example.com',
    'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA',
    { kty: 'EC', crv: 'P-256', x: 'DxiH5Q4Yx3UrukE2lWCErq8N8bqC9CHLLrAwLz5BmE0', y: 'XtLM4-3h5o3HUH0MHVJV0kyq0iBlrBwlh8qEDMZ4-Pc' },
  );
  // Appendix B.2.6.2's Handover, wrapped in the SessionTranscript array.
  assert.equal(Buffer.from(transcript).toString('hex'),
    '83f6f682764f70656e4944345650444341504948616e646f7665725820fbece366f4212f9762c74cfdbf83b8c69e371d5d68cea09cb4c48ca6daab761a');
});

async function testHttpsVerifier(t, profile = {}) {
  const dir = createTempDir();
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const tlsKey = join(dir, 'tls.key');
  const tlsCert = join(dir, 'tls.pem');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost', '-keyout', tlsKey, '-out', tlsCert,
  ], { stdio: 'ignore' });
  const tls = { key: readFileSync(tlsKey), cert: readFileSync(tlsCert) };
  const admin = randomBytes(32).toString('base64url');
  const server = createVerifier({
    origin: 'https://localhost',
    adminToken: admin,
    tls,
    signingKey: createPrivateKey({ key: pki.dsPrivateJwk, format: 'jwk' }).export({ type: 'pkcs8', format: 'pem' }),
    signingChainPem: new X509Certificate(pki.dsCertDer).toString(),
    iacaPem: pki.rootCertPem,
    ...profile,
  });
  await new Promise((resolve, reject) => server.listen(0, '127.0.0.1', resolve).once('error', reject));
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const http = (path, method, headers, body) => new Promise((resolve, reject) => {
    const req = httpsRequest({
      hostname: '127.0.0.1', servername: 'localhost', port: server.address().port,
      path, method, headers, ca: tls.cert,
    }, async (res) => {
      try {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ code: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() });
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
    req.end(body);
  });
  return { admin, http, pki, dir };
}

test('HTTPS OID4VP verifier binds the mdoc presentation and wallet return to the original browser', async (t) => {
  const { admin, http, pki } = await testHttpsVerifier(t);
  assert.equal((await http('/sessions', 'POST')).code, 401);
  const started = await http('/sessions', 'POST', { authorization: `Bearer ${admin}` });
  assert.equal(started.code, 201);
  const cookie = started.headers['set-cookie'][0].split(';')[0];
  const session = JSON.parse(started.body);
  const requestUri = new URL(new URL(session.authorization_request).searchParams.get('request_uri'));
  const formType = { 'content-type': 'application/x-www-form-urlencoded' };
  const requested = await http(requestUri.pathname, 'POST', formType, 'wallet_nonce=first');
  const repeated = await http(requestUri.pathname, 'POST', formType, 'wallet_nonce=second');
  assert.equal(requested.code, 200);
  assert.equal(repeated.code, 200);
  const jarBody = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());
  const jar = jarBody(requested.body);
  assert.equal(jar.wallet_nonce, 'first');
  assert.equal(jarBody(repeated.body).wallet_nonce, 'second');
  assert.equal(jarBody(repeated.body).nonce, jar.nonce);

  const recipientKey = jar.client_metadata.jwks.keys[0];
  const responsePath = new URL(jar.response_uri).pathname;
  const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const devicePublicJwk = await crypto.subtle.exportKey('jwk', device.publicKey);
  const devicePrivateJwk = await crypto.subtle.exportKey('jwk', device.privateKey);
  const cbor = await buildSignedMdocDeviceResponse({
    docType: 'org.iso.18013.5.1.mDL',
    namespace: 'org.iso.18013.5.1',
    disclosedClaims: { family_name: 'Synthetic' },
    issuerPrivateJwk: pki.dsPrivateJwk,
    x5chainDer: [pki.dsCertDer],
    devicePrivateJwk, devicePublicJwk,
    sessionTranscriptCbor: await buildOid4vpRedirectTranscript(jar.client_id, jar.nonce, recipientKey, jar.response_uri),
    validFrom: new Date(Date.now() - 60_000).toISOString(),
    validUntil: new Date(Date.now() + 60_000).toISOString(),
  });
  const form = async (state) => new URLSearchParams({
    response: await encryptJweCompactEcdhEs(recipientKey, Buffer.from(JSON.stringify({
      state, vp_token: { mdl: [base64UrlEncode(cbor)] },
    }))),
  }).toString();
  assert.equal((await http(responsePath, 'POST', formType, await form('wrong state'))).code, 400);
  const correctForm = await form(jar.state);
  const responses = await Promise.all([
    http(responsePath, 'POST', formType, correctForm), http(responsePath, 'POST', formType, correctForm),
  ]);
  assert.deepEqual(responses.map((res) => res.code).sort(), [200, 400]);
  const callback = new URL(JSON.parse(responses.find((res) => res.code === 200).body).redirect_uri);
  const result = new URL(session.result_uri).pathname;
  assert.match((await http(result, 'GET', { cookie })).body, /Waiting for wallet return/);
  assert.equal((await http(callback.pathname + callback.search)).code, 403);
  assert.equal((await http(callback.pathname + callback.search, 'GET', { cookie })).code, 303);
  assert.equal((await http(callback.pathname + callback.search, 'GET', { cookie })).code, 400);
  assert.match((await http(result, 'GET', { cookie })).body, /Presentation verified/);
});

test('Send requests only the EU PID age flag over DC API and verifies the browser-bound mdoc', async (t) => {
  const { admin, http, pki } = await testHttpsVerifier(t, {
    purpose: 'eudi_age_over_18', responseMode: 'dc_api.jwt',
    registrationCertificate: 'eyJhbGciOiJFUzI1NiJ9.e30.c3ludGhldGlj',
  });
  const origin = 'https://localhost';
  const docType = 'eu.europa.ec.eudi.pid.1';
  const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const devicePrivateJwk = await crypto.subtle.exportKey('jwk', device.privateKey);
  const devicePublicJwk = await crypto.subtle.exportKey('jwk', device.publicKey);
  for (const [disclosedClaims, status] of [
    [{ age_over_18: false }, 400],
    [{ age_over_18: true, birth_date: '2000-01-01' }, 400],
    [{ age_over_18: true }, 200],
  ]) {
    const session = await http('/sessions', 'POST', { authorization: `Bearer ${admin}` });
    assert.equal(session.code, 201);
    const id = new URL(JSON.parse(session.body).presentation_uri).pathname.split('/').at(-1);
    const cookie = session.headers['set-cookie'][0].split(';')[0];
    assert.equal((await http(`/present/${id}`, 'GET')).code, 403);
    assert.match((await http(`/present/${id}`, 'GET', { cookie })).body, /Continue with a wallet/);
    const request = await http(`/request/${id}`, 'GET', { cookie });
    const [digital] = JSON.parse(request.body).requests;
    assert.equal(digital.protocol, 'openid4vp-v1-signed');
    const jar = JSON.parse(Buffer.from(digital.data.request.split('.')[1], 'base64url'));
    assert.equal(jar.response_mode, 'dc_api.jwt');
    assert.equal(jar.response_uri, undefined);
    assert.equal(jar.state, undefined);
    assert.deepEqual(jar.expected_origins, [origin]);
    assert.equal(jar.verifier_info[0].format, 'registration_cert');
    assert.deepEqual(jar.dcql_query.credentials[0].claims, [{ path: [docType, 'age_over_18'], values: [true] }]);

    const enc = jar.client_metadata.jwks.keys[0];
    const transcript = await buildOid4vpDcApiTranscript(origin, jar.nonce, enc);
    const cbor = await buildSignedMdocDeviceResponse({
      docType, namespace: docType, disclosedClaims, sessionTranscriptCbor: transcript,
      issuerPrivateJwk: pki.dsPrivateJwk, x5chainDer: [pki.dsCertDer], devicePrivateJwk, devicePublicJwk,
    });
    const form = new URLSearchParams({
      response: await encryptJweCompactEcdhEs(enc, Buffer.from(JSON.stringify({
        vp_token: { age: [base64UrlEncode(cbor)] },
      }))),
    }).toString();
    const headers = { 'content-type': 'application/x-www-form-urlencoded', cookie, origin };
    assert.equal((await http(`/response/${id}`, 'POST', { ...headers, origin: 'https://other.example' }, form)).code, 403);
    const posted = await http(`/response/${id}`, 'POST', headers, form);
    assert.equal(posted.code, status);
    if (status === 200) {
      const returnUrl = new URL(JSON.parse(posted.body).redirect_uri);
      assert.equal((await http(returnUrl.pathname + returnUrl.search, 'GET', { cookie })).code, 303);
      assert.match((await http(returnUrl.pathname, 'GET', { cookie })).body, /Presentation verified/);
      assert.equal((await http(`/response/${id}`, 'POST', headers, form)).code, 400);
    }
  }
});

test('Send Wallet applies issuer reuse policy at the actual mdoc presentation entrypoint', async (t) => {
  const { admin, http, pki, dir } = await testHttpsVerifier(t, { purpose: 'eudi_age_over_18' });
  const verifierOrigin = 'https://localhost';
  const docType = 'eu.europa.ec.eudi.pid.1';
  const vaultKey = randomBytes(32);
  const vault = await openIssuanceVault(dir, vaultKey);
  const credentials = [];
  for (let index = 0; index < 2; index++) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
    const holderKey = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const issued = decodeMdocCborExact(await buildSignedMdocDeviceResponse({
      docType, namespace: docType, disclosedClaims: { age_over_18: true },
      issuerPrivateJwk: pki.dsPrivateJwk, x5chainDer: [pki.dsCertDer], devicePrivateJwk: holderKey,
      devicePublicJwk: await crypto.subtle.exportKey('jwk', pair.publicKey),
      sessionTranscriptCbor: encodeMdocCbor([null, null, null]),
      validFrom: new Date(Date.now() - 120_000).toISOString(),
      validUntil: new Date(Date.now() + 60_000).toISOString(),
    })).get('documents')[0].get('issuerSigned');
    credentials.push({
      credential: base64UrlEncode(encodeMdocCbor(issued)),
      holderKey: createPrivateKey({ key: holderKey, format: 'jwk' }).export({ type: 'pkcs8', format: 'pem' }),
    });
  }
  const once = await vault.save({ docType, credentials, reusePolicy: { method: 'once_only', batchSize: 2, renewBelow: 1 } });
  const limited = await vault.save({ docType, credentials: credentials.slice(0, 1),
    reusePolicy: { method: 'limited_time', batchSize: 1, renewBefore: 120 },
  });
  async function prepare(receipt, offlineFallback = false) {
    const session = await http('/sessions', 'POST', { authorization: `Bearer ${admin}` });
    const { authorization_request: link } = JSON.parse(session.body);
    const wallet = await openIssuanceVault(dir, vaultKey);
    return prepareMdocPresentation({
      link, verifierOrigin, vault: wallet, record: await wallet.load(receipt), offlineFallback,
      issuerRoots: [pki.rootCertDer], readerRoots: [pki.rootCertDer],
      transport: async (url, { method, headers, body } = {}) => {
        assert.equal(url.origin, verifierOrigin);
        const response = await http(url.pathname + url.search, method, headers, body);
        return { status: response.code, headers: response.headers, body: response.body };
      },
    });
  }
  const [first, racing] = await Promise.all([prepare(once), prepare(once)]);
  assert.equal(first.renewalSuggested, true);
  const results = await Promise.allSettled([first.submit(true), racing.submit(true)]);
  assert.deepEqual(results.map((result) => result.status).sort(), ['fulfilled', 'rejected']);
  const second = await prepare(once);
  await second.submit(true);
  const exhausted = await prepare(once);
  assert.equal(exhausted.disclosure, undefined);
  assert.equal(exhausted.renewalSuggested, true);
  const fallback = await prepare(once, true);
  assert.equal(fallback.reusing, true);
  await fallback.submit(true);
  for (let index = 0; index < 2; index++) {
    const reusable = await prepare(limited);
    assert.equal(reusable.renewalSuggested, true);
    await reusable.submit(true);
  }
});

const longfellowFixture = {
  server: process.env.SEND_TEST_LONGFELLOW_SERVER,
  prover: process.env.SEND_TEST_LONGFELLOW_PROVER,
  circuit: process.env.SEND_TEST_LONGFELLOW_CIRCUIT,
};
test('Longfellow v7 proves age twice from one mdoc and rejects reuse in a different Send session', {
  skip: !Object.values(longfellowFixture).every(Boolean), timeout: 60_000,
}, async (t) => {
  const endpoint = 'http://127.0.0.1:8877';
  const { admin, http, pki, dir } = await testHttpsVerifier(t, {
    purpose: 'eudi_proof_of_age', responseMode: 'dc_api.jwt', longfellowUrl: `${endpoint}/zkverify`,
  });
  const roots = join(dir, 'longfellow-roots.pem');
  writeFileSync(roots, pki.rootCertPem);
  const sidecar = spawn(longfellowFixture.server, [
    '-port', new URL(endpoint).host, '-vical_url', '', '-cacerts', roots,
    '-circuit_dir', join(longfellowFixture.circuit, '..'),
  ], { stdio: 'ignore' });
  t.after(() => sidecar.kill());
  let ready = false;
  for (let attempt = 0; attempt < 60 && !ready && sidecar.exitCode === null; attempt++) {
    ready = (await fetch(`${endpoint}/healthz`).catch(() => null))?.ok === true;
    if (!ready) await delay(250);
  }
  assert.equal(ready, true, 'Longfellow reference verifier did not start');

  const origin = 'https://localhost';
  const docType = 'eu.europa.ec.av.1';
  const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const devicePrivateJwk = await crypto.subtle.exportKey('jwk', device.privateKey);
  const devicePublicJwk = await crypto.subtle.exportKey('jwk', device.publicKey);
  const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
  const timestamp = iso(Date.now());
  const signedOptions = {
    docType, namespace: docType, disclosedClaims: { age_over_18: true, birth_date: '2000-01-01' },
    issuerPrivateJwk: pki.dsPrivateJwk, x5chainDer: [pki.dsCertDer], devicePrivateJwk, devicePublicJwk,
    validFrom: iso(Date.now() - 120_000), validUntil: iso(Date.now() + 60 * 60_000),
  };
  const cbor = join(dir, 'mdoc.cbor');
  const session = join(dir, 'transcript.cbor');
  const proofFile = join(dir, 'proof.bin');
  const point = ['x', 'y'].map((coordinate) => '0x' + Buffer.from(pki.dsPrivateJwk[coordinate], 'base64url').toString('hex'));
  let issued;
  const proofs = [];
  for (const index of [0, 1, 2]) {
    const started = await http('/sessions', 'POST', { authorization: `Bearer ${admin}` });
    const id = new URL(JSON.parse(started.body).presentation_uri).pathname.split('/').at(-1);
    const cookie = started.headers['set-cookie'][0].split(';')[0];
    const digital = JSON.parse((await http(`/request/${id}`, 'GET', { cookie })).body).requests[0];
    const jar = JSON.parse(Buffer.from(digital.data.request.split('.')[1], 'base64url'));
    const [query] = jar.dcql_query.credentials;
    assert.equal(query.format, 'mso_mdoc_zk');
    const key = jar.client_metadata.jwks.keys[0];
    const transcript = await buildOid4vpDcApiTranscript(origin, jar.nonce, key);
    if (index < 2) {
      const raw = decodeMdocCborExact(await buildSignedMdocDeviceResponse({ ...signedOptions, sessionTranscriptCbor: transcript }));
      const document = raw.get('documents')[0];
      issued ??= document.get('issuerSigned');
      if (issued.get('issuerAuth') instanceof CborTag) issued.set('issuerAuth', issued.get('issuerAuth').value);
      document.set('issuerSigned', issued);
      const auth = document.get('deviceSigned').get('deviceAuth');
      if (auth.get('deviceSignature') instanceof CborTag) auth.set('deviceSignature', auth.get('deviceSignature').value);
      writeFileSync(cbor, encodeMdocCbor(raw));
      writeFileSync(session, transcript);
      execFileSync(longfellowFixture.prover, [
        longfellowFixture.circuit, cbor, session, ...point, timestamp, docType, proofFile,
      ], { stdio: ['ignore', 'pipe', 'pipe'] });
      const data = new Map([
        ['docType', docType], ['zkSystemId', query.meta.zk_system_type[0].id],
        ['timestamp', new CborTag(0, timestamp)], ['msoX5chain', pki.dsCertDer],
        ['issuerSigned', new Map([[docType, [new Map([['elementIdentifier', 'age_over_18'], ['elementValue', true]])]]])],
      ]);
      proofs.push(encodeMdocCbor(new Map([
        ['version', '1.0'], ['status', 0], ['zkDocuments', [new Map([
          ['documentData', new CborTag(24, encodeMdocCbor(data))], ['proof', readFileSync(proofFile)],
        ])]],
      ])));
    }
    const payload = Buffer.from(JSON.stringify({ vp_token: { age: [base64UrlEncode(proofs[index % 2])] } }));
    const result = await http(`/response/${id}`, 'POST',
      { 'content-type': 'application/x-www-form-urlencoded', origin, cookie },
      new URLSearchParams({ response: await encryptJweCompactEcdhEs(key, payload) }).toString());
    assert.equal(result.code, index === 2 ? 400 : 200);
  }
  assert.notDeepEqual(proofs[0], proofs[1]);
});

test('DCQL statutory guard, monotonic re-delegation attenuation, and Holder triage', async () => {
  const dcqlMyNum = JSON.stringify({
    credentials: [
      {
        id: 'mynum',
        format: 'mso_mdoc',
        meta: { doctype_value: 'org.iso.18013.5.1.jp.mynumber' },
        claims: [{ path: ['org.iso.18013.5.1.jp', 'individual_number'] }],
      },
    ],
  });
  const basis = {
    law_name: '行政手続における特定の個人を識別するための番号の利用等に関する法律',
    provision: '第9条第1項',
    purpose: '法定調書作成事務',
    authorized_verifier_id: 'corp:jp:1234567890123',
  };

  // Unsigned request for Individual Number MUST fail
  assert.throws(
    () => validateAgentOid4vpDcqlPolicy(dcqlMyNum, { isSignedRequest: false, statutoryBasis: basis }),
    /unsigned/,
  );
  // Missing statutory_basis MUST fail
  assert.throws(
    () => validateAgentOid4vpDcqlPolicy(dcqlMyNum, { isSignedRequest: true }),
    /statutory_basis/,
  );
  // Agent constraints without allow_statutory_individual_number MUST fail
  assert.throws(
    () =>
      validateAgentOid4vpDcqlPolicy(dcqlMyNum, {
        isSignedRequest: true,
        statutoryBasis: basis,
        enforceAgentConstraints: { allowed_oid4vp_claims: ['org.iso.18013.5.1.jp:*'] },
      }),
    /statutory_guard_blocked/,
  );
  // Valid signed + statutory basis + explicit agent grant passes
  const parsed = validateAgentOid4vpDcqlPolicy(dcqlMyNum, {
    isSignedRequest: true,
    statutoryBasis: basis,
    enforceAgentConstraints: {
      allow_statutory_individual_number: true,
      allowed_oid4vp_claims: ['org.iso.18013.5.1.jp:individual_number'],
    },
  });
  assert.equal(parsed.length, 1);
  assert.equal(parsed[0].claim_name, 'individual_number');

  // Monotonic re-delegation: child cannot escalate allow_statutory_individual_number or allowed_oid4vp_claims
  const principal = await generateSigningKeyPair();
  const parentAgent = await generateSigningKeyPair();
  const childAgent = await generateSigningKeyPair();
  const now = Date.now();
  const parentVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: principal.privateJwk,
    issuerPublicJwk: principal.publicJwk,
    validFromMs: now - 1000,
    validUntilMs: now + 3600_000,
    subject: {
      id: parentAgent.did,
      principal_did: principal.did,
      signing_key_id: '#agent-parent',
      actor_type: 'ai_agent',
      agent_label: 'Parent',
      scopes: ['oid4vp:request', 'oid4vp:verify'],
      constraints: {
        max_delegation_depth: 1,
        allowed_oid4vp_claims: ['org.iso.18013.5.1:age_over_20'],
        allow_statutory_individual_number: false,
      },
    },
  });
  const escalatedChildVc = await issueAgentDelegationCredential({
    issuerPrivateJwk: parentAgent.privateJwk,
    issuerPublicJwk: parentAgent.publicJwk,
    validFromMs: now - 1000,
    validUntilMs: now + 1800_000,
    subject: {
      id: childAgent.did,
      principal_did: principal.did,
      signing_key_id: '#agent-child',
      actor_type: 'ai_agent',
      agent_label: 'Escalated Child',
      scopes: ['oid4vp:request'],
      constraints: {
        max_delegation_depth: 0,
        allowed_oid4vp_claims: ['org.iso.18013.5.1:age_over_20'],
        allow_statutory_individual_number: true,
      },
      parent_delegation: parentVc,
    },
  });
  const res = await verifyAgentDelegationCredential(escalatedChildVc, { nowMs: now });
  assert.equal(res.valid, false);
  assert.equal(res.reason, 'redelegation_statutory_individual_number_escalation');

  // Holder triage detects camelCase unsigned Individual Number violation
  const badTriage = triageIncomingOid4vpRequest({
    kind: 'oid4vp.request',
    protocol: 'openid4vp-v1-unsigned',
    clientId: 'web-origin:https://evil.example',
    dcqlQueryJson: dcqlMyNum,
  });
  assert.ok(badTriage);
  assert.equal(badTriage.policy_valid, false);
  assert.equal(badTriage.action_hint, 'reject_policy_violation');
  assert.equal(badTriage.requests_individual_number, true);
});

test('MCP E2E: OID4VP mDL verification with real x5chain PKIX, JWE, excess-claim & replay defense', async () => {
  const dir = createTempDir();
  try {
    const pki = generateTestIacaAndDsCerts(dir);
    const holder = await generateSigningKeyPair();
    const deviceKey = await generateSigningKeyPair();

    // Provision Principal + Verifier Agent via CLI
    const relayBase = 'https://relay.test/api/delivery/v1';
    await runSendCli(['principal', 'init', '--name', 'verifier-corp', '--relay', relayBase], dir);
    await runSendCli(['agent', 'init', '--profile', 'kyc-bot', '--relay', relayBase, '--with-decrypt-key'], dir);
    const grantRes = await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'verifier-corp',
        '--agent-profile', 'kyc-bot',
        '--label', 'KYC Verifier Agent',
        '--scopes', 'oid4vp:request,oid4vp:verify,inbox:read',
        '--grant-decrypt',
        '--allow-oid4vp-claims', 'org.iso.18013.5.1:age_over_20,org.iso.18013.5.1:family_name',
      ],
      dir,
    );
    assert.equal(grantRes.code, 0);

    const relayStore = createMemoryDeliveryRelayStore();
    const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), relayStore);
    const verifierPrincipal = loadPrincipalProfile('verifier-corp', dir);
    const verifierKh = await keyHashFromDid(verifierPrincipal.did);
    await relayFetch(`${relayBase}/manifests/${verifierKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(verifierPrincipal.manifest),
    });
    const deliverAndOpenFrom = async (senderKeys, mcpHandler) => {
      const sealed = await sealDeliveryEnvelope({
        senderPrivateJwk: senderKeys.privateJwk,
        senderPublicJwk: senderKeys.publicJwk,
        recipientManifest: verifierPrincipal.manifest,
        docId: `oid4vp_${randomBytes(4).toString('hex')}`,
        contentType: 'application/json',
        payload: { kind: 'oid4vp.response', protocol: 'openid4vp-v1-signed' },
      });
      const subRes = await relayFetch(`${relayBase}/submit`, {
        method: 'POST',
        headers: {
          'content-type': 'application/cose',
          'x-delivery-recipient-bucket': verifierKh,
        },
        body: sealed.bytes,
      });
      assert.equal(subRes.status, 200);
      await mcpHandler.handleMessage({ jsonrpc: '2.0', id: 900, method: 'tools/call', params: { name: 'send_list_inbox', arguments: {} } });
      const openR = await mcpHandler.handleMessage({
        jsonrpc: '2.0',
        id: 901,
        method: 'tools/call',
        params: { name: 'send_open_envelope', arguments: { envelope_id: sealed.envelopeId } },
      });
      assert.equal(openR.error, undefined);
      return sealed.envelopeId;
    };

    const mcp = createSendMcpHandler({ profileName: 'kyc-bot', baseDir: dir, fetchImpl: relayFetch });
    const holderEnvelopeId = await deliverAndOpenFrom(holder, mcp);
    const attacker = await generateSigningKeyPair();
    const attackerEnvelopeId = await deliverAndOpenFrom(attacker, mcp);

    // tools/list should expose send_create_oid4vp_request and send_verify_oid4vp_response
    const listResp = await mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const toolNames = listResp.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('send_create_oid4vp_request'));
    assert.ok(toolNames.includes('send_verify_oid4vp_response'));

    // Requesting a claim outside allowed_oid4vp_claims (portrait) MUST be blocked
    const blockedResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'send_create_oid4vp_request',
        arguments: {
          expected_holder_did: holder.did,
          doc_type: 'org.iso.18013.5.1.mDL',
          claims: [{ namespace: 'org.iso.18013.5.1', claim_name: 'portrait' }],
          client_id: 'web-origin:https://verifier.example.jp',
          expected_origin: 'https://verifier.example.jp',
        },
      },
    });
    assert.equal(blockedResp.result.isError, true);
    assert.match(blockedResp.result.content[0].text, /claim_not_permitted_by_delegation/);

    // Requesting Individual Number without delegation flag MUST be blocked and audited as statutory_guard_blocked
    const myNumBlocked = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'send_create_oid4vp_request',
        arguments: {
          expected_holder_did: holder.did,
          doc_type: 'org.iso.18013.5.1.jp.mynumber',
          claims: [{ namespace: 'org.iso.18013.5.1.jp', claim_name: 'individual_number' }],
          client_id: 'web-origin:https://verifier.example.jp',
          expected_origin: 'https://verifier.example.jp',
          statutory_basis: {
            law_name: '番号法',
            provision: '第9条',
            purpose: '税務',
            authorized_verifier_id: 'corp:jp:1234567890123',
          },
        },
      },
    });
    assert.equal(myNumBlocked.result.isError, true);
    assert.match(myNumBlocked.result.content[0].text, /statutory_guard_blocked/);

    // Valid minimized mDL request succeeds
    const createResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'send_create_oid4vp_request',
        arguments: {
          expected_holder_did: holder.did,
          doc_type: 'org.iso.18013.5.1.mDL',
          claims: [
            { namespace: 'org.iso.18013.5.1', claim_name: 'age_over_20' },
            { namespace: 'org.iso.18013.5.1', claim_name: 'family_name' },
          ],
          client_id: 'web-origin:https://verifier.example.jp',
          expected_origin: 'https://verifier.example.jp',
        },
      },
    });
    assert.equal(createResp.result.isError, undefined);
    const created = JSON.parse(createResp.result.content[0].text);
    // Ephemeral private key must NEVER leak in MCP response
    assert.equal(createResp.result.content[0].text.includes('"d"'), false);

    const ephPubJwk = JSON.parse(created.oid4vp_request.ephemeral_public_jwk_json);
    const thumbprint = await computeP256JwkThumbprint(ephPubJwk);
    const transcript = await buildOid4vpSessionTranscript(
      'web-origin:https://verifier.example.jp',
      created.bound_nonce,
      thumbprint,
      'https://verifier.example.jp',
    );

    // Build an EXCESS-CLAIM DeviceResponse (includes unrequested portrait) -> must be rejected
    const excessCbor = await buildSignedMdocDeviceResponse({
      docType: 'org.iso.18013.5.1.mDL',
      namespace: 'org.iso.18013.5.1',
      disclosedClaims: { age_over_20: true, family_name: '山田', portrait: 'unrequested' },
      issuerPrivateJwk: pki.dsPrivateJwk,
      x5chainDer: [pki.dsCertDer, pki.rootCertDer],
      devicePrivateJwk: deviceKey.privateJwk,
      devicePublicJwk: deviceKey.publicJwk,
      sessionTranscriptCbor: transcript,
    });
    const excessJwe = await encryptJweCompactEcdhEs(
      ephPubJwk,
      new TextEncoder().encode(JSON.stringify({ vp_token: { mdl: [base64UrlEncode(excessCbor)] } })),
    );
    // Caller-supplied trusted_iaca_pems alone MUST be rejected when profile has no pinned roots
    const unpinnedVerify = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 45,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: holderEnvelopeId,
          credential_json: JSON.stringify({ data: { response: excessJwe } }),
          trusted_iaca_pems: [pki.rootCertPem],
        },
      },
    });
    assert.equal(unpinnedVerify.result.isError, true);
    assert.match(unpinnedVerify.result.content[0].text, /missing_issuer_trust_anchor/);

    // Configure trusted IACA root in the agent profile (trusted out-of-band anchor)
    const kycProfile = loadAgentProfile('kyc-bot', dir);
    saveAgentProfile({ ...kycProfile, trustedIacaPems: [pki.rootCertPem] }, dir);

    const excessVerify = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: holderEnvelopeId,
          credential_json: JSON.stringify({ data: { response: excessJwe } }),
        },
      },
    });
    assert.ok(excessVerify.error);
    assert.match(excessVerify.error.message, /Excess claim disclosed/i);

    // Now build a valid minimized DeviceResponse (only age_over_20 + family_name)
    const validCbor = await buildSignedMdocDeviceResponse({
      docType: 'org.iso.18013.5.1.mDL',
      namespace: 'org.iso.18013.5.1',
      disclosedClaims: { age_over_20: true, family_name: '山田' },
      issuerPrivateJwk: pki.dsPrivateJwk,
      x5chainDer: [pki.dsCertDer, pki.rootCertDer],
      devicePrivateJwk: deviceKey.privateJwk,
      devicePublicJwk: deviceKey.publicJwk,
      sessionTranscriptCbor: transcript,
    });
    const validJwe = await encryptJweCompactEcdhEs(
      ephPubJwk,
      new TextEncoder().encode(JSON.stringify({ vp_token: { mdl: [base64UrlEncode(validCbor)] } })),
    );

    // Untrusted rogue IACA root PEM configured in profile MUST fail PKIX check (before consuming session)
    saveAgentProfile({ ...kycProfile, trustedIacaPems: [pki.rogueRootPem] }, dir);
    const untrustedResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: holderEnvelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.ok(untrustedResp.error);
    assert.match(untrustedResp.error.message, /x5chain_untrusted_root/);

    // Restore valid pinned IACA root in profile
    saveAgentProfile({ ...kycProfile, trustedIacaPems: [pki.rootCertPem] }, dir);

    // Envelope from wrong sender MUST fail holder binding check
    const wrongHolderResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: attackerEnvelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.ok(wrongHolderResp.error);
    assert.match(wrongHolderResp.error.message, /oid4vp_holder_did_mismatch/);

    // Valid verification with pinned IACA root PEM succeeds!
    const okResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 8,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: holderEnvelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.equal(okResp.error, undefined);
    const verified = JSON.parse(okResp.result.content[0].text);
    assert.equal(verified.verified, true);
    assert.equal(verified.x5chain_verified, true);
    assert.equal(verified.documents[0].claims['org.iso.18013.5.1'].age_over_20, true);
    assert.equal(verified.documents[0].claims['org.iso.18013.5.1'].family_name, '山田');

    // Replay of the SAME session MUST fail (1-time consumption!)
    const replayResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: holderEnvelopeId,
          credential_json: JSON.stringify({ data: { response: validJwe } }),
        },
      },
    });
    assert.ok(replayResp.error);
    assert.match(replayResp.error.message, /oid4vp_session_replay/);

    // Verify local OrgOpenAuditEntry v2 chain integrity
    const auditCheck = await verifyProfileAuditChain('kyc-bot', dir);
    assert.equal(auditCheck.valid, true);
    assert.ok(auditCheck.count >= 4);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP E2E: Statutory Individual Number requires Principal approval and isolates raw number from LLM via pii-vault', async () => {
  const dir = createTempDir();
  try {
    const pki = generateTestIacaAndDsCerts(dir);
    const holder = await generateSigningKeyPair();
    const deviceKey = await generateSigningKeyPair();
    const secretMyNumber = '123456789012';

    const relayBase = 'https://relay.test/api/delivery/v1';
    await runSendCli(['principal', 'init', '--name', 'tax-office', '--relay', relayBase], dir);
    await runSendCli(['agent', 'init', '--profile', 'tax-bot', '--relay', relayBase, '--with-decrypt-key'], dir);
    await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'tax-office',
        '--agent-profile', 'tax-bot',
        '--label', 'Tax Filing Verifier',
        '--scopes', 'oid4vp:request,oid4vp:verify,inbox:read',
        '--grant-decrypt',
        '--allow-oid4vp-claims', 'org.iso.18013.5.1.jp:individual_number,org.iso.18013.5.1.jp:family_name',
        '--allow-statutory-mynumber',
      ],
      dir,
    );

    const relayStore = createMemoryDeliveryRelayStore();
    const relayFetch = (url, init) => dispatchDeliveryRelay(new Request(url, init), relayStore);
    const taxPrincipal = loadPrincipalProfile('tax-office', dir);
    const taxKh = await keyHashFromDid(taxPrincipal.did);
    await relayFetch(`${relayBase}/manifests/${taxKh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(taxPrincipal.manifest),
    });
    const sealedHolder = await sealDeliveryEnvelope({
      senderPrivateJwk: holder.privateJwk,
      senderPublicJwk: holder.publicJwk,
      recipientManifest: taxPrincipal.manifest,
      docId: 'oid4vp_tax_resp',
      contentType: 'application/json',
      payload: { kind: 'oid4vp.response', protocol: 'openid4vp-v1-signed' },
    });
    const subRes = await relayFetch(`${relayBase}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/cose', 'x-delivery-recipient-bucket': taxKh },
      body: sealedHolder.bytes,
    });
    assert.equal(subRes.status, 200);

    const mcp = createSendMcpHandler({ profileName: 'tax-bot', baseDir: dir, fetchImpl: relayFetch });
    await mcp.handleMessage({ jsonrpc: '2.0', id: 900, method: 'tools/call', params: { name: 'send_list_inbox', arguments: {} } });
    const openTaxEnv = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 901,
      method: 'tools/call',
      params: { name: 'send_open_envelope', arguments: { envelope_id: sealedHolder.envelopeId } },
    });
    assert.equal(openTaxEnv.error, undefined);
    const basis = {
      law_name: '行政手続における特定の個人を識別するための番号の利用等に関する法律',
      provision: '第9条第1項',
      purpose: '源泉徴収票作成事務',
      authorized_verifier_id: 'corp:jp:9000012010001',
    };
    const reqArgs = {
      expected_holder_did: holder.did,
      doc_type: 'org.iso.18013.5.1.jp.mynumber',
      claims: [
        { namespace: 'org.iso.18013.5.1.jp', claim_name: 'individual_number' },
        { namespace: 'org.iso.18013.5.1.jp', claim_name: 'family_name' },
      ],
      client_id: 'web-origin:https://tax.example.jp',
      expected_origin: 'https://tax.example.jp',
      statutory_basis: basis,
    };

    // 1. Without Principal-signed ApprovalAttestation -> blocked with required_doc_sha256
    const needsApproval = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'send_create_oid4vp_request', arguments: reqArgs },
    });
    assert.equal(needsApproval.result.isError, true);
    const needsBody = JSON.parse(needsApproval.result.content[0].text);
    assert.equal(needsBody.error_code, 'human_approval_required_for_individual_number');
    assert.match(needsBody.required_doc_sha256, /^[a-f0-9]{64}$/);

    // 2. Principal signs ApprovalAttestation bound to required_doc_sha256
    const principalProfile = JSON.parse(readFileSync(join(dir, 'principals', 'tax-office', 'principal.key.json'), 'utf8'));
    const approval = await issueApprovalAttestation({
      principalPrivateJwk: principalProfile.signingPrivateJwk,
      principalPublicJwk: principalProfile.signingPublicJwk,
      recipientDid: holder.did,
      docSha256: needsBody.required_doc_sha256,
      delegationDigest: needsBody.delegation_digest,
    });

    const createOk = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: { name: 'send_create_oid4vp_request', arguments: { ...reqArgs, approval } },
    });
    assert.equal(createOk.result.isError, undefined);
    const created = JSON.parse(createOk.result.content[0].text);

    // 3. Holder presents mdoc containing Individual Number + family_name
    const ephPubJwk = JSON.parse(created.oid4vp_request.ephemeral_public_jwk_json);
    const thumbprint = await computeP256JwkThumbprint(ephPubJwk);
    const transcript = await buildOid4vpSessionTranscript(
      'web-origin:https://tax.example.jp',
      created.bound_nonce,
      thumbprint,
      'https://tax.example.jp',
    );
    const mdocCbor = await buildSignedMdocDeviceResponse({
      docType: 'org.iso.18013.5.1.jp.mynumber',
      namespace: 'org.iso.18013.5.1.jp',
      disclosedClaims: { individual_number: secretMyNumber, family_name: '佐藤' },
      issuerPrivateJwk: pki.dsPrivateJwk,
      x5chainDer: [pki.dsCertDer, pki.rootCertDer],
      devicePrivateJwk: deviceKey.privateJwk,
      devicePublicJwk: deviceKey.publicJwk,
      sessionTranscriptCbor: transcript,
    });
    const jwe = await encryptJweCompactEcdhEs(
      ephPubJwk,
      new TextEncoder().encode(JSON.stringify({ vp_token: { mdl: [base64UrlEncode(mdocCbor)] } })),
    );

    const taxProfile = loadAgentProfile('tax-bot', dir);
    saveAgentProfile({ ...taxProfile, trustedIacaPems: [pki.rootCertPem] }, dir);

    const verifyResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'send_verify_oid4vp_response',
        arguments: {
          session_id: created.session_id,
          envelope_id: sealedHolder.envelopeId,
          credential_json: JSON.stringify({ data: { response: jwe } }),
        },
      },
    });
    assert.equal(verifyResp.error, undefined);
    const rawLlmText = verifyResp.result.content[0].text;
    // CRITICAL INVARIANT: Raw Individual Number MUST NEVER appear in MCP/LLM tool response!
    assert.equal(rawLlmText.includes(secretMyNumber), false);

    const parsed = JSON.parse(rawLlmText);
    assert.equal(parsed.verified, true);
    assert.equal(parsed.documents[0].claims['org.iso.18013.5.1.jp'].family_name, '佐藤');
    const redactedClaim = parsed.documents[0].claims['org.iso.18013.5.1.jp'].individual_number;
    assert.equal(redactedClaim.redacted, true);
    assert.equal(redactedClaim.reason, 'statutory_pii_isolated_from_llm');
    assert.match(redactedClaim.vault_ref, /^pii_[a-f0-9]+$/);
    assert.equal(parsed.isolated_pii_refs.length, 1);

    // Core backend reading local 0o600 vault recovers the verified Individual Number
    const vaulted = loadIsolatedPiiRecord('tax-bot', redactedClaim.vault_ref, dir);
    assert.equal(vaulted.record.value, secretMyNumber);
    assert.equal(vaulted.holder_did, holder.did);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('Holder-side send_open_envelope attaches oid4vp_triage and escalates to mobile wallet', async () => {
  const dir = createTempDir();
  try {
    const verifier = await generateSigningKeyPair();
    const holderPrincipal = await generateSigningKeyPair();
    const holderAgent = await generateSigningKeyPair();
    const holderEnc = await generateEncryptionKeyPair('#enc-agent-holder');

    const holderManifest = await createSignedManifest({
      rootPrivateJwk: holderPrincipal.privateJwk,
      rootPublicJwk: holderPrincipal.publicJwk,
      seq: 1,
      encryptionKeys: [
        {
          id: holderEnc.id,
          alg: holderEnc.alg,
          role: 'agent_delegate',
          status: 'active',
          publicKeyJwk: holderEnc.publicJwk,
        },
      ],
      signingKeys: [
        {
          id: '#agent-holder-bot',
          alg: 'ES256',
          actor_type: 'ai_agent',
          actor_did: holderAgent.did,
          scopes: ['inbox:read'],
          publicKeyJwk: holderAgent.publicJwk,
        },
      ],
      relays: [{ priority: 1, url: 'https://relay.test', provider: 'custom' }],
    });

    const now = Date.now();
    const delegationVc = await issueAgentDelegationCredential({
      issuerPrivateJwk: holderPrincipal.privateJwk,
      issuerPublicJwk: holderPrincipal.publicJwk,
      validFromMs: now - 1000,
      validUntilMs: now + 3600_000,
      subject: {
        id: holderAgent.did,
        principal_did: holderPrincipal.did,
        signing_key_id: '#agent-holder-bot',
        encryption_key_id: holderEnc.id,
        actor_type: 'ai_agent',
        agent_label: 'Holder Inbox Triage',
        scopes: ['inbox:read'],
      },
    });
    const digest = await computeDelegationDigest(delegationVc);
    assert.ok(digest);

    saveAgentProfile(
      {
        schema: 'sorane.send.agent-profile.v1',
        name: 'holder-bot',
        agentDid: holderAgent.did,
        agentKeyHash: '0'.repeat(64),
        signingPrivateJwk: holderAgent.privateJwk,
        signingPublicJwk: holderAgent.publicJwk,
        encryptionKey: {
          id: holderEnc.id,
          alg: holderEnc.alg,
          privateJwk: holderEnc.privateJwk,
          publicJwk: holderEnc.publicJwk,
        },
        principalDid: holderPrincipal.did,
        signingKeyId: '#agent-holder-bot',
        delegationVc,
        relays: [{ priority: 1, url: 'https://relay.test', provider: 'custom' }],
      },
      dir,
    );

    const sealed = await sealDeliveryEnvelope({
      senderPrivateJwk: verifier.privateJwk,
      senderPublicJwk: verifier.publicJwk,
      senderDid: verifier.did,
      recipientManifest: holderManifest,
      docId: 'vp-req-1',
      contentType: 'application/json',
      payload: {
        kind: 'oid4vp.request',
        protocol: 'openid4vp-v1-signed',
        client_id: 'web-origin:https://verifier.example.jp',
        nonce: 'bound-nonce-xyz',
        signed_request_jwt: 'header.payload.sig',
        dcql_query_json: JSON.stringify({
          credentials: [
            {
              id: 'mdl',
              format: 'mso_mdoc',
              meta: { doctype_value: 'org.iso.18013.5.1.mDL' },
              claims: [{ path: ['org.iso.18013.5.1', 'age_over_20'] }],
            },
          ],
        }),
      },
    });

    // Mock relay fetch for challenge + delegated auth session + inbox
    const mockFetch = async (url) => {
      const s = String(url);
      if (s.includes('/challenge')) {
        return new Response(JSON.stringify({ nonce: 'n1', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
      }
      if (s.endsWith('/auth/session')) {
        return new Response(
          JSON.stringify({ token: 'tok1', delegation_digest: digest, scopes: ['inbox:read'], expires_in_ms: 300_000 }),
          { status: 200 },
        );
      }
      if (s.includes('/inbox')) {
        return new Response(
          JSON.stringify({
            recipient_did: holderPrincipal.did,
            recipient_bucket: '0'.repeat(64),
            items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope, received_at: Math.floor(Date.now() / 1000) }],
          }),
          { status: 200 },
        );
      }
      return new Response('not found', { status: 404 });
    };

    const mcp = createSendMcpHandler({ profileName: 'holder-bot', baseDir: dir, fetchImpl: mockFetch });
    const openResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'send_open_envelope', arguments: { envelope_id: sealed.envelopeId } },
    });
    assert.equal(openResp.error, undefined);
    const body = JSON.parse(openResp.result.content[0].text);
    assert.ok(body.oid4vp_triage);
    assert.equal(body.oid4vp_triage.policy_valid, true);
    assert.equal(body.oid4vp_triage.escalation_required, true);
    assert.equal(body.oid4vp_triage.action_hint, 'escalate_to_mobile_digital_credentials_api');
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('MCP E2E: send_upload_blob / send_download_blob chunked AEAD, SSRF guard, and unified x5chain CA check', async () => {
  const dir = createTempDir();
  const workDir = createTempDir();
  try {
    await runSendCli(['principal', 'init', '--name', 'corp-root', '--relay', 'https://relay.test'], dir);
    await runSendCli(['agent', 'init', '--profile', 'blob-bot', '--relay', 'https://relay.test'], dir);
    await runSendCli(
      [
        'delegate', 'grant',
        '--principal', 'corp-root',
        '--agent-profile', 'blob-bot',
        '--label', 'Blob Attachment Bot',
        '--scopes', 'blob:upload,blob:download,envelope:draft',
      ],
      dir,
    );

    const blobStore = new Map();
    const mockFetch = async (url, init) => {
      const s = String(url);
      if (s.includes('/challenge')) {
        return new Response(JSON.stringify({ nonce: 'n-blob', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
      }
      if (s.endsWith('/auth/session')) {
        return new Response(
          JSON.stringify({ token: 'tok-blob', delegation_digest: 'd', scopes: ['blob:upload', 'blob:download'], expires_in_ms: 300_000 }),
          { status: 200 },
        );
      }
      if (s.endsWith('/blobs/presign-upload')) {
        return new Response(JSON.stringify({ error: 's3_presign_not_configured' }), { status: 501 });
      }
      if (s.includes('/blobs/') && s.endsWith('/presign-download')) {
        return new Response(JSON.stringify({ error: 's3_presign_not_configured' }), { status: 501 });
      }
      const m = s.match(/\/blobs\/([a-f0-9]{64})$/);
      if (m) {
        const authHdr = init?.headers?.authorization ?? init?.headers?.Authorization;
        assert.equal(authHdr, 'Bearer tok-blob');
        if (init?.method === 'PUT') {
          blobStore.set(m[1], new Uint8Array(init.body));
          return new Response(JSON.stringify({ ok: true, blob_id: m[1] }), { status: 200 });
        }
        const stored = blobStore.get(m[1]);
        if (!stored) return new Response('not found', { status: 404 });
        return new Response(stored, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
      }
      return new Response('not found', { status: 404 });
    };

    const mcp = createSendMcpHandler({ profileName: 'blob-bot', baseDir: dir, fileRoot: workDir, fetchImpl: mockFetch });

    // 1. tools/list exposes send_upload_blob and send_download_blob when granted
    const listResp = await mcp.handleMessage({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
    const toolNames = listResp.result.tools.map((t) => t.name);
    assert.ok(toolNames.includes('send_upload_blob'));
    assert.ok(toolNames.includes('send_download_blob'));

    // 1b. Attempting to exfiltrate agent private key from baseDir MUST be blocked by file sandbox
    const exfilResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 15,
      method: 'tools/call',
      params: {
        name: 'send_upload_blob',
        arguments: {
          file_path: join(dir, 'agents', 'blob-bot', 'agent.key.json'),
          doc_id: 'doc-exfil',
        },
      },
    });
    assert.equal(exfilResp.result.isError, true);
    assert.match(exfilResp.result.content[0].text, /path_access_denied/);

    // 2. Upload multi-chunk file via send_upload_blob
    const inputPath = join(workDir, 'report.bin');
    const outputPath = join(workDir, 'downloaded.bin');
    const payloadBytes = new Uint8Array(20_000);
    for (let i = 0; i < payloadBytes.length; i++) payloadBytes[i] = (i * 31 + 17) & 0xff;
    writeFileSync(inputPath, payloadBytes);

    const upResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'send_upload_blob',
        arguments: {
          file_path: inputPath,
          doc_id: 'doc-blob-e2e',
          mime_type: 'application/pdf',
          chunk_size: 4096,
        },
      },
    });
    assert.equal(upResp.error, undefined);
    assert.equal(upResp.result.isError, undefined);
    const up = JSON.parse(upResp.result.content[0].text);
    assert.equal(up.blob_ref.chunk_count, 5);
    assert.equal(up.blob_ref.size, 20_000);
    assert.equal(up.upload_mode, 'fallback');
    assert.ok(blobStore.has(up.blob_ref.blob_id));

    // 3. Attach blob_ref to draft via send_create_draft
    const peer = await generateSigningKeyPair();
    const draftResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: 'send_create_draft',
        arguments: {
          recipient_did: peer.did,
          doc_id: 'doc-blob-e2e',
          kind: 'document',
          filename: 'report.bin',
          blob_ref: up.blob_ref,
        },
      },
    });
    assert.equal(draftResp.error, undefined);
    assert.equal(draftResp.result.isError, undefined);

    // 4. Download & verify chunked AEAD blob via send_download_blob
    const dlResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 4,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: {
          blob_ref: up.blob_ref,
          doc_id: 'doc-blob-e2e',
          output_path: outputPath,
        },
      },
    });
    assert.equal(dlResp.error, undefined);
    assert.equal(dlResp.result.isError, undefined);
    const dl = JSON.parse(dlResp.result.content[0].text);
    assert.equal(dl.ok, true);
    assert.equal(dl.size_bytes, 20_000);
    assert.deepEqual(new Uint8Array(readFileSync(outputPath)), payloadBytes);

    // 5. External blob_url is quarantined for unknown/self_asserted senders & SSRF-blocked for private IPs
    const quarantinedResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 5,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: {
          blob_ref: { ...up.blob_ref, blob_url: 'https://cdn.example.jp/blob.bin' },
          doc_id: 'doc-blob-e2e',
          output_path: join(workDir, 'blocked.bin'),
        },
      },
    });
    assert.equal(quarantinedResp.result.isError, true);
    assert.match(quarantinedResp.result.content[0].text, /external_blob_url_quarantined/);

    const ssrfBlobResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: {
        name: 'send_download_blob',
        arguments: {
          blob_ref: { ...up.blob_ref, blob_url: 'https://169.254.169.254/latest/meta-data' },
          doc_id: 'doc-blob-e2e',
          sender_trust_level: 'vc_attested',
          output_path: join(workDir, 'blocked2.bin'),
        },
      },
    });
    assert.equal(ssrfBlobResp.result.isError, true);
    assert.match(ssrfBlobResp.result.content[0].text, /ssrf_blocked_blob_url/);

    // 6. send_resolve_recipient blocks SSRF custom relay_url
    const ssrfRelayResp = await mcp.handleMessage({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: {
        name: 'send_resolve_recipient',
        arguments: {
          alias_or_key_hash: 'local:victim',
          relay_url: 'http://127.0.0.1:8080/api/delivery/v1',
        },
      },
    });
    assert.equal(ssrfRelayResp.result.isError, true);
    assert.match(ssrfRelayResp.result.content[0].text, /ssrf_blocked_relay_url/);

    // 7. Unified verifyX5ChainWithIacaPems enforces CA BasicConstraints (non-CA leaf cert cannot act as root)
    const pki = generateTestIacaAndDsCerts(dir);
    const nonCaLeafPem = new X509Certificate(Buffer.from(pki.dsCertDer)).toString();
    await assert.rejects(
      () => verifyX5ChainWithIacaPems([pki.dsCertDer], [nonCaLeafPem]),
      /x5chain_untrusted_root/,
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(workDir, { recursive: true, force: true });
  }
});

test('OID4VP JAR cryptographic verification (verifyOid4vpRequestJwt & triageIncomingOid4vpRequestStrict)', async () => {
  const verifier = await generateSigningKeyPair();
  const ephemeral = await generateSigningKeyPair();
  const nowSec = Math.floor(Date.now() / 1000);
  const dcqlQueryJson = JSON.stringify({
    credentials: [
      {
        id: 'mdl',
        format: 'mso_mdoc',
        meta: { doctype_value: 'org.iso.18013.5.1.mDL' },
        claims: [{ path: ['org.iso.18013.5.1', 'age_over_20'] }],
      },
    ],
  });

  const jwt = await signOid4vpRequestJwt({
    signerPrivateJwk: verifier.privateJwk,
    signerPublicJwk: verifier.publicJwk,
    clientId: 'web-origin:https://verifier.example.jp',
    nonce: 'bound-nonce-strict-1',
    dcqlQueryJson,
    ephemeralPublicJwk: ephemeral.publicJwk,
    iatSec: nowSec - 5,
    expSec: nowSec + 300,
  });

  const verified = await verifyOid4vpRequestJwt(jwt, {
    expectedClientId: 'web-origin:https://verifier.example.jp',
    expectedNonce: 'bound-nonce-strict-1',
    expectedSignerPublicJwk: verifier.publicJwk,
    nowSec,
  });
  assert.equal(verified.clientId, 'web-origin:https://verifier.example.jp');
  assert.equal(verified.nonce, 'bound-nonce-strict-1');

  // Strict triage passes with valid signed JWT
  const okTriage = await triageIncomingOid4vpRequestStrict(
    {
      kind: 'oid4vp.request',
      protocol: 'openid4vp-v1-signed',
      client_id: 'web-origin:https://verifier.example.jp',
      nonce: 'bound-nonce-strict-1',
      signed_request_jwt: jwt,
      dcql_query_json: dcqlQueryJson,
    },
    { expectedSignerPublicJwk: verifier.publicJwk, nowSec },
  );
  assert.ok(okTriage);
  assert.equal(okTriage.policy_valid, true);
  assert.equal(okTriage.action_hint, 'escalate_to_mobile_digital_credentials_api');

  // Tampered signature MUST be rejected
  const parts = jwt.split('.');
  const tamperedJwt = `${parts[0]}.${parts[1]}.${parts[2].slice(0, -4)}AAAA`;
  const tamperedTriage = await triageIncomingOid4vpRequestStrict(
    {
      kind: 'oid4vp.request',
      protocol: 'openid4vp-v1-signed',
      client_id: 'web-origin:https://verifier.example.jp',
      nonce: 'bound-nonce-strict-1',
      signed_request_jwt: tamperedJwt,
      dcql_query_json: dcqlQueryJson,
    },
    { expectedSignerPublicJwk: verifier.publicJwk, nowSec },
  );
  assert.ok(tamperedTriage);
  assert.equal(tamperedTriage.policy_valid, false);
  assert.equal(tamperedTriage.action_hint, 'reject_policy_violation');

  // Expired JWT MUST be rejected
  await assert.rejects(
    () =>
      verifyOid4vpRequestJwt(jwt, {
        expectedClientId: 'web-origin:https://verifier.example.jp',
        expectedSignerPublicJwk: verifier.publicJwk,
        nowSec: nowSec + 1000,
      }),
    /expired/i,
  );

  // client_id mismatch MUST be rejected
  await assert.rejects(
    () =>
      verifyOid4vpRequestJwt(jwt, {
        expectedClientId: 'web-origin:https://evil.example',
        expectedSignerPublicJwk: verifier.publicJwk,
        nowSec,
      }),
    /client_id mismatch/i,
  );

  // Self-signed header.jwk without did:jwk client_id or expectedSignerPublicJwk MUST be rejected
  await assert.rejects(
    () =>
      verifyOid4vpRequestJwt(jwt, {
        expectedClientId: 'web-origin:https://verifier.example.jp',
        expectedNonce: 'bound-nonce-strict-1',
        nowSec,
      }),
    /missing trusted verification public key/i,
  );
});
