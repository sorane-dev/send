// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { mkdtemp, readFile, writeFile } from 'node:fs/promises';
import { get } from 'node:https';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { createIssuanceWallet, httpsTransport, signWalletJwt } from './wallet.mjs';
import { openIssuanceVault } from './vault.mjs';
import { jwkThumbprintSha256, verifyIssuedMdoc } from '../../protocol/oid4vp-mdoc.js';

const fixture = process.argv[2];
if (!fixture) throw new Error('Usage: node test-oidf-local.mjs /path/to/fixture-dir [module filter]');
const suite = 'https://localhost.emobix.co.uk:8443';
const clientId = 'send-local-wallet';
const redirectUri = 'https://localhost:8794/oid4vci/callback';
const attester = 'https://send-wallet-attester.example/';
const requestedConfig = process.env.OIDF_CREDENTIAL_CONFIGURATION;
const offerVariant = process.env.OIDF_CREDENTIAL_OFFER_VARIANT;
assert.ok(offerVariant === undefined || ['by_value', 'by_reference'].includes(offerVariant), 'Unknown credential offer variant');
const offerEndpoint = 'openid-credential-offer://';
const retainedVault = process.env.OIDF_OUTPUT_VAULT;
if (retainedVault) assert.ok(process.argv[3], 'Select one issuance module when retaining a fixture');
const [suiteCa, trust, leaf, serverKey, credentialKey] = await Promise.all([
  readFile(join(fixture, 'suite.pem'), 'utf8'), readFile(join(fixture, 'ca.pem'), 'utf8'),
  readFile(join(fixture, 'reader.json'), 'utf8').then(JSON.parse),
  readFile(join(fixture, 'status.json'), 'utf8').then(JSON.parse),
  readFile(join(fixture, 'issuer.json'), 'utf8').then(JSON.parse),
]);
const request = httpsTransport({ ca: suiteCa });
const localSuite = (url, options) => {
  assert.equal(new URL(url).origin, suite, 'Expected the local OIDF suite');
  return request(url, options);
};
async function api(path, params, body, method = body === undefined ? 'GET' : 'POST') {
  const url = new URL(path, suite);
  if (params) url.search = new URLSearchParams(params);
  const res = await localSuite(url, {
    method, headers: method === 'POST' ? { 'content-type': 'application/json' } : {},
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  assert.ok(res.status < 400, `${url.pathname} HTTP ${res.status}`);
  return JSON.parse(res.body);
}
const root = await localSuite(`${suite}/mdoc-iaca-root.pem`);
assert.equal(root.status, 200);
const trustedIacas = [new X509Certificate(root.body).raw];
const version = await api('/api/server');
assert.equal(version.version, '5.3.5');
const dir = retainedVault ?? await mkdtemp(join(tmpdir(), 'send-oidf-vci-vault-'));
const vaultKey = randomBytes(32);
const vault = await openIssuanceVault(dir, vaultKey);
if (retainedVault) await writeFile(join(dir, 'vault.key'), vaultKey, { flag: 'wx', mode: 0o600 });
const plan = await api('/api/plan', {
  planName: 'oid4vci-1_0-wallet-haip-test-plan',
  variant: JSON.stringify({
    credential_format: 'mdoc',
    vci_authorization_code_flow_variant: offerVariant ? 'issuer_initiated' : 'wallet_initiated',
    ...(offerVariant && { vci_credential_offer_variant: offerVariant }),
  }),
}, {
  alias: `send-vci-${randomBytes(6).toString('hex')}`,
  description: 'Send Wallet mdoc authorization code with disposable attester PKI',
  client: { client_id: clientId, redirect_uri: redirectUri },
  server: { jwks: { keys: [serverKey] } },
  credential: { signing_jwk: credentialKey },
  vci: {
    ...(requestedConfig && { credential_configuration_id: requestedConfig }),
    ...(offerVariant && { credential_offer_endpoint: offerEndpoint }),
  },
  client_attestation: { issuer: attester, trust_anchor: trust, key_attestation_trust_anchor_pem: trust },
  maxWaitForAdditionalRequestSeconds: 5,
  maxWaitForNotificationSeconds: 5,
  waitTimeoutSeconds: 8,
});
console.log(JSON.stringify({ suite: version.version, revision: version.revision, plan: plan.id, modules: plan.modules.length }));
const key = createPrivateKey({ key: leaf, format: 'jwk' });
const stamp = () => Math.floor(Date.now() / 1000);
const attestClient = ({ publicKey }) => {
  const iat = stamp();
  return signWalletJwt(key, { typ: 'oauth-client-attestation+jwt', x5c: leaf.x5c }, {
    iss: attester, sub: clientId, iat, exp: iat + 300, cnf: { jwk: publicKey },
  });
};
const attestKeys = ({ nonce, publicKeys }) => {
  const iat = stamp();
  return signWalletJwt(key, { typ: 'key-attestation+jwt', x5c: leaf.x5c }, {
    iss: attester, iat, exp: iat + 300, nonce, attested_keys: publicKeys,
  });
};

async function waitFor(read, until, ms = 20_000) {
  const deadline = Date.now() + ms;
  do {
    const value = await read();
    if (until(value)) return value;
    await sleep(350);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for the suite');
}
let failures = 0;
const tests = plan.modules.filter((module) => !process.argv[3] || module.testModule.includes(process.argv[3]));
assert.ok(tests.length);
for (const { testModule: name, variant } of retainedVault ? tests.slice(0, 1) : tests) {
  const test = await api('/api/runner', { test: name, plan: plan.id, ...(variant && { variant: JSON.stringify(variant) }) }, undefined, 'POST');
  const info = () => api(`/api/info/${test.id}`);
  const done = (run) => ['FINISHED', 'INTERRUPTED'].includes(run.status);
  const configured = await waitFor(info, (run) => run.status === 'WAITING' || done(run));
  let outcome;
  let receiptId;
  let clientError;
  const calls = [];
  if (!done(configured)) {
    try {
      const readRun = () => api(`/api/runner/${test.id}`);
      const { exposed, browser } = offerVariant
        ? await waitFor(readRun, (run) => run.browser.urls.some((url) => url.startsWith(offerEndpoint)))
        : await readRun();
      const credentialOffer = offerVariant && browser.urls.find((url) => url.startsWith(offerEndpoint));
      if (offerVariant) {
        const offer = new URL(credentialOffer);
        assert.ok(offer.searchParams.has(offerVariant === 'by_reference' ? 'credential_offer_uri' : 'credential_offer'));
      }
      const { credential_issuer: issuer, credential_configuration_id_hint: configurationId =
        requestedConfig ?? 'eu.europa.ec.eudi.pid.mdoc.1' } = exposed;
      const wallet = createIssuanceWallet({
        issuer, configurationId, clientId, redirectUri, trustedIacas, attestClient, attestKeys,
        docType: configurationId?.includes('pid') ? 'eu.europa.ec.eudi.pid.1' : 'org.iso.18013.5.1.mDL',
        async transport(url, options) {
          const response = await localSuite(url, options);
          calls.push([url.pathname.split('/').filter(Boolean).at(-1), response.status]);
          return response;
        },
        async save(record) {
          receiptId = await vault.save(record);
          const stored = await vault.load(receiptId);
          assert.deepEqual(stored, record);
          for (const { credential, holderKey } of stored.credentials) {
            const parsed = await verifyIssuedMdoc(Buffer.from(credential, 'base64url'), stored.docType, trustedIacas, stamp());
            const holderJwk = createPrivateKey(holderKey).export({ format: 'jwk' });
            assert.equal(await jwkThumbprintSha256(parsed.device_key_jwk), await jwkThumbprintSha256(holderJwk));
            if (retainedVault && parsed.status && stored.credentials.length === 1) {
              const url = new URL(parsed.status.get('status_list').get('uri'));
              assert.equal(url.origin, suite);
              const cwt = await new Promise((resolve, reject) => {
                const req = get(url, {
                  ca: suiteCa, headers: { accept: 'application/statuslist+cwt' }, signal: AbortSignal.timeout(5000),
                }, async (res) => {
                  try {
                    assert.equal(res.statusCode, 200, 'Capture the issuer status list before the test finishes');
                    assert.equal(res.headers['content-type']?.split(';')[0], 'application/statuslist+cwt');
                    const chunks = [];
                    for await (const chunk of res) chunks.push(chunk);
                    resolve(Buffer.concat(chunks));
                  } catch (err) { reject(err); }
                });
                req.on('error', reject);
              });
              await writeFile(join(dir, 'status.cwt'), cwt, { flag: 'wx', mode: 0o600 });
              await writeFile(join(dir, 'status-uri.txt'), url.href, { flag: 'wx', mode: 0o600 });
            }
          }
        },
      });
      const flow = await wallet.begin({ credentialOffer });
      const authorization = await localSuite(flow.url);
      assert.ok([302, 303].includes(authorization.status), `Authorization HTTP ${authorization.status}`);
      outcome = await flow.receive(authorization.headers.location);
    } catch (error) { clientError = error.message; }
  }
  const expectedError = name.includes('discovery-issuer-mismatch') ? 'OAuth metadata issuer mismatch'
    : /(invalid-authorization-response-iss|remove-authorization-response-iss|invalid(?:-missing)?-state-fails)/.test(name)
      ? 'Invalid or expired authorization callback' : undefined;
  const result = await waitFor(info, done, clientError && !expectedError ? 2500 : 40_000).catch(info);
  const log = await api(`/api/log/${test.id}`);
  const issues = log.filter((e) => ['WARNING', 'FAILURE'].includes(e.result)).map(({ src, msg }) => [src, msg]);
  console.log(JSON.stringify({
    name, id: test.id, status: result.status, result: result.result, variant, outcome, clientError, issues, calls,
    ...(retainedVault && { receiptId }),
  }));
  const correctOutcome = expectedError ? clientError === expectedError && !calls.some(([path]) => path === 'token')
    : !!outcome && (!name.includes('notification') || outcome.notified === true) &&
      (!name.includes('batch') || outcome.count === 2);
  if (result.status !== 'FINISHED' || result.result !== 'PASSED' || issues.length || !correctOutcome) failures++;
}
assert.equal(failures, 0, 'Unexpected plan results');
