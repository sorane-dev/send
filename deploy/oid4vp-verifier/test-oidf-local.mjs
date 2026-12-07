// SPDX-License-Identifier: MIT OR Apache-2.0
// Run against the OIDF dev suite on this machine. All credentials are synthetic.
import assert from 'node:assert/strict';
import { createPrivateKey, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { request } from 'node:https';
import { resolve, join } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { createVerifier } from './server.mjs';

const suite = 'https://localhost.emobix.co.uk:8443';
const origin = 'https://host.docker.internal:8793';
const local = 'https://localhost:8793';
const fixtureDir = process.argv[2];
const evidenceRoot = process.env.OIDF_EVIDENCE_DIR;
const format = process.env.OIDF_VERIFIER_FORMAT ?? 'iso_mdl';
assert.ok(['iso_mdl', 'sd_jwt_vc'].includes(format), 'Unknown Verifier format');
const sdJwt = format === 'sd_jwt_vc';
if (!fixtureDir || !process.env.PLAYWRIGHT_MODULE) {
  throw new Error('Usage: PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs node test-oidf-local.mjs /path/to/fixture-dir');
}
const { chromium } = await import(resolve(process.env.PLAYWRIGHT_MODULE));
const fixture = (name) => readFile(join(fixtureDir, name), 'utf8');
const [suiteCa, readerCa, reader, key, cert] = await Promise.all([
  fixture('suite.pem'), fixture('ca.pem'), fixture('reader.json').then(JSON.parse),
  fixture('https.key'), fixture('https.pem'),
]);

function localRequest(url, { method = 'GET', headers = {}, body } = {}) {
  const target = new URL(url);
  assert.ok(target.origin === local || target.origin === suite, 'Only the local test servers are allowed');
  return new Promise((resolve, reject) => {
    const req = request(target, {
      method, headers,
      hostname: '127.0.0.1',
      servername: target.hostname,
      ca: target.origin === local ? cert : suiteCa,
      signal: AbortSignal.timeout(30_000),
    }, async (res) => {
      try {
        const chunks = [];
        for await (const chunk of res) chunks.push(chunk);
        resolve({ status: res.statusCode, cookie: res.headers['set-cookie']?.[0], body: Buffer.concat(chunks).toString() });
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function suiteApi(path, method = 'GET', params, body) {
  const url = new URL(path, suite);
  if (params) url.search = new URLSearchParams(params);
  const binary = typeof body === 'string';
  const res = await localRequest(url, {
    method,
    headers: body === undefined ? {} : { 'content-type': binary ? 'text/plain' : 'application/json' },
    body: binary || body === undefined ? body : JSON.stringify(body),
  });
  assert.ok(res.status < 400, `${method} ${url.pathname}: HTTP ${res.status}`);
  return binary || !res.body ? null : JSON.parse(res.body);
}

async function until(get, condition) {
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const value = await get();
    if (condition(value)) return value;
    await sleep(250);
  }
  throw new Error('Timed out waiting for local OIDF suite');
}

const adminToken = randomBytes(32).toString('base64url');
const root = await localRequest(`${suite}/mdoc-iaca-root.pem`);
assert.equal(root.status, 200);
const credentialKey = sdJwt ? JSON.parse(await fixture('issuer.json')) : undefined;
const server = createVerifier({
  origin, adminToken, tls: { key, cert },
  signingKey: createPrivateKey({ key: reader, format: 'jwk' }).export({ type: 'pkcs8', format: 'pem' }),
  signingChainPem: reader.x5c.map((der) => `-----BEGIN CERTIFICATE-----\n${der.match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----`).join('\n'),
  iacaPem: root.body,
  credentialFormat: format,
  sdJwtIssuerRootsPem: readerCa,
  sdJwtIssuerOrigins: [suite],
  statusOrigins: [suite], statusCa: suiteCa,
  onReject: (err) => console.error(`Verifier rejected a synthetic presentation: ${err.message}`),
});
await new Promise((done, reject) => server.listen(8793, '127.0.0.1', done).once('error', reject));
let browser;
try {
  browser = await chromium.launch({ headless: true, channel: 'chrome' });
  const version = await suiteApi('/api/server');
  assert.equal(version.version, '5.3.5');
  const plan = await suiteApi('/api/plan', 'POST', {
    planName: 'oid4vp-1final-verifier-haip-test-plan',
    variant: JSON.stringify({ credential_format: format, response_mode: 'direct_post.jwt' }),
  }, {
    alias: `send-mdoc-${randomBytes(8).toString('hex')}`,
    description: `Local Send OID4VP Verifier, synthetic ${format}`,
    client: { request_object_trust_anchor_pem: readerCa },
    ...(credentialKey && { credential: { signing_jwk: credentialKey } }),
    waitTimeoutSeconds: 120,
  });
  assert.equal(plan.modules.length, sdJwt ? 14 : 7);
  console.log(JSON.stringify({ plan: plan.id, suite: version.version, revision: version.revision }));
  const evidenceDir = evidenceRoot ? join(evidenceRoot, plan.id) : undefined;
  if (evidenceDir) await mkdir(evidenceDir, { recursive: true });
  const results = [];
  let failures = 0;
  for (const { testModule: name } of plan.modules) {
    const positive = /happy-flow|request-uri|without-status|minimal-cnf/.test(name);
    const started = await localRequest(`${local}/sessions`, {
      method: 'POST', headers: { authorization: `Bearer ${adminToken}` },
    });
    assert.equal(started.status, 201);
    const session = JSON.parse(started.body);
    const { id } = await suiteApi('/api/runner', 'POST', { test: name, plan: plan.id });
    const info = () => suiteApi(`/api/info/${id}`);
    await until(info, (run) => run.status === 'WAITING');
    const state = await suiteApi(`/api/runner/${id}`);
    const wallet = new URL(state.exposed.authorization_endpoint);
    for (const [key, value] of new URL(session.authorization_request).searchParams) wallet.searchParams.set(key, value);
    await localRequest(wallet);
    const log = () => suiteApi(`/api/log/${id}`);
    let reviewEvidence;
    if (positive && (await info()).status === 'WAITING') {
      const evidence = await log();
      const slot = evidence.find((entry) => entry.result === 'REVIEW' && entry.upload);
      const redirect = JSON.stringify(evidence).match(/https:\/\/host\.docker\.internal:8793\/result\/[\w-]+\?response_code=[\w-]+/)?.[0];
      assert.ok(slot && redirect, 'Suite did not request screenshot evidence');
      const wrongBrowser = await localRequest(redirect.replace(origin, local));
      assert.equal(wrongBrowser.status, 403);
      const [cookieName, cookieValue] = started.cookie.split(';')[0].split('=');
      const context = await browser.newContext({ ignoreHTTPSErrors: true });
      try {
        await context.addCookies([{ name: cookieName, value: cookieValue, httpOnly: true, secure: true, url: local }]);
        const page = await context.newPage();
        await page.goto(redirect.replace(origin, local));
        const heading = await page.locator('h1').textContent();
        assert.equal(heading, 'Presentation verified');
        const image = await page.screenshot();
        const replay = await localRequest(redirect.replace(origin, local), { headers: { cookie: `${cookieName}=${cookieValue}` } });
        assert.equal(replay.status, 400);
        await suiteApi(`/api/log/${id}/images/${slot.upload}`, 'POST',
          { description: `Send synthetic ${format} verification result` }, `data:image/png;base64,${image.toString('base64')}`);
        const screenshot = `${name}.png`;
        if (evidenceDir) await writeFile(join(evidenceDir, screenshot), image);
        reviewEvidence = { heading, wrongBrowserStatus: wrongBrowser.status, replayStatus: replay.status,
          ...(evidenceDir && { screenshot }) };
      } finally { await context.close(); }
    }
    const verdict = await until(info, (run) => ['FINISHED', 'INTERRUPTED'].includes(run.status));
    const issues = (await log()).filter((entry) => ['FAILURE', 'WARNING'].includes(entry.result)).map((entry) => entry.src);
    const result = { name, id, status: verdict.status, result: verdict.result, issues, ...(reviewEvidence && { reviewEvidence }) };
    results.push(result);
    console.log(JSON.stringify(result));
    if (verdict.status !== 'FINISHED' || verdict.result !== (positive ? 'REVIEW' : 'PASSED')
      || issues.length || (positive && !reviewEvidence)) failures++;
  }
  if (evidenceDir) await writeFile(join(evidenceDir, 'results.json'), JSON.stringify({ plan: plan.id,
    suite: version.version, revision: version.revision, credentialFormat: format, responseMode: 'direct_post.jwt', results }, null, 2) + '\n');
  assert.equal(failures, 0, 'Unexpected OIDF module outcomes');
} finally {
  await browser?.close();
  server.close();
}
