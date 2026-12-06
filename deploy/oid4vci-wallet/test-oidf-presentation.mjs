// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { setTimeout as sleep } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { httpsTransport } from './wallet.mjs';

const [fixture, vaultDir, receiptId, moduleFilter] = process.argv.slice(2);
if (!fixture || !vaultDir || !receiptId || !process.env.PLAYWRIGHT_MODULE) {
  throw new Error('Usage: PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs node test-oidf-presentation.mjs FIXTURE VAULT RECEIPT [MODULE]');
}
const { chromium } = await import(resolve(process.env.PLAYWRIGHT_MODULE));
const suite = 'https://localhost.emobix.co.uk:8443';
const local = 'https://localhost:8795';
const fixturePath = (name) => resolve(fixture, name);
const [suiteCa, readerCa, reader] = await Promise.all([
  readFile(fixturePath('suite.pem'), 'utf8'),
  readFile(fixturePath('ca.pem'), 'utf8'),
  readFile(fixturePath('reader.json'), 'utf8').then(JSON.parse),
]);
const transport = httpsTransport({ ca: suiteCa });
async function api(path, params, body, method = body === undefined ? 'GET' : 'POST') {
  const url = new URL(path, suite);
  assert.equal(url.origin, suite);
  if (params) url.search = new URLSearchParams(params);
  const response = await transport(url, {
    method,
    headers: body === undefined ? {} : { 'content-type': typeof body === 'string' ? 'text/plain' : 'application/json' },
    body: typeof body === 'string' || body === undefined ? body : JSON.stringify(body),
  });
  assert.ok(response.status < 400, `Suite ${path}: HTTP ${response.status}`);
  return response.body && JSON.parse(response.body);
}
async function until(read, check, timeout = 20_000) {
  const deadline = Date.now() + timeout;
  do {
    const value = await read();
    if (check(value)) return value;
    await sleep(250);
  } while (Date.now() < deadline);
  throw new Error('Timed out waiting for the suite');
}

const files = await mkdtemp(join(tmpdir(), 'send-oidf-presentation-'));
const browser = await chromium.launch({ headless: true, channel: 'chrome' });
try {
  const root = await transport(new URL('/mdoc-iaca-root.pem', suite));
  assert.equal(root.status, 200);
  const issuerIaca = join(files, 'iaca.pem');
  await writeFile(issuerIaca, root.body);
  const config = join(files, 'wallet.json');
  const requestFile = join(files, 'request.txt');
  await writeFile(config, JSON.stringify({
    redirectUri: `${local}/callback`, verifierOrigin: suite, issuerIaca,
    verifierReaderCa: fixturePath('ca.pem'), verifierTlsCa: fixturePath('suite.pem'),
    tlsKey: fixturePath('https.key'), tlsCert: fixturePath('https.pem'),
    vaultKey: resolve(vaultDir, 'vault.key'), vaultDir: resolve(vaultDir),
  }), { mode: 0o600 });
  const version = await api('/api/server');
  assert.equal(version.version, '5.3.5');
  const plan = await api('/api/plan', {
    planName: 'oid4vp-1final-wallet-haip-test-plan',
    variant: JSON.stringify({ response_mode: 'direct_post.jwt', credential_format: 'iso_mdl', credential_type: 'eudi_pid' }),
  }, {
    alias: `send-vp-wallet-${randomBytes(6).toString('hex')}`,
    description: 'Send Wallet presents the same synthetic PID mdoc received via OpenID4VCI',
    client: { jwks: { keys: [reader] } },
    credential: { trust_anchor_pem: root.body, status_list_trust_anchor_pem: root.body },
    server: { authorization_endpoint: 'openid4vp://' },
  });
  assert.ok(readerCa.includes('BEGIN CERTIFICATE'));
  console.log(JSON.stringify({ suite: version.version, revision: version.revision, plan: plan.id, modules: plan.modules.length }));
  const selected = plan.modules.filter(({ testModule }) => !moduleFilter || testModule.includes(moduleFilter));
  assert.ok(selected.length);
  let failures = 0;
  for (const { testModule: name, variant } of selected) {
    const { id } = await api('/api/runner', { test: name, plan: plan.id, variant: JSON.stringify(variant) }, undefined, 'POST');
    const info = () => api(`/api/info/${id}`);
    const state = await until(() => api(`/api/runner/${id}`), ({ browser }) => browser.urls.some((url) => url.startsWith('openid4vp:')));
    const uri = state.browser.urls.find((url) => url.startsWith('openid4vp:'));
    await writeFile(requestFile, uri, { mode: 0o600 });
    const cli = spawn(process.execPath, [
      fileURLToPath(new URL('./present-cli.mjs', import.meta.url)), config, receiptId, requestFile,
    ], { stdio: ['ignore', 'pipe', 'inherit'] });
    const exited = new Promise((done) => cli.once('exit', done));
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    let title;
    let error;
    let result;
    try {
      const launch = await new Promise((done, reject) => {
        cli.once('error', reject);
        cli.once('exit', () => reject(new Error('Presentation CLI exited before providing a URL')));
        cli.stdout.once('data', (chunk) => done(/^Open (https:\/\/\S+) /.exec(chunk.toString())?.[1]));
      });
      assert.equal(new URL(launch).origin, local);
      const page = await context.newPage();
      await page.goto(launch);
      title = await page.locator('h1').textContent();
      if (title === 'Share credential') {
        assert.ok(!name.includes('negative-test'), 'Wallet offered disclosure for an invalid request');
        await page.getByRole('button', { name: 'Share', exact: true }).click();
        await page.waitForURL((url) => url.origin === suite || url.pathname.endsWith('/approve'));
        if (new URL(page.url()).origin !== suite) {
          title = await page.locator('h1').textContent();
          throw new Error(`Wallet did not return the user to the test Verifier: ${title}`);
        }
        assert.equal(new URL(page.url()).origin, suite, 'Wallet did not return the user to the test Verifier');
      } else {
        assert.ok(name.includes('negative-test'), `Wallet declined valid request: ${title}`);
        const evidence = await until(() => api(`/api/log/${id}`), (entries) => entries.some((entry) => entry.upload));
        const slot = evidence.find((entry) => entry.upload);
        const png = (await page.screenshot()).toString('base64');
        await api(`/api/log/${id}/images/${slot.upload}`, { description: `Send Wallet: ${title}` }, `data:image/png;base64,${png}`);
      }
      result = await until(info, (test) => ['FINISHED', 'INTERRUPTED'].includes(test.status));
    } catch (err) {
      error = err.message;
      result = await info();
    } finally {
      await context.close();
      cli.kill();
      await exited;
    }
    const entries = await api(`/api/log/${id}`);
    const issues = entries.filter(({ result }) => result === 'WARNING' || result === 'FAILURE').map(({ src, msg }) => [src, msg]);
    console.log(JSON.stringify({ name, id, status: result.status, result: result.result, title, error, issues }));
    if (error || issues.length || result.status !== 'FINISHED' || !['PASSED', 'REVIEW'].includes(result.result)) failures++;
  }
  assert.equal(failures, 0, 'Unexpected Wallet presentation results');
} finally {
  await browser.close();
  await rm(files, { force: true, recursive: true });
}
