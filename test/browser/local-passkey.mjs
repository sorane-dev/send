// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';

const appUrl = new URL('http://localhost/app/');
const dist = new URL('../../dist/', import.meta.url);
const vaultKey = 'sorane_send_wrapped_vault_v1';
const mimeTypes = {
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript',
  '.css': 'text/css', '.svg': 'image/svg+xml',
};

test('a local account opens with its registered passkey and supports manual unlock', { timeout: 45_000 }, async (t) => {
  const browser = await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  t.after(() => browser.close());
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 390, height: 844 } });
  await context.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== appUrl.origin || url.pathname.startsWith('/api/')) return route.abort();
    const relativePath = url.pathname.slice(1) + (url.pathname.endsWith('/') ? 'index.html' : '');
    try {
      const body = await readFile(new URL(relativePath, dist));
      return route.fulfill({ body, contentType: mimeTypes[extname(relativePath)] ?? 'application/octet-stream' });
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return route.fulfill({ status: 404 });
    }
  });
  const page = await context.newPage();
  page.setDefaultTimeout(10_000);
  const pageErrors = [];
  page.on('pageerror', (error) => pageErrors.push(error.message));
  await page.addInitScript(() => {
    const get = navigator.credentials.get.bind(navigator.credentials);
    window.passkeyRequests = [];
    navigator.credentials.get = (options) => {
      if (options?.publicKey) {
        const { allowCredentials, userVerification } = options.publicKey;
        window.passkeyRequests.push({
          credentialIds: allowCredentials?.map(({ id }) => Array.from(new Uint8Array(id))),
          userVerification,
        });
        if (sessionStorage.getItem('cancel-next-passkey')) {
          sessionStorage.removeItem('cancel-next-passkey');
          return Promise.reject(new DOMException('Cancelled', 'NotAllowedError'));
        }
      }
      return get(options);
    };
  });

  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', ctap2Version: 'ctap2_1', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, hasPrf: true, automaticPresenceSimulation: true, isUserVerified: true,
    },
  });

  const start = page.getByRole('button', { name: 'はじめる' });
  const shell = page.locator('#app-shell');
  const keyHash = page.locator('#settings-keyhash');
  const getVault = () => page.evaluate((key) => localStorage.getItem(key), vaultKey);
  const getPasskeyRequests = () => page.evaluate(() => window.passkeyRequests);
  await page.goto(appUrl.href);
  await start.waitFor();
  assert.deepEqual(await getPasskeyRequests(), []);
  await start.click();
  await shell.waitFor();
  const originalIdentity = await keyHash.inputValue();
  assert.ok(originalIdentity);
  const originalVault = await getVault();
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);

  await page.reload();
  await shell.waitFor();
  assert.equal(await keyHash.inputValue(), originalIdentity);
  assert.equal(await getVault(), originalVault);
  const [request, ...extraRequests] = await getPasskeyRequests();
  assert.deepEqual(extraRequests, []);
  const [credentialId] = request.credentialIds;
  assert.equal(request.credentialIds.length, 1);
  assert.equal(request.userVerification, 'required');
  assert.equal(Buffer.from(credentialId).toString('base64url'), JSON.parse(originalVault).credentialId);

  await page.evaluate(() => sessionStorage.setItem('cancel-next-passkey', '1'));
  await page.reload();
  await page.locator('#onboard-unlock-status').getByText(/再試行/).waitFor();
  assert.equal(await start.isVisible(), false);
  assert.equal(await shell.isVisible(), false);
  assert.equal(await getVault(), originalVault);
  await page.getByRole('button', { name: 'パスキーでロックを解除' }).click();
  await shell.waitFor();
  assert.equal(await keyHash.inputValue(), originalIdentity);

  await page.evaluate((key) => localStorage.removeItem(key), vaultKey);
  await page.reload();
  await page.locator('.onboard-advanced summary').click();
  const passphrase = 'synthetic vault passphrase';
  await page.locator('#onboard-vault-passphrase').fill(passphrase);
  await start.click();
  await shell.waitFor();
  const passphraseIdentity = await keyHash.inputValue();
  await page.reload();
  const passphraseInput = page.getByLabel('暗号化パスフレーズ', { exact: true });
  await passphraseInput.fill(passphrase);
  assert.equal(await start.isVisible(), false);
  await passphraseInput.press('Enter');
  await shell.waitFor();
  assert.equal(await keyHash.inputValue(), passphraseIdentity);
  assert.deepEqual(await getPasskeyRequests(), []);
  assert.deepEqual(pageErrors, []);
});
