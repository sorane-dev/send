// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { extname } from 'node:path';
import { test } from 'node:test';
import { inspectVault } from '../fixtures/vault.mjs';
import { chromium } from 'playwright-core';

const appUrl = new URL('http://localhost/lab/');
const dist = new URL('../../dist/', import.meta.url);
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
  const getVault = () => page.evaluate(inspectVault);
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

  await page.evaluate(inspectVault, { action: 'clear' });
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

test('simplified /app/ creates and unlocks a local account with a registered passkey and supports passphrase fallback', { timeout: 45_000 }, async (t) => {
  const simplifiedUrl = new URL('http://localhost/app/');
  const browser = await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  t.after(() => browser.close());
  const context = await browser.newContext({ serviceWorkers: 'block', viewport: { width: 390, height: 844 } });
  await context.route('**/*', async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== simplifiedUrl.origin || url.pathname.startsWith('/api/')) return route.abort();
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

  const startBtn = page.locator('#btn-onboard-start');
  const unlockBtn = page.locator('#btn-onboard-unlock');
  const shell = page.locator('#app-shell');
  const settingsBtn = page.locator('#btn-top-settings');
  const keyHash = page.locator('#settings-keyhash');
  const protection = page.locator('#settings-protection');
  const getVault = () => page.evaluate(inspectVault);
  const getPasskeyRequests = () => page.evaluate(() => window.passkeyRequests);

  const readIdentityFromSettings = async () => {
    await settingsBtn.click();
    await page.locator('#modal-settings').waitFor({ state: 'visible' });
    const value = (await keyHash.textContent())?.trim() || '';
    const prot = (await protection.textContent())?.trim() || '';
    await page.locator('#modal-settings [data-close="modal-settings"]').click();
    return { value, prot };
  };

  await page.goto(simplifiedUrl.href);
  await startBtn.waitFor();
  assert.deepEqual(await getPasskeyRequests(), []);
  await startBtn.click();
  await shell.waitFor();
  const { value: originalIdentity, prot: originalProt } = await readIdentityFromSettings();
  assert.ok(originalIdentity && originalIdentity !== '—');
  assert.match(originalProt, /パスキーで保護中/);
  const originalVault = await getVault();
  assert.equal(JSON.parse(originalVault).kdf, 'webauthn-prf-hkdf-sha256');
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId });
  assert.equal(credentials.length, 1);

  await page.reload();
  await page.locator('#form-onboard-unlock').waitFor();
  await unlockBtn.click();
  await shell.waitFor();
  assert.equal((await readIdentityFromSettings()).value, originalIdentity);
  assert.equal(await getVault(), originalVault);
  const [request, ...extraRequests] = await getPasskeyRequests();
  assert.deepEqual(extraRequests, []);
  const [credentialId] = request.credentialIds;
  assert.equal(request.credentialIds.length, 1);
  assert.equal(request.userVerification, 'required');
  assert.equal(Buffer.from(credentialId).toString('base64url'), JSON.parse(originalVault).credentialId);

  await page.evaluate(() => sessionStorage.setItem('cancel-next-passkey', '1'));
  await page.reload();
  await unlockBtn.click();
  await page.locator('#onboard-unlock-status').waitFor();
  const cancelStatus = await page.locator('#onboard-unlock-status').textContent();
  assert.ok(cancelStatus && cancelStatus.length > 0 && !cancelStatus.includes('ロックを解除しています'));
  assert.equal(await shell.isVisible(), false);
  assert.equal(await getVault(), originalVault);
  await unlockBtn.click();
  await shell.waitFor();
  assert.equal((await readIdentityFromSettings()).value, originalIdentity);

  await page.evaluate(inspectVault, { action: 'clear' });
  await page.reload();
  await page.locator('#onboard-advanced summary').click();
  const passphrase = 'synthetic vault passphrase';
  await page.locator('#onboard-passphrase').fill(passphrase);
  await startBtn.click();
  await shell.waitFor();
  const passphraseIdentity = (await readIdentityFromSettings()).value;
  assert.ok(passphraseIdentity && passphraseIdentity !== '—');
  await page.reload();
  await page.locator('#onboard-unlock-passphrase').fill(passphrase);
  assert.equal(await startBtn.isVisible(), false);
  await page.locator('#onboard-unlock-passphrase').press('Enter');
  await shell.waitFor();
  assert.equal((await readIdentityFromSettings()).value, passphraseIdentity);
  assert.deepEqual(await getPasskeyRequests(), []);
  assert.deepEqual(pageErrors, []);
});

