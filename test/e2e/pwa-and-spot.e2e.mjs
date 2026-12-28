// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-dependency real headless Chromium E2E smoke test for Web PWA (/app/) and soraneSpot (/spot/).
// Exercises real DOM rendering, identity onboarding, PQC readiness audit & one-click migration,
// Roster mode switching, Service Worker precaching, and true offline reload via CDP.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, normalize, resolve } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(fileURLToPath(new URL('../..', import.meta.url)));
const DIST_DIR = join(ROOT, 'dist');

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
};

function findChromeBinary() {
  const candidates = [
    process.env.CHROME_BIN,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
  ].filter(Boolean);
  for (const bin of candidates) {
    if (existsSync(bin)) return bin;
  }
  return null;
}

function startStaticServer() {
  return new Promise((resolveServer, reject) => {
    const server = createServer((req, res) => {
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      // Return 200 OK JSON for mock relay calls during local E2E so offline/mock flows stay deterministic.
      if (reqUrl.pathname.startsWith('/api/')) {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true, items: [], next_cursor: null }));
        return;
      }

      let relPath = decodeURIComponent(reqUrl.pathname);
      if (relPath.endsWith('/')) relPath += 'index.html';
      const safePath = normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
      const fullPath = resolve(DIST_DIR, '.' + safePath);
      if (!fullPath.startsWith(DIST_DIR) || !existsSync(fullPath)) {
        res.writeHead(404, { 'content-type': 'text/plain' });
        res.end('Not found');
        return;
      }
      const ext = extname(fullPath);
      const headers = {
        'content-type': MIME_TYPES[ext] || 'application/octet-stream',
        'cache-control': 'no-cache',
      };
      if (reqUrl.pathname.startsWith('/app/') || reqUrl.pathname.startsWith('/lab/')) {
        headers['content-security-policy'] =
          "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' https: wss: http://127.0.0.1:*; img-src 'self' data: blob:; frame-src 'self'; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
      }
      res.writeHead(200, headers);
      res.end(readFileSync(fullPath));
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolveServer({ server, origin: `http://127.0.0.1:${addr.port}` });
    });
  });
}

async function launchChromeCdp(chromeBin) {
  const userDataDir = mkdtempSync(join(tmpdir(), 'send-e2e-chrome-'));
  const proc = spawn(chromeBin, [
    '--headless=new',
    '--no-sandbox',
    '--disable-gpu',
    '--disable-dev-shm-usage',
    '--remote-debugging-port=0',
    `--user-data-dir=${userDataDir}`,
    'about:blank',
  ], { stdio: ['ignore', 'pipe', 'pipe'] });

  const wsUrl = await new Promise((resolveWs, reject) => {
    let stderr = '';
    const timer = setTimeout(() => reject(new Error(`Timed out waiting for Chrome DevTools WS. stderr:\n${stderr}`)), 15000);
    proc.stderr.on('data', (chunk) => {
      stderr += chunk.toString('utf8');
      const m = stderr.match(/DevTools listening on (ws:\/\/[^\s]+)/);
      if (m) {
        clearTimeout(timer);
        resolveWs(m[1]);
      }
    });
    proc.once('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`Chrome exited prematurely (${code}). stderr:\n${stderr}`));
    });
  });

  const baseHttp = wsUrl.replace(/^ws:/, 'http:').replace(/\/devtools\/browser\/.*$/, '');
  const targets = await (await fetch(`${baseHttp}/json/list`)).json();
  const pageTarget = targets.find((t) => t.type === 'page');
  assert.ok(pageTarget?.webSocketDebuggerUrl, 'No page target found in headless Chrome');

  const ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
  await new Promise((resolveOpen, reject) => {
    ws.addEventListener('open', resolveOpen, { once: true });
    ws.addEventListener('error', reject, { once: true });
  });

  let nextId = 1;
  const pending = new Map();
  const listeners = new Map();

  ws.addEventListener('message', (event) => {
    const msg = JSON.parse(String(event.data));
    if (msg.id && pending.has(msg.id)) {
      const { resolve: res, reject: rej } = pending.get(msg.id);
      pending.delete(msg.id);
      if (msg.error) rej(new Error(`CDP ${msg.error.code}: ${msg.error.message}`));
      else res(msg.result);
    } else if (msg.method && listeners.has(msg.method)) {
      for (const fn of listeners.get(msg.method)) fn(msg.params);
    }
  });

  function send(method, params = {}) {
    const id = nextId++;
    return new Promise((res, rej) => {
      pending.set(id, { resolve: res, reject: rej });
      ws.send(JSON.stringify({ id, method, params }));
    });
  }

  function on(method, fn) {
    if (!listeners.has(method)) listeners.set(method, []);
    listeners.get(method).push(fn);
  }

  async function evaluate(expression) {
    const result = await send('Runtime.evaluate', {
      expression,
      awaitPromise: true,
      returnByValue: true,
    });
    if (result.exceptionDetails) {
      const desc = result.exceptionDetails.exception?.description || result.exceptionDetails.text;
      throw new Error(`Page evaluation error: ${desc}`);
    }
    return result.result?.value;
  }

  async function waitFor(expression, timeoutMs = 15000) {
    const start = Date.now();
    while (Date.now() - start < timeoutMs) {
      const val = await evaluate(expression);
      if (val) return val;
      await new Promise((r) => setTimeout(r, 100));
    }
    throw new Error(`Timed out waiting for condition: ${expression}`);
  }

  async function close() {
    try { ws.close(); } catch { /* ignore */ }
    const exited = new Promise((res) => proc.once('exit', res));
    try { proc.kill('SIGKILL'); } catch { /* ignore */ }
    await Promise.race([exited, new Promise((res) => setTimeout(res, 2000))]);
    try { rmSync(userDataDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }); } catch { /* ignore */ }
  }

  return { send, on, evaluate, waitFor, close };
}

test('Real browser E2E: /lab/ onboarding, PQC audit & migration, roster mode, SW offline reload, and /spot/ intake', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'lab', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const { server, origin } = await startStaticServer();
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Network.setBlockedURLs', { urls: ['https://send.sorane.dev/*'] });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      if (params.response.url.startsWith(origin) && params.response.status >= 400) {
        failedLocalAssets.push(`${params.response.status} ${params.response.url}`);
      }
    });

    // 1. Open /lab/ and create a fresh identity
    await cdp.send('Page.navigate', { url: `${origin}/lab/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('onboarding').classList.contains('hidden')`);

    // Wait for Service Worker precache to finish on /lab/
    const swState = await cdp.evaluate(`
      (async () => {
        const reg = await navigator.serviceWorker.ready;
        return Boolean(reg && reg.active);
      })()
    `);
    assert.equal(swState, true, '/lab/ Service Worker must activate cleanly');

    // Fill vault passphrase (>=12 chars) and click Get started to generate identity
    await cdp.evaluate(`
      document.getElementById('onboard-vault-passphrase').value = 'e2e-test-vault-passphrase-1234';
      document.getElementById('btn-start').click();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);

    // 2. Open Settings -> verify PQC Readiness Audit -> run One-Click PQC Migration
    await cdp.evaluate(`document.getElementById('btn-open-settings').click()`);
    const beforePqc = await cdp.waitFor(`
      (() => {
        const txt = document.getElementById('pqc-readiness-summary')?.textContent || '';
        return txt.includes('Grade ') ? txt : null;
      })()
    `);
    assert.match(beforePqc, /Grade [A-F]/);

    await cdp.evaluate(`document.getElementById('btn-pqc-migrate').click()`);
    const afterPqc = await cdp.waitFor(`
      (() => {
        const txt = document.getElementById('pqc-readiness-summary')?.textContent || '';
        return txt.includes('Grade A (100/100)') && txt.includes('ML-DSA-65') ? txt : null;
      })()
    `);
    assert.match(afterPqc, /Grade A \(100\/100\)/);
    assert.match(afterPqc, /ML-DSA-65/);

    // Close settings, switch to Roster mode, and create an evacuee roster
    await cdp.evaluate(`document.getElementById('modal-settings').close(); document.getElementById('btn-mode-roster').click();`);
    await cdp.waitFor(`!document.getElementById('roster-pane').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('btn-roster-legacy').click();
      document.getElementById('roster-create-title').value = 'E2E 避難所名簿';
      document.getElementById('roster-template-kind').value = 'evacuee';
      document.getElementById('roster-create-form').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('roster-event-list')?.textContent.includes('E2E 避難所名簿')`);

    // Open the guide thread from Home, then switch to Wallet.
    await cdp.evaluate(`document.getElementById('btn-mode-chat').click(); document.getElementById('btn-guide-thread').click();`);
    await cdp.waitFor(`!document.getElementById('ai-pane').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-mode-wallet').click();`);
    await cdp.waitFor(`!document.getElementById('wallet-pane').classList.contains('hidden')`);

    // 3. True offline reload test on /app/ via CDP Network emulation
    await cdp.send('Network.emulateNetworkConditions', {
      offline: true,
      latency: 0,
      downloadThroughput: 0,
      uploadThroughput: 0,
    });
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && Boolean(navigator.serviceWorker.controller) && (!document.getElementById('onboarding').classList.contains('hidden') || !document.getElementById('app-shell').classList.contains('hidden'))`);

    // Restore online and test /spot/ offline intake PWA
    await cdp.send('Network.emulateNetworkConditions', {
      offline: false,
      latency: 0,
      downloadThroughput: -1,
      uploadThroughput: -1,
    });
    await cdp.send('Page.navigate', { url: `${origin}/spot/` });
    await cdp.waitFor(`document.readyState === 'complete' && document.body.textContent.trim().length > 0`);
    const spotSwReady = await cdp.evaluate(`
      (async () => {
        const reg = await navigator.serviceWorker.ready;
        return Boolean(reg && reg.active);
      })()
    `);
    assert.equal(spotSwReady, true, '/spot/ Service Worker must activate cleanly');

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

test('Real browser E2E: simplified /app/ onboarding, shelter evacuee ledger, proxy QR pass, responses, and offline reload', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const { server, origin } = await startStaticServer();
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Network.setBlockedURLs', { urls: ['https://send.sorane.dev/*'] });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      if (params.response.url.startsWith(origin) && params.response.status >= 400) {
        failedLocalAssets.push(`${params.response.status} ${params.response.url}`);
      }
    });

    // 1. Open /app/ and wait for SW activation
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('view-onboarding').classList.contains('hidden')`);
    const swState = await cdp.evaluate(`
      (async () => {
        const reg = await navigator.serviceWorker.ready;
        return Boolean(reg && reg.active);
      })()
    `);
    assert.equal(swState, true, '/app/ Service Worker must activate cleanly');

    // 2. Create account with passphrase
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = '第一小 避難所担当';
      document.getElementById('onboard-passphrase').value = 'e2e-simplified-passphrase-1234';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && !document.getElementById('home-empty').classList.contains('hidden')`);

    // 3. Click Shelter scenario card -> Create evacuee ledger -> auto-falls back to offline QR cleanly
    await cdp.evaluate(`document.querySelector('[data-start-preset="shelter"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('create-title').value = 'E2E 第一小学校 避難所';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('ws-title').textContent.includes('E2E 第一小学校 避難所')`);

    // 4. Register an evacuee via Staff Proxy -> verify EVAC1 paper pass modal opens
    await cdp.evaluate(`
      document.getElementById('proxy-name').value = '空音 花子';
      document.getElementById('proxy-hh-id').value = 'HH-01';
      document.getElementById('proxy-needs-assist').checked = true;
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open && document.getElementById('evac-pass-code').textContent.includes('受付番号')`);

    // Close pass modal, switch to Responses tab, confirm evacuee & HQ summary rendered
    await cdp.evaluate(`
      document.getElementById('modal-evac-pass').close();
      document.getElementById('tab-responses').click();
    `);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden') && document.getElementById('ws-entries-tbody').textContent.includes('空音 花子')`);
    const hqText = await cdp.evaluate(`document.getElementById('ws-hq-summary').textContent`);
    assert.match(hqText, /1 名/);

    // 5. True offline reload on /app/
    await cdp.send('Network.emulateNetworkConditions', {
      offline: true,
      latency: 0,
      downloadThroughput: 0,
      uploadThroughput: 0,
    });
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && Boolean(navigator.serviceWorker.controller) && !document.getElementById('view-onboarding').classList.contains('hidden')`);

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

