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
import { createMemoryBlobStore, createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../../worker/online-forms.js';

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

function startStaticServer({ relayHandler } = {}) {
  return new Promise((resolveServer, reject) => {
    const server = createServer(async (req, res) => {
      const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');
      // Return 200 OK JSON for mock relay calls during local E2E so offline/mock flows stay deterministic.
      if (reqUrl.pathname.startsWith('/api/')) {
        if (relayHandler) {
          const chunks = [];
          for await (const chunk of req) chunks.push(chunk);
          const body = chunks.length > 0 && !['GET', 'HEAD'].includes(req.method || 'GET')
            ? Buffer.concat(chunks)
            : undefined;
          const headers = new Headers();
          for (const [k, v] of Object.entries(req.headers)) {
            if (typeof v === 'string') headers.set(k, v);
          }
          const webReq = new Request(reqUrl.href, { method: req.method || 'GET', headers, body });
          const webRes = await relayHandler(webReq);
          const outHeaders = {};
          webRes.headers.forEach((val, key) => { outHeaders[key] = val; });
          res.writeHead(webRes.status, outHeaders);
          res.end(Buffer.from(await webRes.arrayBuffer()));
          return;
        }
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
      if (reqUrl.pathname.startsWith('/app/')) {
        headers['content-security-policy'] =
          "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; connect-src 'self' https: wss: http://127.0.0.1:*; img-src 'self' data: blob:; frame-src 'self' blob:; manifest-src 'self'; worker-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
      } else if (reqUrl.pathname.startsWith('/lab/')) {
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

    // 4a. Verify A4 QR poster print fields, PII-free pass issuance timestamp, and thermal 58mm toggle
    const qrPrintTitle = await cdp.evaluate(`document.getElementById('ws-qr-print-title').textContent`);
    const qrPrintUrl = await cdp.evaluate(`document.getElementById('ws-qr-print-url').textContent`);
    assert.match(qrPrintTitle, /E2E 第一小学校 避難所/);
    assert.ok(qrPrintUrl.length > 0, 'A4 QR poster URL must be populated');

    const passIssued = await cdp.evaluate(`document.getElementById('evac-pass-issued').textContent`);
    const passSheetText = await cdp.evaluate(`document.querySelector('#modal-evac-pass .evac-pass-sheet').textContent`);
    assert.match(passIssued, /発行日時:/);
    assert.equal(passSheetText.includes('undefined'), false, 'Evacuee paper pass must not render undefined');
    assert.equal(passSheetText.includes('空音 花子'), false, 'Evacuee paper pass must not contain PII');

    await cdp.evaluate(`document.querySelector('[data-pass-print-size="thermal-58"]').click()`);
    const passToggleState = await cdp.evaluate(`({
      pressed: document.querySelector('[data-pass-print-size="thermal-58"]').getAttribute('aria-pressed'),
      hasClass: document.querySelector('#modal-evac-pass .evac-pass-sheet').classList.contains('pass-size-thermal-58'),
    })`);
    assert.equal(passToggleState.pressed, 'true');
    assert.equal(passToggleState.hasClass, true);

    const evacPassToken = await cdp.evaluate(`
      (async () => {
        await import('/spot/vendor/jsQR.js');
        const canvas = document.getElementById('evac-pass-qr');
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
        return globalThis.jsQR(img.data, img.width, img.height)?.data || '';
      })()
    `);
    assert.match(evacPassToken, /^EVAC1:/, 'Evacuee paper pass QR must decode to an EVAC1: token');

    // Close pass modal, switch to Responses tab, confirm evacuee & HQ summary rendered
    await cdp.evaluate(`
      document.getElementById('modal-evac-pass').close();
      document.getElementById('tab-responses').click();
    `);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden') && document.getElementById('ws-entries-tbody').textContent.includes('空音 花子')`);
    const hqText = await cdp.evaluate(`document.getElementById('ws-hq-summary').textContent`);
    assert.match(hqText, /1 名/);

    // 4a-2. Verify printable list header metadata, mobile data-labels, and initial supply progress
    const listMeta = await cdp.evaluate(`({
      title: document.getElementById('ws-list-print-title').textContent,
      summary: document.getElementById('ws-list-print-summary').textContent,
      progress: document.getElementById('ws-supply-progress').textContent,
      labels: [...document.querySelectorAll('#ws-entries-tbody tr:first-child td')].map((td) => td.dataset.label),
    })`);
    assert.match(listMeta.title, /E2E 第一小学校 避難所/);
    assert.match(listMeta.summary, /表示件数: 1 件/);
    assert.equal(listMeta.progress, '受給済: 0 / 1 名');
    assert.deepEqual(listMeta.labels, ['氏名・主要項目', 'ステータス', '内容の要約', '操作']);

    // Record supply check-in for 空音 花子 and confirm detail history renders clean Japanese label & date
    await cdp.evaluate(`(() => {
      const row = [...document.querySelectorAll('#ws-entries-tbody tr')].find((tr) => tr.textContent.includes('空音 花子'));
      const btn = [...row.querySelectorAll('button')].find((b) => b.textContent.trim() === '配給打刻');
      btn.click();
    })()`);
    await cdp.waitFor(`document.getElementById('ws-supply-progress').textContent === '受給済: 1 / 1 名'`);
    await cdp.evaluate(`(() => {
      const row = [...document.querySelectorAll('#ws-entries-tbody tr')].find((tr) => tr.textContent.includes('空音 花子'));
      const btn = [...row.querySelectorAll('button')].find((b) => b.textContent.trim() === '詳細');
      btn.click();
    })()`);
    await cdp.waitFor(`document.getElementById('modal-entry-detail').open && document.getElementById('detail-checkins').textContent.includes('食料・水 1回目')`);
    const detailCheckins = await cdp.evaluate(`document.getElementById('detail-checkins').textContent`);
    assert.equal(detailCheckins.includes('Invalid Date'), false, 'Detail checkin date must be valid');
    assert.equal(detailCheckins.includes('supply:'), false, 'Detail checkin label must strip internal supply: prefix');
    await cdp.evaluate(`document.getElementById('modal-entry-detail').close()`);

    // Register second household member 空音 次郎 in HH-01 -> verify duplicate supply guard
    await cdp.evaluate(`
      document.getElementById('tab-distribute').click();
      document.getElementById('proxy-name').value = '空音 次郎';
      document.getElementById('proxy-hh-id').value = 'HH-01';
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open`);
    await cdp.evaluate(`
      document.getElementById('modal-evac-pass').close();
      document.getElementById('tab-responses').click();
    `);
    await cdp.waitFor(`document.getElementById('ws-supply-progress').textContent === '受給済: 1 / 2 名'`);
    await cdp.evaluate(`(() => {
      const row = [...document.querySelectorAll('#ws-entries-tbody tr')].find((tr) => tr.textContent.includes('空音 次郎'));
      const btn = [...row.querySelectorAll('button')].find((b) => b.textContent.trim() === '配給打刻');
      btn.click();
    })()`);
    await cdp.waitFor(`document.getElementById('toast').textContent.includes('二重配給を防止しました') && document.getElementById('toast').textContent.includes('同一世帯')`);
    assert.equal(await cdp.evaluate(`document.getElementById('ws-supply-progress').textContent`), '受給済: 1 / 2 名');

    // Switch supply preset chip to 毛布・寝具 -> verify 0 / 2 -> ingest EVAC1 pass -> verify 1 / 2 & scan feedback banner
    await cdp.evaluate(`document.querySelector('[data-supply-preset="毛布・寝具"]').click()`);
    await cdp.waitFor(`document.getElementById('ws-supply-progress').textContent === '受給済: 0 / 2 名'`);
    await cdp.evaluate(`
      document.getElementById('tab-distribute').click();
      document.getElementById('ws-offline-text').value = ${JSON.stringify(evacPassToken)};
      document.getElementById('btn-ws-ingest-text').click();
    `);
    await cdp.waitFor(`document.getElementById('ws-supply-progress').textContent === '受給済: 1 / 2 名' && document.getElementById('ws-scan-feedback').classList.contains('is-ok')`);
    const okFeedback = await cdp.evaluate(`({
      text: document.getElementById('ws-scan-feedback').textContent,
      progress: document.getElementById('ws-scan-supply-progress').textContent,
    })`);
    assert.match(okFeedback.text, /空音 花子/);
    assert.match(okFeedback.text, /毛布・寝具/);
    assert.equal(okFeedback.progress, '受給済: 1 / 2 名');

    // Re-ingest same EVAC1 pass -> verify prominent duplicate warning banner
    await cdp.evaluate(`
      document.getElementById('ws-offline-text').value = ${JSON.stringify(evacPassToken)};
      document.getElementById('btn-ws-ingest-text').click();
    `);
    await cdp.waitFor(`document.getElementById('ws-scan-feedback').classList.contains('is-warn') && document.getElementById('ws-scan-feedback').textContent.includes('二重配給を防止')`);

    // Tab 2 shortcut button returns directly to Tab 1 scan card with synced supply label
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-ws-go-supply-scan').click()`);
    await cdp.waitFor(`!document.getElementById('panel-distribute').classList.contains('hidden') && document.getElementById('ws-scan-supply-label').textContent === '毛布・寝具'`);

    // Verify 390x844 mobile viewport has zero horizontal overflow on Tab 1 and Tab 2
    await cdp.send('Emulation.setDeviceMetricsOverride', {
      width: 390,
      height: 844,
      deviceScaleFactor: 2,
      mobile: true,
    });
    const tab1Overflow = await cdp.evaluate(`({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth })`);
    assert.ok(tab1Overflow.scroll <= tab1Overflow.inner, `Tab 1 horizontal overflow at 390px: ${tab1Overflow.scroll} > ${tab1Overflow.inner}`);
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden')`);
    const tab2Overflow = await cdp.evaluate(`({ scroll: document.documentElement.scrollWidth, inner: window.innerWidth })`);
    assert.ok(tab2Overflow.scroll <= tab2Overflow.inner, `Tab 2 horizontal overflow at 390px: ${tab2Overflow.scroll} > ${tab2Overflow.inner}`);
    await cdp.send('Emulation.clearDeviceMetricsOverride');

    // 4b. Verify backup reminder banner appears, exporting encrypted backup clears it, and new update re-surfaces it
    await cdp.waitFor(`!document.getElementById('backup-reminder-banner').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-backup-banner-open').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open && document.getElementById('settings-backup-status').textContent.includes('未保存')`);

    await cdp.evaluate(`
      window.__exportedBlobs = [];
      const origCreate = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => {
        window.__exportedBlobs.push(blob);
        return origCreate(blob);
      };
      document.getElementById('settings-backup-pass').value = 'e2e-backup-passphrase-1234';
      document.getElementById('btn-settings-export').click();
    `);
    await cdp.waitFor(`window.__exportedBlobs.length === 1 && document.getElementById('settings-backup-status').textContent.includes('最新の状態') && document.getElementById('backup-reminder-banner').classList.contains('hidden')`);
    const exportedJson = await cdp.evaluate(`window.__exportedBlobs[0].text()`);
    const exportedEnvelope = JSON.parse(exportedJson);
    assert.equal(exportedEnvelope.schema, 'sorane.send.wrapped-vault.v1');

    // Close settings, change status -> new event triggers update backup reminder -> dismiss hides it
    await cdp.evaluate(`
      document.getElementById('modal-settings').close();
      const sel = document.querySelector('#ws-entries-tbody .status-select');
      sel.value = 'temporarily_away';
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    `);
    await cdp.waitFor(`!document.getElementById('backup-reminder-banner').classList.contains('hidden') && document.getElementById('backup-banner-title').textContent.includes('前回のバックアップ')`);
    await cdp.evaluate(`document.getElementById('btn-backup-banner-dismiss').click()`);
    await cdp.waitFor(`document.getElementById('backup-reminder-banner').classList.contains('hidden')`);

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

test('Real browser E2E: /app/ <-> /spot/ invite fragment handoff, receipt card, SPOT1 QR round-trip, and decryption in /app/', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');
  assert.ok(existsSync(join(DIST_DIR, 'spot', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const relayStore = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayHandler = async (webReq) => {
    const u = new URL(webReq.url);
    // Keep /forms/ and /submit offline so this test exercises the offline #invite=...&recipient=...
    // URL handoff and the offline SPOT1: QR round-trip end-to-end.
    if (u.pathname.startsWith('/api/delivery/v1/forms/') || u.pathname.endsWith('/submit')) {
      return new Response(JSON.stringify({ error: 'simulated_offline' }), {
        status: 503,
        headers: { 'content-type': 'application/json' },
      });
    }
    return dispatchDeliveryRelay(webReq, relayStore, { onlineForms });
  };

  const { server, origin } = await startStaticServer({ relayHandler });
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: 'https://send.sorane.dev/api/*', requestStage: 'Request' }],
    });
    cdp.on('Fetch.requestPaused', async (params) => {
      try {
        const reqUrl = params.request.url;
        const method = params.request.method || 'GET';
        if (method === 'OPTIONS') {
          await cdp.send('Fetch.fulfillRequest', {
            requestId: params.requestId,
            responseCode: 204,
            responseHeaders: [
              { name: 'access-control-allow-origin', value: '*' },
              { name: 'access-control-allow-methods', value: 'GET, POST, PUT, DELETE, OPTIONS' },
              { name: 'access-control-allow-headers', value: '*' },
            ],
          });
          return;
        }
        const headers = new Headers();
        for (const [k, v] of Object.entries(params.request.headers || {})) {
          if (typeof v === 'string') headers.set(k, v);
        }
        const hasBody = !['GET', 'HEAD'].includes(method) && params.request.postData;
        const webReq = new Request(reqUrl, { method, headers, body: hasBody ? params.request.postData : undefined });
        const webRes = await relayHandler(webReq);
        const bodyBuf = Buffer.from(await webRes.arrayBuffer());
        const responseHeaders = [
          { name: 'access-control-allow-origin', value: '*' },
          { name: 'access-control-allow-headers', value: '*' },
        ];
        webRes.headers.forEach((val, key) => {
          if (!key.toLowerCase().startsWith('access-control-')) responseHeaders.push({ name: key, value: val });
        });
        await cdp.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: webRes.status,
          responseHeaders,
          body: bodyBuf.toString('base64'),
        });
      } catch {
        await cdp.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      if (params.response.url.startsWith(origin) && !params.response.url.includes('/api/delivery/v1/submit')
        && !params.response.url.includes('/api/delivery/v1/forms/') && params.response.status >= 400) {
        failedLocalAssets.push(`${params.response.status} ${params.response.url}`);
      }
    });

    // 1. Create an organizer account and a shelter evacuee ledger in /app/
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('view-onboarding').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = '避難所 本部';
      document.getElementById('onboard-passphrase').value = 'roundtrip-test-passphrase-1234';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    await cdp.evaluate(`document.querySelector('[data-start-preset="shelter"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('create-title').value = '往復検証 避難所台帳';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('ws-share-url').value.includes('/spot/#invite=')`);

    const shareUrl = await cdp.evaluate(`document.getElementById('ws-share-url').value`);
    assert.match(shareUrl, /\/spot\/#invite=sorane-spot/);
    assert.match(shareUrl, /&recipient=did%3Ajwk%3A/);

    // 2. Navigate to the exact /spot/#invite=...&recipient=... URL
    await cdp.send('Page.navigate', { url: shareUrl });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('invitation-panel').hidden && document.getElementById('invitation').value.length > 0 && document.getElementById('recipient').value.startsWith('did:jwk:')`);

    const parsedInvite = await cdp.evaluate(`document.getElementById('invitation').value`);
    const parsedRecipient = await cdp.evaluate(`document.getElementById('recipient').value`);
    assert.equal(parsedInvite.includes('&recipient='), false, '#invite token must not include trailing &recipient=');
    assert.match(parsedRecipient, /^did:jwk:/);
    await cdp.waitFor(`!document.getElementById('organizer-fingerprint').hidden`);

    // 3. Open form, verify stepper starts on input, switch to form mode, fill answers, review, approve
    await cdp.evaluate(`document.querySelector('#invitation-form button[type="submit"]').click()`);
    await cdp.waitFor(`!document.getElementById('response-panel').hidden && document.querySelector('#spot-stepper [data-step="input"]').classList.contains('active')`);
    await cdp.evaluate(`document.getElementById('mode-form').click()`);
    await cdp.waitFor(`!document.getElementById('response-form').hidden`);
    await cdp.evaluate(`
      document.getElementById('answer-full_name').value = '往復 太郎';
      document.getElementById('answer-shelter_type').value = '避難所内';
      document.getElementById('answer-zone_or_room').value = '体育館 B班';
      document.getElementById('answer-consent_safety_disclosure').value = '公開可';
      document.getElementById('response-next').click();
    `);
    await cdp.waitFor(`!document.getElementById('review-panel').hidden && document.querySelector('#spot-stepper [data-step="review"]').classList.contains('active')`);
    await cdp.evaluate(`document.getElementById('review-approve').click()`);
    await cdp.waitFor(`!document.getElementById('queued-panel').hidden && document.querySelector('#spot-stepper [data-step="done"]').classList.contains('active') && !document.getElementById('queue-receipt').hidden`);

    const receiptCode = await cdp.evaluate(`document.getElementById('queue-receipt-code').textContent.trim()`);
    assert.ok(receiptCode.length >= 6, 'Receipt code must be rendered in #queue-receipt-code');

    // 4. Show offline SPOT1: QR code and decode it back from the rendered canvas with jsQR
    await cdp.evaluate(`document.getElementById('show-qr').click()`);
    await cdp.waitFor(`!document.getElementById('qr-panel').hidden && document.getElementById('qr').width > 0`);
    const spotToken = await cdp.evaluate(`
      (async () => {
        await import('/spot/vendor/jsQR.js');
        const canvas = document.getElementById('qr');
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        const img = ctx.getImageData(0, 0, canvas.width, canvas.height);
        return globalThis.jsQR(img.data, img.width, img.height)?.data || '';
      })()
    `);
    assert.match(spotToken, /^SPOT1:/, 'Rendered response QR canvas must decode cleanly to a SPOT1: token');

    // 5. Return to /app/, unlock vault, open ledger, ingest SPOT1: token, verify decryption & detail modal
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-unlock').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-unlock-passphrase').value = 'roundtrip-test-passphrase-1234';
      document.getElementById('form-onboard-unlock').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && document.getElementById('home-intake-list').textContent.includes('往復検証 避難所台帳')`);
    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('ws-offline-text').value = ${JSON.stringify(spotToken)};
      document.getElementById('btn-ws-ingest-text').click();
    `);
    await cdp.waitFor(`document.getElementById('tab-responses-count').textContent.trim() === '1'`);
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden') && document.getElementById('ws-entries-tbody').textContent.includes('往復 太郎')`);

    await cdp.evaluate(`document.querySelector('#ws-entries-tbody button').click()`);
    await cdp.waitFor(`document.getElementById('modal-entry-detail').open && document.getElementById('detail-fields').textContent.includes('体育館 B班')`);

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

test('Real browser E2E: application form E2EE image/PDF inline preview and correction resubmission linking in /app/', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');
  assert.ok(existsSync(join(DIST_DIR, 'app', 'form', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const relayStore = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const blobStore = createMemoryBlobStore();
  const relayHandler = (webReq) => dispatchDeliveryRelay(webReq, relayStore, { onlineForms, blobStore });

  const { server, origin } = await startStaticServer({ relayHandler });
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: 'https://send.sorane.dev/api/*', requestStage: 'Request' }],
    });
    cdp.on('Fetch.requestPaused', async (params) => {
      try {
        const reqUrl = params.request.url;
        const method = params.request.method || 'GET';
        if (method === 'OPTIONS') {
          await cdp.send('Fetch.fulfillRequest', {
            requestId: params.requestId,
            responseCode: 204,
            responseHeaders: [
              { name: 'access-control-allow-origin', value: '*' },
              { name: 'access-control-allow-methods', value: 'GET, POST, PUT, DELETE, OPTIONS' },
              { name: 'access-control-allow-headers', value: '*, authorization, content-type, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-subkey' },
            ],
          });
          return;
        }
        const headers = new Headers();
        for (const [k, v] of Object.entries(params.request.headers || {})) {
          if (typeof v === 'string') headers.set(k, v);
        }
        let body;
        if (!['GET', 'HEAD'].includes(method)) {
          if (Array.isArray(params.request.postDataEntries) && params.request.postDataEntries.length > 0) {
            const parts = params.request.postDataEntries
              .filter((e) => typeof e.bytes === 'string')
              .map((e) => Buffer.from(e.bytes, 'base64'));
            body = parts.length > 0 ? Buffer.concat(parts) : undefined;
          } else if (params.request.postData) {
            body = params.request.postData;
          }
        }
        const webReq = new Request(reqUrl, { method, headers, body });
        const webRes = await relayHandler(webReq);
        const bodyBuf = Buffer.from(await webRes.arrayBuffer());
        const responseHeaders = [
          { name: 'access-control-allow-origin', value: '*' },
          { name: 'access-control-allow-headers', value: '*, authorization, content-type, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-subkey' },
        ];
        webRes.headers.forEach((val, key) => {
          if (!key.toLowerCase().startsWith('access-control-')) responseHeaders.push({ name: key, value: val });
        });
        await cdp.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: webRes.status,
          responseHeaders,
          ...(bodyBuf.length > 0 ? { body: bodyBuf.toString('base64') } : {}),
        });
      } catch {
        await cdp.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      const url = params.response.url;
      const isExpectedPresignProbe = params.response.status === 501
        && (url.includes('/api/delivery/v1/blobs/presign-upload') || url.includes('/presign-download'));
      if (url.startsWith(origin) && params.response.status >= 400 && !isExpectedPresignProbe) {
        failedLocalAssets.push(`${params.response.status} ${url}`);
      }
    });

    // 1. Onboard in /app/ and create an application preset form (with blob file field)
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('view-onboarding').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = '申請審査 窓口';
      document.getElementById('onboard-passphrase').value = 'preview-test-passphrase-1234';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    await cdp.evaluate(`document.querySelector('[data-start-preset="application"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('create-title').value = 'E2E 申請・添付プレビュー検証';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('ws-share-url').value.includes('/app/form/#')`);

    const formUrl = await cdp.evaluate(`document.getElementById('ws-share-url').value`);
    assert.match(formUrl, /\/app\/form\/#/);

    // 2. Open online form, attach valid 1x1 PNG + minimal %PDF-1.4 file, and submit
    await cdp.send('Page.navigate', { url: formUrl });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('response-panel').hidden`);
    await cdp.evaluate(`document.getElementById('mode-form').click()`);
    await cdp.waitFor(`!document.getElementById('response-form').hidden && Boolean(document.getElementById('answer-attachment'))`);

    const pngB64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';
    const pdfB64 = Buffer.from('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n', 'ascii').toString('base64');

    await cdp.evaluate(`
      (async () => {
        document.getElementById('answer-full_name').value = '申請 花子';
        document.getElementById('answer-contact_info').value = 'hanako@example.test';
        document.getElementById('answer-application_details').value = '証明書類の提出テスト';
        const b64ToBytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
        const pngFile = new File([b64ToBytes(${JSON.stringify(pngB64)})], 'receipt.png', { type: 'image/png' });
        const pdfFile = new File([b64ToBytes(${JSON.stringify(pdfB64)})], 'evidence.pdf', { type: 'application/pdf' });
        const dt = new DataTransfer();
        dt.items.add(pngFile);
        dt.items.add(pdfFile);
        const input = document.getElementById('answer-attachment');
        input.files = dt.files;
        input.dispatchEvent(new Event('change', { bubbles: true }));
      })()
    `);
    await cdp.waitFor(`document.querySelector('#response-form').textContent.includes('receipt.png') && document.querySelector('#response-form').textContent.includes('evidence.pdf')`);
    await cdp.evaluate(`document.getElementById('response-next').click()`);
    await cdp.waitFor(`!document.getElementById('review-panel').hidden`);
    await cdp.evaluate(`document.getElementById('review-approve').click()`);
    await cdp.waitFor(`!document.getElementById('queued-panel').hidden && !document.getElementById('queue-receipt').hidden`);

    // 3. Return to /app/, sync online, verify PNG & PDF inline previews inside #modal-entry-detail
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-unlock').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-unlock-passphrase').value = 'preview-test-passphrase-1234';
      document.getElementById('form-onboard-unlock').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && document.getElementById('home-intake-list').textContent.includes('E2E 申請・添付プレビュー検証')`);
    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-ws-refresh').click()`);
    await cdp.waitFor(`document.getElementById('tab-responses-count').textContent.trim() === '1'`);
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden') && document.getElementById('ws-entries-tbody').textContent.includes('申請 花子')`);

    // Open detail modal and verify both PNG img and PDF iframe inline previews
    await cdp.evaluate(`document.querySelector('#ws-entries-tbody button').click()`);
    await cdp.waitFor(`document.getElementById('modal-entry-detail').open && document.querySelectorAll('#detail-fields .attachment-card').length === 2`);
    await cdp.evaluate(`
      for (const btn of document.querySelectorAll('#detail-fields .attachment-card button')) {
        if (btn.textContent.includes('プレビューを表示')) btn.click();
      }
    `);
    await cdp.waitFor(`Boolean(document.querySelector('#detail-fields img.attachment-preview-img')) && Boolean(document.querySelector('#detail-fields iframe.attachment-pdf-frame'))`);
    const previewChecks = await cdp.evaluate(`({
      imgSrc: document.querySelector('#detail-fields img.attachment-preview-img').src,
      imgLoaded: document.querySelector('#detail-fields img.attachment-preview-img').complete && document.querySelector('#detail-fields img.attachment-preview-img').naturalWidth > 0,
      pdfSrc: document.querySelector('#detail-fields iframe.attachment-pdf-frame').src,
    })`);
    assert.match(previewChecks.imgSrc, /^blob:/);
    assert.equal(previewChecks.imgLoaded, true, 'Decrypted PNG inline preview must load with naturalWidth > 0');
    assert.match(previewChecks.pdfSrc, /^blob:/);

    await cdp.evaluate(`document.getElementById('modal-entry-detail').close()`);

    // 4. Issue correction request and capture correction URL
    await cdp.evaluate(`
      const btns = [...document.querySelectorAll('#ws-entries-tbody button')];
      btns.find((b) => b.textContent.trim() === '差戻し').click();
    `);
    await cdp.waitFor(`document.getElementById('modal-correction').open`);
    await cdp.evaluate(`
      document.getElementById('correction-reason').value = '写真が不鮮明です';
      document.getElementById('form-correction').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('correction-result').classList.contains('hidden') && document.getElementById('correction-url').value.includes('~rev_')`);
    const correctionUrl = await cdp.evaluate(`document.getElementById('correction-url').value`);
    await cdp.evaluate(`document.getElementById('modal-correction').close()`);
    await cdp.waitFor(`document.getElementById('ws-entries-tbody').textContent.includes('差戻し中')`);

    // 5. Submit resubmission via correction URL
    await cdp.send('Page.navigate', { url: correctionUrl });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('response-panel').hidden && !document.getElementById('resubmission-note').hidden`);
    await cdp.evaluate(`document.getElementById('mode-form').click()`);
    await cdp.waitFor(`!document.getElementById('response-form').hidden`);
    await cdp.evaluate(`
      document.getElementById('answer-full_name').value = '申請 花子（再提出）';
      document.getElementById('answer-contact_info').value = 'hanako@example.test';
      document.getElementById('answer-application_details').value = '再撮影した書類で再提出';
      document.getElementById('response-next').click();
    `);
    await cdp.waitFor(`!document.getElementById('review-panel').hidden`);
    await cdp.evaluate(`document.getElementById('review-approve').click()`);
    await cdp.waitFor(`!document.getElementById('queued-panel').hidden`);

    // 6. Return to /app/, sync online, verify linking pills, relation box, and accept resubmission
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-unlock').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-unlock-passphrase').value = 'preview-test-passphrase-1234';
      document.getElementById('form-onboard-unlock').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-ws-refresh').click()`);
    await cdp.waitFor(`document.getElementById('tab-responses-count').textContent.trim() === '2'`);
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`document.getElementById('ws-entries-tbody').textContent.includes('再提出あり') && document.getElementById('ws-entries-tbody').textContent.includes('元の回答「申請 花子」を見る')`);

    // Open resubmission detail via the original row's "再提出を見る" link and verify relation box
    await cdp.evaluate(`
      const link = [...document.querySelectorAll('#ws-entries-tbody .inline-link-btn')].find((b) => b.textContent.trim() === '再提出を見る');
      link.click();
    `);
    await cdp.waitFor(`document.getElementById('modal-entry-detail').open && !document.getElementById('detail-relation-box').classList.contains('hidden') && document.getElementById('detail-relation-box').textContent.includes('写真が不鮮明です')`);

    // Accept resubmission from detail relation box
    await cdp.evaluate(`
      window.confirm = () => true;
      const btn = [...document.querySelectorAll('#detail-relation-box button')].find((b) => b.textContent.includes('受理'));
      btn.click();
    `);
    await cdp.waitFor(`document.getElementById('tab-responses-count').textContent.trim() === '1' && document.getElementById('ws-entries-tbody').textContent.includes('再提出・受理済')`);

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

test('Real browser E2E: /app/ passkey PRF unlock, encrypted backup restore on fresh terminal, and /lab/ vault interoperability', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');
  assert.ok(existsSync(join(DIST_DIR, 'lab', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const { server, origin } = await startStaticServer();
  const port = new URL(origin).port;
  const localhostOrigin = `http://localhost:${port}`;
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        ctap2Version: 'ctap2_1',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        hasPrf: true,
        automaticPresenceSimulation: true,
        isUserVerified: true,
      },
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      if (params.response.url.startsWith(localhostOrigin) && params.response.status >= 400) {
        failedLocalAssets.push(`${params.response.status} ${params.response.url}`);
      }
    });

    // 1. Onboard in /app/ with Passkey PRF (no passphrase)
    await cdp.send('Page.navigate', { url: `${localhostOrigin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = '引継ぎ検証 窓口';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);

    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    const originalProt = await cdp.evaluate(`document.getElementById('settings-protection').textContent.trim()`);
    const originalKeyHash = await cdp.evaluate(`document.getElementById('settings-keyhash').textContent.trim()`);
    assert.match(originalProt, /パスキーで保護中/);
    assert.ok(originalKeyHash.length >= 16, 'Expected valid keyHash from passkey-created account');
    await cdp.evaluate(`document.getElementById('modal-settings').close()`);

    // 2. Create a shelter ledger and proxy-register an evacuee
    await cdp.evaluate(`document.querySelector('[data-start-preset="shelter"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('create-title').value = '引継ぎ検証 避難所';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('ws-title').textContent.includes('引継ぎ検証 避難所')`);
    await cdp.evaluate(`
      document.getElementById('proxy-name').value = '引継ぎ 太郎';
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open`);
    await cdp.evaluate(`document.getElementById('modal-evac-pass').close()`);

    // 3. Reload /app/ and unlock with Passkey PRF
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-unlock').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('btn-onboard-unlock').click()`);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && document.getElementById('home-intake-list').textContent.includes('引継ぎ検証 避難所')`);

    // 4. Export encrypted backup JSON
    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    await cdp.evaluate(`
      window.__exportedBlobs = [];
      const origCreate = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => {
        window.__exportedBlobs.push(blob);
        return origCreate(blob);
      };
      document.getElementById('settings-backup-pass').value = 'handoff-backup-pass-1234';
      document.getElementById('btn-settings-export').click();
    `);
    await cdp.waitFor(`window.__exportedBlobs.length === 1 && document.getElementById('settings-backup-status').textContent.includes('最新の状態')`);
    const backupJson = await cdp.evaluate(`window.__exportedBlobs[0].text()`);
    assert.equal(JSON.parse(backupJson).schema, 'sorane.send.wrapped-vault.v1');

    // 5. Simulate a fresh shift-handoff terminal by wiping IndexedDB and localStorage
    await cdp.evaluate(`
      new Promise((resolve, reject) => {
        localStorage.clear();
        const req = indexedDB.deleteDatabase('sorane-send-vault');
        req.onsuccess = () => resolve(true);
        req.onerror = () => reject(req.error);
        req.onblocked = () => resolve(true);
      })
    `);
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-create').classList.contains('hidden')`);

    // 6. Restore encrypted backup into /app/ and verify ledger, evacuee, banner cleared, and keyHash match
    await cdp.evaluate(`
      window.prompt = () => 'handoff-backup-pass-1234';
      const file = new File([${JSON.stringify(backupJson)}], 'backup.json', { type: 'application/json' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.getElementById('input-onboard-import');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && document.getElementById('home-intake-list').textContent.includes('引継ぎ検証 避難所')`);
    const bannerHidden = await cdp.evaluate(`document.getElementById('backup-reminder-banner').classList.contains('hidden')`);
    assert.equal(bannerHidden, true, 'Restored fresh backup should not immediately trigger backup reminder banner');

    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden') && document.getElementById('ws-entries-tbody').textContent.includes('引継ぎ 太郎')`);

    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    const restoredKeyHash = await cdp.evaluate(`document.getElementById('settings-keyhash').textContent.trim()`);
    assert.equal(restoredKeyHash, originalKeyHash, 'Restored account keyHash must match original passkey account');

    // 7. Open /lab/ and verify shared IndexedDB vault interoperability
    await cdp.send('Page.navigate', { url: `${localhostOrigin}/lab/` });
    await cdp.waitFor(`document.readyState === 'complete' && Boolean(document.getElementById('onboard-unlock-passphrase')) && !document.getElementById('onboard-unlock-passphrase').disabled`);
    await cdp.evaluate(`
      const input = document.getElementById('onboard-unlock-passphrase');
      input.value = 'handoff-backup-pass-1234';
      input.form.requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    const labKeyHash = await cdp.evaluate(`document.getElementById('settings-keyhash').value.trim()`);
    assert.equal(labKeyHash, originalKeyHash, '/lab/ must unlock the exact same shared IndexedDB vault identity');

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

test('Real browser E2E: /app/ multi-device lossless roster merge (key-free delta) and offline-to-online recovery UX', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const relayStore = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const blobStore = createMemoryBlobStore();
  const relayHandler = (webReq) => dispatchDeliveryRelay(webReq, relayStore, { onlineForms, blobStore });
  let relayAvailable = false;

  const { server, origin } = await startStaticServer({ relayHandler });
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];
  const failedLocalAssets = [];

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    await cdp.send('Network.enable');
    await cdp.send('Fetch.enable', {
      patterns: [{ urlPattern: 'https://send.sorane.dev/api/*', requestStage: 'Request' }],
    });
    cdp.on('Fetch.requestPaused', async (params) => {
      if (!relayAvailable) {
        await cdp.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'InternetDisconnected' }).catch(() => {});
        return;
      }
      try {
        const reqUrl = params.request.url;
        const method = params.request.method || 'GET';
        if (method === 'OPTIONS') {
          await cdp.send('Fetch.fulfillRequest', {
            requestId: params.requestId,
            responseCode: 204,
            responseHeaders: [
              { name: 'access-control-allow-origin', value: '*' },
              { name: 'access-control-allow-methods', value: 'GET, POST, PUT, DELETE, OPTIONS' },
              { name: 'access-control-allow-headers', value: '*, authorization, content-type, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-subkey' },
            ],
          });
          return;
        }
        const headers = new Headers();
        for (const [k, v] of Object.entries(params.request.headers || {})) {
          if (typeof v === 'string') headers.set(k, v);
        }
        const body = ['GET', 'HEAD'].includes(method) ? undefined : params.request.postData;
        const webReq = new Request(reqUrl, { method, headers, body });
        const webRes = await relayHandler(webReq);
        const bodyBuf = Buffer.from(await webRes.arrayBuffer());
        const responseHeaders = [
          { name: 'access-control-allow-origin', value: '*' },
          { name: 'access-control-allow-headers', value: '*, authorization, content-type, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-subkey' },
        ];
        webRes.headers.forEach((val, key) => {
          if (!key.toLowerCase().startsWith('access-control-')) responseHeaders.push({ name: key, value: val });
        });
        await cdp.send('Fetch.fulfillRequest', {
          requestId: params.requestId,
          responseCode: webRes.status,
          responseHeaders,
          ...(bodyBuf.length > 0 ? { body: bodyBuf.toString('base64') } : {}),
        });
      } catch {
        await cdp.send('Fetch.failRequest', { requestId: params.requestId, errorReason: 'Failed' }).catch(() => {});
      }
    });

    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });
    cdp.on('Network.responseReceived', (params) => {
      if (params.response.url.startsWith(origin) && params.response.status >= 400) {
        failedLocalAssets.push(`${params.response.status} ${params.response.url}`);
      }
    });

    // 1. Terminal A: onboard offline, create shelter ledger (offline mode), register Evacuee 1, export initial backup
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = '避難所 端末A';
      document.getElementById('onboard-passphrase').value = 'merge-e2e-passphrase-1234';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    await cdp.evaluate(`document.querySelector('[data-start-preset="shelter"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('create-title').value = '複数端末統合 避難所台帳';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('ws-pub-badge').textContent.includes('オフライン')`);

    await cdp.evaluate(`
      document.getElementById('proxy-name').value = '共通 太郎';
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open`);
    await cdp.evaluate(`document.getElementById('modal-evac-pass').close()`);

    // Export initial shared backup from Terminal A
    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    await cdp.evaluate(`
      window.__exportedBlobs = [];
      const origCreate = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => {
        window.__exportedBlobs.push(blob);
        return origCreate(blob);
      };
      document.getElementById('settings-backup-pass').value = 'shared-handoff-pass-1234';
      document.getElementById('btn-settings-export').click();
    `);
    await cdp.waitFor(`window.__exportedBlobs.length === 1`);
    const baseBackupJson = await cdp.evaluate(`window.__exportedBlobs[0].text()`);
    await cdp.evaluate(`document.getElementById('modal-settings').close()`);

    // Terminal A registers Evacuee A while Terminal B works offline in parallel
    await cdp.evaluate(`
      document.getElementById('proxy-name').value = '正門 二郎';
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open`);
    await cdp.evaluate(`document.getElementById('modal-evac-pass').close()`);

    // Export Terminal A's updated full backup so we can reload Terminal A cleanly later
    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    await cdp.evaluate(`
      document.getElementById('settings-backup-pass').value = 'shared-handoff-pass-1234';
      document.getElementById('btn-settings-export').click();
    `);
    await cdp.waitFor(`window.__exportedBlobs.length === 2`);
    const termABackupJson = await cdp.evaluate(`window.__exportedBlobs[1].text()`);
    await cdp.evaluate(`document.getElementById('modal-settings').close()`);

    // 2. Simulate Terminal B: wipe DB, restore baseBackupJson, register Evacuee B, export key-free delta
    await cdp.evaluate(`
      new Promise((resolve) => {
        localStorage.clear();
        const req = indexedDB.deleteDatabase('sorane-send-vault');
        req.onsuccess = req.onerror = req.onblocked = () => resolve(true);
      })
    `);
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      window.prompt = () => 'shared-handoff-pass-1234';
      const file = new File([${JSON.stringify(baseBackupJson)}], 'base-backup.json', { type: 'application/json' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.getElementById('input-onboard-import');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden') && document.getElementById('home-intake-list').textContent.includes('複数端末統合 避難所台帳')`);
    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden')`);
    await cdp.evaluate(`document.getElementById('tab-distribute').click()`);
    await cdp.waitFor(`!document.getElementById('panel-distribute').classList.contains('hidden')`);
    await cdp.evaluate(`
      document.getElementById('proxy-name').value = '配給 花子';
      document.getElementById('form-shelter-proxy').requestSubmit();
    `);
    await cdp.waitFor(`document.getElementById('modal-evac-pass').open`);
    await cdp.evaluate(`document.getElementById('modal-evac-pass').close()`);

    // Export key-free single-roster delta from Terminal B (Tab 3: Manage)
    await cdp.evaluate(`document.getElementById('tab-manage').click()`);
    await cdp.waitFor(`!document.getElementById('panel-manage').classList.contains('hidden')`);
    await cdp.evaluate(`
      window.__deltaBlobs = [];
      const origCreate = URL.createObjectURL.bind(URL);
      URL.createObjectURL = (blob) => {
        window.__deltaBlobs.push(blob);
        return origCreate(blob);
      };
      document.getElementById('manage-merge-pass').value = 'delta-transfer-pass-1234';
      document.getElementById('btn-manage-export-delta').click();
    `);
    await cdp.waitFor(`window.__deltaBlobs.length === 1`);
    const termBDeltaJson = await cdp.evaluate(`window.__deltaBlobs[0].text()`);

    // 3. Return to Terminal A state, merge Terminal B's key-free delta, verify lossless 3-evacuee union
    await cdp.evaluate(`
      new Promise((resolve) => {
        localStorage.clear();
        const req = indexedDB.deleteDatabase('sorane-send-vault');
        req.onsuccess = req.onerror = req.onblocked = () => resolve(true);
      })
    `);
    await cdp.send('Page.reload', { ignoreCache: false });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('form-onboard-create').classList.contains('hidden')`);
    await cdp.evaluate(`
      window.prompt = () => 'shared-handoff-pass-1234';
      const file = new File([${JSON.stringify(termABackupJson)}], 'term-a.json', { type: 'application/json' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.getElementById('input-onboard-import');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    await cdp.evaluate(`document.querySelector('#home-intake-list button.primary').click()`);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden') && document.getElementById('tab-responses-count').textContent.trim() === '2'`);

    // Merge Terminal B's delta in Tab 3: Manage
    await cdp.evaluate(`document.getElementById('tab-manage').click()`);
    await cdp.waitFor(`!document.getElementById('panel-manage').classList.contains('hidden')`);
    await cdp.evaluate(`(() => {
      document.getElementById('manage-merge-pass').value = 'delta-transfer-pass-1234';
      const file = new File([${JSON.stringify(termBDeltaJson)}], 'term-b-delta.json', { type: 'application/json' });
      const dt = new DataTransfer();
      dt.items.add(file);
      const input = document.getElementById('input-manage-merge');
      input.files = dt.files;
      input.dispatchEvent(new Event('change', { bubbles: true }));
    })()`);
    await cdp.waitFor(`document.getElementById('tab-responses-count').textContent.trim() === '3' && !document.getElementById('manage-merge-status').classList.contains('hidden')`);
    const mergeStatus = await cdp.evaluate(`document.getElementById('manage-merge-status').textContent`);
    assert.match(mergeStatus, /記録 1 件を追加/);
    assert.match(mergeStatus, /既存重複 1 件をスキップ/);

    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden')`);
    const mergedTableText = await cdp.evaluate(`document.getElementById('ws-entries-tbody').textContent`);
    assert.ok(mergedTableText.includes('共通 太郎'));
    assert.ok(mergedTableText.includes('正門 二郎'));
    assert.ok(mergedTableText.includes('配給 花子'));

    // 4. Offline -> Online recovery banner & one-click publish of offline-created ledger
    await cdp.send('Network.emulateNetworkConditions', {
      offline: true, latency: 0, downloadThroughput: 0, uploadThroughput: 0,
    });
    await cdp.evaluate(`window.dispatchEvent(new Event('offline'))`);
    await cdp.waitFor(`!document.getElementById('network-status-banner').classList.contains('hidden') && document.getElementById('network-banner-title').textContent.includes('オフライン')`);

    relayAvailable = true;
    await cdp.send('Network.emulateNetworkConditions', {
      offline: false, latency: 0, downloadThroughput: -1, uploadThroughput: -1,
    });
    await cdp.evaluate(`window.dispatchEvent(new Event('online'))`);
    await cdp.waitFor(`document.getElementById('network-banner-title').textContent.includes('通信が回復しました') && !document.getElementById('btn-network-retry').classList.contains('hidden')`);

    await cdp.evaluate(`document.getElementById('btn-network-retry').click()`);
    await cdp.waitFor(`document.getElementById('ws-pub-badge').textContent.includes('オンライン公開中') && document.getElementById('network-status-banner').classList.contains('hidden')`);

    assert.deepEqual(failedLocalAssets, [], `Unexpected HTTP >= 400 local asset responses: ${failedLocalAssets.join(', ')}`);
    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});

test('Real browser E2E: WCAG 2.1 AA automated accessibility audit across /app/ and /spot/', async (t) => {
  const chromeBin = findChromeBinary();
  if (!chromeBin) {
    t.skip('No Chromium/Chrome binary found (set CHROME_BIN to run browser E2E)');
    return;
  }
  assert.ok(existsSync(join(DIST_DIR, 'app', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');
  assert.ok(existsSync(join(DIST_DIR, 'spot', 'index.html')), 'Run `npm run build:site` before `npm run test:e2e`');

  const { server, origin } = await startStaticServer();
  const cdp = await launchChromeCdp(chromeBin);
  const exceptions = [];

  const auditScript = `(() => {
    const issues = [];
    const isVisible = (el) => {
      if (!el || el.nodeType !== 1) return false;
      for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
        if (cur.hidden || cur.classList?.contains('hidden')) return false;
        if (cur.tagName === 'DIALOG' && !cur.open) return false;
        if (cur.tagName === 'DETAILS' && !cur.open && !el.closest('summary')) return false;
        const st = getComputedStyle(cur);
        if (st.display === 'none' || st.visibility === 'hidden') return false;
      }
      const rect = el.getBoundingClientRect();
      return rect.width > 0 && rect.height > 0;
    };

    const parseRgba = (str) => {
      const m = String(str || '').match(/rgba?\\((\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?),\\s*(\\d+(?:\\.\\d+)?)(?:,\\s*(\\d+(?:\\.\\d+)?))?\\)/);
      if (!m) return null;
      return { r: Number(m[1]), g: Number(m[2]), b: Number(m[3]), a: m[4] === undefined ? 1 : Number(m[4]) };
    };
    const compositeOver = (fg, bg) => ({
      r: fg.r * fg.a + bg.r * (1 - fg.a),
      g: fg.g * fg.a + bg.g * (1 - fg.a),
      b: fg.b * fg.a + bg.b * (1 - fg.a),
      a: 1,
    });
    const effectiveBg = (el) => {
      const stack = [];
      for (let cur = el; cur && cur.nodeType === 1; cur = cur.parentElement) {
        const c = parseRgba(getComputedStyle(cur).backgroundColor);
        if (c && c.a > 0) stack.push(c);
      }
      let bg = { r: 255, g: 255, b: 255, a: 1 };
      for (let i = stack.length - 1; i >= 0; i--) bg = compositeOver(stack[i], bg);
      return bg;
    };
    const luminance = ({ r, g, b }) => {
      const ch = [r, g, b].map((v) => {
        const s = v / 255;
        return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
      });
      return 0.2126 * ch[0] + 0.7152 * ch[1] + 0.0722 * ch[2];
    };
    const contrastRatio = (fg, bg) => {
      const l1 = luminance(fg);
      const l2 = luminance(bg);
      return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
    };

    if (!document.documentElement.lang) issues.push('Missing html[lang]');
    const skip = document.querySelector('a.skip-link[href^="#"]');
    if (!skip) {
      issues.push('Missing skip-link anchor');
    } else {
      const targetId = skip.getAttribute('href').slice(1);
      if (!document.getElementById(targetId)) issues.push('Skip-link target #' + targetId + ' missing');
    }

    // Accessible names on all visible form controls
    for (const ctrl of document.querySelectorAll('input:not([type="hidden"]), select, textarea')) {
      if (!isVisible(ctrl)) continue;
      const ariaLabel = ctrl.getAttribute('aria-label')?.trim() || ctrl.getAttribute('aria-labelledby')?.trim() || ctrl.getAttribute('title')?.trim();
      const hasForLabel = ctrl.id && document.querySelector('label[for="' + CSS.escape(ctrl.id) + '"]');
      const hasParentLabel = Boolean(ctrl.closest('label'));
      if (!ariaLabel && !hasForLabel && !hasParentLabel) {
        issues.push('Unlabeled form control: ' + ctrl.tagName + '#' + (ctrl.id || '(no-id)'));
      }
    }

    // Accessible names on all visible buttons and links
    for (const el of document.querySelectorAll('button, a[href]')) {
      if (!isVisible(el)) continue;
      const label = (el.getAttribute('aria-label') || el.textContent || '').trim();
      if (!label) issues.push('Unlabeled interactive element: ' + el.tagName + '#' + (el.id || '(no-id)'));
    }

    // ARIA role/attribute conformance
    for (const rg of document.querySelectorAll('[role="radiogroup"]')) {
      if (rg.querySelector('[aria-pressed]')) {
        issues.push('Invalid ARIA: aria-pressed button inside role="radiogroup"');
      }
    }
    for (const tab of document.querySelectorAll('[role="tab"]')) {
      if (!tab.hasAttribute('aria-selected') || !tab.hasAttribute('aria-controls')) {
        issues.push('Incomplete role="tab" ARIA attributes on #' + tab.id);
      }
    }

    // WCAG 2.1 AA contrast check on visible text-bearing elements
    const contrastCandidates = document.querySelectorAll('h1, h2, h3, p, button, a, label, th, td, strong, .pill, .badge, .hint, .scenario-badge');
    for (const el of contrastCandidates) {
      if (!isVisible(el) || el.classList.contains('skip-link')) continue;
      const directText = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent.trim()).join('');
      if (!directText) continue;
      const st = getComputedStyle(el);
      if (Number(st.opacity) < 1 || el.disabled) continue;
      const fgRaw = parseRgba(st.color);
      if (!fgRaw) continue;
      const bg = effectiveBg(el);
      const fg = compositeOver(fgRaw, bg);
      const ratio = contrastRatio(fg, bg);
      const fontSizePx = parseFloat(st.fontSize) || 16;
      const fontWeight = parseInt(st.fontWeight, 10) || 400;
      const isLarge = fontSizePx >= 24 || (fontSizePx >= 18.66 && fontWeight >= 700);
      const minRatio = isLarge ? 3.0 : 4.5;
      if (ratio < minRatio) {
        issues.push('Low contrast (' + ratio.toFixed(2) + ' < ' + minRatio + ') on ' + el.tagName + '#' + (el.id || el.className) + ' "' + directText.slice(0, 24) + '"');
      }
    }

    return issues;
  })()`;

  try {
    await cdp.send('Page.enable');
    await cdp.send('Runtime.enable');
    cdp.on('Runtime.exceptionThrown', (params) => {
      exceptions.push(params.exceptionDetails?.exception?.description || params.exceptionDetails?.text || 'unknown');
    });

    // 1. Audit /app/ onboarding screen
    await cdp.send('Page.navigate', { url: `${origin}/app/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('view-onboarding').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ onboarding');

    // 2. Onboard and audit Home screen
    await cdp.evaluate(`
      document.getElementById('onboard-name').value = 'WCAG 監査窓口';
      document.getElementById('onboard-passphrase').value = 'wcag-audit-passphrase-1234';
      document.getElementById('form-onboard-create').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('app-shell').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ home');

    // 3. Audit Create screen
    await cdp.evaluate(`document.querySelector('[data-start-preset="shelter"]').click()`);
    await cdp.waitFor(`!document.getElementById('view-create').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ create view');

    // 4. Create ledger and audit Workspace tabs + WAI-ARIA keyboard navigation
    await cdp.evaluate(`
      document.getElementById('create-title').value = 'WCAG 検証台帳';
      document.getElementById('form-create-intake').requestSubmit();
    `);
    await cdp.waitFor(`!document.getElementById('view-workspace').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ workspace distribute tab');

    // Keyboard tab navigation (ArrowRight -> responses, ArrowRight -> manage, Home -> distribute)
    const navResult = await cdp.evaluate(`(() => {
      const dist = document.getElementById('tab-distribute');
      dist.focus();
      dist.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      const afterFirst = {
        activeId: document.activeElement?.id,
        selected: document.getElementById('tab-responses').getAttribute('aria-selected'),
        tabIndex: document.getElementById('tab-responses').getAttribute('tabindex'),
      };
      document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      const afterSecond = {
        activeId: document.activeElement?.id,
        selected: document.getElementById('tab-manage').getAttribute('aria-selected'),
      };
      document.activeElement.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
      const afterHome = {
        activeId: document.activeElement?.id,
        selected: document.getElementById('tab-distribute').getAttribute('aria-selected'),
      };
      return { afterFirst, afterSecond, afterHome };
    })()`);
    assert.equal(navResult.afterFirst.activeId, 'tab-responses');
    assert.equal(navResult.afterFirst.selected, 'true');
    assert.equal(navResult.afterFirst.tabIndex, '0');
    assert.equal(navResult.afterSecond.activeId, 'tab-manage');
    assert.equal(navResult.afterSecond.selected, 'true');
    assert.equal(navResult.afterHome.activeId, 'tab-distribute');
    assert.equal(navResult.afterHome.selected, 'true');

    // Audit Responses tab and Manage tab
    await cdp.evaluate(`document.getElementById('tab-responses').click()`);
    await cdp.waitFor(`!document.getElementById('panel-responses').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ workspace responses tab');

    await cdp.evaluate(`document.getElementById('tab-manage').click()`);
    await cdp.waitFor(`!document.getElementById('panel-manage').classList.contains('hidden')`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ workspace manage tab');

    // Audit Settings modal
    await cdp.evaluate(`document.getElementById('btn-top-settings').click()`);
    await cdp.waitFor(`document.getElementById('modal-settings').open`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /app/ settings modal');
    await cdp.evaluate(`document.getElementById('modal-settings').close()`);

    // 5. Audit /spot/ intake page
    await cdp.send('Page.navigate', { url: `${origin}/spot/` });
    await cdp.waitFor(`document.readyState === 'complete' && !document.getElementById('invitation-panel').hidden`);
    assert.deepEqual(await cdp.evaluate(auditScript), [], 'WCAG 2.1 AA issues on /spot/ invitation page');

    assert.deepEqual(exceptions, [], `Unexpected browser JS exceptions: ${exceptions.join('; ')}`);
  } finally {
    await cdp.close();
    server.closeAllConnections?.();
    server.close();
  }
});




