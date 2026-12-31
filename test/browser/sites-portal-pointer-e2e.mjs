// SPDX-License-Identifier: MIT OR Apache-2.0
// Real two-origin Chromium E2E test for `sorane-dev/sites` x `sorane-dev/send`:
// - Static `sites` origin serves signed `/.well-known/sorane-portal.json` + `/data/faq.json`
//   with `Access-Control-Allow-Origin: *` and `Cross-Origin-Resource-Policy: cross-origin`
// - `send` origin serves `/app/guide/#site=<host>:<port>&owner=<ownerHash>` + delivery relay
// - Verifies seq 1 initial cross-origin load -> seq 2 upgrade -> seq 2->1 rollback rejection
//   -> tampered proof fail-closed rejection.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { once } from 'node:events';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { extname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import { chromium } from 'playwright-core';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../../protocol/delivery-envelope.js';
import { publishOnlineForm } from '../../protocol/online-form.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../../worker/online-forms.js';

const execFileAsync = promisify(execFile);
const publicOrigin = 'https://send.sorane.dev';
const dist = new URL('../../dist/', import.meta.url);
const PACKER_PATH = resolve('scripts/pack-procedure-portal.mjs');
const RISAI_TEMPLATE_PATH = resolve('docs/templates/risai-shomei-field.procedure.md');
const mimeTypes = {
  '.html': 'text/html',
  '.js': 'text/javascript',
  '.mjs': 'text/javascript',
  '.css': 'text/css',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.wasm': 'application/wasm',
  '.woff2': 'font/woff2',
  '.md': 'text/markdown; charset=utf-8',
};

test('sites x send cross-origin E2E: .well-known/sorane-portal.json seq 1 -> seq 2 upgrade -> rollback rejection -> tamper rejection', async (t) => {
  const workDir = mkdtempSync(join(tmpdir(), 'sorane-sites-portal-e2e-'));
  t.after(() => rmSync(workDir, { recursive: true, force: true }));

  // 1. Static `sorane-dev/sites` server (distinct origin) serving pointer + faq.json with exact CORS/CORP headers
  const siteState = {
    pointerJson: '{}',
    faqJson: '{}',
  };
  const siteServer = createServer((req, res) => {
    const { pathname } = new URL(req.url, 'http://127.0.0.1');
    const corsHeaders = {
      'content-type': 'application/json; charset=utf-8',
      'access-control-allow-origin': '*',
      'cross-origin-resource-policy': 'cross-origin',
      'cache-control': 'no-store',
    };
    if (pathname === '/.well-known/sorane-portal.json') {
      res.writeHead(200, corsHeaders);
      res.end(siteState.pointerJson);
      return;
    }
    if (pathname === '/data/faq.json') {
      res.writeHead(200, corsHeaders);
      res.end(siteState.faqJson);
      return;
    }
    res.writeHead(404).end();
  });
  siteServer.listen(0, '127.0.0.1');
  await once(siteServer, 'listening');
  t.after(() => new Promise((r) => siteServer.close(r)));
  const siteHost = `127.0.0.1:${siteServer.address().port}`;

  // 2. `sorane-dev/send` origin serving dist/ + in-memory delivery relay
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const sendServer = createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, publicOrigin);
      if (pathname.startsWith('/api/delivery/v1/')) {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = chunks.length ? Buffer.concat(chunks) : undefined;
        const relayReq = new Request(new URL(req.url, publicOrigin), {
          method: req.method,
          headers: req.headers,
          body,
        });
        const relayRes = await dispatchDeliveryRelay(relayReq, store, { onlineForms });
        res.writeHead(relayRes.status, Object.fromEntries(relayRes.headers));
        res.end(Buffer.from(await relayRes.arrayBuffer()));
        return;
      }
      const rel = pathname.slice(1) + (pathname.endsWith('/') ? 'index.html' : '');
      const data = await readFile(new URL(rel, dist));
      res.writeHead(200, { 'content-type': mimeTypes[extname(rel)] ?? 'application/octet-stream' });
      res.end(data);
    } catch (error) {
      res.writeHead(error.code === 'ENOENT' ? 404 : 500).end();
    }
  });
  sendServer.listen(0, '127.0.0.1');
  await once(sendServer, 'listening');
  t.after(() => new Promise((r) => sendServer.close(r)));
  const sendOrigin = `http://127.0.0.1:${sendServer.address().port}`;

  const relayFetch = async (url, init) => {
    const target = new URL(url, publicOrigin);
    const local = new URL(target.pathname + target.search, sendOrigin);
    return fetch(local, init);
  };

  // 3. Organizer key + portal config + pack seq 1 and seq 2 using scripts/pack-procedure-portal.mjs
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair('#enc-general');
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const ownerHash = await keyHashFromDid(organizerDid);
  const keyPath = join(workDir, 'organizer-key.json');
  writeFileSync(keyPath, JSON.stringify({ signing, encryption }), 'utf8');

  const portalJsonPath = join(workDir, 'portal.json');
  writeFileSync(portalJsonPath, JSON.stringify({
    portal_id: 'model-city-portal',
    version: '1.0.0',
    title: 'モデル市 公式手続き窓口（sites 連携）',
    organizer_name: 'モデル市 DX 推進課',
    welcome_message: 'sites の公開 FAQ と連動した手続き案内窓口です。',
    quick_prompts: ['罹災証明書'],
    fallback_guidance: {
      out_of_scope_message: 'この窓口の対象外です。',
      external_faq_url: `http://${siteHost}/data/faq.json`,
    },
    triage_questions: [],
    procedures: [{
      procedure_id: 'risai-shomei-field-v2',
      title: '罹災証明書 交付申請',
      summary: '被災住家の被害認定および罹災証明書の発行を申請します。',
      triggers: ['罹災証明', 'りさい', '被害'],
      match_reason: '罹災証明書の交付申請に該当します。',
    }],
  }, null, 2), 'utf8');

  async function packAndPublish(seq, faqAnswer) {
    const faqPath = join(workDir, `faq-seq-${seq}.json`);
    const outDir = join(workDir, `out-seq-${seq}`);
    const pointerPath = join(workDir, `pointer-seq-${seq}.json`);
    const faqPayload = {
      schema: 'sorane.faq.v1',
      version: `seq-${seq}`,
      entries: [{
        page: '罹災証明書の申請',
        question: '罹災証明書はどこで申請できますか？',
        answer: faqAnswer,
        url: `https://city.example.jp/faq/risai.html#seq-${seq}`,
        lang: 'ja',
        updated: '2026-12-30',
        keywords: ['罹災証明', '申請', '窓口'],
        related_procedure_ids: ['risai-shomei-field-v2'],
      }],
    };
    const faqJson = JSON.stringify(faqPayload, null, 2);
    writeFileSync(faqPath, faqJson, 'utf8');

    await execFileAsync(process.execPath, [
      PACKER_PATH,
      '--portal', portalJsonPath,
      '--procedures', RISAI_TEMPLATE_PATH,
      '--faq-json', faqPath,
      '--key', keyPath,
      '--relay-url', `${publicOrigin}/api/delivery/v1`,
      '--out-dir', outDir,
      '--out-pointer', pointerPath,
      '--seq', String(seq),
    ]);

    const bundle = JSON.parse(readFileSync(join(outDir, 'portal-bundle.json'), 'utf8'));
    const pointerJson = readFileSync(pointerPath, 'utf8');
    if (seq === 1) {
      const publishedManifestRes = await relayFetch(`${publicOrigin}/api/delivery/v1/manifests/${ownerHash}`, {
        method: 'PUT',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(bundle.manifest),
      });
      assert.ok(publishedManifestRes.ok, `Manifest publish failed: ${publishedManifestRes.status}`);
    }

    const portalId = await publishOnlineForm(
      `${publicOrigin}/api/delivery/v1`,
      bundle.signed_portal_token,
      signing,
      ownerHash,
      relayFetch,
    );
    assert.equal(portalId, bundle.portal_id);
    return { pointerJson, faqJson, pointer: JSON.parse(pointerJson) };
  }

  const seq1 = await packAndPublish(1, 'SEQ1_INITIAL_ANSWER: オンライン窓口から24時間申請できます。');
  const seq2 = await packAndPublish(2, 'SEQ2_UPDATED_ANSWER: 改定後は本人確認なしで下書き保存できます。');

  // 4. Launch Chromium and verify real cross-origin fetch + anti-rollback + tamper rejection
  const browser = await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  t.after(() => browser.close());

  async function newContextAndPage() {
    const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
    await context.addInitScript((relayOrigin) => {
      const nativeFetch = window.fetch.bind(window);
      window.fetch = (input, init) => {
        const target = new URL(input instanceof Request ? input.url : input, location.href);
        if (target.origin !== relayOrigin || !target.pathname.startsWith('/api/delivery/v1/')) {
          return nativeFetch(input, init);
        }
        const local = new URL(target.pathname + target.search, location.origin);
        return nativeFetch(input instanceof Request ? new Request(local, input) : local, init);
      };
    }, publicOrigin);
    await context.route('https://**/*', (route) => route.abort());
    const page = await context.newPage();
    page.setDefaultTimeout(15_000);
    return { context, page };
  }

  const guideUrl = `${sendOrigin}/app/guide/#site=${siteHost}&owner=${ownerHash}`;

  // 4a. Load seq: 1 cross-origin
  siteState.pointerJson = seq1.pointerJson;
  siteState.faqJson = seq1.faqJson;
  const user = await newContextAndPage();
  const userErrors = [];
  user.page.on('pageerror', (e) => userErrors.push(e.message));

  await user.page.goto(guideUrl);
  await user.page.locator('#guide-portal-title').filter({ hasText: 'モデル市 公式手続き窓口（sites 連携）' }).waitFor();
  assert.equal(await user.page.locator('#demo-banner').isVisible(), false);
  await user.page.locator('#guide-input').fill('罹災証明書を申請したい');
  await user.page.locator('#btn-send').click();
  await user.page.locator('.guide-card-faq').filter({ hasText: 'SEQ1_INITIAL_ANSWER' }).waitFor();

  // 4b. Upgrade pointer to seq: 2 and reload
  siteState.pointerJson = seq2.pointerJson;
  siteState.faqJson = seq2.faqJson;
  await user.page.reload();
  await user.page.locator('#guide-portal-title').filter({ hasText: 'モデル市 公式手続き窓口（sites 連携）' }).waitFor();
  await user.page.locator('#guide-input').fill('罹災証明書を申請したい');
  await user.page.locator('#btn-send').click();
  await user.page.locator('.guide-card-faq').filter({ hasText: 'SEQ2_UPDATED_ANSWER' }).waitFor();

  // 4c. Rollback attack: swap pointer back to seq: 1 and reload in SAME browser context
  siteState.pointerJson = seq1.pointerJson;
  siteState.faqJson = seq1.faqJson;
  await user.page.reload();
  await user.page.locator('#guide-status').filter({ hasText: /巻き戻っているため拒否|rollback/i }).waitFor();
  const titleAfterRollback = await user.page.locator('#guide-portal-title').textContent();
  assert.equal(titleAfterRollback?.includes('モデル市 公式手続き窓口'), false);
  assert.deepEqual(userErrors, []);

  // 4d. Tampered proof test in fresh context
  const tamperedProof = `${seq2.pointer.proof.slice(0, -2)}${seq2.pointer.proof.endsWith('AA') ? 'BB' : 'AA'}`;
  siteState.pointerJson = JSON.stringify({ ...seq2.pointer, proof: tamperedProof });
  const fresh = await newContextAndPage();
  await fresh.page.goto(guideUrl);
  await fresh.page.locator('#guide-status').filter({ hasText: /失敗|署名|検証|不正|拒否|signature|COSE|invalid|failed/i }).waitFor();
  const titleAfterTamper = await fresh.page.locator('#guide-portal-title').textContent();
  assert.equal(titleAfterTamper?.includes('モデル市 公式手続き窓口'), false);
});
