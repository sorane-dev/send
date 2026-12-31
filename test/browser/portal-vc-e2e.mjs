// SPDX-License-Identifier: MIT OR Apache-2.0
// Real end-to-end Playwright test for WP-B1 (/app/ Portal Publisher UI) and
// WP-B2 (/app/ SD-JWT VC issuance -> /app/guide/ cryptographic Wallet import ->
// minimal selective-disclosure VC reuse in a second procedure) with ZERO demo seeds.

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../../worker/online-forms.js';

const publicOrigin = 'https://send.sorane.dev';
const dist = new URL('../../dist/', import.meta.url);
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

const RISAI_SIMPLE_PROCEDURE_MD = `---
schema: sorane.procedure.template.v1
id: risai-cert-intake-v1
version: "1.0.0"
title: 罹災証明書 交付申請（実循環E2E）
category: municipal_disaster
issuer_role: municipal_disaster_desk

applicant_guide:
  overview: 住家被害に対する罹災証明書の交付を申請します。
  purpose: 被害認定および罹災証明 VC の交付に使用します。
  instructions: 氏名と被災住家の所在地を入力して送信してください。

intake_fields:
  - id: full_name
    label: 申請者氏名
    type: text
    required: true
    dedup_key: true
  - id: pre_disaster_address
    label: 被災住家の所在地
    type: text
    required: true

review_fields:
  - id: certificate_no
    label: 交付番号
    type: text
    required: true
  - id: issuing_municipality
    label: 発行自治体
    type: text
    required: true
  - id: damage_level
    label: 被害の程度
    type: select
    options: [全壊, 大規模半壊, 中規模半壊, 半壊, 準半壊, 準半壊に至らない（一部損壊）]
    required: true

workflow:
  initial_status: pending
  issue_allowed_statuses: [active]
  auto_revoke_on_statuses: [removed]
  require_hitl_for_issue: true
  allow_reinspection_supersede: false

credential:
  template_id: risai-certificate-v1
  formats: [dc+sd-jwt]
  validity_days: 365
  mdoc:
    doctype: dev.sorane.disaster-certificate.1
    namespace: dev.sorane.disaster-certificate.1
  sd_jwt:
    vct: https://send.sorane.dev/vct/disaster-certificate/v1
  claims:
    - name: certificate_no
      source_field: certificate_no
      selective_disclosure: false
    - name: issuing_municipality
      source_field: issuing_municipality
      selective_disclosure: false
    - name: damage_level
      source_field: damage_level
      selective_disclosure: true
    - name: holder_name
      source_field: full_name
      selective_disclosure: true
    - name: dwelling_address
      source_field: pre_disaster_address
      selective_disclosure: true
---

# 罹災証明書 交付申請（実循環E2E）
`;

async function startHarness(t) {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();

  const server = createServer(async (req, res) => {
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

  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  t.after(() => browser.close());

  async function newIsolatedPage() {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 900 },
      acceptDownloads: true,
    });
    await context.addInitScript((relayOrigin) => {
      // Force passphrase onboarding fallback in headless Chromium (no virtual WebAuthn PRF)
      Object.defineProperty(navigator, 'credentials', {
        configurable: true,
        value: undefined,
      });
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
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));
    page.setDefaultTimeout(15_000);
    return { context, page, errors };
  }

  return { origin, newIsolatedPage };
}

test('WP-B1 & WP-B2 E2E: /app/ portal publish -> /app/guide/ apply -> /app/ SD-JWT VC issue -> Wallet import -> minimal VC reuse', async (t) => {
  const { origin, newIsolatedPage } = await startHarness(t);
  const organizer = await newIsolatedPage();
  const applicant = await newIsolatedPage();

  const benefitMd = await readFile(
    new URL('../../docs/templates/disaster-relief-benefit.procedure.md', import.meta.url),
    'utf8',
  );

  // -------------------------------------------------------------------------
  // 1. Organizer onboarding on /app/
  // -------------------------------------------------------------------------
  await organizer.page.goto(`${origin}/app/`);
  await organizer.page.locator('#onboard-name').fill('モデル市 災害対策課');
  await organizer.page.locator('#onboard-advanced summary').click();
  await organizer.page.locator('#onboard-passphrase').fill('organizer-passphrase-2026');
  await organizer.page.locator('#btn-onboard-start').click();
  await organizer.page.locator('#view-home').waitFor({ state: 'visible' });

  // Helper: create an intake in /app/ by importing a .procedure.md
  async function createIntakeFromMarkdown(filename, markdown) {
    const startBtn = organizer.page.locator('[data-start-preset="application"]:visible').first();
    await startBtn.click();
    await organizer.page.locator('#view-create').waitFor({ state: 'visible' });
    const importDetails = organizer.page.locator('#form-create-intake details', { hasText: '.procedure.md' });
    if ((await importDetails.getAttribute('open')) === null) {
      await importDetails.locator('summary').click();
    }
    await organizer.page.locator('#create-import-md').setInputFiles({
      name: filename,
      mimeType: 'text/markdown',
      buffer: Buffer.from(markdown, 'utf8'),
    });
    await organizer.page.locator('#create-import-status').filter({ hasText: '読み込み済み:' }).waitFor();
    await organizer.page.locator('#btn-create-submit').click();
    await organizer.page.locator('#view-workspace').waitFor({ state: 'visible' });
    await organizer.page.locator('#btn-ws-back').click();
    await organizer.page.locator('#view-home').waitFor({ state: 'visible' });
  }

  await createIntakeFromMarkdown('risai-cert-intake.procedure.md', RISAI_SIMPLE_PROCEDURE_MD);
  await createIntakeFromMarkdown('disaster-relief-benefit.procedure.md', benefitMd);

  // -------------------------------------------------------------------------
  // 2. Organizer publishes a signed ProcedurePortalV1 via Portal Publisher UI
  // -------------------------------------------------------------------------
  await organizer.page.locator('#home-portals-section').waitFor({ state: 'visible' });
  await organizer.page.locator('#btn-portal-new').click();
  await organizer.page.locator('#modal-portal-editor').waitFor({ state: 'visible' });

  await organizer.page.locator('#portal-title').fill('モデル市 罹災・支援 統合窓口');
  await organizer.page.locator('#portal-faq-list .portal-faq-q').first().fill('罹災証明書を受け取ったあとはどうすればいいですか？');
  await organizer.page.locator('#portal-faq-list .portal-faq-a').first().fill('交付された .sorane-vc.json をウォレットに取り込み、被災者支援・減免申請の添付欄から提出できます。');
  await organizer.page.locator('#portal-faq-list .portal-faq-kw').first().fill('罹災証明, 支援金, 減免, ウォレット');

  await organizer.page.locator('#btn-portal-publish').click();
  await organizer.page.locator('#portal-publish-result').waitFor({ state: 'visible' });
  const publishedPortalUrl = await organizer.page.locator('#portal-published-url').inputValue();
  assert.match(publishedPortalUrl, /\/app\/guide\/#[A-Za-z0-9_-]{86}$/);

  await organizer.page.locator('#modal-portal-editor [data-close="modal-portal-editor"]').first().click();
  await organizer.page.locator('#home-portal-list .portal-card').filter({ hasText: 'モデル市 罹災・支援 統合窓口' }).waitFor();

  // -------------------------------------------------------------------------
  // 3. Applicant opens the live signed portal URL (zero demo seed!) and submits Procedure 1
  // -------------------------------------------------------------------------
  await applicant.page.goto(publishedPortalUrl);
  await applicant.page.locator('#guide-portal-title').filter({ hasText: 'モデル市 罹災・支援 統合窓口' }).waitFor();
  assert.equal(await applicant.page.locator('#demo-banner').isVisible(), false);

  await applicant.page.locator('#guide-input').fill('罹災証明書を申請したい');
  await applicant.page.locator('#btn-send').click();
  await applicant.page.locator('.guide-card-faq').filter({ hasText: '.sorane-vc.json' }).waitFor();

  const startProc1Btn = applicant.page.locator('.guide-card-rec', { hasText: '罹災証明書 交付申請（実循環E2E）' })
    .getByRole('button', { name: 'チャットで申請を始める' });
  await startProc1Btn.click();

  await applicant.page.locator('.guide-field-box input[type="text"]').last().fill('鈴木 一郎');
  await applicant.page.locator('.guide-field-box button[type="submit"]').last().click();

  await applicant.page.locator('.guide-field-box input[type="text"]').last().fill('モデル市中央3-4-5');
  await applicant.page.locator('.guide-field-box button[type="submit"]').last().click();

  await applicant.page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await applicant.page.locator('.guide-card-receipt').first().waitFor();

  // -------------------------------------------------------------------------
  // 4. Organizer collects Procedure 1 in /app/, approves, and issues REAL SD-JWT VC
  // -------------------------------------------------------------------------
  await organizer.page.locator('#home-intake-list .intake-card', { hasText: '罹災証明書 交付申請（実循環E2E）' })
    .getByRole('button', { name: '開く' }).click();
  await organizer.page.locator('#view-workspace').waitFor({ state: 'visible' });
  await organizer.page.locator('#btn-ws-refresh').click();
  await organizer.page.locator('#tab-responses').click();
  await organizer.page.locator('#ws-entries-tbody tr').filter({ hasText: '鈴木 一郎' }).waitFor();

  await organizer.page.locator('#ws-entries-tbody tr', { hasText: '鈴木 一郎' })
    .getByRole('button', { name: '詳細' }).click();
  await organizer.page.locator('#modal-entry-detail').waitFor({ state: 'visible' });

  // Approve entry -> fill review fields -> issue signed SD-JWT VC
  await organizer.page.locator('#btn-detail-approve-for-vc').click();
  await organizer.page.locator('#vc-review-field-damage_level').selectOption('半壊');
  await organizer.page.locator('#vc-review-field-certificate_no').fill('R8-REAL-2026');
  await organizer.page.locator('#btn-detail-issue-vc').click();
  await organizer.page.locator('#btn-detail-download-vc').waitFor({ state: 'visible' });

  const [download] = await Promise.all([
    organizer.page.waitForEvent('download'),
    organizer.page.locator('#btn-detail-download-vc').click(),
  ]);
  const vcPath = await download.path();
  assert.ok(vcPath, 'Expected downloaded .sorane-vc.json file');
  const vcJsonText = await readFile(vcPath, 'utf8');
  const vcArtifact = JSON.parse(vcJsonText);
  assert.equal(vcArtifact.schema, 'sorane.issued-credential.v1');
  assert.equal(vcArtifact.vct, 'https://send.sorane.dev/vct/disaster-certificate/v1');
  assert.equal(vcArtifact.claims.damage_level, '半壊');
  assert.equal(vcArtifact.claims.certificate_no, 'R8-REAL-2026');
  assert.ok(vcArtifact.sd_jwt.includes('~'));

  // -------------------------------------------------------------------------
  // 5. Applicant imports tampered VC (rejected) then REAL VC into Wallet and reuses it in Procedure 2
  // -------------------------------------------------------------------------
  applicant.page.on('dialog', async (dialog) => {
    await dialog.accept('applicant-wallet-pass');
  });

  // 5a. Fail-closed tamper check
  const tampered = { ...vcArtifact, sd_jwt: `${vcArtifact.sd_jwt.slice(0, 20)}X${vcArtifact.sd_jwt.slice(21)}` };
  await applicant.page.locator('#input-import-vc').setInputFiles({
    name: 'tampered.sorane-vc.json',
    mimeType: 'application/json',
    buffer: Buffer.from(JSON.stringify(tampered), 'utf8'),
  });
  await applicant.page.locator('#guide-status').filter({ hasText: '取り込みに失敗しました' }).waitFor();

  // 5b. Import authentic ES256-signed SD-JWT VC
  await applicant.page.locator('#input-import-vc').setInputFiles({
    name: 'risai-real.sorane-vc.json',
    mimeType: 'application/json',
    buffer: Buffer.from(vcJsonText, 'utf8'),
  });
  await applicant.page.locator('#guide-status').filter({ hasText: '署名を検証し、端末内ウォレットへ保存しました' }).waitFor();

  // Continue seamlessly to Procedure 2: disaster-relief-benefit-v1
  await applicant.page.getByRole('button', { name: /続けて「被災者支援・減免申請/ }).last().click();
  await applicant.page.locator('.guide-card-disclosure').filter({ hasText: '共通項目の引き継ぎ確認' }).waitFor();
  await applicant.page.getByRole('button', { name: '選んだ項目を引き継ぐ' }).last().click();

  // birth_date (optional) -> skip
  await applicant.page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();

  // contact_phone
  await applicant.page.locator('.guide-field-box input[type="text"]').last().fill('090-1234-5678');
  await applicant.page.locator('.guide-field-box button[type="submit"]').last().click();

  // disaster_certificate field -> MUST detect our imported real SD-JWT VC!
  await applicant.page.getByRole('button', { name: '🪪 ウォレットの証明書を添付' }).last().click();
  const disclosureCard = applicant.page.locator('.guide-card-disclosure').filter({ hasText: 'デジタル証明書の添付確認' }).last();
  await disclosureCard.locator('input[type="password"]').fill('applicant-wallet-pass');
  // Leave optional claims unchecked to verify RFC 9901 minimal selective disclosure!
  await disclosureCard.getByRole('button', { name: 'この証明書を添付する' }).click();

  // relief_programs (multiselect)
  await applicant.page.locator('.guide-field-box').last().locator('input[type="checkbox"]').first().check();
  await applicant.page.locator('.guide-field-box button[type="submit"]').last().click();

  // remarks (optional) -> skip
  await applicant.page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();

  // Approve & send encrypted submission for Procedure 2
  await applicant.page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await applicant.page.locator('.guide-card-receipt').nth(1).waitFor();

  // -------------------------------------------------------------------------
  // 6. Organizer verifies Procedure 2 submission arrived with real SD-JWT VC attachment
  // -------------------------------------------------------------------------
  await organizer.page.locator('#modal-entry-detail [data-close="modal-entry-detail"]').first().click();
  await organizer.page.locator('#btn-ws-back').click();
  await organizer.page.locator('#home-intake-list .intake-card', { hasText: '被災者支援・減免申請' })
    .getByRole('button', { name: '開く' }).click();
  await organizer.page.locator('#btn-ws-refresh').click();
  await organizer.page.locator('#tab-responses').click();
  await organizer.page.locator('#ws-entries-tbody tr').filter({ hasText: '鈴木 一郎' }).waitFor();
  await organizer.page.locator('#ws-entries-tbody tr', { hasText: '鈴木 一郎' })
    .getByRole('button', { name: '詳細' }).click();
  await organizer.page.locator('#detail-fields').filter({ hasText: 'R8-REAL-2026' }).waitFor();
  await organizer.page.locator('#detail-fields').filter({ hasText: '半壊' }).waitFor();

  assert.deepEqual(organizer.errors, []);
  assert.deepEqual(applicant.errors, []);
});
