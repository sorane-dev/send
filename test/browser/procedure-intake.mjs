// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { mergeBrowserLineCoverage } from './coverage.mjs';

const publicOrigin = 'https://send.sorane.dev';
const dist = new URL('../../dist/', import.meta.url);
const sample = new URL('../../docs/templates/site-entry.procedure.md', import.meta.url);
const types = {
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.wasm': 'application/wasm',
};

test('a mobile applicant can revise and approve a response before it reaches the roster', { timeout: 90_000 }, async (t) => {
  const store = createMemoryDeliveryRelayStore();
  const submissions = [];
  const server = createServer(async (request, response) => {
    try {
      const { pathname } = new URL(request.url, publicOrigin);
      if (pathname.startsWith('/api/delivery/v1/')) {
        const chunks = [];
        for await (const chunk of request) chunks.push(chunk);
        const body = chunks.length ? Buffer.concat(chunks) : undefined;
        if (request.method === 'POST' && pathname === '/api/delivery/v1/submit') {
          submissions.push(body);
          if (submissions.length === 1) {
            response.writeHead(503).end();
            return;
          }
        }
        const relayRequest = new Request(new URL(request.url, publicOrigin), {
          method: request.method, headers: request.headers, body,
        });
        const result = await dispatchDeliveryRelay(relayRequest, store);
        response.writeHead(result.status, Object.fromEntries(result.headers));
        response.end(Buffer.from(await result.arrayBuffer()));
        return;
      }
      const relativePath = pathname.slice(1) + (pathname.endsWith('/') ? 'index.html' : '');
      const asset = await readFile(new URL(relativePath, dist));
      response.writeHead(200, { 'content-type': types[extname(relativePath)] ?? 'application/octet-stream' });
      response.end(asset);
    } catch (error) {
      response.writeHead(error.code === 'ENOENT' ? 404 : 500).end();
    }
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const browser = await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  const pageErrors = [];
  const lcovPath = process.env.SEND_BROWSER_LCOV;
  try {
    async function openPage(options) {
      const context = await browser.newContext(options);
      await context.route('https://**/*', async (route) => {
        const { origin: target, pathname, search } = new URL(route.request().url());
        if (target !== publicOrigin || !pathname.startsWith('/api/delivery/v1/')) return route.abort();
        await route.fulfill({ response: await route.fetch({ url: origin + pathname + search }) });
      });
      const page = await context.newPage();
      page.on('pageerror', (error) => pageErrors.push(error.message));
      page.setDefaultTimeout(12_000);
      if (lcovPath) await page.coverage.startJSCoverage({ resetOnNavigation: false });
      return page;
    }

    const owner = await openPage();
    await owner.goto(origin + '/app/#procedure-template');
    await owner.locator('#onboard-name').fill('テスト受付');
    await owner.locator('#onboard-vault-passphrase').fill('local synthetic test passphrase');
    await owner.locator('#btn-start').click();
    await owner.locator('#procedure-file').waitFor();
    await owner.locator('#procedure-file').setInputFiles({
      name: 'site-entry.procedure.md', mimeType: 'text/markdown', buffer: await readFile(sample),
    });
    const preview = owner.locator('#procedure-preview');
    await preview.getByText('添付の受け取りや締切による受付停止が必須', { exact: false }).waitFor();
    await preview.locator('summary').filter({ hasText: '申請者として試す' }).click();
    await preview.getByText('修了記録に記載されている氏名', { exact: false }).waitFor();
    await owner.locator('#btn-procedure-install').click();
    await owner.locator('#procedure-import-status').getByText('申請台帳に登録しました', { exact: false }).waitFor();
    await owner.locator('#btn-roster-gen-qr').click();
    const publishedCode = owner.locator('#roster-organizer-code');
    await publishedCode.waitFor();
    const code = await publishedCode.textContent();
    assert.match(code, /^[A-Z0-9_-]{8}-[A-Z0-9_-]{8}$/);
    const link = await owner.locator('#link-roster-spot-open').getAttribute('href');

    const applicant = await openPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
    await applicant.goto(new URL(link, owner.url()).href);
    await applicant.locator('#organizer-fingerprint').getByText(code, { exact: false }).waitFor();
    await applicant.locator('#invitation-form button[type=submit]').click();
    await applicant.getByRole('button', { name: '必要書類', exact: true }).click();
    await applicant.locator('#chat-log').getByText('お手元の修了記録で', { exact: false }).waitFor();
    await applicant.getByRole('button', { name: 'この項目の書き方' }).click();
    await applicant.locator('#chat-log').getByText('修了記録に記載されている氏名', { exact: false }).waitFor();
    await applicant.locator('#chat-next').click();
    await applicant.locator('#status').getByText('「申請者氏名」を入力してください。').waitFor();
    await applicant.locator('#chat-answer-applicant_name').fill('試験 花子');
    await applicant.locator('#chat-next').click();
    await applicant.locator('#chat-answer-training_name').selectOption('入構基礎研修');
    await applicant.locator('#chat-next').click();
    await applicant.locator('#chat-answer-completion_date').fill('2026-12-01');
    await applicant.locator('#mode-form').click();
    assert.equal(await applicant.locator('#answer-completion_date').inputValue(), '2026-12-01');
    assert.equal(await applicant.locator('[name="staff_note"]').count(), 0);
    await applicant.locator('#response-next').click();
    const review = applicant.locator('#review-panel');
    await review.locator('dd').filter({ hasText: '試験 花子' }).waitFor();
    assert.equal(await review.locator('#review-organizer-code').textContent(), code);
    assert.equal(await review.locator('#review-organizer-code').isVisible(), true);
    assert.equal(submissions.length, 0);
    await review.getByRole('button', { name: '申請者氏名を修正' }).click();
    await applicant.locator('#chat-answer-applicant_name').fill('試験 花子（修正）');
    await applicant.locator('#chat-next').click();
    await review.locator('dd').filter({ hasText: '試験 花子（修正）' }).waitFor();
    assert.equal(submissions.length, 0);

    await applicant.locator('#review-approve').click();
    await applicant.locator('#status').getByText('送信できませんでした。', { exact: false }).waitFor();
    assert.equal(await applicant.locator('#queue-title').textContent(), '送信待ち');
    assert.equal(submissions.length, 1);
    assert.doesNotMatch(submissions[0].toString(), /試験 花子/);
    await applicant.reload();
    await applicant.locator('#queue-title').getByText('送信済み').waitFor();
    assert.equal(submissions.length, 2);
    assert.deepEqual(submissions[1], submissions[0]);

    await owner.locator('#btn-roster-collect-online').click();
    const entries = owner.locator('#roster-entries-tbody');
    await entries.getByText('申請者氏名 試験 花子（修正）', { exact: false }).waitFor();
    await entries.getByText('自己申告').waitFor();
    assert.equal(await entries.locator('select').first().inputValue(), 'pending');
    assert.deepEqual(pageErrors, []);
    if (lcovPath) {
      const profiles = await Promise.all([owner, applicant].map((page) => page.coverage.stopJSCoverage()));
      await mergeBrowserLineCoverage(lcovPath, origin, profiles.flat());
    }
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});
