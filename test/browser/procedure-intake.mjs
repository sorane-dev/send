// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { inspectVault } from '../fixtures/vault.mjs';
import { mkdtemp, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { extname, join } from 'node:path';
import { generateTestIacaAndDsCerts, presentTestMdoc } from '../fixtures/mdoc.mjs';
import { test } from 'node:test';
import { chromium, webkit } from 'playwright-core';
import { createMemoryBlobStore, createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore, ONLINE_FORM_TTL_MS } from '../../worker/online-forms.js';

const publicOrigin = 'https://send.sorane.dev';
const dist = new URL('../../dist/', import.meta.url);
const sample = new URL('../../docs/templates/site-entry.procedure.md', import.meta.url);
const types = {
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.wasm': 'application/wasm', '.woff2': 'font/woff2',
};

async function procedureBrowser(t, { firstSubmissionFault, nowMs, onlineFormReadFault } = {}) {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const onlineForms = createMemoryOnlineFormStore();
  const submissions = [];
  const blobUploads = [];

  const server = createServer(async (request, response) => {
    try {
      const { pathname } = new URL(request.url, publicOrigin);
      if (pathname.startsWith('/api/delivery/v1/')) {
        if (request.method === 'GET' && pathname.startsWith('/api/delivery/v1/forms/') && onlineFormReadFault?.()) {
          response.writeHead(503).end();
          return;
        }
        const chunks = [];
        for await (const chunk of request) chunks.push(chunk);
        const body = chunks.length ? Buffer.concat(chunks) : undefined;
        const submission = request.method === 'POST' && pathname === '/api/delivery/v1/submit';
        if (submission) submissions.push(body);
        const firstSubmission = submission && submissions.length === 1;
        if (firstSubmission && firstSubmissionFault === 'before-commit') {
          response.writeHead(503).end();
          return;
        }
        const relayRequest = new Request(new URL(request.url, publicOrigin), {
          method: request.method, headers: request.headers, body,
        });
        const result = await dispatchDeliveryRelay(relayRequest, store, { blobStore, onlineForms, nowMs });
        if (firstSubmission && firstSubmissionFault === 'after-commit' && result.ok) {
          await result.body?.cancel();
          response.writeHead(503).end();
          return;
        }
        if (result.ok && request.method === 'PUT' && pathname.startsWith('/api/delivery/v1/blobs/')) {
          blobUploads.push(body);
        }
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
  const browser = process.env.SEND_TEST_BROWSER === 'webkit'
    ? await webkit.launch()
    : await chromium.launch({ executablePath: process.env.SEND_TEST_CHROMIUM });
  const pageErrors = [];
  async function openPage(options, profile) {
    const context = profile
      ? await browser.browserType().launchPersistentContext(profile, {
          executablePath: browser.browserType() === chromium ? process.env.SEND_TEST_CHROMIUM : undefined,
        })
      : await browser.newContext(options);
    // Redirect before a service worker can handle the fetch after a page reload.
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
    page.on('pageerror', (error) => pageErrors.push(error.message));
    page.setDefaultTimeout(12_000);
    return page;
  }

  async function enroll(name, path = '/lab/', options) {
    const page = await openPage(options);
    await page.goto(origin + path);
    await page.locator('#onboard-name').fill(name);
    await page.locator('.onboard-advanced summary').click();
    await page.locator('#onboard-vault-passphrase').fill('local synthetic test vault');
    await page.locator('#btn-start').click();
    await page.locator('#app-shell').waitFor();
    return page;
  }

  async function openForm(account, invite) {
    const spot = await account.context().newPage();
    spot.setDefaultTimeout(12_000);
    spot.on('pageerror', (error) => pageErrors.push(error.message));
    await spot.goto(new URL(invite, origin).href);
    try {
      await spot.locator('#mode-form').click();
    } catch (error) {
      throw new Error(`回答ページを開けませんでした（${await spot.locator('#status').textContent()}）`, { cause: error });
    }
    return spot;
  }

  return { store, browser, origin, openPage, enroll, openForm, pageErrors, submissions, blobUploads };
}

async function prepareEvent(page, template, name, { fromTalk = false } = {}) {
  if (fromTalk) {
    await page.locator('#btn-open-new-chat').click();
    await page.locator('#btn-new-action-event').click();
  } else {
    await page.locator('#btn-roster-new').click();
  }
  await page.locator('#event-template-choices').getByText(template, { exact: true }).click();
  await page.locator('#event-title').fill(name);
}

async function publishEvent(page) {
  await page.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
  await page.locator('#btn-event-publish').click();
  const invite = page.locator('#link-roster-spot-open');
  await invite.waitFor();
  return invite.getAttribute('href');
}

test('a mobile applicant can revise and approve a response before it reaches the roster', { timeout: 90_000 }, async (t) => {
  const { browser, origin, openPage, enroll, pageErrors, submissions } = await procedureBrowser(t, { firstSubmissionFault: 'before-commit' });
  try {
    const owner = await openPage();
    await owner.goto(origin + '/lab/#procedure-template');
    await owner.locator('#onboard-name').fill('テスト受付');
    await owner.locator('.onboard-advanced summary').click();
    await owner.locator('#onboard-vault-passphrase').fill('local synthetic test passphrase');
    await owner.locator('#btn-start').click();
    const uploadControl = owner.locator('#procedure-file');
    await uploadControl.waitFor();
    const purpose = '入構研修の修了状況を確認するため';
    const source = (await readFile(sample, 'utf8'))
      .replace('applicant_guide:', `applicant_guide:\n  purpose: ${purpose}`)
      .replace('label: 審査メモ', `label: 審査メモ
    required: true
  - id: called
    label: 電話確認済み
    type: boolean
  - id: staff_document
    label: 審査資料
    type: file
    accept: [text/plain]
  - id: restricted_note
    label: 限定審査メモ
    sensitivity: restricted
    allowed_roles: [review_supervisor]
credential:
  template_id: training-review-v1
  formats: [dc+sd-jwt]
  validity_days: 30
  sd_jwt:
    vct: https://example.org/vct/training-review
  claims:
    - name: completed_training
      source_field: training_name
      selective_disclosure: false
    - name: followup_confirmed
      source_field: called`);
    const upload = (markdown) => uploadControl.setInputFiles({
      name: 'site-entry.procedure.md', mimeType: 'text/markdown', buffer: Buffer.from(markdown),
    });
    const preview = owner.locator('#procedure-preview');
    const importStatus = owner.locator('#procedure-import-status');
    await upload(source.replace('required: true', 'requred: true'));
    await importStatus.getByText('Unknown procedure setting', { exact: false }).waitFor();
    assert.equal(await preview.isVisible(), false);
    await upload(source);
    await preview.getByText('入力項目と案内を確認してください。', { exact: false }).waitFor();
    await preview.locator('summary').filter({ hasText: '申請者として試す' }).click();
    await preview.getByText('修了記録に記載されている氏名', { exact: false }).waitFor();
    await preview.getByRole('button', { name: '確認画面を試す' }).click();
    await preview.getByText('「申請者氏名」を入力してください。').waitFor();
    await preview.locator('#preview-answer-applicant_name').fill('テスト 入力者');
    await preview.locator('#preview-answer-training_name').selectOption('入構基礎研修');
    await preview.locator('#preview-answer-completion_date').fill('2026-12-01');
    await preview.getByRole('button', { name: '確認画面を試す' }).click();
    await preview.locator('.answer-summary').getByText('テスト 入力者').waitFor();
    assert.equal(submissions.length, 0);
    await owner.locator('#btn-procedure-install').click();
    await importStatus.getByText('をテンプレートに保存しました。', { exact: false }).waitFor();
    await owner.locator('#btn-roster-back').click();
    await prepareEvent(owner, '入構申請（試用サンプル）', '入構テスト');
    const issuedLink = await publishEvent(owner);
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-settings-panel').click();
    await owner.locator('#btn-procedure-ask-ai').click();
    await owner.locator('#ai-provider-select').selectOption('local-search');
    await owner.locator('#ai-input').fill('申請方法は？');
    await owner.locator('#ai-input').press('Enter');
    await owner.locator('#ai-messages').getByText('入構研修を修了した人が使う架空の申請です。', { exact: false }).waitFor();
    await owner.locator('#btn-back-guide').click();
    await owner.locator('#roster-settings').waitFor();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('入構テスト', { exact: true }).click();
    await owner.locator('#btn-roster-share-panel').click();
    const publishedCode = owner.locator('#roster-organizer-code');
    await publishedCode.waitFor();
    const code = await publishedCode.textContent();
    assert.match(code, /^[A-Z0-9_-]{8}-[A-Z0-9_-]{8}$/);
    const link = await owner.locator('#link-roster-spot-open').getAttribute('href');
    assert.equal(link, issuedLink);

    const applicant = await enroll('試験 申請者', '/lab/', mobile);
    const holderDid = await applicant.evaluate(() =>
      JSON.parse(localStorage.getItem('sorane_send_public_did_v1')).did);
    await applicant.goto(new URL(link, owner.url()).href);
    assert.match(link, /^\/app\/form\/#[A-Za-z0-9_-]{86}$/);
    const qr = owner.locator('#roster-invite-qr');
    await qr.waitFor();
    const decoded = await qr.evaluate((canvas) => {
      const image = canvas.getContext('2d').getImageData(0, 0, canvas.width, canvas.height);
      return globalThis.jsQR(image.data, image.width, image.height)?.data;
    });
    assert.equal(decoded, new URL(link, owner.url()).href);
    assert.equal(await owner.locator('#roster-invite-offline-details').isVisible(), false);
    await owner.bringToFront();
    await owner.locator('#btn-roster-back-responses').click();
    assert.equal(await owner.locator('#roster-share').isVisible(), false);
    await applicant.bringToFront();
    await applicant.getByRole('link', { name: 'soraneSend' }).waitFor();
    await applicant.getByRole('button', { name: '必要書類', exact: true }).click();
    assert.equal(await applicant.locator('#invitation-panel').isVisible(), false);
    await applicant.locator('#chat-log').getByText('お手元の修了記録で', { exact: false }).waitFor();
    await applicant.getByRole('button', { name: 'この項目の書き方' }).click();
    await applicant.locator('#chat-log').getByText('修了記録に記載されている氏名', { exact: false }).waitFor();
    await applicant.locator('#chat-next').click();
    await applicant.locator('#status').getByText('「申請者氏名」を入力してください。').waitFor();
    await applicant.locator('#chat-answer-applicant_name').fill('試験 花子');
    await applicant.locator('#chat-next').click();
    await applicant.locator('#chat-answer-training_name').selectOption('入構基礎研修');
    await applicant.locator('#chat-next').click();
    await applicant.locator('#chat-back').click();
    assert.equal(await applicant.locator('#chat-answer-training_name').inputValue(), '入構基礎研修');
    await applicant.locator('#chat-next').click();
    await applicant.locator('#chat-answer-completion_date').fill('2026-12-01');
    await applicant.locator('#mode-form').click();
    assert.equal(await applicant.locator('#answer-completion_date').inputValue(), '2026-12-01');
    assert.equal(await applicant.locator('[name="staff_note"]').count(), 0);
    await applicant.locator('#response-next').click();
    const review = applicant.locator('#review-panel');
    await review.locator('#review-purpose').getByText(purpose, { exact: true }).waitFor();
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
    assert.equal(await entries.locator('select').first().inputValue(), 'pending');
    assert.equal(await applicant.getByText('審査メモ', { exact: true }).count(), 0);
    const issueButton = page => page.locator('#roster-entries-tbody').getByRole('button', { name: 'SD-JWT を発行', exact: true });
    const downloadButton = page => page.locator('#roster-entries-tbody').getByRole('button', { name: '発行済み SD-JWT を保存' });
    assert.equal(await issueButton(owner).count(), 0);
    await entries.locator('select').first().selectOption('active');
    await issueButton(owner).click();
    await owner.locator('#toast').getByText(/「審査メモ」の必須入力/).waitFor();
    assert.equal(await downloadButton(owner).count(), 0);
    await entries.locator('select').first().selectOption('pending');
    await issueButton(owner).waitFor({ state: 'hidden' });
    const editReview = page => page.locator('#roster-entries-tbody').getByRole('button', { name: '審査項目を編集' });
    const dialog = page => page.locator('#modal-review-fields');
    const memo = page => dialog(page).locator('#staff-review-staff_note');
    await editReview(owner).click();
    assert.equal(await dialog(owner).locator('#staff-review-restricted_note').count(), 0);
    await dialog(owner).getByRole('button', { name: '審査項目を保存' }).click();
    await dialog(owner).getByText('「審査メモ」を入力してください。').waitFor();
    const privateMemo = '合成試験の内部審査メモ';
    await memo(owner).fill(privateMemo);
    await dialog(owner).locator('#staff-review-called').selectOption('false');
    const staffFile = Buffer.from('合成試験用の審査資料');
    await dialog(owner).locator('#staff-review-staff_document').setInputFiles({
      name: 'review.txt', mimeType: 'text/plain', buffer: staffFile,
    });
    await dialog(owner).getByText(/準備完了/).waitFor();
    await dialog(owner).getByRole('button', { name: '審査項目を保存' }).click();
    await owner.locator('#toast').getByText('審査項目を保存しました').waitFor();
    assert.equal(await entries.locator('select').first().inputValue(), 'pending');
    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test passphrase');
    await owner.locator('#btn-onboard-passkey').click();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('入構テスト', { exact: true }).click();
    await editReview(owner).click();
    assert.equal(await memo(owner).inputValue(), privateMemo);
    assert.equal(await dialog(owner).locator('#staff-review-called').inputValue(), 'false');
    await dialog(owner).getByRole('button', { name: '閉じる' }).click();
    const backupPassphrase = 'local synthetic review backup';
    const backup = await downloadBackup(owner, backupPassphrase);
    await owner.locator('#modal-settings').press('Escape');
    assert.doesNotMatch(await readFile(backup, 'utf8'), /合成試験の内部審査メモ/);
    const restored = await openPage();
    await restored.goto(origin + '/lab/');
    await restored.locator('.onboard-advanced summary').click();
    await restored.locator('#onboard-vault-passphrase').fill(backupPassphrase);
    await restored.locator('#input-onboard-import').setInputFiles(backup);
    await restored.locator('#btn-mode-roster').click();
    await restored.locator('#roster-event-list').getByText('入構テスト', { exact: true }).click();
    await editReview(restored).click();
    assert.equal(await memo(restored).inputValue(), privateMemo);
    const staffDownload = restored.waitForEvent('download');
    await dialog(restored).getByRole('button', { name: /review.txt.*ダウンロード/ }).click();
    assert.deepEqual(await readFile(await (await staffDownload).path()), staffFile);
    assert.equal(await restored.locator('#roster-entries-tbody select').first().inputValue(), 'pending');
    await dialog(restored).getByRole('button', { name: '閉じる' }).click();
    await restored.locator('#roster-entries-tbody select').first().selectOption('active');
    restored.once('dialog', event => event.dismiss());
    await issueButton(restored).click();
    assert.equal(await downloadButton(restored).count(), 0);
    await restored.evaluate(() => {
      const put = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (value, key) {
        if (this.name === 'vault' && key === 'account') {
          IDBObjectStore.prototype.put = put;
          throw new Error('Issuance storage failed');
        }
        return put.call(this, value, key);
      };
    });
    restored.once('dialog', event => event.accept());
    await issueButton(restored).click();
    await restored.locator('#toast').getByText('Issuance storage failed').waitFor();
    assert.equal(await downloadButton(restored).count(), 0);
    const confirmation = new Promise(resolve => restored.once('dialog', async event => {
      await event.accept();
      resolve(event.message());
    }));
    await issueButton(restored).click();
    assert.match(await confirmation, /常時開示/);
    await downloadButton(restored).waitFor();
    await restored.reload();
    await restored.locator('#onboard-unlock-passphrase').fill(backupPassphrase);
    await restored.locator('#btn-onboard-passkey').click();
    await restored.locator('#btn-mode-roster').click();
    await restored.locator('#roster-event-list').getByText('入構テスト', { exact: true }).click();
    const credentialDownload = restored.waitForEvent('download');
    await downloadButton(restored).click();
    const artifact = JSON.parse(await readFile(await (await credentialDownload).path(), 'utf8'));
    const [jwt, disclosure, terminator] = artifact.sd_jwt.split('~');
    const [head, body, signature] = jwt.split('.');
    const decode = part => JSON.parse(Buffer.from(part, 'base64url').toString('utf8'));
    const payload = decode(body);
    const issuerKey = await crypto.subtle.importKey('jwk', decode(payload.iss.slice('did:jwk:'.length)),
      { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    assert.ok(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, issuerKey,
      Buffer.from(signature, 'base64url'), Buffer.from(head + '.' + body)));
    assert.equal(payload.completed_training, '入構基礎研修');
    assert.deepEqual(payload.cnf.jwk, decode(holderDid.slice('did:jwk:'.length)));
    assert.deepEqual(decode(disclosure).slice(1), ['followup_confirmed', false]);
    assert.equal(terminator, '');
    assert.equal(payload._sd.length, 1);
    assert.doesNotMatch(JSON.stringify(payload), /審査メモ|review.txt|staff_note|staff_document/);
    assert.equal(await issueButton(restored).count(), 0);
    await restored.context().close();
    await owner.goto(origin + '/lab/#');
    await owner.goto(origin + '/lab/#procedure-template');
    await uploadControl.waitFor();
    await upload(source);
    await preview.waitFor();
    assert.equal(await owner.locator('#btn-procedure-install').isVisible(), false);
    await upload(source.replace('入構申請（試用サンプル）', '内容が変更された申請'));
    await preview.getByText('内容が変更された申請', { exact: false }).waitFor();
    await owner.locator('#btn-procedure-install').click();
    await importStatus.getByText('変更したファイルは版を更新してください', { exact: false }).waitFor();
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

const mobile = { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true };

test('the header tabs stay on one row and the guide opens as a Home thread', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, pageErrors } = await procedureBrowser(t);
  try {
    for (const width of [320, 1280]) {
      const options = width === 320 ? { ...mobile, viewport: { width, height: 720 } } : { viewport: { width, height: 800 } };
      const owner = await enroll('試験 利用者', '/lab/', options);
      const header = owner.locator('.workspace-header');
      const tabs = header.locator('#mode-nav').getByRole('button');
      const toast = owner.locator('#toast');
      await toast.waitFor();
      assert.ok((await toast.boundingBox()).y >= (await header.boundingBox()).height);
      assert.deepEqual(await tabs.allInnerTexts(), ['ホーム', '受付', '証明書']);
      const layout = await tabs.evaluateAll((elements) => elements.map((element) => ({
        top: element.getBoundingClientRect().top,
        textFits: element.scrollWidth <= element.clientWidth,
      })));
      assert.equal(new Set(layout.map(({ top }) => top)).size, 1);
      assert.ok(layout.every(({ textFits }) => textFits));
      assert.ok(await header.evaluate((element) => element.scrollWidth <= element.clientWidth));

      await header.getByRole('button', { name: '受付', exact: true }).click();
      await owner.locator('#roster-overview').waitFor();
      await header.getByRole('button', { name: '証明書', exact: true }).click();
      await owner.locator('#wallet-pane').waitFor();
      await header.getByRole('button', { name: 'ホーム', exact: true }).click();
      await owner.locator('#btn-guide-thread').press('Enter');
      await owner.locator('#guide-title').waitFor();
      assert.equal(await owner.locator('#btn-mode-chat').getAttribute('aria-pressed'), 'true');
      assert.ok(await header.isVisible());
      await owner.locator('#btn-back-guide').click();
      await owner.locator('#empty-chat').waitFor();
      await owner.locator('#btn-guide-thread').waitFor();
      await owner.close();
    }
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('the organizer can check a link expiry and renew the same URL after it expires', { timeout: 90_000 }, async (t) => {
  let now = Date.now();
  let readFault = true;
  const { browser, enroll, pageErrors } = await procedureBrowser(t, {
    nowMs: () => now, onlineFormReadFault: () => readFault,
  });
  try {
    const owner = await enroll('試験 主催者', '/lab/', mobile);
    await prepareEvent(owner, '勉強会の参加登録', '有効期限の試験', { fromTalk: true });
    const link = await publishEvent(owner);
    const status = owner.locator('#roster-link-status');
    await status.getByText('リンクの有効期限を確認できません。', { exact: true }).waitFor();

    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    await owner.locator('#chat-event-list').getByText('有効期限の試験', { exact: true }).click();
    readFault = false;
    const openShare = () => owner.locator('#btn-roster-share-panel').click();
    await openShare();
    await status.getByText('リンク有効期限', { exact: false }).waitFor();
    const originalExpiry = await status.textContent();
    assert.equal(await owner.locator('#link-roster-spot-open').getAttribute('href'), link);

    now += ONLINE_FORM_TTL_MS;
    await owner.clock.setFixedTime(now);
    await owner.locator('#btn-roster-back-responses').click();
    await openShare();
    await status.getByText('リンクの有効期限が切れています。', { exact: true }).waitFor();
    await owner.locator('#btn-roster-renew-link').click();
    await status.getByText('リンク有効期限', { exact: false }).waitFor();
    assert.notEqual(await status.textContent(), originalExpiry);
    assert.equal(await owner.locator('#link-roster-spot-open').getAttribute('href'), link);
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('an organizer can resume a draft and manage two events from one template in the mobile talk list', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openPage, openForm, submissions, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 主催者', '/lab/', mobile);
    await prepareEvent(owner, '勉強会の参加登録', '第1回 勉強会', { fromTalk: true });
    await owner.locator('#event-when').fill('1月16日 19時（日本時間）');
    await owner.locator('#event-where').fill('試験会場 A室');
    await owner.locator('#event-question-editor summary').click();
    await owner.locator('#btn-event-add-question').click();
    await owner.getByRole('textbox', { name: '質問 4 の名前' }).fill('聞きたいテーマ');
    await owner.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await owner.locator('#event-review-content').getByText('聞きたいテーマ', { exact: true }).waitFor();
    await owner.locator('#btn-event-save-draft').click();
    await owner.locator('#roster-event-status').getByText('下書き', { exact: false }).waitFor();
    assert.equal(submissions.length, 0);

    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    const talkEvents = owner.locator('#chat-event-list');
    const first = talkEvents.getByText('第1回 勉強会', { exact: true });
    await first.click();
    await owner.locator('#btn-roster-edit-draft').click();
    assert.equal(await owner.locator('#event-where').inputValue(), '試験会場 A室');
    const firstLink = await publishEvent(owner);
    await owner.locator('#roster-invite-qr').waitFor();
    assert.equal(await owner.locator('#roster-invite-url').inputValue(), new URL(firstLink, owner.url()).href);
    await owner.locator('#btn-roster-back').click();

    await prepareEvent(owner, '勉強会の参加登録', '第2回 勉強会');
    const secondLink = await publishEvent(owner);
    assert.notEqual(secondLink, firstLink);

    const applicant = await openPage(mobile);
    for (const [link, name] of [[firstLink, '第1回への回答'], [secondLink, '第2回への回答']]) {
      const form = await openForm(applicant, link);
      if (link === firstLink) {
        assert.equal(await form.locator('#response-form').getByText('聞きたいテーマ', { exact: true }).count(), 1);
        await form.locator('#applicant-guidance summary').click();
        await form.locator('#applicant-guidance').getByText('試験会場 A室', { exact: false }).waitFor();
      } else {
        assert.equal(await form.locator('#response-form').getByText('聞きたいテーマ', { exact: true }).count(), 0);
      }
      await form.locator('#answer-full_name').fill(name);
      await form.locator('#response-next').click();
      await form.locator('#review-approve').click();
      await form.locator('#queue-title').getByText('送信済み').waitFor();
      await form.close();
    }

    const entries = owner.locator('#roster-entries-tbody');
    for (const round of ['第1回', '第2回']) {
      await owner.locator('#btn-mode-chat').click();
      await talkEvents.getByText(`${round} 勉強会`, { exact: true }).click();
      await entries.getByText(`${round}への回答`, { exact: true }).waitFor();
      assert.equal(await entries.locator('tr').count(), 1);
      assert.match(await entries.locator('select option:checked').textContent(), /^受付済み$/);
      assert.equal(await owner.locator('#roster-search').isVisible(), false);
      assert.equal(await owner.locator('#roster-share').isVisible(), false);
      assert.equal(await owner.locator('#event-question-editor').isVisible(), false);
      assert.equal(await owner.locator('#toast.err').isVisible(), false);
    }
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('registration samples accept name-only responses and omit optional phone numbers from CSV', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openPage, openForm, pageErrors, submissions } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 受付');
    await owner.locator('#btn-mode-roster').click();
    const applicant = await openPage(mobile);
    for (const [sampleId, title] of [
      ['study-session', '勉強会の参加登録'],
      ['social-gathering', '飲み会の参加登録'],
      ['shelter-registration', '避難所登録'],
    ]) {
      await prepareEvent(owner, title, `試験 ${title}`);
      const link = await publishEvent(owner);
      await owner.locator('#btn-roster-back-responses').click();
      const form = await openForm(applicant, link);
      await form.locator('#applicant-guidance summary').click();
      await form.getByText('電話番号は必須ですか？', { exact: true }).waitFor();
      const tel = form.locator('#answer-contact_phone');
      assert.equal(await tel.getAttribute('type'), 'tel');
      assert.equal(await tel.getAttribute('required'), null);
      const name = `試験参加者 ${sampleId}`;
      await form.locator('#answer-full_name').fill(name);
      const providesPhone = sampleId === 'social-gathering';
      if (providesPhone) await tel.fill('0120-000-000');
      const beforeApproval = submissions.length;
      await form.locator('#response-next').click();
      await form.locator('#review-answers dd').filter({ hasText: name }).waitFor();
      assert.equal(await form.locator('#review-answers dd').filter({ hasText: '0120-000-000' }).count(), providesPhone ? 1 : 0);
      assert.equal(submissions.length, beforeApproval);
      await form.locator('#review-approve').click();
      await form.locator('#queue-title').getByText('送信済み').waitFor();
      assert.equal(submissions.length, beforeApproval + 1);
      assert.doesNotMatch(submissions.at(-1).toString(), /0120-000-000|試験参加者/);
      await owner.locator('#btn-roster-collect-online').click();
      await owner.locator('#roster-entries-tbody').getByText(name, { exact: true }).waitFor();
      if (providesPhone) {
        await owner.locator('#roster-entries-tbody').getByText('0120-000-000', { exact: false }).waitFor();
        await owner.locator('#btn-roster-settings-panel').click();
        const downloading = owner.waitForEvent('download');
        await owner.locator('#btn-roster-export-csv').click();
        const csv = await readFile(await (await downloading).path(), 'utf8');
        assert.doesNotMatch(csv, /0120-000-000|連絡先電話番号/);
      }
      await form.close();
      await owner.locator('#btn-roster-back').click();
    }
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('employee onboarding accepts and reviews structured commute details', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openForm, pageErrors, submissions, blobUploads } = await procedureBrowser(t, {
    firstSubmissionFault: 'after-commit',
  });
  try {
    const owner = await enroll('試験 人事');
    await owner.locator('#btn-mode-roster').click();
    await prepareEvent(owner, '入社時届出', '試験 入社時届出');
    const link = await publishEvent(owner);
    await owner.locator('#btn-roster-back-responses').click();
    const applicant = await enroll('試験 太郎', '/lab/', mobile);
    const spot = await openForm(applicant, link);
    await spot.locator('#answer-full_name').fill('試験 太郎');
    await spot.locator('#answer-start_date').fill('2027-01-07');
    await spot.locator('#answer-contact_email').fill('synthetic@example.org');
    await spot.locator('#answer-commute').selectOption('申請する');
    await spot.locator('#answer-commute_route').fill('試験中央駅 → 試験北駅');
    await spot.locator('#answer-commute_fare_yen').fill('230');
    assert.equal(await spot.locator('#response-form input[type=file]').count(), 0);
    await spot.locator('#response-next').click();

    const review = spot.locator('#review-panel');
    await review.locator('#review-purpose').getByText('入社準備と、必要な追加手続きの案内に使います。').waitFor();
    await review.getByText('返信先 DID', { exact: true }).waitFor();
    await review.getByRole('button', { name: '片道運賃（円）を修正' }).click();
    await spot.locator('#chat-answer-commute_fare_yen').fill('240');
    await spot.locator('#chat-next').click();
    await review.locator('dd').getByText('240', { exact: false }).waitFor();
    await review.locator('dd').getByText('試験中央駅 → 試験北駅', { exact: false }).waitFor();
    assert.equal(submissions.length, 0);

    await spot.locator('#review-approve').click();
    await spot.locator('#status').getByText('送信できませんでした。', { exact: false }).waitFor();
    await spot.reload();
    await spot.locator('#queue-title').getByText('送信済み').waitFor();
    assert.equal(submissions.length, 2);
    assert.deepEqual(submissions[0], submissions[1]);
    assert.doesNotMatch(submissions[0].toString(), /試験中央駅|synthetic@example.org/);
    assert.equal(blobUploads.length, 0);

    await owner.bringToFront();
    await owner.locator('#btn-roster-collect-online').click();
    const records = owner.locator('#roster-entries-tbody');
    await records.getByText('通勤経路 試験中央駅 → 試験北駅', { exact: false }).waitFor();
    await records.getByText('片道運賃（円） 240', { exact: false }).waitFor();
    assert.equal(await records.locator('tr').count(), 1);

    await owner.locator('#btn-roster-settings-panel').click();
    const downloading = owner.waitForEvent('download');
    await owner.locator('#btn-roster-export-csv').click();
    const csv = await readFile(await (await downloading).path(), 'utf8');
    const [header, row] = csv.trimEnd().split('\r\n');
    const columns = header.split(',');
    const values = row.split(',');
    assert.equal(values[columns.indexOf('"通勤経路"')], '"試験中央駅 → 試験北駅"');
    assert.equal(values[columns.indexOf('"片道運賃（円）"')], '"240"');
    assert.doesNotMatch(csv, /入社前の連絡用メール|synthetic@example.org/);

    await owner.locator('#btn-roster-back-responses').click();
    assert.equal(await records.locator('select').first().inputValue(), 'pending');
    await records.locator('select').first().selectOption({ label: '審査済み' });
    await owner.locator('#toast').getByText('ステータスを「審査済み」に更新しました').waitFor();
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

test('a document submission form accepts a corrected PDF after explicit review and supports ordinary file transfer', { timeout: 120_000 }, async (t) => {
  const { browser, enroll, openForm, pageErrors, submissions, blobUploads } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 受付');
    const href = await createSubmissionForm(owner);
    const invite = owner.locator('#link-roster-spot-open');
    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('事前情報・書類提出フォーム', { exact: true }).click();
    await owner.locator('#btn-roster-share-panel').click();
    assert.equal(await invite.getAttribute('href'), href);
    await owner.locator('#btn-roster-back-responses').click();

    const inbox = await enroll('試験 太郎');
    const spot = await openForm(inbox, href);
    await spot.locator('#answer-q_1').fill('試験 太郎');
    await spot.locator('#answer-q_2').selectOption('新規提出');
    const pdf = Buffer.from('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF\n');
    await spot.locator('#answer-q_3').setInputFiles({
      name: 'document.pdf', mimeType: 'application/pdf', buffer: pdf,
    });
    await spot.getByText('暗号化送信の準備完了', { exact: false }).waitFor();
    await spot.locator('#response-next').click();
    await spot.locator('#review-approve').click();
    await spot.locator('#queue-title').getByText('送信済み').waitFor();

    await owner.bringToFront();
    await owner.locator('#btn-roster-collect-online').click();
    const records = owner.locator('#roster-entries-tbody');
    const pdfDownload = owner.waitForEvent('download');
    await records.getByRole('button', { name: 'document.pdf', exact: false }).click();
    assert.deepEqual(await readFile(await (await pdfDownload).path()), pdf);

    await records.getByRole('button', { name: '差戻し', exact: true }).click();
    const correction = owner.locator('#modal-correction');
    const reason = '2ページ目も含めてください。';
    await correction.locator('#correction-reason').fill(reason);
    await correction.locator('#btn-save-correction').click();
    await correction.locator('#correction-url').waitFor();
    const formLink = await correction.locator('#correction-url').inputValue();
    assert.equal(formLink.split('~')[0], new URL(href, owner.url()).href);
    assert.match(formLink.split('~')[1], /^rev_[A-Za-z0-9_-]{16}$/);
    assert.equal(submissions.length, 1, 'the request is not automatically sent to a self-asserted address');
    await correction.getByRole('button', { name: '閉じる' }).click();
    assert.equal(await records.locator('select').inputValue(), 'temporarily_away');
    await records.getByRole('button', { name: '再提出用リンク' }).click();
    assert.equal(await correction.locator('#correction-url').inputValue(), formLink);
    await correction.getByRole('button', { name: '閉じる' }).click();
    await records.getByRole('button', { name: '補正・連絡', exact: false }).click();
    await owner.locator('#composer-input').fill(formLink);
    await owner.locator('#btn-send').click();
    await owner.locator('#messages .msg.out').getByRole('link', { name: 'フォームに回答' }).waitFor();
    await inbox.bringToFront();
    if (await inbox.locator('#btn-check-first-inbox').isVisible()) {
      await inbox.locator('#btn-check-first-inbox').click();
    }
    await inbox.locator('#chat-list .chat-item:not(.system-item)').first().waitFor();
    await inbox.locator('#btn-home-send-file').click();
    const recipients = inbox.locator('#modal-home-recipient');
    await recipients.waitFor();
    assert.equal(await inbox.locator('#active-chat').isVisible(), false);
    await recipients.getByRole('button', { name: /[a-f0-9]{10}$/ }).click();
    const formCard = inbox.locator('#messages .msg.in').getByRole('link', { name: 'フォームに回答' });
    await formCard.waitFor();
    assert.equal(await formCard.getAttribute('href'), formLink);

    const revised = await openForm(inbox, formLink);
    await revised.locator('#resubmission-note').waitFor();
    assert.equal(await revised.locator('#answer-q_1').inputValue(), '');
    await revised.locator('#answer-q_1').fill('試験 太郎');
    await revised.locator('#answer-q_2').selectOption('再提出');
    const newPdf = Buffer.from('%PDF-1.7\n% second submission\n%%EOF\n');
    await revised.locator('#answer-q_3').setInputFiles({
      name: 'revised.pdf', mimeType: 'application/pdf', buffer: newPdf,
    });
    await revised.getByText('暗号化送信の準備完了', { exact: false }).waitFor();
    await revised.locator('#response-next').click();
    await revised.locator('#review-approve').click();
    await revised.locator('#queue-title').getByText('送信済み').waitFor();
    assert.ok(!submissions.at(-1).includes(Buffer.from(formLink.split('~')[1])));
    await spot.reload();
    await spot.locator('#queue-title').getByText('送信済み').waitFor();

    // The DOM download fallback is used when a native Save As picker is unavailable.
    await owner.evaluate(() => {
      Object.defineProperty(window, 'showSaveFilePicker', { value: undefined });
    });
    for (const [name, bytes] of [
      ['document-copy.pdf', pdf],
      ['attachment.pdf', Buffer.concat([pdf, Buffer.alloc(1024 * 1024, 0x41)])],
    ]) {
      const before = submissions.length;
      await inbox.bringToFront();
      await inbox.locator('#composer-file').setInputFiles({ name, mimeType: 'application/pdf', buffer: bytes });
      await inbox.locator('#staged-file-bar').waitFor();
      assert.equal(submissions.length, before);
      await inbox.locator('#btn-send').click();
      await inbox.locator('#messages .msg.out').getByText(name, { exact: false }).waitFor();
      assert.equal(submissions.length, before + 1);
      await owner.bringToFront();
      await owner.locator('#btn-sync-inbox').click();
      const attachment = owner.locator('#messages .msg.in').filter({ hasText: name });
      const downloading = owner.waitForEvent('download');
      await attachment.getByRole('button', { name: '安全に保存' }).click();
      const download = await downloading.catch(async (error) => {
        t.diagnostic(`Attachment ${name}: ${await owner.locator('#toast').textContent()}`);
        throw error;
      });
      assert.equal(download.suggestedFilename(), name);
      assert.deepEqual(await readFile(await download.path()), bytes);
    }
    assert.equal(blobUploads.length, 1);
    assert.ok(blobUploads[0].byteLength > 1024 * 1024);
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('事前情報・書類提出フォーム', { exact: true }).click();
    const original = records.locator('tr').filter({ hasText: 'document.pdf' });
    const candidate = records.locator('tr').filter({ hasText: 'revised.pdf' });
    await candidate.getByText('再提出候補', { exact: false }).waitFor();
    assert.equal(await candidate.locator('select').inputValue(), 'pending');
    assert.equal(await original.locator('select').inputValue(), 'temporarily_away');
    await candidate.locator('select').selectOption({ label: '審査済み' });
    await owner.locator('#toast').getByText('ステータスを「審査済み」に更新しました').waitFor();
    owner.once('dialog', (dialog) => dialog.dismiss());
    await candidate.locator('select').selectOption('checked_out');
    assert.equal(await candidate.locator('select').inputValue(), 'active');
    assert.equal(await original.locator('select').inputValue(), 'temporarily_away');
    await owner.evaluate(() => {
      const put = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (value, key) {
        if (this.name === 'vault' && key === 'account') {
          IDBObjectStore.prototype.put = put;
          throw new Error('Test storage full');
        }
        return put.call(this, value, key);
      };
    });
    owner.once('dialog', (dialog) => dialog.accept());
    await candidate.locator('select').selectOption('checked_out');
    await owner.locator('#toast').getByText('Test storage full').waitFor();
    assert.equal(await candidate.locator('select').inputValue(), 'active');
    assert.equal(await original.locator('select').inputValue(), 'temporarily_away');
    owner.once('dialog', (dialog) => dialog.accept());
    await candidate.locator('select').selectOption('checked_out');
    await candidate.getByText('再提出を受理済み', { exact: true }).waitFor();
    assert.equal(await original.count(), 0);
    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('事前情報・書類提出フォーム', { exact: true }).click();
    assert.equal(await candidate.locator('select').inputValue(), 'checked_out');
    await candidate.locator('.review-history summary').click();
    await candidate.locator('.review-history').getByText('受理・手続き完了', { exact: false }).waitFor();
    const correctedDownload = owner.waitForEvent('download');
    await candidate.getByRole('button', { name: /revised.pdf/ }).click();
    assert.deepEqual(await readFile(await (await correctedDownload).path()), newPdf);
    await owner.locator('#btn-roster-settings-panel').click();
    const downloadingCsv = owner.waitForEvent('download');
    await owner.locator('#btn-roster-export-csv').click();
    const csv = await readFile(await (await downloadingCsv).path(), 'utf8');
    assert.match(csv, /revised\.pdf/);
    assert.doesNotMatch(csv, /document\.pdf|2ページ目|rev_/);
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#roster-filters summary').click();
    await owner.locator('#roster-filter-status').selectOption('removed');
    await original.locator('.review-history summary').click();
    await original.locator('.review-history').getByText(reason, { exact: false }).waitFor();
    await original.locator('.review-history').getByText('再提出を受理して差し替え', { exact: false }).waitFor();
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

test('a signed chat request verifies a synthetic OS wallet mdoc after the verifier reloads', { timeout: 90_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-pwa-mdoc-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const { browser, enroll, origin, pageErrors, submissions } = await procedureBrowser(t);
  try {
    const verifier = await enroll('検証担当');
    const holder = await enroll('試験利用者');
    let presentations = 0;
    await holder.exposeFunction('presentTestMdoc', async (jwt) => {
      presentations++;
      return presentTestMdoc(jwt, origin, pki, { family_name: 'Synthetic', given_name: 'Test', birth_date: '1999-01-02' });
    });
    await holder.evaluate(() => {
      window.DigitalCredential ??= class {};
      Object.defineProperty(navigator, 'credentials', { value: {
        get: ({ digital }) => window.presentTestMdoc(digital.requests[0].data.request),
      } });
    });
    await holder.locator('#btn-home-invite').click();
    await holder.locator('#modal-invite-contact').waitFor();
    const link = await holder.locator('#invite-contact-url').inputValue();
    await holder.locator('#modal-invite-contact .close-modal').click();
    await verifier.bringToFront();
    await verifier.locator('#btn-home-invite').click();
    await verifier.locator('#modal-invite-contact .close-modal').click();
    await verifier.locator('#btn-home-request-id').click();
    // The fixture uses HTTP loopback. Paste the embedded Send URI.
    await verifier.locator('#new-peer-query').fill(new URLSearchParams(new URL(link).hash.slice(1)).get('contact'));
    await verifier.locator('#btn-confirm-new-chat').click();
    await verifier.locator('#btn-open-oid4vp-req').click();
    await verifier.locator('#preset-req-mdl').click();
    await verifier.locator('#req-iaca-root').setInputFiles({
      name: 'test.der', mimeType: 'application/octet-stream', buffer: Buffer.from(pki.rootCertDer),
    });
    await verifier.locator('#btn-send-oid4vp').click();
    await verifier.locator('#messages .msg.out .cred-bubble-card').getByText('署名検証あり', { exact: false }).waitFor();
    assert.equal(submissions.length, 1);
    await verifier.reload();
    await verifier.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await verifier.locator('#btn-onboard-passkey').click();
    await verifier.locator('#chat-list .chat-item:not(.system-item)').first().click();
    await holder.bringToFront();
    await holder.locator('#btn-home-sync').click();
    await holder.locator('#chat-list .chat-item:not(.system-item)').first().click();
    await holder.getByRole('button', { name: 'ウォレットから選択して提示' }).click();
    await holder.locator('#disclosure-peer-summary').getByText('署名を確認済み', { exact: false }).waitFor();
    assert.equal(await holder.locator('#btn-disc-src-local').isDisabled(), true);
    assert.equal(presentations, 0);
    await holder.locator('#btn-submit-disclosure').click();
    await holder.locator('#messages .msg.out').waitFor();
    assert.equal(presentations, 1);
    assert.equal(submissions.length, 2);
    await verifier.bringToFront();
    await verifier.locator('#btn-sync-inbox').click();
    const reply = verifier.locator('#messages .msg.in .cred-bubble-card');
    await reply.getByText('mdoc の発行者署名と端末署名を検証済み').waitFor();
    assert.match(await reply.textContent(), /Synthetic/);
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

async function openAnotherTab(owner, origin) {
  const tab = await owner.context().newPage();
  tab.setDefaultTimeout(12_000);
  await tab.goto(origin + '/lab/');
  await tab.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
  await tab.locator('#btn-onboard-passkey').click();
  await tab.locator('#app-shell').waitFor();
  return tab;
}

async function submitRegistration(applicant, href, openForm) {
  const form = await openForm(applicant, href);
  await form.locator('#answer-full_name').fill('試験 参加者');
  await form.locator('#response-next').click();
  await form.locator('#review-approve').click();
  await form.locator('#queue-title').getByText('送信済み').waitFor();
  await form.close();
}

test('continuity: polling before collection preserves the answer in the correct roster', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openPage, openForm, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 主催者');
    await prepareEvent(owner, '勉強会の参加登録', '受付 A', { fromTalk: true });
    const href = await publishEvent(owner);
    await owner.locator('#btn-mode-chat').click();
    await submitRegistration(await openPage(mobile), href, openForm);
    await owner.bringToFront();
    // The home count must change before opening the roster triggers manual collection.
    await owner.locator('#chat-event-list').getByText(/回答 1 件/).waitFor({ timeout: 25_000 });
    await owner.locator('#chat-event-list').getByText('受付 A', { exact: true }).click();
    await owner.waitForFunction(() => !document.querySelector('#btn-roster-collect-online').disabled);
    const entries = owner.locator('#roster-entries-tbody');
    assert.deepEqual(pageErrors, []);
    assert.equal(await entries.getByText('試験 参加者', { exact: true }).count(), 1, 'The original response should appear exactly once after polling');
    assert.doesNotMatch(await owner.locator('#chat-list').textContent(), /general_values|roster_id/);
  } finally {
    await browser.close();
  }
});

test('continuity: an empty inbox sync in an older tab preserves an already saved draft', { timeout: 90_000 }, async (t) => {
  const { browser, origin, enroll, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 主催者');
    const older = await openAnotherTab(owner, origin);
    await owner.bringToFront();
    await prepareEvent(owner, '勉強会の参加登録', '試験下書き', { fromTalk: true });
    await owner.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await owner.locator('#btn-event-save-draft').click();
    await owner.locator('#roster-event-status').getByText('下書き', { exact: false }).waitFor();
    const check = await openAnotherTab(owner, origin);
    assert.match(await check.locator('#chat-event-list').textContent(), /試験下書き/);
    await check.close();
    await older.bringToFront();
    await older.locator('#btn-home-sync').click();
    await older.locator('#toast').getByText('No new messages').waitFor();
    await prepareEvent(older, '勉強会の参加登録', '旧タブの変更', { fromTalk: true });
    await older.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await older.locator('#btn-event-save-draft').click();
    await older.locator('#event-review-error').getByText(/別のタブでデータが更新されました/).waitFor();
    const reopened = await openAnotherTab(owner, origin);
    assert.deepEqual(pageErrors, []);
    assert.match(await reopened.locator('#chat-event-list').textContent(), /試験下書き/);
    assert.doesNotMatch(await reopened.locator('#chat-event-list').textContent(), /旧タブの変更/);
  } finally {
    await browser.close();
  }
});

test('continuity: a backup restores the event and collected answer along with the account', { timeout: 90_000 }, async (t) => {
  const { browser, origin, enroll, openPage, openForm, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 主催者');
    await prepareEvent(owner, '勉強会の参加登録', '復元テスト', { fromTalk: true });
    const href = await publishEvent(owner);
    await owner.locator('#btn-roster-back-responses').click();
    await submitRegistration(await openPage(mobile), href, openForm);
    await owner.locator('#btn-roster-collect-online').click();
    await owner.locator('#roster-entries-tbody').getByText('試験 参加者', { exact: true }).waitFor();
    const event = await owner.locator('#chat-event-list').textContent();
    assert.match(event, /復元テスト.*回答 1 件/);
    const passphrase = 'synthetic test backup phrase';
    const file = await downloadBackup(owner, passphrase);
    const restored = await openPage();
    await restored.goto(origin + '/lab/');
    await restored.locator('.onboard-advanced summary').click();
    await restored.locator('#onboard-vault-passphrase').fill(passphrase);
    await restored.locator('#input-onboard-import').setInputFiles(file);
    await restored.locator('#app-shell').waitFor();
    assert.deepEqual(pageErrors, []);
    assert.equal(await restored.locator('#settings-keyhash').inputValue(), await owner.locator('#settings-keyhash').inputValue());
    assert.equal(await restored.locator('#chat-event-list').textContent(), event);
  } finally {
    await browser.close();
  }
});

async function downloadBackup(owner, passphrase) {
  await owner.locator('#btn-open-settings').click();
  await owner.locator('#settings-passphrase').fill(passphrase);
  const download = owner.waitForEvent('download');
  await owner.locator('#btn-export-backup').click();
  return (await download).path();
}

async function createSubmissionForm(owner) {
  await owner.locator('#btn-mode-roster').click();
  await owner.locator('.roster-tools summary').filter({ hasText: 'その他の作成方法' }).click();
  await owner.locator('#btn-roster-builder').click();
  await owner.locator('#btn-builder-preset-submission').click();
  await owner.locator('#btn-builder-create').click();
  const link = owner.locator('#link-roster-spot-open');
  await link.waitFor();
  return link.getAttribute('href');
}

function samplePdf(n) {
  // Deterministic, distinct bytes that do not collapse to a few compressed blocks.
  const pdf = createHash('shake256', { outputLength: 256 * 1024 }).update(String(n)).digest();
  pdf.write('%PDF-1.7\n1 0 obj\n<<>>\nendobj\n% ' + n);
  pdf.write('\n%%EOF\n', pdf.length - 7);
  return pdf;
}

async function submitPdf({ openPage, openForm }, href, n) {
  const applicant = await openPage();
  try {
    const form = await openForm(applicant, href);
    await form.locator('#answer-q_1').fill('合成試験' + n);
    await form.locator('#answer-q_2').selectOption('新規提出');
    await form.locator('#answer-q_3').setInputFiles({
      name: 'sample-' + n + '.pdf', mimeType: 'application/pdf', buffer: samplePdf(n),
    });
    await form.getByText('暗号化送信の準備完了', { exact: false }).waitFor();
    await form.locator('#response-next').click();
    await form.locator('#review-approve').click();
    await form.locator('#queue-title').getByText('送信済み').waitFor();
  } finally {
    await applicant.context().close();
  }
}

async function openSubmissions(owner) {
  await owner.locator('#btn-mode-roster').click();
  await owner.locator('#roster-event-list').getByText('事前情報・書類提出フォーム', { exact: true }).click();
  await owner.waitForFunction(() => !document.querySelector('#btn-roster-collect-online').disabled);
}

test('capacity: encrypted attachments survive collection, reopening, backup and continued review', { timeout: 360_000 }, async (t) => {
  const harness = await procedureBrowser(t);
  const { browser, store, origin, enroll, openPage, pageErrors } = harness;
  const profile = await mkdtemp(join(tmpdir(), 'send-restored-vault-'));
  let restored;
  try {
    let owner = await enroll('書類受付');
    const href = await createSubmissionForm(owner);
    const bucket = await owner.locator('#settings-keyhash').inputValue();
    const count = Number(process.env.SEND_TEST_FORM_COUNT || 5);
    assert.ok(Number.isInteger(count) && count >= 5);
    const context = owner.context();
    // Keep the organizer closed while applicants submit. The relay reserves
    // most of the inbox for verified senders, so collect at most 50 at a time.
    for (let first = 1; first <= count; first += 50) {
      await owner.close();
      const last = Math.min(count, first + 49);
      for (let n = first; n <= last; n++) await submitPdf(harness, href, n);
      assert.ok((await store.listInbox(bucket, 0)).length);
      owner = await context.newPage();
      owner.setDefaultTimeout(60_000);
      owner.on('pageerror', error => pageErrors.push(error.message));
      await owner.goto(origin + '/lab/');
      await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
      await owner.locator('#btn-onboard-passkey').click();
      await openSubmissions(owner);
      const status = await owner.locator('#roster-refresh-status').textContent();
      assert.equal(await owner.locator('#roster-entries-tbody select').count(), last, status);
      assert.equal((await store.listInbox(bucket, 0)).length, 0);
      t.diagnostic(browser.version() + ' collected ' + last + ', relay empty');
    }
    const stats = await owner.evaluate(inspectVault, { action: 'stats' });
    t.diagnostic('root chars ' + stats.rootSize + ', encrypted record bytes ' + stats.bytes);
    assert.ok(stats.rootSize < 100_000);
    assert.equal(stats.keys.length, count + 1);
    assert.ok(stats.bytes > count * 256 * 1024 && stats.bytes < count * 400 * 1024);
    assert.equal(await owner.evaluate(() => localStorage.getItem('sorane_send_wrapped_vault_v1')), null);
    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    await openSubmissions(owner);
    assert.equal(await owner.locator('#roster-entries-tbody select').count(), count);
    const firstRow = page => page.locator('#roster-entries-tbody tr').filter({ hasText: 'sample-1.pdf' });
    await firstRow(owner).locator('select').selectOption('active');
    await owner.locator('#toast').getByText(/ステータスを/).waitFor();
    assert.deepEqual((await owner.evaluate(inspectVault, { action: 'stats' })).keys, stats.keys);

    const passphrase = 'synthetic test backup phrase';
    const file = await downloadBackup(owner, passphrase);
    restored = await openPage(undefined, profile);
    restored.setDefaultTimeout(60_000);
    await restored.goto(origin + '/lab/');
    await restored.locator('.onboard-advanced summary').click();
    await restored.locator('#onboard-vault-passphrase').fill(passphrase);
    await restored.locator('#input-onboard-import').setInputFiles(file);
    await restored.locator('#app-shell').waitFor();
    // Close the browser process and reopen its on-disk profile, including IndexedDB.
    await restored.context().close();
    restored = await openPage(undefined, profile);
    restored.setDefaultTimeout(60_000);
    await restored.goto(origin + '/lab/');
    await restored.locator('#onboard-unlock-passphrase').fill(passphrase);
    await restored.locator('#btn-onboard-passkey').click();
    await openSubmissions(restored);
    assert.equal(await restored.locator('#roster-entries-tbody select').count(), count);
    assert.equal(await firstRow(restored).locator('select').inputValue(), 'active');
    for (let n = 1; n <= count; n++) {
      // Pace real clicks so Chromium does not drop a burst of downloads.
      const downloading = restored.waitForEvent('download', { timeout: 12_000 });
      await restored.locator('#roster-entries-tbody button').filter({ hasText: 'sample-' + n + '.pdf' }).click({ delay: 150 });
      assert.deepEqual(await readFile(await (await downloading).path()), samplePdf(n));
    }
    await firstRow(restored).locator('select').selectOption('checked_out');
    await restored.locator('#toast').getByText(/ステータスを/).waitFor();
    await restored.locator('#btn-roster-settings-panel').click();
    restored.once('dialog', dialog => dialog.accept());
    await restored.locator('#btn-roster-delete').click();
    await restored.locator('#toast').getByText(/削除しました/).waitFor();
    assert.deepEqual((await restored.evaluate(inspectVault, { action: 'stats' })).keys, ['account']);
    assert.deepEqual(pageErrors, []);
  } finally {
    await restored?.context().close();
    await browser.close();
    await rm(profile, { recursive: true, force: true });
  }
});

test('storage pressure: partial commit only ACKs saved files, retries safely and detects missing records', { timeout: 90_000 }, async (t) => {
  const harness = await procedureBrowser(t);
  const { browser, store, origin, enroll, pageErrors } = harness;
  try {
    const initial = await enroll('書類受付');
    const href = await createSubmissionForm(initial);
    const bucket = await initial.locator('#settings-keyhash').inputValue();
    const context = initial.context();
    await initial.close();
    for (let n = 1; n <= 5; n++) await submitPdf(harness, href, n);
    const owner = await context.newPage();
    owner.on('pageerror', error => pageErrors.push(error.message));
    await owner.goto(origin + '/lab/');
    const unlock = async () => {
      await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
      await owner.locator('#btn-onboard-passkey').click();
    };
    await unlock();
    await owner.locator('#app-shell').waitFor();
    // Fail after the file writes have been queued but before committing the root.
    await owner.evaluate(() => {
      let remaining = 2;
      const add = IDBObjectStore.prototype.add;
      const put = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.add = function (...args) {
        if (this.name === 'vault') {
          this.pending = (this.pending || 0) + 1;
          this.transaction.addEventListener('complete', () => remaining--);
        }
        return add.apply(this, args);
      };
      IDBObjectStore.prototype.put = function (...args) {
        if (this.name === 'vault' && this.pending > remaining) {
          throw new DOMException('Synthetic quota', 'QuotaExceededError');
        }
        return put.apply(this, args);
      };
      window.clearStorageLimit = () => {
        IDBObjectStore.prototype.add = add;
        IDBObjectStore.prototype.put = put;
      };
    });
    await openSubmissions(owner);
    const status = owner.locator('#roster-refresh-status');
    assert.match(await status.textContent(), /未保存の回答は 3 件/);
    assert.match(await owner.locator('#chat-event-list').textContent(), /未保存の回答は 3 件/);
    assert.equal(await owner.locator('#roster-entries-tbody select').count(), 2);
    assert.equal((await store.listInbox(bucket, 0)).length, 3);
    assert.equal((await owner.evaluate(inspectVault, { action: 'stats' })).keys.length, 3);
    await owner.evaluate(() => window.clearStorageLimit());
    await owner.locator('#btn-roster-collect-online').click();
    await owner.waitForFunction(() => !document.querySelector('#btn-roster-collect-online').disabled);
    assert.equal(await status.textContent(), '');
    assert.equal(await owner.locator('#roster-entries-tbody select').count(), 5);
    assert.equal((await store.listInbox(bucket, 0)).length, 0);
    assert.equal((await owner.evaluate(inspectVault, { action: 'stats' })).keys.length, 6);
    await owner.evaluate(inspectVault, { action: 'remove-record' });
    await owner.reload();
    await unlock();
    await owner.locator('#toast').getByText(/受付データを読み込めません/).waitFor();
    assert.equal(await owner.locator('#app-shell').isVisible(), false);
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('migration: failed transaction preserves the old account until an unlock succeeds', { timeout: 60_000 }, async (t) => {
  const harness = await procedureBrowser(t);
  const { browser, enroll, pageErrors } = harness;
  try {
    const page = await enroll('移行試験');
    const hash = await page.locator('#settings-keyhash').inputValue();
    const href = await createSubmissionForm(page);
    await submitPdf(harness, href, 1);
    await page.bringToFront();
    await page.locator('#btn-roster-back-responses').click();
    await page.locator('#btn-roster-collect-online').click();
    await page.locator('#roster-entries-tbody button').filter({ hasText: 'sample-1.pdf' }).waitFor();
    // The legacy localStorage envelope, like the portable backup, has inline events.
    const legacy = await readFile(await downloadBackup(page, 'local synthetic test vault'), 'utf8');
    await page.evaluate(inspectVault, { action: 'clear' });
    await page.evaluate(raw => localStorage.setItem('sorane_send_wrapped_vault_v1', raw), legacy);
    await page.reload();
    const unlock = async () => {
      await page.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
      await page.locator('#btn-onboard-passkey').click();
    };
    await page.evaluate(() => {
      const put = IDBObjectStore.prototype.put;
      IDBObjectStore.prototype.put = function (...args) {
        if (this.name === 'vault') {
          IDBObjectStore.prototype.put = put;
          throw new Error('Migration interrupted');
        }
        return put.apply(this, args);
      };
    });
    await unlock();
    await page.locator('#toast').getByText('Migration interrupted').waitFor();
    assert.equal(await page.evaluate(() => localStorage.getItem('sorane_send_wrapped_vault_v1')), legacy);
    assert.equal(await page.evaluate(inspectVault), undefined);
    await unlock();
    await page.locator('#app-shell').waitFor();
    assert.equal(await page.evaluate(() => localStorage.getItem('sorane_send_wrapped_vault_v1')), null);
    await page.reload();
    await unlock();
    await openSubmissions(page);
    assert.equal(await page.locator('#settings-keyhash').inputValue(), hash);
    const downloading = page.waitForEvent('download');
    await page.locator('#roster-entries-tbody button').filter({ hasText: 'sample-1.pdf' }).click();
    assert.deepEqual(await readFile(await (await downloading).path()), samplePdf(1));
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('offline: an existing account unlocks and the answer page keeps its base stylesheet', { timeout: 45_000 }, async (t) => {
  const { browser, origin, enroll, pageErrors } = await procedureBrowser(t);
  try {
    const page = await enroll('オフライン試験');
    const hash = await page.locator('#settings-keyhash').inputValue();
    await page.evaluate(async () => { await navigator.serviceWorker.ready; });
    await page.reload();
    assert.ok(await page.evaluate(() => Boolean(navigator.serviceWorker.controller)));
    const appPage = await page.context().newPage();
    await appPage.goto(origin + '/app/');
    await appPage.evaluate(async () => { await navigator.serviceWorker.ready; });
    await appPage.close();
    await page.context().setOffline(true);
    await page.reload();
    await page.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await page.locator('#btn-onboard-passkey').click();
    await page.locator('#app-shell').waitFor();
    assert.equal(await page.locator('#settings-keyhash').inputValue(), hash);
    await page.goto(origin + '/app/form/');
    assert.ok(await page.evaluate(() => Array.from(document.styleSheets).some(sheet =>
      sheet.href?.endsWith('/assets/site.css') && sheet.cssRules.length > 0)));
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('Govbot shows local summary chunks above sources and discards interrupted text', async (t) => {
  const { browser, enroll, pageErrors } = await procedureBrowser(t);
  try {
    const page = await enroll('試験 利用者', '/lab/', mobile);
    await page.evaluate(async () => {
      const { saveKnowledgePack } = await import('./knowledge-pack-store.js');
      await saveKnowledgePack({
        packId: 'govbot-ja',
        manifest: {
          packId: 'govbot-ja', title: '行政FAQ', version: 'test', checkedAt: '2026-12-19',
          source: { publisher: '総務省', workbookDate: '2026-12-18', role: 'distribution' },
          counts: { total: 1, faq: 1, contact: 0 }, files: { records: { bytes: 1 }, index: { bytes: 1 } },
        },
        records: [{
          id: 'A-b-26', kind: 'faq', topic: '子育て', question: '転居したときの児童手当は？',
          answer: '転入先の市区町村で申請してください。', pageUrl: 'https://faq.sorane.dev/a-b-26.html',
        }],
        index: { postings: { '児童': [0, 7500], '手当': [0, 7500] } },
      });
      window.LanguageModel = {
        availability: async () => 'available',
        create: async (options) => ({
          async promptStreaming(prompt) {
            window.request = { options, prompt };
            return new ReadableStream({ start(controller) {
              window.stream = controller;
              controller.enqueue('転入先');
            } });
          },
        }),
      };
    });
    await page.locator('#btn-guide-thread').press('Enter');
    await page.locator('#ai-knowledge-scope').selectOption('knowledge-pack');
    const answer = page.locator('#ai-messages .ai-message-content').last();
    for (const fail of [false, true]) {
      await page.locator('#ai-input').fill('児童手当');
      await page.locator('#ai-input').press('Enter');
      await page.waitForFunction(() => document.querySelector('#ai-messages .msg:last-child .ai-message-content')?.textContent === '転入先');
      const { options, prompt } = await page.evaluate(() => window.request);
      assert.deepEqual(options.expectedOutputs[0].languages, ['ja']);
      assert.equal(options.initialPrompts.length, 1);
      assert.match(options.initialPrompts[0].content, /要約/);
      assert.match(prompt, /転入先の市区町村/);
      await page.evaluate((fail) => {
        if (fail) return window.stream.error(new Error('interrupted'));
        window.stream.enqueue('で申請してください。[1]');
        window.stream.close();
      }, fail);
      await page.waitForFunction(() => !document.querySelector('#btn-ai-send').disabled);
      assert.equal(await answer.textContent(), fail
        ? '要約を生成できませんでした。下の参照元で回答をご確認ください。' : '転入先で申請してください。[1]');
      assert.match(await page.locator('.ai-ref-body').last().textContent(), /転入先の市区町村/);
    }
    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('B2B vendor screening enforces multi-role external key isolation and renders dynamic visible_when fields in Spot', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openForm, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('調達 窓口');
    await owner.locator('#btn-mode-roster').click();
    await prepareEvent(owner, '取引先審査・反社/コンプラ申告（B2B高機密版）', 'E2E 取引先審査');
    await owner.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await owner.locator('#btn-event-publish').click();

    // Without compliance_officer / finance_officer keys, publishing MUST fail listing both missing roles
    await owner.locator('#roster-share-status').getByText(/compliance_officer/).waitFor();
    const statusText = await owner.locator('#roster-share-status').textContent();
    assert.match(statusText, /compliance_officer/);
    assert.match(statusText, /finance_officer/);

    // Navigate from share panel -> responses -> settings to configure external role keys
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-settings-panel').click();

    // Generate two distinct X-Wing public JWKs inside browser context and configure them in 詳細設定
    const roleKeysJson = await owner.evaluate(async () => {
      const { generateEncryptionKeyPair } = await import('../app/protocol/delivery-envelope.js');
      const comp = await generateEncryptionKeyPair('#comp_e2e', 'X-Wing');
      const fin = await generateEncryptionKeyPair('#fin_e2e', 'X-Wing');
      return JSON.stringify({
        compliance_officer: comp.publicJwk,
        finance_officer: fin.publicJwk,
      });
    });

    await owner.locator('#roster-settings details.roster-tools summary').click();
    await owner.locator('#roster-external-role-keys-json').fill(roleKeysJson);
    await owner.locator('#btn-roster-save-bcp-keys').click();
    await owner.waitForFunction(() =>
      document.querySelector('#roster-bcp-keys-status')?.textContent?.includes('compliance_officer'),
    );
    const bcpStatus = await owner.locator('#roster-bcp-keys-status').textContent();
    assert.match(bcpStatus, /compliance_officer/);
    assert.match(bcpStatus, /finance_officer/);

    // Return to share panel and retry publishing now that all required external role keys are isolated & configured
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-share-panel').click();
    await owner.locator('#btn-roster-gen-qr').click();
    const inviteLink = owner.locator('#link-roster-spot-open');
    await inviteLink.waitFor();
    const inviteUrl = await inviteLink.getAttribute('href');
    assert.ok(inviteUrl);

    // Open Spot form in applicant tab and verify dynamic visible_when toggling
    const spot = await openForm(owner, inviteUrl);
    await spot.locator('#answer-invoice_registered').waitFor();
    const invRow = spot.locator('[data-field-id="invoice_registration_number"]');
    assert.equal(await invRow.isVisible(), false);
    await spot.locator('#answer-invoice_registered').selectOption('適格請求書発行事業者（登録済）');
    assert.equal(await invRow.isVisible(), true);
    await spot.locator('#answer-invoice_registered').selectOption('免税事業者・未登録');
    assert.equal(await invRow.isVisible(), false);

    const subRow = spot.locator('div[data-field-id="subcontractors"]');
    assert.equal(await subRow.isVisible(), false);
    await spot.locator('#answer-subcontract_planned').selectOption('あり（再委託先あり）');
    assert.equal(await subRow.isVisible(), true);

    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('Bunsen Mincho preview sandbox detects IVS/MJ+ characters and injects local WOFF2 safely under strict CSP', { timeout: 60_000 }, async (t) => {
  const { browser, enroll, pageErrors } = await procedureBrowser(t);
  try {
    const page = await enroll('審査 担当');
    const previewState = await page.evaluate(async () => {
      const { buildSandboxedPreviewDocument } = await import('../app/protocol/attachment-preview.js');
      const { extractDocumentFontCoverage, createBunsenFontProvider, injectFontCssIntoSandboxedHtml } =
        await import('../app/protocol/bunsen-font.js');
      const sampleHtml = buildSandboxedPreviewDocument(
        '<p>申請者: 葛\u{E0102}飾 太郎 / 辻\u{E0103} 花子 / 𠮷田 髙橋 﨑山</p>',
        { title: 'IVS確認サンプル' },
      );
      const coverage = extractDocumentFontCoverage(sampleHtml, { isHtml: true });
      const provider = createBunsenFontProvider();
      const sysResolved = await provider.resolveCssForHtml(sampleHtml);
      const sysDoc = injectFontCssIntoSandboxedHtml(sampleHtml, sysResolved.css, sysResolved.usesDataFont);
      return {
        ivsTotal: coverage.ivs_analysis.total_occurrences,
        sequences: coverage.unique_variation_sequences,
        sysDoc,
      };
    });

    assert.ok(previewState.ivsTotal >= 3);
    assert.ok(previewState.sequences.includes('845B-E0102'));
    assert.ok(previewState.sequences.includes('8FBB-E0103'));
    assert.match(previewState.sysDoc, /data-bunsen-font="true"/);
    assert.match(previewState.sysDoc, /font-src 'none'/);

    // Exercise real modal UI controls: toggle button & local .woff2 file upload via setInputFiles
    await page.locator('#modal-attachment-preview').evaluate((modal, doc) => {
      document.querySelector('#preview-mode-bar').hidden = false;
      document.querySelector('#preview-sandbox-frame').srcdoc = doc;
      modal.showModal();
    }, previewState.sysDoc);
    await page.locator('#btn-preview-toggle-bunsen').waitFor();
    await page.locator('#btn-preview-toggle-bunsen').click();
    await page.locator('#preview-font-file').setInputFiles({
      name: 'bunsen-subset.woff2',
      mimeType: 'font/woff2',
      buffer: Buffer.from([0x77, 0x4f, 0x46, 0x32, 0x00, 0x01, 0x00, 0x00]),
    });

    const injectedCheck = await page.evaluate(async () => {
      const { buildSandboxedPreviewDocument } = await import('../app/protocol/attachment-preview.js');
      const { createBunsenFontProvider, injectFontCssIntoSandboxedHtml } = await import('../app/protocol/bunsen-font.js');
      const html = buildSandboxedPreviewDocument('<p>葛\u{E0102}飾区</p>', { title: 'LocalFont' });
      const p = createBunsenFontProvider();
      p.setLocalFontBytes(new Uint8Array([0x77, 0x4f, 0x46, 0x32, 0x00, 0x01]), 'bunsen-subset.woff2');
      const res = await p.resolveCssForHtml(html);
      return injectFontCssIntoSandboxedHtml(html, res.css, res.usesDataFont);
    });
    assert.match(injectedCheck, /data:font\/woff2;base64,/);
    assert.match(injectedCheck, /font-src data:/);
    assert.match(injectedCheck, /script-src 'none'/);
    assert.match(injectedCheck, /connect-src 'none'/);

    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('Risai Shomei requires IACA root and damage_inspector key, verifies synthetic OS wallet mdoc via Digital Credentials API, and auto-transcribes from_id_claim fields', { timeout: 90_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-pwa-risai-vp-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const { browser, origin, enroll, openForm, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('自治体 災害担当');
    await owner.locator('#btn-mode-roster').click();
    await prepareEvent(owner, '罹災証明書交付申請（写真・世帯構成・再調査対応）', 'E2E 罹災証明申請');
    await owner.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await owner.locator('#btn-event-publish').click();

    // Publishing without IACA root AND damage_inspector key MUST be blocked listing both
    await owner.locator('#roster-share-status').getByText(/damage_inspector/).waitFor();
    const blockedText = await owner.locator('#roster-share-status').textContent();
    assert.match(blockedText, /IACA/);
    assert.match(blockedText, /damage_inspector/);

    // Configure damage_inspector X-Wing external key and upload trusted IACA root DER
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-settings-panel').click();
    const roleKeysJson = await owner.evaluate(async () => {
      const { generateEncryptionKeyPair } = await import('../app/protocol/delivery-envelope.js');
      const insp = await generateEncryptionKeyPair('#inspector_e2e', 'X-Wing');
      return JSON.stringify({ damage_inspector: insp.publicJwk });
    });
    await owner.locator('#roster-settings details.roster-tools summary').click();
    await owner.locator('#roster-external-role-keys-json').fill(roleKeysJson);
    await owner.locator('#btn-roster-save-bcp-keys').click();
    await owner.locator('#roster-iaca-root-file').setInputFiles({
      name: 'iaca-root.der',
      mimeType: 'application/x-x509-ca-cert',
      buffer: Buffer.from(pki.rootCertDer),
    });
    await owner.waitForFunction(() => {
      const text = document.querySelector('#roster-bcp-keys-status')?.textContent || '';
      return text.includes('damage_inspector') && text.includes('設定済');
    });

    // Publish invite now that both IACA root and external role key are configured
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-share-panel').click();
    await owner.locator('#btn-roster-gen-qr').click();
    const inviteLink = owner.locator('#link-roster-spot-open');
    await inviteLink.waitFor();
    const inviteUrl = await inviteLink.getAttribute('href');
    assert.ok(inviteUrl);

    // Open Spot form with synthetic OS wallet mdoc responder
    const spot = await openForm(owner, inviteUrl);
    await spot.exposeFunction('presentRisaiMdoc', async (jwt) =>
      presentTestMdoc(jwt, origin, pki, {
        family_name: '葛飾 太郎',
        birth_date: '1985-04-12',
        resident_address: '東京都葛飾区立石1-1-1',
      }));
    await spot.evaluate(() => {
      window.DigitalCredential ??= class {};
      Object.defineProperty(navigator, 'credentials', {
        value: { get: ({ digital }) => window.presentRisaiMdoc(digital.requests[0].data.request) },
      });
    });

    await spot.locator('#spot-identity-panel').waitFor();
    await spot.locator('#answer-applicant_type').selectOption('本人（世帯主）');
    await spot.locator('#answer-full_name').fill('葛飾 太郎');
    await spot.locator('#answer-birth_date').fill('1985-04-12');
    await spot.locator('#answer-pre_disaster_address').fill('東京都葛飾区立石1-1-1');
    await spot.locator('#answer-disaster_name').fill('令和8年テスト水害');
    await spot.locator('#answer-disaster_date').fill('2026-10-01');
    await spot.locator('#answer-assessment_method').selectOption('現地調査を希望');

    // Submitting BEFORE OS wallet verification MUST be rejected
    await spot.locator('#response-next').click();
    await spot.locator('#status').getByText(/本人確認/).waitFor();

    // Verify via synthetic OS wallet, clear auto-transcribed fields, and submit
    await spot.locator('#btn-spot-verify-id').click();
    await spot.locator('#spot-id-status').getByText(/本人確認済み/).waitFor();
    await spot.locator('#answer-full_name').fill('');
    await spot.locator('#answer-birth_date').fill('');
    await spot.locator('#answer-pre_disaster_address').fill('');
    await spot.locator('#response-next').click();
    await spot.locator('#review-answers').getByText(/自動転記/).first().waitFor();
    await spot.locator('#review-approve').click();
    await spot.locator('#queue-title').getByText('送信済み').waitFor();

    // Organizer reloads browser (proving oid4vpState + iacaRoots persist in vault), unlocks, and collects
    await owner.reload();
    await owner.locator('#onboard-unlock-passphrase').fill('local synthetic test vault');
    await owner.locator('#btn-onboard-passkey').click();
    await owner.locator('#app-shell').waitFor();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#roster-event-list').getByText('E2E 罹災証明申請', { exact: true }).click();
    await owner.locator('#btn-roster-collect-online').click();
    const tbody = owner.locator('#roster-entries-tbody');
    await tbody.getByText('葛飾 太郎', { exact: false }).waitFor();
    await tbody.getByText(/VC確認済/).waitFor();

    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});

test('HR My Number onboarding verifies OS wallet mdoc with exact match and enforces dual external role key isolation', { timeout: 90_000 }, async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-pwa-hr-vp-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const { browser, origin, enroll, openForm, pageErrors } = await procedureBrowser(t);
  try {
    const owner = await enroll('人事 採用担当');
    await owner.locator('#btn-mode-roster').click();
    await prepareEvent(owner, '入社手続き・マイナンバー収集（特定個人情報分離版）', 'E2E 入社マイナンバー');
    await owner.locator('#event-details-step').getByRole('button', { name: '内容を確認' }).click();
    await owner.locator('#btn-event-publish').click();

    await owner.locator('#roster-share-status').getByText(/my_number_officer/).waitFor();
    const blockedText = await owner.locator('#roster-share-status').textContent();
    assert.match(blockedText, /IACA/);
    assert.match(blockedText, /my_number_officer/);
    assert.match(blockedText, /payroll_officer/);

    // Configure both my_number_officer & payroll_officer external keys + IACA root
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-settings-panel').click();
    const roleKeysJson = await owner.evaluate(async () => {
      const { generateEncryptionKeyPair } = await import('../app/protocol/delivery-envelope.js');
      const myNum = await generateEncryptionKeyPair('#mynum_e2e', 'X-Wing');
      const payroll = await generateEncryptionKeyPair('#payroll_e2e', 'X-Wing');
      return JSON.stringify({
        my_number_officer: myNum.publicJwk,
        payroll_officer: payroll.publicJwk,
      });
    });
    await owner.locator('#roster-settings details.roster-tools summary').click();
    await owner.locator('#roster-external-role-keys-json').fill(roleKeysJson);
    await owner.locator('#btn-roster-save-bcp-keys').click();
    await owner.locator('#roster-iaca-root-file').setInputFiles({
      name: 'iaca-root.der',
      mimeType: 'application/x-x509-ca-cert',
      buffer: Buffer.from(pki.rootCertDer),
    });
    await owner.waitForFunction(() => {
      const text = document.querySelector('#roster-bcp-keys-status')?.textContent || '';
      return text.includes('my_number_officer') && text.includes('payroll_officer') && text.includes('設定済');
    });

    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-share-panel').click();
    await owner.locator('#btn-roster-gen-qr').click();
    const inviteLink = owner.locator('#link-roster-spot-open');
    await inviteLink.waitFor();
    const inviteUrl = await inviteLink.getAttribute('href');
    assert.ok(inviteUrl);

    const spot = await openForm(owner, inviteUrl);
    await spot.exposeFunction('presentHrMdoc', async (jwt) =>
      presentTestMdoc(jwt, origin, pki, {
        family_name: '山田 花子',
        birth_date: '1993-08-20',
        resident_address: '東京都千代田区霞が関1-1-1',
      }));
    await spot.evaluate(() => {
      window.DigitalCredential ??= class {};
      Object.defineProperty(navigator, 'credentials', {
        value: { get: ({ digital }) => window.presentHrMdoc(digital.requests[0].data.request) },
      });
    });

    await spot.locator('#btn-spot-verify-id').click();
    await spot.locator('#spot-id-status').getByText(/本人確認済み/).waitFor();

    // Enter exact-matching identity values + required general and restricted HR fields
    await spot.locator('#answer-full_name').fill('山田 花子');
    await spot.locator('#answer-birth_date').fill('1993-08-20');
    await spot.locator('#answer-resident_address').fill('東京都千代田区霞が関1-1-1');
    await spot.locator('#answer-hire_date').fill('2027-04-01');
    await spot.locator('#answer-employment_type').selectOption('正社員');
    await spot.locator('#answer-commute_method').selectOption('フルリモート');
    await spot.locator('#answer-has_dependents').selectOption('なし');
    await spot.locator('#answer-foreign_national').selectOption('該当しない');

    await spot.locator('#answer-bank_name').fill('テスト銀行');
    await spot.locator('#answer-bank_branch_name').fill('本店営業部');
    await spot.locator('#answer-bank_account_type').selectOption('普通');
    await spot.locator('#answer-bank_account_number').fill('7654321');
    await spot.locator('#answer-bank_account_holder_kana').fill('ヤマダ ハナコ');
    await spot.locator('#answer-individual_number').fill('123456789012');

    const fakePdf = Buffer.from('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF');
    await spot.locator('#answer-number_verification_doc').setInputFiles({
      name: 'mynum-back.pdf',
      mimeType: 'application/pdf',
      buffer: fakePdf,
    });
    await spot.locator('#answer-identity_verification_doc').setInputFiles({
      name: 'id-front.pdf',
      mimeType: 'application/pdf',
      buffer: fakePdf,
    });
    await spot.waitForFunction(() => {
      const n = document.querySelector('#answer-number_verification_doc');
      const i = document.querySelector('#answer-identity_verification_doc');
      return n && i && !n._fileNotReady && !i._fileNotReady;
    });

    await spot.locator('#response-next').click();
    await spot.locator('#review-approve').click();
    await spot.locator('#queue-title').getByText('送信済み').waitFor();

    await owner.bringToFront();
    await owner.locator('#btn-roster-back-responses').click();
    await owner.locator('#btn-roster-collect-online').click();
    const tbody = owner.locator('#roster-entries-tbody');
    await tbody.getByText('山田 花子', { exact: false }).waitFor();
    await tbody.getByText(/VC確認済/).waitFor();
    const tableText = await tbody.textContent();
    assert.doesNotMatch(tableText, /123456789012/);
    assert.doesNotMatch(tableText, /7654321/);

    assert.deepEqual(pageErrors, []);
  } finally {
    await browser.close();
  }
});
