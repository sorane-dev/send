// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { once } from 'node:events';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium, webkit } from 'playwright-core';
import { createMemoryBlobStore, createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../../worker/online-forms.js';

const publicOrigin = 'https://send.sorane.dev';
const dist = new URL('../../dist/', import.meta.url);
const sample = new URL('../../docs/templates/site-entry.procedure.md', import.meta.url);
const types = {
  '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.wasm': 'application/wasm',
};

async function procedureBrowser(t, { firstSubmissionFault } = {}) {
  const store = createMemoryDeliveryRelayStore();
  const blobStore = createMemoryBlobStore();
  const onlineForms = createMemoryOnlineFormStore();
  const submissions = [];
  const blobUploads = [];

  const server = createServer(async (request, response) => {
    try {
      const { pathname } = new URL(request.url, publicOrigin);
      if (pathname.startsWith('/api/delivery/v1/')) {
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
        const result = await dispatchDeliveryRelay(relayRequest, store, { blobStore, onlineForms });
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
    return page;
  }

  async function enroll(name, path = '/app/', options) {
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
    await spot.locator('#mode-form').click();
    return spot;
  }

  return { browser, origin, openPage, enroll, openForm, pageErrors, submissions, blobUploads };
}

test('a mobile applicant can revise and approve a response before it reaches the roster', { timeout: 90_000 }, async (t) => {
  const { browser, origin, openPage, pageErrors, submissions } = await procedureBrowser(t, { firstSubmissionFault: 'before-commit' });
  try {
    const owner = await openPage();
    await owner.goto(origin + '/app/#procedure-template');
    await owner.locator('#onboard-name').fill('テスト受付');
    await owner.locator('.onboard-advanced summary').click();
    await owner.locator('#onboard-vault-passphrase').fill('local synthetic test passphrase');
    await owner.locator('#btn-start').click();
    const uploadControl = owner.locator('#procedure-file');
    await uploadControl.waitFor();
    const purpose = '入構研修の修了状況を確認するため';
    const source = (await readFile(sample, 'utf8')).replace('applicant_guide:', `applicant_guide:\n  purpose: ${purpose}`);
    const upload = (markdown) => uploadControl.setInputFiles({
      name: 'site-entry.procedure.md', mimeType: 'text/markdown', buffer: Buffer.from(markdown),
    });
    const preview = owner.locator('#procedure-preview');
    const importStatus = owner.locator('#procedure-import-status');
    await upload(source.replace('required: true', 'requred: true'));
    await importStatus.getByText('Unknown procedure setting', { exact: false }).waitFor();
    assert.equal(await preview.isVisible(), false);
    await upload(source);
    await preview.getByText('添付を受け取るにはファイル項目を設定', { exact: false }).waitFor();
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
    await importStatus.getByText('申請台帳に登録しました', { exact: false }).waitFor();
    await owner.locator('#btn-procedure-ask-ai').click();
    await owner.locator('#ai-provider-select').selectOption('local-search');
    await owner.locator('#ai-input').fill('申請方法は？');
    await owner.locator('#ai-input').press('Enter');
    await owner.locator('#ai-messages').getByText('入構研修を修了した人が使う架空の申請です。', { exact: false }).waitFor();
    await owner.locator('#btn-mode-roster').click();
    await owner.locator('#btn-roster-gen-qr').click();
    const publishedCode = owner.locator('#roster-organizer-code');
    await publishedCode.waitFor();
    const code = await publishedCode.textContent();
    assert.match(code, /^[A-Z0-9_-]{8}-[A-Z0-9_-]{8}$/);
    const link = await owner.locator('#link-roster-spot-open').getAttribute('href');

    const applicant = await openPage({ viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true });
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
    await owner.locator('#btn-roster-gen-qr').click();
    await owner.locator('#btn-roster-gen-qr:not([disabled])').waitFor();
    assert.equal(await owner.locator('#link-roster-spot-open').getAttribute('href'), link);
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
    await entries.getByText('自己申告').waitFor();
    assert.equal(await entries.locator('select').first().inputValue(), 'pending');
    await upload(source);
    await preview.waitFor();
    await owner.locator('#btn-procedure-install').click();
    await importStatus.getByText('このテンプレートは登録済みです。').waitFor();
    await upload(source.replace('入構申請（試用サンプル）', '内容が変更された申請'));
    await preview.getByText('内容が変更された申請', { exact: false }).waitFor();
    await owner.locator('#btn-procedure-install').click();
    await importStatus.getByText('内容を変更した場合は version を更新してください', { exact: false }).waitFor();
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

const mobile = { viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true };

test('registration samples accept name-only responses and omit optional phone numbers from CSV', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openPage, openForm, pageErrors, submissions } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 受付', '/app/#procedure-template');
    const applicant = await openPage(mobile);
    for (const [sampleId, title] of [
      ['study-session', '勉強会の参加登録'],
      ['social-gathering', '飲み会の参加登録'],
      ['shelter-registration', '避難所登録'],
    ]) {
      await owner.locator(`[data-procedure-sample="${sampleId}"]`).click();
      await owner.locator('#procedure-preview').getByRole('heading', { name: title, exact: true }).waitFor();
      await owner.locator('#btn-procedure-install').click();
      await owner.locator('#procedure-import-status').getByText('申請台帳に登録しました', { exact: false }).waitFor();
      await owner.locator('#btn-roster-gen-qr').click();
      const link = owner.locator('#link-roster-spot-open');
      await link.waitFor();
      const form = await openForm(applicant, await link.getAttribute('href'));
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
        const downloading = owner.waitForEvent('download');
        await owner.locator('#btn-roster-export-csv').click();
        const csv = await readFile(await (await downloading).path(), 'utf8');
        assert.doesNotMatch(csv, /0120-000-000|連絡先電話番号/);
      }
      await form.close();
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
    const owner = await enroll('試験 人事', '/app/#procedure-template');
    await owner.locator('#btn-preview-onboarding-sample').click();
    await owner.locator('#procedure-preview').getByRole('heading', { name: '入社時届出（試用サンプル）' }).waitFor();
    await owner.locator('#btn-procedure-install').click();
    await owner.locator('#procedure-import-status').getByText('申請台帳に登録しました', { exact: false }).waitFor();
    await owner.locator('#btn-roster-gen-qr').click();
    const invite = owner.locator('#link-roster-spot-open');
    await invite.waitFor();

    const applicant = await enroll('試験 太郎', '/app/', mobile);
    const spot = await openForm(applicant, await invite.getAttribute('href'));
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

    const downloading = owner.waitForEvent('download');
    await owner.locator('#btn-roster-export-csv').click();
    const csv = await readFile(await (await downloading).path(), 'utf8');
    const [header, row] = csv.trimEnd().split('\r\n');
    const columns = header.split(',');
    const values = row.split(',');
    assert.equal(values[columns.indexOf('"通勤経路"')], '"試験中央駅 → 試験北駅"');
    assert.equal(values[columns.indexOf('"片道運賃（円）"')], '"240"');
    assert.doesNotMatch(csv, /入社前の連絡用メール|synthetic@example.org/);

    assert.equal(await records.locator('select').first().inputValue(), 'pending');
    await records.locator('select').first().selectOption({ label: '審査済み' });
    await owner.locator('#toast').getByText('ステータスを active に更新しました').waitFor();
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});

test('a document submission form accepts PDFs and supports ordinary file transfer', { timeout: 90_000 }, async (t) => {
  const { browser, enroll, openForm, pageErrors, submissions, blobUploads } = await procedureBrowser(t);
  try {
    const owner = await enroll('試験 受付', '/app/#procedure-template');
    await owner.locator('#btn-builder-preset-submission').click();
    await owner.locator('#btn-builder-create').click();
    const invite = owner.locator('#link-roster-spot-open');
    await invite.waitFor();

    const inbox = await enroll('試験 太郎');
    const spot = await openForm(inbox, await invite.getAttribute('href'));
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

    await records.getByRole('button', { name: '補正・連絡', exact: false }).click();
    const formLink = new URL(await invite.getAttribute('href'), owner.url()).href;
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
    await records.locator('select').first().selectOption({ label: '審査済み' });
    await owner.locator('#toast').getByText('ステータスを active に更新しました').waitFor();
    assert.equal(await records.locator('select').first().inputValue(), 'active');
    assert.deepEqual(pageErrors, []);
  } catch (error) {
    if (pageErrors.length) t.diagnostic(pageErrors.join('\n'));
    throw error;
  } finally {
    await browser.close();
  }
});
