// SPDX-License-Identifier: MIT OR Apache-2.0
// Real Chromium end-to-end Playwright test for the Child Allowance (.procedure.md)
// deterministic CBOR (dCBOR) + CDDL + lossless XML attachment + /app/ export pipeline.

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import {
  bytesToHex,
  compileProcedureToCddl,
  computeCddlSha256,
  decodeApplicationPayloadCbor,
} from '../../protocol/application-payload.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../../protocol/procedure-template.js';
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

const SEPARATE_CUSTODY_XML = `<?xml version="1.0" encoding="UTF-8"?>
<SeparateCustodyStatement xmlns="urn:jp:gov:cfa:child-allowance:separate-custody:v1">
  <StatementDate>2026-12-30</StatementDate>
  <ClaimantName>髙橋 𠮷野</ClaimantName>
  <ChildName>髙橋 陽葵</ChildName>
  <ReasonCategory>schooling</ReasonCategory>
</SeparateCustodyStatement>`;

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

test('Child Allowance dCBOR/CDDL E2E: /app/ publish -> /app/guide/ repeatable + XML upload -> /app/ export .cbor/.cose/.cddl/.xml', async (t) => {
  const { origin, newIsolatedPage } = await startHarness(t);
  const organizer = await newIsolatedPage();
  const applicant = await newIsolatedPage();

  const childAllowanceMd = await readFile(
    new URL('../../docs/templates/child-allowance.procedure.md', import.meta.url),
    'utf8',
  );
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(childAllowanceMd), {
    ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ',
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });
  const expectedCddl = await compileProcedureToCddl(compiled);

  // 1. Organizer onboarding & template import in /app/
  await organizer.page.goto(`${origin}/app/`);
  await organizer.page.locator('#onboard-name').fill('モデル市 子育て支援課');
  await organizer.page.locator('#onboard-advanced summary').click();
  await organizer.page.locator('#onboard-passphrase').fill('organizer-passphrase-2026');
  await organizer.page.locator('#btn-onboard-start').click();
  await organizer.page.locator('#view-home').waitFor({ state: 'visible' });

  await organizer.page.locator('[data-start-preset="application"]:visible').first().click();
  await organizer.page.locator('#view-create').waitFor({ state: 'visible' });
  const importDetails = organizer.page.locator('#form-create-intake details', { hasText: '.procedure.md' });
  if ((await importDetails.getAttribute('open')) === null) {
    await importDetails.locator('summary').click();
  }
  await organizer.page.locator('#create-import-md').setInputFiles({
    name: 'child-allowance.procedure.md',
    mimeType: 'text/markdown',
    buffer: Buffer.from(childAllowanceMd, 'utf8'),
  });
  await organizer.page.locator('#create-import-status').filter({ hasText: '読み込み済み:' }).waitFor();
  await organizer.page.locator('#btn-create-submit').click();
  await organizer.page.locator('#view-workspace').waitFor({ state: 'visible' });
  await organizer.page.locator('#btn-ws-back').click();
  await organizer.page.locator('#view-home').waitFor({ state: 'visible' });

  // 2. Organizer publishes signed ProcedurePortalV1
  await organizer.page.locator('#home-portals-section').waitFor({ state: 'visible' });
  await organizer.page.locator('#btn-portal-new').click();
  await organizer.page.locator('#modal-portal-editor').waitFor({ state: 'visible' });
  await organizer.page.locator('#portal-title').fill('モデル市 児童手当 窓口');
  await organizer.page.locator('#portal-faq-list .portal-faq-q').first().fill('別居監護申立書は XML で提出できますか？');
  await organizer.page.locator('#portal-faq-list .portal-faq-a').first().fill('はい。DTD や外部実体を含まない XML を無損失で暗号化提出できます。');
  await organizer.page.locator('#portal-faq-list .portal-faq-kw').first().fill('児童手当, 別居監護, XML, 認定請求');
  await organizer.page.locator('#btn-portal-publish').click();
  await organizer.page.locator('#portal-publish-result').waitFor({ state: 'visible' });
  const publishedPortalUrl = await organizer.page.locator('#portal-published-url').inputValue();
  await organizer.page.locator('#modal-portal-editor [data-close="modal-portal-editor"]').first().click();

  // 3. Applicant submits Child Allowance via /app/guide/ with repeatable child & XML attachment
  await applicant.page.goto(publishedPortalUrl);
  await applicant.page.locator('#guide-portal-title').filter({ hasText: 'モデル市 児童手当 窓口' }).waitFor();
  await applicant.page.locator('#guide-input').fill('児童手当を認定請求したい');
  await applicant.page.locator('#btn-send').click();
  await applicant.page.locator('.guide-card-rec', { hasText: '児童手当' })
    .getByRole('button', { name: 'チャットで申請を始める' }).click();

  const activeBox = () => applicant.page.locator('.guide-field-box').last();

  // application_kind
  await activeBox().locator('select').selectOption('initial_claim');
  await activeBox().locator('button[type="submit"]').click();

  // full_name (IVS / variant kanji preservation)
  await activeBox().locator('input[type="text"]').fill('髙橋 𠮷野');
  await activeBox().locator('button[type="submit"]').click();

  // full_name_kana
  await activeBox().locator('input[type="text"]').fill('タカハシ ヨシノ');
  await activeBox().locator('button[type="submit"]').click();

  // birth_date
  await activeBox().locator('input[type="date"]').fill('1988-04-12');
  await activeBox().locator('button[type="submit"]').click();

  // resident_address
  await activeBox().locator('input[type="text"]').fill('モデル市中央区1-2-3');
  await activeBox().locator('button[type="submit"]').click();

  // contact_phone
  await activeBox().locator('input[type="tel"]').fill('090-1234-5678');
  await activeBox().locator('button[type="submit"]').click();

  // pension_category
  await activeBox().locator('select').selectOption('employees_pension');
  await activeBox().locator('button[type="submit"]').click();

  // eligible_children (repeatable_group)
  await activeBox().getByRole('button', { name: /支給対象児童.*を追加/ }).click();
  const childRow = activeBox().locator('.repeatable-row').first();
  await childRow.locator('input[name="child_name"]').fill('髙橋 陽葵');
  await childRow.locator('input[name="child_birth_date"]').fill('2011-05-01');
  await childRow.locator('select[name="relationship"]').selectOption('child');
  await childRow.locator('select[name="cohabiting"]').selectOption('separate');
  await activeBox().locator('button[type="submit"]').click();

  // has_college_age_dependents -> false (keeps custody_expense_confirmation hidden)
  await activeBox().locator('select').selectOption('false');
  await activeBox().locator('button[type="submit"]').click();

  // has_separate_residence_child -> true (shows separate_custody_statement XML field)
  await activeBox().locator('select').selectOption('true');
  await activeBox().locator('button[type="submit"]').click();

  // separate_custody_statement (lossless XML upload)
  await activeBox().locator('input[type="file"]').setInputFiles({
    name: '別居監護申立書.xml',
    mimeType: 'application/xml',
    buffer: Buffer.from(SEPARATE_CUSTODY_XML, 'utf8'),
  });
  await activeBox().filter({ hasText: '暗号化送信の準備完了' }).waitFor();
  await activeBox().locator('button[type="submit"]').click();

  // Skip optional pension_proof, payout_bank_details, individual_number
  for (let i = 0; i < 3; i++) {
    const skipBtn = activeBox().getByRole('button', { name: 'スキップ' });
    if (await skipBtn.isVisible().catch(() => false)) {
      await skipBtn.click();
    }
  }

  await applicant.page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await applicant.page.locator('.guide-card-receipt').first().waitFor();

  // 4. Organizer opens entry detail and exports .cbor, .cose, .cddl, .xml
  await organizer.page.locator('#home-intake-list .intake-card', { hasText: '児童手当' })
    .getByRole('button', { name: '開く' }).click();
  await organizer.page.locator('#view-workspace').waitFor({ state: 'visible' });
  await organizer.page.locator('#btn-ws-refresh').click();
  await organizer.page.locator('#tab-responses').click();
  await organizer.page.locator('#ws-entries-tbody tr').filter({ hasText: '髙橋 𠮷野' }).waitFor();

  await organizer.page.locator('#ws-entries-tbody tr', { hasText: '髙橋 𠮷野' })
    .getByRole('button', { name: '詳細' }).click();
  await organizer.page.locator('#modal-entry-detail').waitFor({ state: 'visible' });

  await organizer.page.locator('#detail-cddl-box').waitFor({ state: 'visible' });
  const pinnedSha = await organizer.page.locator('#detail-cddl-sha256').getAttribute('data-cddl-sha256');
  assert.equal(pinnedSha, expectedCddl.cddlSha256Hex);

  async function downloadAndRead(btnSelector) {
    const [download] = await Promise.all([
      organizer.page.waitForEvent('download'),
      organizer.page.locator(btnSelector).click(),
    ]);
    const path = await download.path();
    assert.ok(path, `Expected download for ${btnSelector}`);
    return { name: download.suggestedFilename(), bytes: new Uint8Array(await readFile(path)) };
  }

  const cborDl = await downloadAndRead('#btn-detail-download-cbor');
  assert.match(cborDl.name, /\.cbor$/);
  const decoded = await decodeApplicationPayloadCbor(cborDl.bytes, {
    expectedSchemaUri: expectedCddl.schemaUri,
    expectedCddlSha256: expectedCddl.cddlSha256,
  });
  assert.equal(decoded.procedure_id, 'child-allowance-claim-v1');
  assert.equal(decoded.fields.full_name, '髙橋 𠮷野');
  assert.ok(Array.isArray(decoded.fields.eligible_children) && decoded.fields.eligible_children.length === 1);
  assert.equal(decoded.fields.eligible_children[0].child_name, '髙橋 陽葵');
  const xmlAtt = (decoded.attachments ?? []).find((a) => a.slot_id === 'separate_custody_statement');
  assert.ok(xmlAtt && xmlAtt.kind === 'xml_document');
  assert.equal(new TextDecoder().decode(xmlAtt.xml_bytes), SEPARATE_CUSTODY_XML);

  const coseDl = await downloadAndRead('#btn-detail-download-cose');
  assert.match(coseDl.name, /\.cose$/);
  assert.ok(coseDl.bytes.length > 0 && (coseDl.bytes[0] === 0xd2 || coseDl.bytes[0] === 0x84));

  const cddlDl = await downloadAndRead('#btn-detail-download-cddl');
  assert.match(cddlDl.name, /\.cddl$/);
  const cddlText = new TextDecoder().decode(cddlDl.bytes);
  assert.equal(bytesToHex(await computeCddlSha256(cddlText)), pinnedSha);

  const xmlDl = await downloadAndRead('#btn-detail-download-xml');
  assert.match(xmlDl.name, /\.xml$/);
  const xmlText = new TextDecoder().decode(xmlDl.bytes);
  assert.match(xmlText, /xmlns="urn:sorane:application:payload:v1"/);
  assert.match(xmlText, /髙橋 𠮷野/);
  assert.match(xmlText, /separate_custody_statement/);
  assert.equal(/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(xmlText), false);

  assert.deepEqual(organizer.errors, []);
  assert.deepEqual(applicant.errors, []);
});
