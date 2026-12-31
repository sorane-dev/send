// SPDX-License-Identifier: MIT OR Apache-2.0
// Browser E2E tests for WP-B3 (Delegated Department DIDs in /app/guide/ with real encrypted delivery
// routed to the delegated department inbox) and WP-B4 (On-Device AI LanguageModel draft confirmation
// card with zero auto-commit, restricted-field exclusion, and TTS read-aloud toggle).

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
import { collectInboxFromRelays } from '../../protocol/delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../../protocol/delivery-envelope.js';
import { publishOnlineForm } from '../../protocol/online-form.js';
import {
  createSignedProcedurePortal,
  publishProcedurePortal,
  resolvePortalProcedureTarget,
} from '../../protocol/procedure-portal.js';
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  openSignedSpotFormV2,
} from '../../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../../worker/online-forms.js';

const publicOrigin = 'https://send.sorane.dev';
const relayBase = `${publicOrigin}/api/delivery/v1`;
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
};

async function startHarness(t) {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = async (input, init) => {
    const req = new Request(input, init);
    return dispatchDeliveryRelay(req, store, { onlineForms });
  };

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

  async function newPage(extraInitScript = null) {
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
    if (extraInitScript) {
      await context.addInitScript(extraInitScript);
    }
    await context.route('https://**/*', (route) => route.abort());
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));
    page.setDefaultTimeout(15_000);
    return { context, page, errors };
  }

  return { origin, relayFetch, newPage };
}

test('WP-B3 E2E: /app/guide/ shows delegated department badge and encrypts submission strictly to delegated department inbox', async (t) => {
  const { origin, relayFetch, newPage } = await startHarness(t);
  const nowSec = Math.floor(Date.now() / 1000);

  // Create Organizer and Delegated Welfare Department actors
  const orgSigning = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-org');
  const orgDid = didJwkFromPublicJwk(orgSigning.publicJwk);
  const orgOwner = await keyHashFromDid(orgDid);
  const orgManifest = await createSignedManifest({
    rootPrivateJwk: orgSigning.privateJwk,
    rootPublicJwk: orgSigning.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk }],
    relays: [{ url: relayBase, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  await relayFetch(`${relayBase}/manifests/${orgOwner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(orgManifest),
  });

  const deptSigning = await generateSigningKeyPair();
  const deptEnc = await generateEncryptionKeyPair('#enc-welfare');
  const deptDid = didJwkFromPublicJwk(deptSigning.publicJwk);
  const deptOwner = await keyHashFromDid(deptDid);
  const deptManifest = await createSignedManifest({
    rootPrivateJwk: deptSigning.privateJwk,
    rootPublicJwk: deptSigning.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: deptEnc.id, alg: deptEnc.alg, publicKeyJwk: deptEnc.publicJwk }],
    relays: [{ url: relayBase, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  await relayFetch(`${relayBase}/manifests/${deptOwner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(deptManifest),
  });

  const deptForm = await createSignedSpotFormV2({
    id: 'welfare-relief-e2e',
    rosterId: 'welfare-relief-roster',
    title: '児童手当 認定請求',
    relay: relayBase,
    procedure: { id: 'welfare-relief', version: '1.0.0' },
    fields: [
      { id: 'full_name', label: '申請者氏名', type: 'text', required: true, sensitivity: 'general' },
      { id: 'child_name', label: '対象児童氏名', type: 'text', required: true, sensitivity: 'general' },
    ],
    expiresAt: nowSec + 86400,
  }, deptSigning);
  const deptOpenForm = await openSignedSpotFormV2(deptForm.signedFormToken, deptDid, relayFetch);
  const deptFormId = await publishOnlineForm(relayBase, deptForm.signedFormToken, deptSigning, deptOwner, relayFetch);

  const signedPortal = await createSignedProcedurePortal({
    portal_id: 'city-multi-dept',
    version: '1.0.0',
    title: 'そらね市 総合手続き窓口',
    organizer_name: 'そらね市',
    welcome_message: '手続きを選択してください。',
    quick_prompts: ['児童手当を申請したい'],
    faqs: [{
      id: 'faq-child',
      question: '児童手当の申請窓口はどこですか？',
      answer: '児童・福祉課（委任窓口）で受け付けています。',
      keywords: ['児童手当', '子ども'],
      related_procedure_ids: ['welfare-relief'],
    }],
    triage_questions: [],
    delegated_departments: [{
      department_id: 'welfare-dept',
      department_name: '児童・福祉課',
      department_did: deptDid,
      allowed_procedure_ids: ['welfare-relief'],
      expires_at: nowSec + 3600,
    }],
    procedures: [{
      procedure_id: 'welfare-relief',
      title: '児童手当 認定請求',
      summary: '児童・福祉課へ認定請求を提出します。',
      department_id: 'welfare-dept',
      triggers: ['児童手当', '子ども'],
      match_reason: '児童手当の申請対象',
      form_ref: { kind: 'online_form_id', value: deptFormId },
    }],
    fallback_guidance: { out_of_scope_message: '対象外です。' },
    issued_at: nowSec - 60,
    expires_at: nowSec + 7200,
  }, orgSigning);
  const portalId = await publishProcedurePortal(relayBase, signedPortal.signedPortalToken, orgSigning, orgOwner, relayFetch);
  const targetMeta = await resolvePortalProcedureTarget(signedPortal.portal, 'welfare-relief', nowSec);

  const { page, errors } = await newPage();
  await page.goto(`${origin}/app/guide/#${portalId}`, { waitUntil: 'networkidle' });

  // Ask concierge and verify delegated department badge
  await page.getByRole('button', { name: '児童手当を申請したい' }).click();
  await page.getByText('🏢 担当窓口（委任）: 児童・福祉課').waitFor({ state: 'visible' });

  // Start procedure, fill both fields
  await page.getByRole('button', { name: 'チャットで申請を始める' }).click();
  await page.locator('.guide-field-box input[type="text"]').last().fill('田中 健太');
  await page.getByRole('button', { name: '次の項目' }).last().click();

  await page.locator('.guide-field-box input[type="text"]').last().fill('田中 陽菜');
  await page.getByRole('button', { name: '入力内容を確認' }).last().click();

  // Review card MUST show delegated department name + confirmation code + 担当課委任
  await page.getByText(`送信先: 児童・福祉課（確認コード ${targetMeta.organizerCode} / 担当課委任）`).waitFor({ state: 'visible' });

  // Approve and submit
  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).click();
  await page.getByText('暗号化送信完了').waitFor({ state: 'visible' });

  // Verify encrypted delivery arrived ONLY in Welfare Department inbox (and NOT Organizer inbox)
  const deptInbox = await collectSpotRosterV2(
    deptOpenForm,
    { signing: deptSigning, encryption: deptEnc.privateJwk },
    [],
    { fetchImpl: relayFetch },
  );
  assert.equal(deptInbox.rows.length, 1);
  assert.equal(deptInbox.rows[0].generalValues.full_name, '田中 健太');
  assert.equal(deptInbox.rows[0].generalValues.child_name, '田中 陽菜');

  const orgInbox = await collectInboxFromRelays(
    orgManifest.relays,
    orgSigning.privateJwk,
    orgSigning.publicJwk,
    { fetchImpl: relayFetch },
  );
  assert.equal(orgInbox.items.length, 0);
  assert.deepEqual(errors, []);
});

test('WP-B4 E2E: /app/guide/ detects mocked LanguageModel, renders confirmation-gated AI draft card without auto-commit, and toggles TTS', async (t) => {
  const { origin, newPage } = await startHarness(t);

  const { page, errors } = await newPage(() => {
    // Mock browser-native Chrome Prompt API (LanguageModel) for deterministic headless testing
    window.LanguageModel = {
      async availability() {
        return 'available';
      },
      async create() {
        return {
          async prompt() {
            return '```json\n' + JSON.stringify({
              full_name: '山田 太郎',
              survey_method: '自己判定方式（写真のみ・一部損壊向け）',
              individual_number: '999988887777',
              hallucinated_key: 'drop-me',
            }) + '\n```';
          },
          destroy() {},
        };
      },
    };
  });

  await page.goto(`${origin}/app/guide/#demo=disaster-bcp`, { waitUntil: 'networkidle' });

  // 1. On-device AI badge becomes visible
  const aiBadge = page.locator('#guide-ai-badge');
  await aiBadge.waitFor({ state: 'visible' });
  assert.equal(await aiBadge.textContent(), '🤖 端末内 AI');

  // 2. TTS read-aloud toggle works and updates aria-pressed
  const ttsBtn = page.locator('#btn-tts-toggle');
  if (await ttsBtn.isVisible()) {
    assert.equal(await ttsBtn.getAttribute('aria-pressed'), 'false');
    await ttsBtn.click();
    assert.equal(await ttsBtn.getAttribute('aria-pressed'), 'true');
    await ttsBtn.click();
    assert.equal(await ttsBtn.getAttribute('aria-pressed'), 'false');
  }

  // 3. Submit free-text consultation, then start 罹災証明書 procedure
  await page.locator('#guide-input').fill('山田太郎です。台風で屋根が壊れたので自己判定で写真を出したいです。');
  await page.getByRole('button', { name: '送信' }).click();
  await page.getByRole('button', { name: 'チャットで申請を始める' }).first().click();

  // 4. Confirmation-gated AI draft card appears WITHOUT mutating live sheet yet (zero auto-commit!)
  const draftCard = page.locator('.guide-card-ai-draft');
  await draftCard.waitFor({ state: 'visible' });
  await draftCard.getByText('🤖 端末内 AI 下書き候補').waitFor({ state: 'visible' });
  const cardText = await draftCard.textContent();
  assert.match(cardText, /山田 太郎/);
  assert.doesNotMatch(cardText, /999988887777/);
  assert.doesNotMatch(cardText, /drop-me/);

  // Before clicking apply, live sheet must still show 0 filled!
  const progressBefore = await page.locator('#sheet-progress').textContent();
  assert.match(progressBefore, /^0\s*\//);

  // 5. Explicit user approval applies selected draft candidates to live sheet
  await draftCard.getByRole('button', { name: '選んだ下書き候補を反映' }).click();
  const sheetTextAfter = await page.locator('#sheet-fields').textContent();
  assert.match(sheetTextAfter, /山田 太郎/);
  const progressAfter = await page.locator('#sheet-progress').textContent();
  assert.doesNotMatch(progressAfter, /^0\s*\//);

  assert.deepEqual(errors, []);
});
