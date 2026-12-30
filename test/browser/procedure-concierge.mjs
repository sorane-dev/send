// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname } from 'node:path';
import { test } from 'node:test';
import { chromium } from 'playwright-core';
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
} from '../../protocol/procedure-portal.js';
import { GITHUB_OWNERSHIP_VCT } from '../../protocol/github-ownership.js';
import { createSignedSpotFormV2 } from '../../protocol/spot-intake.js';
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

async function startConciergeServer(t, extraRelayOptions = {}) {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const submissions = [];
  let relayOptionsRef = { onlineForms, ...extraRelayOptions };

  const server = createServer(async (req, res) => {
    try {
      const { pathname } = new URL(req.url, publicOrigin);
      if (pathname.startsWith('/api/delivery/v1/')) {
        const chunks = [];
        for await (const chunk of req) chunks.push(chunk);
        const body = chunks.length ? Buffer.concat(chunks) : undefined;
        if (req.method === 'POST' && pathname === '/api/delivery/v1/submit') {
          submissions.push(body);
        }
        const relayReq = new Request(new URL(req.url, publicOrigin), {
          method: req.method,
          headers: req.headers,
          body,
        });
        const relayRes = await dispatchDeliveryRelay(relayReq, store, relayOptionsRef);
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

  const pageErrors = [];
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
  page.on('pageerror', (err) => pageErrors.push(err.message));
  page.setDefaultTimeout(12_000);

  return {
    origin,
    page,
    store,
    onlineForms,
    submissions,
    pageErrors,
    setRelayOptions: (next) => { relayOptionsRef = { onlineForms, ...next }; },
  };
}

test('disaster demo portal: FAQ -> triage -> wallet pull -> shelter -> risai prefill -> VC attachment', async (t) => {
  const { origin, page, pageErrors } = await startConciergeServer(t);
  await page.goto(`${origin}/app/guide/#demo=disaster-bcp`);
  await page.locator('#guide-portal-title').filter({ hasText: '架空モデル市 災害支援・手続き窓口（デモ）' }).waitFor();
  assert.equal(await page.locator('#demo-banner').isVisible(), true);
  assert.equal(await page.locator('#guide-sheet-pane').isVisible(), false);

  // Seed synthetic demo wallet (explicit click, zero Passkey prompt on load)
  await page.locator('#btn-seed-demo-wallet').click();
  await page.locator('#demo-wallet-status').filter({ hasText: '追加済み' }).waitFor();

  // Consultation query
  await page.locator('#guide-input').fill('台風で自宅が浸水した。避難所に行きたい');
  await page.locator('#btn-send').click();
  await page.locator('.guide-card-faq').first().waitFor();

  // Triage answers
  await page.getByRole('button', { name: '避難所を利用する' }).last().click();
  await page.getByRole('button', { name: 'はい' }).last().click();
  await page.locator('.guide-card-rec').filter({ hasText: '避難所チェックイン' }).first().waitFor();
  await page.locator('.guide-card-rec').filter({ hasText: '罹災証明書 交付申請' }).first().waitFor();

  // Start shelter check-in inside same chat thread
  await page.locator('.guide-card-rec').filter({ hasText: '避難所チェックイン' }).last().getByRole('button', { name: 'チャットで申請を始める' }).click();
  await page.locator('#guide-sheet-pane').waitFor({ state: 'visible' });

  // Pull attributes from Wallet via disclosure confirmation card
  await page.getByRole('button', { name: '🪪 ウォレットから基本情報を引き出す' }).click();
  await page.locator('.guide-card-disclosure').filter({ hasText: 'ウォレット開示確認' }).getByRole('button', { name: 'この内容でウォレットから引き出す' }).click();

  // Live application sheet reflects pulled values!
  await page.locator('#sheet-fields').filter({ hasText: '山田 太郎' }).waitFor();
  await page.locator('#sheet-fields').filter({ hasText: '1985-04-01' }).waitFor();
  await page.locator('#sheet-fields').filter({ hasText: '架空モデル市中央1-2-3' }).waitFor();

  // Complete remaining required fields in shelter check-in
  await page.locator('.guide-field-box select').last().selectOption('避難所内');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  // Skip optional phone
  await page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();
  // Safety consent
  await page.locator('.guide-field-box select').last().selectOption('支援措置（厳格非公開）');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  // Medical notes (restricted)
  await page.locator('.guide-field-box textarea').last().fill('テスト服薬メモ');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '入力内容を確認' }).click();

  // Approve & seal COSE envelope
  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).click();
  await page.locator('.guide-card-receipt').first().waitFor();

  // Continue seamlessly to Risai Shomei with shared prefill!
  await page.getByRole('button', { name: /続けて「罹災証明書 交付申請」へ/ }).click();
  await page.locator('.guide-card-disclosure').filter({ hasText: '共通項目の引き継ぎ確認' }).waitFor();
  await page.getByRole('button', { name: '選んだ項目を引き継ぐ' }).click();
  await page.locator('#sheet-fields').filter({ hasText: '山田 太郎' }).waitFor();

  // Fill remaining Risai fields
  await page.locator('.guide-field-box select').last().selectOption('本人（世帯主）');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box input[type="text"]').last().fill('令和8年台風第10号（デモ）');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box input[type="date"]').last().fill('2026-09-15');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();
  await page.locator('.guide-field-box select').last().selectOption('現地調査を希望');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();

  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await page.locator('.guide-card-receipt').nth(1).waitFor();

  // Continue to Disaster Relief Benefit and attach VC from Wallet!
  await page.getByRole('button', { name: /続けて「被災者支援・減免申請（証明書添付デモ）」へ/ }).last().click();
  await page.getByRole('button', { name: '選んだ項目を引き継ぐ' }).last().click();
  await page.getByRole('button', { name: '🪪 ウォレットの証明書を添付' }).last().click();
  await page.locator('.guide-card-disclosure').filter({ hasText: 'デジタル証明書の添付確認' }).last().getByRole('button', { name: 'この証明書を添付する' }).click();
  await page.locator('#sheet-fields').filter({ hasText: '罹災証明書（架空モデル市・評価用）' }).waitFor();

  await page.locator('.guide-field-box select').last().selectOption('義援金・見舞金');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '入力内容を確認' }).click();
  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await page.locator('.guide-card-receipt').nth(2).waitFor();

  assert.deepEqual(pageErrors, []);
});

test('signed online relay portal verifies, submits encrypted envelope to relay inbox, and rejects out-of-scope queries', async (t) => {
  const { origin, page, store, onlineForms, submissions, pageErrors } = await startConciergeServer(t);
  const relayFetch = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, { onlineForms });

  const org = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-1');
  const orgDid = didJwkFromPublicJwk(org.publicJwk);
  const owner = await keyHashFromDid(orgDid);
  const nowSec = Math.floor(Date.now() / 1000);

  const manifest = await createSignedManifest({
    rootPrivateJwk: org.privateJwk,
    rootPublicJwk: org.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk }],
    relays: [{ url: relayBase, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  await relayFetch(`${relayBase}/manifests/${owner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });

  const signedForm = await createSignedSpotFormV2({
    id: 'online-shelter-check',
    rosterId: 'online-shelter-roster',
    title: 'オンライン避難所登録',
    relay: relayBase,
    procedure: { id: 'online-shelter-check', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, org);
  const formId = await publishOnlineForm(relayBase, signedForm.signedFormToken, org, owner, relayFetch);

  const { signedPortalToken, portalId } = await createSignedProcedurePortal({
    portal_id: 'online-demo-portal',
    version: '1.0.0',
    title: 'オンライン検証窓口',
    organizer_name: '検証自治体',
    welcome_message: '避難所登録のご相談をどうぞ。',
    quick_prompts: ['避難所'],
    fallback_guidance: {
      out_of_scope_message: 'この窓口の対象外です。',
      external_faq_url: 'https://faq.sorane.dev/',
    },
    triage_questions: [],
    procedures: [{
      procedure_id: 'online-shelter-check',
      title: 'オンライン避難所登録',
      summary: '氏名を入力して暗号化送信します。',
      form_ref: { kind: 'online_form_id', value: formId },
      triggers: ['避難所'],
      match_reason: '避難所登録の対象です。',
    }],
    faqs: [{
      id: 'faq-online',
      question: '避難所登録とは何ですか？',
      answer: 'オンラインで安全に登録できます。',
      keywords: ['避難所'],
      related_procedure_ids: ['online-shelter-check'],
    }],
    issued_at: nowSec,
    expires_at: nowSec + 86400,
  }, org);
  await publishProcedurePortal(relayBase, signedPortalToken, org, owner, relayFetch);

  await page.goto(`${origin}/app/guide/#${portalId}`);
  await page.locator('#guide-portal-title').filter({ hasText: 'オンライン検証窓口' }).waitFor();
  assert.equal(await page.locator('#demo-banner').isVisible(), false);

  // Out-of-scope query stays closed-world
  await page.locator('#guide-input').fill('確定申告の医療費控除について教えて');
  await page.locator('#btn-send').click();
  await page.locator('.guide-card').filter({ hasText: '対象外のご相談' }).waitFor();

  // In-scope query -> start -> submit encrypted envelope to relay
  await page.locator('#guide-input').fill('避難所');
  await page.locator('#btn-send').click();
  await page.getByRole('button', { name: 'チャットで申請を始める' }).click();
  await page.locator('.guide-field-box input[type="text"]').last().fill('オンライン 太郎');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '入力内容を確認' }).click();
  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).click();
  await page.locator('.guide-card-receipt').filter({ hasText: '暗号化送信完了' }).waitFor();
  assert.equal(submissions.length, 1);
  assert.deepEqual(pageErrors, []);
});

test('Sorane Project onboarding demo: comprehensive FAQ -> My Number minimal pull -> GitHub -> Contributor VC attachment', async (t) => {
  const { origin, page, pageErrors } = await startConciergeServer(t);
  await page.goto(`${origin}/app/guide/#demo=sorane-onboarding`);
  await page.locator('#guide-portal-title').filter({ hasText: 'Sorane Project 参加・なんでも案内窓口（デモ）' }).waitFor();
  assert.equal(await page.locator('#demo-banner').isVisible(), true);

  // Seed synthetic demo wallet (includes synthetic My Number Card + Contributor VC)
  await page.locator('#btn-seed-demo-wallet').click();
  await page.locator('#demo-wallet-status').filter({ hasText: '証明書 VC 2 件' }).waitFor();

  // Ask about Sorane secure coding standard and license policy
  await page.locator('#guide-input').fill('セキュアコーディング基準とライセンス方針は？');
  await page.locator('#btn-send').click();
  await page.locator('.guide-card-faq').filter({ hasText: 'SORANE-SEC-STD' }).first().waitFor();

  // Answer triage for first-time contributor
  await page.getByRole('button', { name: 'はじめて参加登録・コントリビュートしたい' }).last().click();
  await page.getByRole('button', { name: 'いいえ' }).last().click();
  await page.locator('.guide-card-rec').filter({ hasText: 'Sorane Project 参加登録・本人確認' }).last().waitFor();

  // Start onboarding procedure inside same chat thread
  await page.locator('.guide-card-rec').filter({ hasText: 'Sorane Project 参加登録・本人確認' }).last().getByRole('button', { name: 'チャットで申請を始める' }).click();
  await page.locator('#guide-sheet-pane').waitFor({ state: 'visible' });

  // Pull minimal identity attributes from Wallet (verify NO 12-digit Individual Number requested)
  await page.getByRole('button', { name: '🪪 ウォレットから基本情報を引き出す' }).click();
  const disclosureCard = page.locator('.guide-card-disclosure').filter({ hasText: 'ウォレット開示確認' }).last();
  await disclosureCard.waitFor();
  const disclosureText = await disclosureCard.innerText();
  assert.ok(!disclosureText.includes('個人番号（12桁）'), 'Must not request 12-digit Individual Number');
  await disclosureCard.getByRole('button', { name: 'この内容でウォレットから引き出す' }).click();

  await page.locator('#sheet-fields').filter({ hasText: '山田 太郎' }).waitFor();
  await page.locator('#sheet-fields').filter({ hasText: '1985-04-01' }).waitFor();

  // Issue verified GitHub ownership proof inside chat (demo shortcut exercises real COSE signing & verification!)
  await page.getByRole('button', { name: '🐙 テスト用 GitHub 所有証明を発行（評価デモ）' }).click();
  await page.locator('#sheet-fields').filter({ hasText: 'GitHub 所有証明 (github:sorane-demo-dev)' }).waitFor();
  // Contribution roles (multiselect)
  await page.locator('.guide-field-box input[type="checkbox"]').last().check();
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  // Target repos (multiselect)
  await page.locator('.guide-field-box input[type="checkbox"]').last().check();
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  // Agree to license / clean-room policy (boolean select)
  const agreeLicenseBox = page.locator('.guide-field-box').last();
  await agreeLicenseBox.locator('select').selectOption({ label: 'はい' });
  await agreeLicenseBox.getByRole('button', { name: '次の項目' }).click();
  // Agree to SORANE-SEC-STD
  const agreeSecBox = page.locator('.guide-field-box').last();
  await agreeSecBox.locator('select').selectOption({ label: 'はい' });
  await agreeSecBox.getByRole('button', { name: '次の項目' }).click();
  // Skip optional public key note
  await page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();

  // Approve & seal onboarding envelope
  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await page.locator('.guide-card-receipt').first().waitFor();

  // Now ask about Contributor VC / committer key registration and open from the FAQ card
  await page.locator('#guide-input').fill('Contributor VC でコミッタ署名鍵を登録したい');
  await page.locator('#btn-send').click();
  await page.locator('.guide-card-faq').filter({ hasText: 'sorane-contributor-v1 VC' }).last().getByRole('button', { name: /「Sorane コミッタ権限・リリース署名鍵の登録申請」を確認/ }).click();

  // Prefill github_handle from onboarding submission!
  await page.locator('.guide-card-disclosure').filter({ hasText: '共通項目の引き継ぎ確認' }).last().waitFor();
  await page.getByRole('button', { name: '選んだ項目を引き継ぐ' }).last().click();
  await page.locator('#sheet-fields').filter({ hasText: 'sorane-demo-dev' }).waitFor();

  // Attach Contributor VC from Wallet via minimal disclosure card
  await page.getByRole('button', { name: '🪪 ウォレットの証明書を添付' }).last().click();
  await page.locator('.guide-card-disclosure').filter({ hasText: 'デジタル証明書の添付確認' }).last().getByRole('button', { name: 'この証明書を添付する' }).click();
  await page.locator('#sheet-fields').filter({ hasText: 'Sorane Contributor 証明書（評価用デモ）' }).waitFor();

  // Target repo, key kind, public key, skip justification
  await page.locator('.guide-field-box select').last().selectOption('send');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box select').last().selectOption('ML-DSA-87 / PQC リリース鍵');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box textarea').last().fill('ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDemoPlaceholderKey');
  await page.locator('.guide-field-box').last().getByRole('button', { name: '次の項目' }).click();
  await page.locator('.guide-field-box').last().getByRole('button', { name: 'スキップ' }).click();

  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).last().click();
  await page.locator('.guide-card-receipt').nth(1).waitFor();

  assert.deepEqual(pageErrors, []);
});

test('in-chat GitHub OAuth PKCE redirect & callback verifies attestation without exposing access tokens', async (t) => {
  const { origin, page, store, onlineForms, submissions, pageErrors, setRelayOptions } = await startConciergeServer(t);
  const redirectUri = `${origin}/app/guide/`;
  const mockUpstream = async (input) => {
    const url = String(input);
    if (url === 'https://github.com/login/oauth/access_token') {
      return new Response(JSON.stringify({
        access_token: 'ghu_never_exposed_to_browser',
        token_type: 'bearer',
        expires_in: 28800,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (url === 'https://api.github.com/user') {
      return new Response(JSON.stringify({
        login: 'octocat-verified',
        id: 123456,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    throw new Error(`Unexpected GitHub upstream request: ${url}`);
  };
  setRelayOptions({
    githubAppOAuth: {
      clientId: 'Iv1.testapp',
      clientSecret: 'test-secret',
      allowedRedirectUris: new Set([redirectUri]),
    },
    fetchImpl: mockUpstream,
  });

  const relayFetch = (input, init) => dispatchDeliveryRelay(new Request(input, init), store, { onlineForms });
  const org = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-1');
  const orgDid = didJwkFromPublicJwk(org.publicJwk);
  const owner = await keyHashFromDid(orgDid);
  const nowSec = Math.floor(Date.now() / 1000);

  const manifest = await createSignedManifest({
    rootPrivateJwk: org.privateJwk,
    rootPublicJwk: org.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk }],
    relays: [{ url: relayBase, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  await relayFetch(`${relayBase}/manifests/${owner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });

  const signedForm = await createSignedSpotFormV2({
    id: 'gh-oauth-intake',
    rosterId: 'gh-oauth-roster',
    title: 'GitHub 所有証明付き参加登録',
    relay: relayBase,
    procedure: { id: 'gh-oauth-proc', version: '1.0.0' },
    fields: [
      { id: 'github_handle', label: 'GitHub アカウント名', type: 'text', required: true, sensitivity: 'general' },
      {
        id: 'github_ownership_proof',
        label: 'GitHub 所有証明',
        type: 'file',
        required: true,
        sensitivity: 'general',
        accept: ['application/json'],
        storage_mode: 'inline',
        max_file_bytes: 262_144,
        accept_credentials: [{
          label: 'GitHub アカウント所有証明（idp_verified）',
          formats: ['dc+sd-jwt'],
          vct: GITHUB_OWNERSHIP_VCT,
          required_claims: ['github_login', 'alias_key', 'trust_level'],
          optional_claims: ['github_user_id'],
        }],
      },
    ],
    expiresAt: nowSec + 86400,
  }, org);
  const formId = await publishOnlineForm(relayBase, signedForm.signedFormToken, org, owner, relayFetch);

  const { signedPortalToken, portalId } = await createSignedProcedurePortal({
    portal_id: 'gh-oauth-portal',
    version: '1.0.0',
    title: 'OAuth 検証窓口',
    organizer_name: '検証組織',
    welcome_message: 'GitHub 所有証明を試せます。',
    quick_prompts: ['参加'],
    fallback_guidance: { out_of_scope_message: '対象外です。' },
    triage_questions: [],
    procedures: [{
      procedure_id: 'gh-oauth-proc',
      title: 'GitHub 所有証明付き参加登録',
      summary: 'OAuth PKCE で GitHub 所有証明を添付します。',
      form_ref: { kind: 'online_form_id', value: formId },
      triggers: ['参加'],
      match_reason: '対象手続きです。',
    }],
    faqs: [{
      id: 'faq-gh',
      question: 'GitHub 所有証明とは？',
      answer: 'OAuth PKCE でトークンを破棄し署名のみ添付します。',
      keywords: ['参加', 'github'],
      related_procedure_ids: ['gh-oauth-proc'],
    }],
    issued_at: nowSec,
    expires_at: nowSec + 86400,
  }, org);
  await publishProcedurePortal(relayBase, signedPortalToken, org, owner, relayFetch);

  // Intercept browser navigation to GitHub authorize endpoint and redirect back with code + state
  await page.route('https://github.com/login/oauth/authorize*', async (route) => {
    const authUrl = new URL(route.request().url());
    const state = authUrl.searchParams.get('state');
    assert.ok(state && authUrl.searchParams.get('code_challenge'));
    await route.fulfill({
      status: 302,
      headers: { location: `${redirectUri}?code=synthetic-oauth-code&state=${encodeURIComponent(state)}#${portalId}` },
    });
  });

  await page.goto(`${redirectUri}#${portalId}`);
  await page.locator('#guide-portal-title').filter({ hasText: 'OAuth 検証窓口' }).waitFor();
  await page.locator('#guide-input').fill('参加');
  await page.locator('#btn-send').click();
  await page.getByRole('button', { name: 'チャットで申請を始める' }).click();

  await page.getByRole('button', { name: '🐙 GitHub で所有を確認する（OAuth PKCE）' }).click();

  // After PKCE redirect + relay attestation exchange + signature verification, sheet is filled and review card shows!
  await page.locator('#sheet-fields').filter({ hasText: 'octocat-verified' }).waitFor();
  await page.locator('#sheet-fields').filter({ hasText: 'GitHub 所有証明 (github:octocat-verified)' }).waitFor();

  // Ensure access token never leaked into sessionStorage or DOM
  const sessionDump = await page.evaluate(() => JSON.stringify(sessionStorage));
  assert.ok(!sessionDump.includes('ghu_never_exposed_to_browser'));
  const bodyText = await page.locator('body').innerText();
  assert.ok(!bodyText.includes('ghu_never_exposed_to_browser'));

  await page.getByRole('button', { name: '内容を承認して暗号化送信' }).click();
  await page.locator('.guide-card-receipt').filter({ hasText: '暗号化送信完了' }).waitFor();
  assert.equal(submissions.length, 1);
  assert.deepEqual(pageErrors, []);
});
