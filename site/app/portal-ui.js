// SPDX-License-Identifier: MIT OR Apache-2.0
// Organizer Portal Publisher UI for /app/ (WP-B1):
// Bundles multiple owned intake forms + custom FAQs + triage questions into a signed,
// digest-pinned ProcedurePortalV1 published at `/app/guide/#<portal_id>` with printable QR.

import { DEFAULT_PUBLIC_RELAY_URL } from './protocol/findability.js';
import { publishOnlineForm } from './protocol/online-form.js';
import {
  createSignedProcedurePortal,
  parseSitesFaqDataJson,
  PORTAL_GUIDE_PAGE,
  publishProcedurePortal,
} from './protocol/procedure-portal.js';
import {
  createSignedSpotFormV2,
  spotFormV2FromRoster,
  spotOrganizerCode,
} from './protocol/spot-intake.js';
import { drawQrCode } from '../spot/qr.js';
import {
  ensureManifestPublished,
  getRelayApiBase,
} from './shared-utils.js';

const DEFAULT_PORTAL_TTL_SEC = 30 * 24 * 60 * 60; // 30 days

function slugifyId(raw, fallbackPrefix) {
  const base = String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  if (base && /^[a-z0-9][a-z0-9_-]{0,63}$/.test(base)) return base;
  return `${fallbackPrefix}-${crypto.randomUUID().slice(0, 8)}`;
}

function splitTokens(raw, maxItems, maxLen) {
  return String(raw || '')
    .split(/[\n,、]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, maxItems)
    .map((s) => s.slice(0, maxLen));
}

function defaultTriggersForRoster(rec) {
  const base = [];
  if (rec.roster?.title) {
    base.push(rec.roster.title.slice(0, 40));
    const parts = rec.roster.title
      .split(/[\s　・／/（）()「」【】\-–—]+/)
      .map((s) => s.trim())
      .filter((s) => s.length >= 2);
    base.push(...parts.slice(0, 6));
  }
  if (rec.procedure?.template?.id) base.push(rec.procedure.template.id.replace(/[-_]+/g, ' ').slice(0, 40));
  if (rec.roster?.template_kind === 'evacuee') base.push('避難所', 'チェックイン');
  else base.push('申請', '手続き');
  return Array.from(new Set(base.filter(Boolean))).slice(0, 12);
}

/**
 * @param {{
 *   $: (id: string) => any,
 *   state: any,
 *   sortedRosters: () => any[],
 *   saveState: (opts?: { reportError?: boolean }) => Promise<void>,
 *   toast: (message: string, kind?: string) => void,
 *   copyToClipboard: (text: string, okMessage?: string) => Promise<void>,
 *   triggerPrint: (classes: string | string[]) => void,
 *   EXPIRY_FORMAT: Intl.DateTimeFormat,
 * }} deps
 */
export function createPortalUi(deps) {
  const {
    $,
    state,
    sortedRosters,
    saveState,
    toast,
    copyToClipboard,
    triggerPrint,
    EXPIRY_FORMAT,
  } = deps;

  /** @type {string | null} */
  let editingPortalId = null;

  function portalOrigin() {
    return location.origin.startsWith('http') ? location.origin : DEFAULT_PUBLIC_RELAY_URL;
  }

  function buildPortalGuideUrl(portalId) {
    return `${portalOrigin()}${PORTAL_GUIDE_PAGE}#${portalId}`;
  }

  function sortedPortals() {
    const portals = state.portals && typeof state.portals === 'object' ? Object.values(state.portals) : [];
    return portals.sort((a, b) => (b.publishedAt || 0) - (a.publishedAt || 0));
  }

  function renderHomePortals() {
    const section = $('home-portals-section');
    const list = $('home-portal-list');
    const emptyNote = $('home-portals-empty');
    if (!section || !list) return;

    const rosters = sortedRosters();
    const portals = sortedPortals();
    section.classList.toggle('hidden', rosters.length === 0 && portals.length === 0);
    if (emptyNote) emptyNote.classList.toggle('hidden', portals.length > 0);
    list.replaceChildren();

    for (const p of portals) {
      const url = buildPortalGuideUrl(p.portalId);
      const li = document.createElement('li');
      li.className = 'intake-card portal-card';

      const head = document.createElement('div');
      head.className = 'intake-card-head';
      const title = document.createElement('h3');
      title.className = 'intake-card-title';
      title.textContent = p.title;
      const badge = document.createElement('span');
      badge.className = 'pill pill-portal';
      badge.textContent = '対話窓口';
      head.append(title, badge);

      const stats = document.createElement('div');
      stats.className = 'intake-card-stats';
      const s1 = document.createElement('span');
      s1.textContent = `手続き ${p.procedures?.length || 0} 件`;
      const s2 = document.createElement('span');
      s2.textContent = `FAQ ${p.faqs?.length || 0} 件`;
      const s3 = document.createElement('span');
      s3.textContent = p.organizerCode ? `確認コード: ${p.organizerCode}` : '署名公開済み';
      stats.append(s1, s2, s3);

      const actions = document.createElement('div');
      actions.className = 'btn-row mt-xs';

      const openLink = document.createElement('a');
      openLink.className = 'btn primary small-btn';
      openLink.href = url;
      openLink.target = '_blank';
      openLink.rel = 'noopener noreferrer';
      openLink.textContent = 'ガイドを開く ↗';

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn small-btn';
      copyBtn.textContent = 'URL コピー';
      copyBtn.addEventListener('click', () => copyToClipboard(url, '対話窓口 URL をコピーしました'));

      const qrBtn = document.createElement('button');
      qrBtn.type = 'button';
      qrBtn.className = 'btn small-btn';
      qrBtn.textContent = 'QR・印刷';
      qrBtn.addEventListener('click', () => openPortalQrModal(p));

      const editBtn = document.createElement('button');
      editBtn.type = 'button';
      editBtn.className = 'btn ghost small-btn';
      editBtn.textContent = '編集・再発行';
      editBtn.addEventListener('click', () => openPortalEditor(p.id));

      const delBtn = document.createElement('button');
      delBtn.type = 'button';
      delBtn.className = 'btn ghost small-btn';
      delBtn.textContent = '削除';
      delBtn.addEventListener('click', async () => {
        if (!window.confirm(`対話窓口「${p.title}」をこの端末の一覧から削除しますか？`)) return;
        delete state.portals[p.id];
        await saveState();
        renderHomePortals();
        toast('対話窓口を削除しました');
      });

      actions.append(openLink, copyBtn, qrBtn, editBtn, delBtn);
      li.append(head, stats, actions);
      list.append(li);
    }
  }

  function addFaqRow(initial = {}) {
    const container = $('portal-faq-list');
    if (!container) return;
    const row = document.createElement('div');
    row.className = 'portal-faq-row';

    const qInput = document.createElement('input');
    qInput.type = 'text';
    qInput.className = 'portal-faq-q';
    qInput.maxLength = 160;
    qInput.placeholder = '質問（例: 申請に必要な持ち物は？）';
    qInput.setAttribute('aria-label', 'FAQ の質問');
    qInput.value = initial.question || '';

    const aInput = document.createElement('textarea');
    aInput.className = 'portal-faq-a';
    aInput.rows = 2;
    aInput.maxLength = 1000;
    aInput.placeholder = '回答（窓口の範囲内で案内できる内容）';
    aInput.setAttribute('aria-label', 'FAQ の回答');
    aInput.value = initial.answer || '';

    const metaRow = document.createElement('div');
    metaRow.className = 'portal-faq-meta';

    const kwInput = document.createElement('input');
    kwInput.type = 'text';
    kwInput.className = 'portal-faq-kw';
    kwInput.maxLength = 200;
    kwInput.placeholder = '検索キーワード（カンマ区切り・任意）';
    kwInput.setAttribute('aria-label', 'FAQ の検索キーワード');
    kwInput.value = Array.isArray(initial.keywords) ? initial.keywords.join(', ') : '';

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn ghost small-btn';
    removeBtn.textContent = '削除';
    removeBtn.addEventListener('click', () => {
      if (container.children.length <= 1) {
        toast('FAQ は 1 件以上必要です', 'err');
        return;
      }
      row.remove();
    });

    metaRow.append(kwInput, removeBtn);
    row.append(qInput, aInput, metaRow);
    container.append(row);
  }

  function renderProcedureSelector(existingProcedures = []) {
    const container = $('portal-procedures-list');
    if (!container) return;
    container.replaceChildren();
    const rosters = sortedRosters();
    const existingByRoster = new Map(existingProcedures.map((p) => [p.rosterId, p]));

    if (rosters.length === 0) {
      const p = document.createElement('p');
      p.className = 'small muted';
      p.textContent = '先に 1 件以上の受付を作成してください。';
      container.append(p);
      return;
    }

    for (const rec of rosters) {
      const rosterId = rec.roster.roster_id;
      const existing = existingByRoster.get(rosterId);
      const checked = existing ? true : (existingProcedures.length === 0);

      const item = document.createElement('div');
      item.className = 'portal-proc-item';
      item.dataset.rosterId = rosterId;

      const label = document.createElement('label');
      label.className = 'portal-proc-check';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.className = 'portal-proc-enabled';
      cb.checked = checked;
      const titleSpan = document.createElement('strong');
      titleSpan.textContent = rec.roster.title;
      const statusSpan = document.createElement('span');
      statusSpan.className = 'small muted';
      statusSpan.textContent = rec.onlineForm?.id ? '（公開済み）' : '（発行時に自動公開）';
      label.append(cb, titleSpan, statusSpan);

      const triggersInput = document.createElement('input');
      triggersInput.type = 'text';
      triggersInput.className = 'portal-proc-triggers';
      triggersInput.maxLength = 240;
      triggersInput.setAttribute('aria-label', `${rec.roster.title} の勧奨キーワード`);
      triggersInput.placeholder = '勧奨キーワード（カンマ区切り）';
      triggersInput.value = (existing?.triggers || defaultTriggersForRoster(rec)).join(', ');

      const reasonInput = document.createElement('input');
      reasonInput.type = 'text';
      reasonInput.className = 'portal-proc-reason';
      reasonInput.maxLength = 200;
      reasonInput.setAttribute('aria-label', `${rec.roster.title} の勧奨理由`);
      reasonInput.placeholder = '勧奨理由（例: 申請・受付手続きにご利用ください）';
      reasonInput.value = existing?.matchReason || `「${rec.roster.title}」のお手続きをご案内します。`;

      item.append(label, triggersInput, reasonInput);
      container.append(item);
    }
  }

  function addDelegatedDepartmentRow(initial = {}) {
    const container = $('portal-delegated-list');
    if (!container) return;
    const row = document.createElement('div');
    row.className = 'portal-faq-row portal-delegated-row';

    const nameInput = document.createElement('input');
    nameInput.type = 'text';
    nameInput.className = 'portal-dep-name';
    nameInput.maxLength = 120;
    nameInput.placeholder = '担当課名（例: 福祉課・児童手当担当）';
    nameInput.setAttribute('aria-label', '担当課名');
    nameInput.value = initial.departmentName || '';

    const didInput = document.createElement('input');
    didInput.type = 'text';
    didInput.className = 'portal-dep-did';
    didInput.maxLength = 4096;
    didInput.placeholder = '担当課 DID（did:jwk:...）';
    didInput.setAttribute('aria-label', '担当課 DID');
    didInput.value = initial.departmentDid || '';

    const formIdInput = document.createElement('input');
    formIdInput.type = 'text';
    formIdInput.className = 'portal-dep-form-id';
    formIdInput.maxLength = 120;
    formIdInput.placeholder = '担当課の公開フォーム ID（86 文字）';
    formIdInput.setAttribute('aria-label', '担当課の公開フォーム ID');
    formIdInput.value = initial.onlineFormId || '';

    const titleInput = document.createElement('input');
    titleInput.type = 'text';
    titleInput.className = 'portal-dep-title';
    titleInput.maxLength = 100;
    titleInput.placeholder = '手続き名（例: 児童手当 認定請求）';
    titleInput.setAttribute('aria-label', '委任手続き名');
    titleInput.value = initial.title || '';

    const metaRow = document.createElement('div');
    metaRow.className = 'portal-faq-meta';

    const trigInput = document.createElement('input');
    trigInput.type = 'text';
    trigInput.className = 'portal-dep-triggers';
    trigInput.maxLength = 200;
    trigInput.placeholder = '勧奨キーワード（カンマ区切り）';
    trigInput.setAttribute('aria-label', '委任手続きの勧奨キーワード');
    trigInput.value = Array.isArray(initial.triggers) ? initial.triggers.join(', ') : '';

    const removeBtn = document.createElement('button');
    removeBtn.type = 'button';
    removeBtn.className = 'btn ghost small-btn';
    removeBtn.textContent = '削除';
    removeBtn.addEventListener('click', () => row.remove());

    metaRow.append(trigInput, removeBtn);
    row.append(nameInput, didInput, formIdInput, titleInput, metaRow);
    container.append(row);
  }

  function openPortalEditor(portalSlugId = null) {
    const rosters = sortedRosters();
    if (rosters.length === 0) {
      toast('先に 1 件以上の受付を作成してください', 'err');
      return;
    }
    editingPortalId = portalSlugId;
    const existing = portalSlugId && state.portals?.[portalSlugId] ? state.portals[portalSlugId] : null;

    $('portal-editor-title').textContent = existing ? '対話窓口（ポータル）を編集・再発行' : '新しい対話窓口（ポータル）を作成';
    $('portal-error').classList.add('hidden');
    $('portal-error').textContent = '';
    $('portal-publish-result').classList.add('hidden');

    $('portal-title').value = existing?.title || `${state.identity?.displayName || '窓口'} 手続き相談・申請ガイド`;
    $('portal-welcome').value = existing?.welcomeMessage
      || 'ご質問や状況を入力してください。この窓口で対応している FAQ の案内と、適切な申請手続きをご案内します。';
    $('portal-quick-prompts').value = (existing?.quickPrompts || [
      'どの手続きが必要ですか？',
      '持ち物や必要書類を教えて',
      '入力内容は安全ですか？',
    ]).join('\n');
    $('portal-out-of-scope').value = existing?.outOfScopeMessage
      || 'この窓口の範囲外のご相談です。代表窓口までお問い合わせください。';
    $('portal-contact-label').value = existing?.contactLabel || (state.identity?.displayName || '');
    $('portal-contact-phone').value = existing?.contactPhone || '';

    renderProcedureSelector(existing?.procedures || []);

    const delList = $('portal-delegated-list');
    if (delList) {
      delList.replaceChildren();
      const existingDelegated = Array.isArray(existing?.delegatedEntries) ? existing.delegatedEntries : [];
      for (const d of existingDelegated) addDelegatedDepartmentRow(d);
      const delDetails = $('portal-delegated-details');
      if (delDetails) delDetails.open = existingDelegated.length > 0;
    }

    const faqList = $('portal-faq-list');
    faqList.replaceChildren();
    const initialFaqs = existing?.faqs?.length
      ? existing.faqs
      : [
          {
            question: '入力した個人情報は安全に保護されますか？',
            answer: 'はい。ご入力いただいた内容と添付書類は端末内でエンドツーエンド暗号化され、受付担当者の端末でのみ復号されます。',
            keywords: ['安全', '暗号化', 'プライバシー', '個人情報'],
          },
        ];
    for (const f of initialFaqs) addFaqRow(f);

    $('modal-portal-editor').showModal();
  }

  function openPortalQrModal(portalRec) {
    const url = buildPortalGuideUrl(portalRec.portalId);
    $('portal-qr-heading').textContent = portalRec.title;
    $('portal-qr-print-title').textContent = portalRec.title;
    $('portal-qr-print-welcome').textContent = portalRec.welcomeMessage || '';
    $('portal-qr-url').value = url;
    $('portal-qr-print-url').textContent = url;
    $('portal-qr-print-code').textContent = portalRec.organizerCode ? `主催者確認コード: ${portalRec.organizerCode}` : '';
    $('portal-qr-print-org').textContent = state.identity?.displayName ? `窓口: ${state.identity.displayName}` : '';
    $('portal-qr-open-link').href = url;
    $('portal-qr-expiry').textContent = portalRec.expiresAt
      ? `公開期限目安: ${EXPIRY_FORMAT.format(new Date(portalRec.expiresAt * 1000))}`
      : '';
    drawQrCode($('portal-qr-canvas'), url);
    $('modal-portal-qr').showModal();
  }

  async function ensureRosterOnlineFormId(rec, relayApi) {
    if (rec.onlineForm?.id) return rec.onlineForm.id;
    const formDef = rec.procedure?.form
      ? { ...rec.procedure.form, relay: relayApi }
      : spotFormV2FromRoster(rec.roster, relayApi);
    const { signedFormToken, formSha256 } = await createSignedSpotFormV2(formDef, state.identity.signing);
    const id = await publishOnlineForm(relayApi, signedFormToken, state.identity.signing, state.identity.keyHash);
    rec.onlineForm = { id, formSha256, publishedAt: Date.now() };
    rec.organizerCode = await spotOrganizerCode(state.identity.did);
    return id;
  }

  async function handleImportFaqJson(file) {
    const raw = JSON.parse(await file.text());
    const { faqs: parsed } = parseSitesFaqDataJson(raw);
    if (!parsed.length) throw new Error('取り込める FAQ が見つかりませんでした。');
    const faqList = $('portal-faq-list');
    // Remove untouched single blank row if present
    if (faqList.children.length === 1) {
      const firstQ = faqList.children[0].querySelector('.portal-faq-q')?.value?.trim();
      const firstA = faqList.children[0].querySelector('.portal-faq-a')?.value?.trim();
      if (!firstQ && !firstA) faqList.replaceChildren();
    }
    for (const entry of parsed.slice(0, 24)) {
      addFaqRow({
        question: entry.question,
        answer: entry.answer,
        keywords: entry.keywords || [],
      });
    }
    toast(`FAQ を ${Math.min(parsed.length, 24)} 件取り込みました`, 'ok');
  }

  async function handlePortalSubmit(event) {
    event.preventDefault();
    const errEl = $('portal-error');
    errEl.classList.add('hidden');
    errEl.textContent = '';
    const submitBtn = $('btn-portal-publish');
    submitBtn.disabled = true;

    try {
      if (!state.identity?.signing?.privateJwk) {
        throw new Error('運営者鍵が読み込まれていません。');
      }
      const title = $('portal-title').value.trim();
      const welcomeMessage = $('portal-welcome').value.trim();
      const quickPrompts = splitTokens($('portal-quick-prompts').value, 6, 80);
      const outOfScopeMessage = $('portal-out-of-scope').value.trim();
      const contactLabel = $('portal-contact-label').value.trim();
      const contactPhone = $('portal-contact-phone').value.trim();

      if (!title) throw new Error('対話窓口のタイトルを入力してください。');
      if (!welcomeMessage) throw new Error('初期案内メッセージを入力してください。');
      if (quickPrompts.length === 0) throw new Error('初期質問チップを 1 件以上入力してください。');

      const procRows = [...$('portal-procedures-list').querySelectorAll('.portal-proc-item')];
      const selectedRows = procRows.filter((row) => row.querySelector('.portal-proc-enabled')?.checked);
      if (selectedRows.length === 0) {
        throw new Error('対話窓口に含める受付を 1 件以上選択してください。');
      }
      if (selectedRows.length > 12) {
        throw new Error('1 つの対話窓口に含められる受付は最大 12 件です。');
      }

      const faqRows = [...$('portal-faq-list').querySelectorAll('.portal-faq-row')];
      const faqs = [];
      for (let i = 0; i < faqRows.length; i++) {
        const row = faqRows[i];
        const question = row.querySelector('.portal-faq-q')?.value?.trim() || '';
        const answer = row.querySelector('.portal-faq-a')?.value?.trim() || '';
        const keywords = splitTokens(row.querySelector('.portal-faq-kw')?.value || '', 12, 48);
        if (!question && !answer) continue;
        if (!question || !answer) {
          throw new Error(`FAQ ${i + 1} 件目の質問と回答の両方を入力してください。`);
        }
        faqs.push({
          id: `faq-${i + 1}`,
          question,
          answer,
          ...(keywords.length > 0 ? { keywords } : {}),
        });
      }
      if (faqs.length === 0) {
        throw new Error('FAQ を 1 件以上入力してください。');
      }

      const relayApi = getRelayApiBase(state.identity.relayUrl);
      await ensureManifestPublished(state.identity);

      const usedProcIds = new Set();
      const portalProcedures = [];
      const storedProcedures = [];

      for (let i = 0; i < selectedRows.length; i++) {
        const row = selectedRows[i];
        const rosterId = row.dataset.rosterId;
        const rec = state.rosters[rosterId];
        if (!rec) continue;
        const onlineFormId = await ensureRosterOnlineFormId(rec, relayApi);
        let procId = slugifyId(rec.procedure?.template?.id || rec.roster.roster_id, `proc-${i + 1}`);
        while (usedProcIds.has(procId)) {
          procId = `${procId.slice(0, 56)}-${i + 1}`;
        }
        usedProcIds.add(procId);

        const triggers = splitTokens(row.querySelector('.portal-proc-triggers')?.value || '', 24, 64);
        const effectiveTriggers = triggers.length > 0 ? triggers : defaultTriggersForRoster(rec);
        const matchReason = (row.querySelector('.portal-proc-reason')?.value || '').trim()
          || `「${rec.roster.title}」のお手続きをご案内します。`;
        const summary = (rec.procedure?.template?.applicant_guide?.overview || rec.roster.description || rec.roster.title).slice(0, 240);

        const sharedKeys = (rec.roster.fields || [])
          .filter((f) => ['full_name', 'birth_date', 'pre_disaster_address', 'address', 'contact_phone', 'email'].includes(f.id))
          .map((f) => f.id);
        const walletHints = [];
        if ((rec.roster.fields || []).some((f) => f.from_id_claim)) {
          walletHints.push('マイナンバーカード（基本情報）');
        }
        for (const f of rec.roster.fields || []) {
          for (const cred of f.accept_credentials || []) {
            if (cred.label) walletHints.push(cred.label);
          }
        }

        portalProcedures.push({
          procedure_id: procId,
          title: rec.roster.title.slice(0, 100),
          summary,
          form_ref: { kind: 'online_form_id', value: onlineFormId },
          triggers: effectiveTriggers,
          match_reason: matchReason,
          ...(sharedKeys.length > 0 ? { shared_prefill_keys: Array.from(new Set(sharedKeys)) } : {}),
          ...(walletHints.length > 0 ? { wallet_hints: Array.from(new Set(walletHints)).slice(0, 6) } : {}),
        });
        storedProcedures.push({
          rosterId,
          procedureId: procId,
          title: rec.roster.title,
          summary,
          triggers: effectiveTriggers,
          matchReason,
        });
      }

      const nowSec = Math.floor(Date.now() / 1000);
      const expiresAt = nowSec + DEFAULT_PORTAL_TTL_SEC;
      const slug = editingPortalId || slugifyId(title, 'portal');

      const delegatedRows = [...($('portal-delegated-list')?.querySelectorAll('.portal-delegated-row') || [])];
      const delegatedDepartments = [];
      const storedDelegatedEntries = [];
      const depIdByDid = new Map();
      for (let i = 0; i < delegatedRows.length; i++) {
        const row = delegatedRows[i];
        const departmentName = row.querySelector('.portal-dep-name')?.value?.trim() || '';
        const departmentDid = row.querySelector('.portal-dep-did')?.value?.trim() || '';
        const onlineFormId = row.querySelector('.portal-dep-form-id')?.value?.trim() || '';
        const procTitle = row.querySelector('.portal-dep-title')?.value?.trim() || '';
        const triggers = splitTokens(row.querySelector('.portal-dep-triggers')?.value || '', 24, 64);
        if (!departmentName && !departmentDid && !onlineFormId && !procTitle) continue;
        if (!departmentName || !departmentDid || !onlineFormId || !procTitle) {
          throw new Error(`担当課委任 ${i + 1} 件目は課名・DID・フォーム ID・手続き名をすべて入力してください。`);
        }
        let procId = slugifyId(procTitle, `dept-proc-${i + 1}`);
        while (usedProcIds.has(procId)) {
          procId = `${procId.slice(0, 56)}-${i + 1}`;
        }
        usedProcIds.add(procId);

        let depEntry = depIdByDid.get(departmentDid);
        if (!depEntry) {
          depEntry = {
            department_id: slugifyId(departmentName, `dept-${delegatedDepartments.length + 1}`),
            department_name: departmentName.slice(0, 120),
            department_did: departmentDid,
            allowed_procedure_ids: [],
            expires_at: expiresAt,
          };
          depIdByDid.set(departmentDid, depEntry);
          delegatedDepartments.push(depEntry);
        }
        depEntry.allowed_procedure_ids.push(procId);
        const effectiveTriggers = triggers.length > 0 ? triggers : [procTitle.slice(0, 40), departmentName.slice(0, 40)];
        portalProcedures.push({
          procedure_id: procId,
          title: procTitle.slice(0, 100),
          summary: `${departmentName}が担当する「${procTitle}」の受付手続きです。`.slice(0, 240),
          form_ref: { kind: 'online_form_id', value: onlineFormId },
          department_id: depEntry.department_id,
          triggers: effectiveTriggers,
          match_reason: `担当課（${departmentName}）の「${procTitle}」をご案内します。`,
        });
        storedDelegatedEntries.push({
          departmentName,
          departmentDid,
          onlineFormId,
          title: procTitle,
          triggers: effectiveTriggers,
        });
      }

      const { signedPortalToken, portalId } = await createSignedProcedurePortal(
        {
          portal_id: slug,
          version: '1.0.0',
          title,
          organizer_name: (state.identity.displayName || '窓口担当').slice(0, 120),
          welcome_message: welcomeMessage,
          quick_prompts: quickPrompts,
          fallback_guidance: {
            out_of_scope_message: outOfScopeMessage || 'この窓口の範囲外のご相談です。代表窓口へお問い合わせください。',
            ...(contactLabel ? { contact_label: contactLabel } : {}),
            ...(contactPhone ? { contact_phone: contactPhone } : {}),
          },
          faqs,
          ...(delegatedDepartments.length > 0 ? { delegated_departments: delegatedDepartments } : {}),
          triage_questions: [],
          procedures: portalProcedures,
          issued_at: nowSec,
          expires_at: expiresAt,
        },
        state.identity.signing,
      );

      const publishedId = await publishProcedurePortal(
        relayApi,
        signedPortalToken,
        state.identity.signing,
        state.identity.keyHash,
      );
      const organizerCode = await spotOrganizerCode(state.identity.did);

      if (!state.portals || typeof state.portals !== 'object') state.portals = {};
      state.portals[slug] = {
        id: slug,
        portalId: publishedId || portalId,
        title,
        welcomeMessage,
        quickPrompts,
        outOfScopeMessage,
        contactLabel,
        contactPhone,
        faqs,
        procedures: storedProcedures,
        delegatedEntries: storedDelegatedEntries,
        publishedAt: Date.now(),
        expiresAt,
        organizerCode,
      };
      await saveState();
      renderHomePortals();

      const guideUrl = buildPortalGuideUrl(publishedId || portalId);
      $('portal-published-url').value = guideUrl;
      $('portal-published-open').href = guideUrl;
      $('portal-publish-result').classList.remove('hidden');
      toast('対話窓口（ポータル）を署名・公開しました', 'ok');
    } catch (err) {
      errEl.textContent = err?.message || '対話窓口の公開に失敗しました。';
      errEl.classList.remove('hidden');
    } finally {
      submitBtn.disabled = false;
    }
  }

  function bindPortalEvents() {
    $('btn-portal-new')?.addEventListener('click', () => openPortalEditor(null));
    $('btn-portal-add-faq')?.addEventListener('click', () => addFaqRow());
    $('btn-portal-add-delegated')?.addEventListener('click', () => addDelegatedDepartmentRow());
    $('input-portal-import-faq')?.addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      e.target.value = '';
      if (!file) return;
      try {
        await handleImportFaqJson(file);
      } catch (err) {
        toast(err?.message || 'FAQ JSON の取り込みに失敗しました', 'err');
      }
    });
    $('form-portal-editor')?.addEventListener('submit', handlePortalSubmit);
    $('btn-portal-copy-url')?.addEventListener('click', () =>
      copyToClipboard($('portal-published-url').value, '対話窓口 URL をコピーしました'));
    $('btn-portal-qr-copy')?.addEventListener('click', () =>
      copyToClipboard($('portal-qr-url').value, '対話窓口 URL をコピーしました'));
    $('btn-portal-qr-print')?.addEventListener('click', () => triggerPrint('printing-portal-qr'));
  }

  return {
    renderHomePortals,
    openPortalEditor,
    openPortalQrModal,
    bindPortalEvents,
  };
}
