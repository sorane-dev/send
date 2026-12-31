// SPDX-License-Identifier: MIT OR Apache-2.0
// URL-scoped conversational procedure concierge UI (`/app/guide/`).
// Strictly closed-world, zero-PII during triage/drafting, zero innerHTML, zero inline styles.

import {
  buildGitHubAppAuthorizeUrl,
  createPkceChallenge,
  OnDeviceLanguageModelProvider,
} from '/app/protocol/ai-assistant.js';
import { extractDraftCandidatesWithOnDeviceAi } from '/app/protocol/concierge-ai.js';
import { sha256Hex } from '/app/protocol/cose-envelope.js';
import { DEFAULT_PUBLIC_RELAY_URL } from '/app/protocol/findability.js';
import {
  createSignedGitHubOwnershipAttestation,
  GITHUB_OWNERSHIP_VCT,
  isValidGitHubLogin,
  toGitHubOwnershipAttachment,
  verifyGitHubOwnershipAttestation,
} from '/app/protocol/github-ownership.js';
import { safeExternalHttpUrl, safeTelHref } from '/app/protocol/knowledge-pack.js';
import { answerProcedureQuestion } from '/app/protocol/procedure-guidance.js';
import { renderGuideMarkdownInto } from './guide-markdown.js';
import {
  createDisasterDemoPortalBundle,
  createSoraneOnboardingDemoPortalBundle,
  DISASTER_DEMO_PORTAL_ID,
  evaluatePortalProcedures,
  extractSharedPrefillValues,
  loadProcedurePortal,
  loadProcedurePortalFromSite,
  parsePortalFragment,
  resolvePortalProcedureForm,
  resolvePortalProcedureTarget,
  runPortalConciergeTurn,
  searchPortalFaqs,
  SORANE_ONBOARDING_DEMO_PORTAL_ID,
} from '/app/protocol/procedure-portal.js';
import { isRosterCredentialAttachmentValue, isRosterFieldVisible } from '/app/protocol/roster.js';
import {
  canEncodeSpotResponseQr,
  prepareSpotResponseV2,
  spotResponseToQr,
  submitSpotResponseV2,
} from '/app/protocol/spot-intake.js';
import {
  checkApplicantAnswers,
  checkedFieldAnswer,
  formatApplicantAnswer,
  readFieldControl,
  renderFieldControl,
  syncFieldVisibility,
} from '/spot/form-view.js';
import { drawResponseQr } from '/spot/qr.js';
import {
  buildCredentialAttachmentFromVault,
  claimDisplayLabel,
  DEMO_SYNTHETIC_WALLET_PASSPHRASE,
  extractDisclosedClaimsFromVault,
  getWalletEncryptionKind,
  hasEncryptedWallet,
  importIssuedCredentialToWallet,
  listWalletHintsForClaims,
  listWalletHintsForCredentials,
  seedDemoSyntheticWallet,
  unlockWalletVault,
} from '/spot/wallet-picker.js';

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const isLocalHost = LOCAL_HOSTS.has(location.hostname);
const activeRelayOrigin = isLocalHost ? DEFAULT_PUBLIC_RELAY_URL : location.origin;
const relayBase = `${activeRelayOrigin}/api/delivery/v1`;
const TE = new TextEncoder();
const STORAGE_GUIDE_GH_OAUTH_PENDING = 'sorane_guide_gh_oauth_pending_v1';
const STORAGE_GUIDE_PORTAL_SEQ_PREFIX = 'sorane_guide_portal_seq_v1:';

function readStoredPortalSeq(site, owner) {
  try {
    const raw = globalThis.localStorage?.getItem(`${STORAGE_GUIDE_PORTAL_SEQ_PREFIX}${site}:${owner}`);
    if (!raw) return undefined;
    const n = Number.parseInt(raw, 10);
    return Number.isSafeInteger(n) && n >= 1 ? n : undefined;
  } catch {
    return undefined;
  }
}

function writeStoredPortalSeq(site, owner, seq) {
  try {
    if (Number.isSafeInteger(seq) && seq >= 1) {
      globalThis.localStorage?.setItem(`${STORAGE_GUIDE_PORTAL_SEQ_PREFIX}${site}:${owner}`, String(seq));
    }
  } catch {
    // Ignore storage errors (private browsing / quota).
  }
}

/** @type {(id: string) => any} */
const byId = (id) => document.getElementById(id);

const els = {
  portalTitle: byId('guide-portal-title'),
  organizerCode: byId('guide-organizer-code'),
  aiBadge: byId('guide-ai-badge'),
  ttsToggleBtn: byId('btn-tts-toggle'),
  importVcBtn: byId('btn-import-vc'),
  importVcInput: byId('input-import-vc'),
  fontSizeBtn: byId('btn-font-size'),
  resetBtn: byId('btn-reset'),
  demoBanner: byId('demo-banner'),
  seedDemoWalletBtn: byId('btn-seed-demo-wallet'),
  demoWalletStatus: byId('demo-wallet-status'),
  status: byId('guide-status'),
  errorPanel: byId('guide-error-panel'),
  errorTitle: byId('guide-error-title'),
  errorMessage: byId('guide-error-message'),
  layout: byId('guide-layout'),
  chatLog: byId('guide-chat-log'),
  quickPrompts: byId('guide-quick-prompts'),
  composer: byId('guide-composer'),
  input: byId('guide-input'),
  voiceBtn: byId('btn-voice'),
  sheetPane: byId('guide-sheet-pane'),
  sheetDetails: byId('sheet-details'),
  sheetTitle: byId('sheet-title'),
  sheetProgress: byId('sheet-progress'),
  sheetProgressBar: byId('sheet-progress-bar'),
  sheetFields: byId('sheet-fields'),
  toggleFullFormBtn: byId('btn-toggle-full-form'),
  sheetReviewBtn: byId('btn-sheet-review'),
  sheetCloseBtn: byId('btn-sheet-close'),
};

const onDeviceAiProvider = new OnDeviceLanguageModelProvider();

/**
 * @typedef {Object} ActiveProcedureState
 * @property {any} entry
 * @property {any} openForm
 * @property {any} target
 * @property {Record<string, any>} values
 * @property {number} fieldIndex
 * @property {string | null} editingFieldId
 * @property {'chat' | 'form' | 'review'} mode
 * @property {boolean} walletAttributesOffered
 * @property {Set<string>} confirmedPrefillIds
 */

const state = {
  mode: /** @type {'demo' | 'portal' | null} */ (null),
  /** @type {any} */
  portal: null,
  organizerCode: '',
  /** @type {any} */
  demoBundle: null,
  /** @type {Record<string, string | boolean | string[]>} */
  triageAnswers: Object.create(null),
  /** @type {Array<{ procedureId: string, title: string, values: Record<string, any>, receiptCode: string, envelopeId: string }>} */
  completedSubmissions: [],
  /** @type {any} */
  unlockedWallet: null,
  /** @type {ActiveProcedureState | null} */
  activeProcedure: null,
  /** @type {{ configured: boolean, client_id?: string, allowed_redirect_uris?: string[] }} */
  githubOAuthConfig: { configured: false },
  ttsEnabled: false,
  onDeviceAiAvailable: false,
  busy: false,
  lastQuery: '',
};

function randomNonceHex(byteLen = 16) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function getSafeSessionStorage() {
  try {
    return typeof sessionStorage !== 'undefined' ? sessionStorage : null;
  } catch {
    return null;
  }
}

async function loadGitHubOAuthConfig() {
  try {
    const res = await relayFetch(`${relayBase}/oauth/github/config`, { method: 'GET' });
    if (!res.ok) return { configured: false };
    const data = await res.json();
    if (!data || data.configured !== true || typeof data.client_id !== 'string') {
      return { configured: false };
    }
    return {
      configured: true,
      client_id: data.client_id,
      allowed_redirect_uris: Array.isArray(data.allowed_redirect_uris) ? data.allowed_redirect_uris : [],
    };
  } catch {
    return { configured: false };
  }
}

function findGitHubProofField(form) {
  return (form?.fields || []).find((f) => f.type === 'file'
    && Array.isArray(f.accept_credentials)
    && f.accept_credentials.some((c) => c.vct === GITHUB_OWNERSHIP_VCT)) || null;
}

async function applyVerifiedGitHubOwnership(proc, token, attestation) {
  const form = proc.openForm.form;
  const proofField = findGitHubProofField(form);
  const attachment = await toGitHubOwnershipAttachment(token, attestation);
  if (proofField) {
    proc.values[proofField.id] = attachment;
    proc.confirmedPrefillIds.add(proofField.id);
  }
  const handleField = form.fields.find((f) => f.id === 'github_handle');
  if (handleField) {
    proc.values.github_handle = attestation.github_login;
    proc.confirmedPrefillIds.add('github_handle');
  }
  updateLiveSheet();
  appendMessage(
    'system',
    `✓ GitHub OAuth 所有証明を確認・添付しました（${attestation.alias_key} / ${attestation.trust_level}）。アクセストークンは保存・送信されていません。`,
  );
  const nextIdx = findFirstUnfilledVisibleIndex(form, proc.values);
  if (nextIdx < 0) {
    renderReviewCard(proc);
  } else {
    proc.fieldIndex = nextIdx;
    proc.editingFieldId = null;
    updateLiveSheet();
    renderActiveFieldCard();
  }
}

function buildGitHubOwnershipCard(proc) {
  const form = proc.openForm.form;
  const proofField = findGitHubProofField(form);
  if (!proofField) return null;
  if (isRosterCredentialAttachmentValue(proc.values[proofField.id])) return null;

  const redirectUri = `${location.origin}${location.pathname}`;
  const liveReady = Boolean(
    state.githubOAuthConfig?.configured
    && state.githubOAuthConfig.client_id
    && Array.isArray(state.githubOAuthConfig.allowed_redirect_uris)
    && state.githubOAuthConfig.allowed_redirect_uris.includes(redirectUri),
  );
  const demoReady = state.mode === 'demo' && Boolean(state.demoBundle?.syntheticKeys?.signing);
  if (!liveReady && !demoReady) return null;

  const card = el('div', 'guide-card guide-card-disclosure');
  card.append(el('span', 'guide-card-badge', 'GitHub OAuth 所有証明'));
  card.append(el('h3', 'guide-card-title', 'GitHub アカウントの所有を暗号署名で証明できます'));
  card.append(el('p', 'guide-card-meta', `対象窓口: ${state.portal.organizer_name}（確認コード ${state.organizerCode}）`));
  card.append(el('p', 'guide-hint', 'リレーがコード交換後にアクセストークンを破棄し、短命な idp_verified 署名のみ発行します。トークンはブラウザや主催者に渡りません。'));

  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  const actions = el('div', 'guide-card-actions');

  if (liveReady) {
    const oauthBtn = el('button', 'guide-btn', '🐙 GitHub で所有を確認する（OAuth PKCE）');
    oauthBtn.type = 'button';
    oauthBtn.addEventListener('click', async () => {
      errEl.hidden = true;
      oauthBtn.disabled = true;
      try {
        const pkce = await createPkceChallenge();
        const nonce = randomNonceHex(16);
        const ss = getSafeSessionStorage();
        if (!ss) throw new Error('sessionStorage が利用できないため OAuth を開始できません。');
        ss.setItem(STORAGE_GUIDE_GH_OAUTH_PENDING, JSON.stringify({
          codeVerifier: pkce.codeVerifier,
          state: pkce.state,
          nonce,
          redirectUri,
          returnHash: location.hash,
          procedureId: proc.entry.procedure_id,
          triageAnswers: state.triageAnswers,
          completedSubmissions: state.completedSubmissions,
          draftValues: proc.values,
        }));
        const authUrl = buildGitHubAppAuthorizeUrl({
          clientId: /** @type {string} */ (state.githubOAuthConfig.client_id),
          redirectUri,
          state: pkce.state,
          codeChallenge: pkce.codeChallenge,
        });
        location.assign(authUrl);
      } catch (error) {
        errEl.textContent = error.message || 'GitHub OAuth の開始に失敗しました。';
        errEl.hidden = false;
        oauthBtn.disabled = false;
      }
    });
    actions.append(oauthBtn);
  }

  if (demoReady) {
    const wrap = el('div', 'guide-field-box');
    const label = el('label', '', '評価デモ用 GitHub ユーザー名');
    const handleInput = el('input');
    handleInput.type = 'text';
    handleInput.value = typeof proc.values.github_handle === 'string' && proc.values.github_handle.trim()
      ? proc.values.github_handle.trim()
      : 'sorane-demo-dev';
    handleInput.placeholder = 'octocat';
    label.append(handleInput);
    wrap.append(label);
    card.append(wrap);

    const demoBtn = el('button', 'guide-btn secondary', '🐙 テスト用 GitHub 所有証明を発行（評価デモ）');
    demoBtn.type = 'button';
    demoBtn.addEventListener('click', async () => {
      errEl.hidden = true;
      const login = handleInput.value.trim().replace(/^@/, '');
      if (!isValidGitHubLogin(login)) {
        errEl.textContent = '有効な GitHub ユーザー名を入力してください（英数字とハイフン）。';
        errEl.hidden = false;
        return;
      }
      demoBtn.disabled = true;
      try {
        const nonce = randomNonceHex(16);
        const issued = await createSignedGitHubOwnershipAttestation(
          {
            github_login: login,
            github_user_id: 99990001,
            audience_did: state.portal.organizer_did,
            nonce,
          },
          state.demoBundle.syntheticKeys.signing,
        );
        const verified = await verifyGitHubOwnershipAttestation(
          issued.token,
          state.demoBundle.organizerDid,
          { expectedAudienceDid: state.portal.organizer_did, expectedNonce: nonce },
        );
        await applyVerifiedGitHubOwnership(proc, issued.token, verified.attestation);
      } catch (error) {
        errEl.textContent = error.message || '所有証明の発行に失敗しました。';
        errEl.hidden = false;
        demoBtn.disabled = false;
      }
    });
    actions.append(demoBtn);
  }

  card.append(errEl, actions);
  return card;
}

/**
 * @param {string} input
 * @param {RequestInit} [options]
 */
function relayFetch(input, options) {
  const url = new URL(input);
  const allowedOrigin = url.origin === DEFAULT_PUBLIC_RELAY_URL || url.origin === location.origin;
  if (!allowedOrigin) throw new Error('この窓口のリレーには接続できません。');
  const target = isLocalHost && url.origin === DEFAULT_PUBLIC_RELAY_URL
    ? new URL(url.pathname + url.search, location.origin)
    : url;
  return fetch(target, { ...options, credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000) });
}

/**
 * Fetches SHA-256-pinned external FAQ packs (e.g. `sites` `data/faq.json`).
 * Strictly allows HTTPS origins (plus local loopback HTTP when running locally).
 * @param {string | URL} input
 * @param {RequestInit} [options]
 */
function packFetch(input, options) {
  const url = new URL(input);
  const allowed = url.protocol === 'https:'
    || (isLocalHost && url.protocol === 'http:' && LOCAL_HOSTS.has(url.hostname));
  if (!allowed) throw new Error('外部 FAQ パックの URL プロトコルが許可されていません。');
  return fetch(url, { ...options, credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000) });
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function scrollChatToBottom() {
  els.chatLog.scrollTop = els.chatLog.scrollHeight;
}

function speakGuideText(text) {
  if (!state.ttsEnabled || !text || typeof window === 'undefined' || !('speechSynthesis' in window)) return;
  try {
    window.speechSynthesis.cancel();
    const u = new SpeechSynthesisUtterance(String(text).slice(0, 400));
    u.lang = 'ja-JP';
    window.speechSynthesis.speak(u);
  } catch {
    // Ignore TTS failures on unsupported environments.
  }
}

function appendMessage(speaker, text, extras = [], options = {}) {
  const li = el('li', `guide-msg guide-msg-${speaker}`);
  if (text) {
    if (options.markdown && speaker === 'system') {
      const body = el('div', 'guide-msg-text guide-md');
      void renderGuideMarkdownInto(body, text);
      li.append(body);
    } else {
      li.append(el('p', 'guide-msg-text', text));
    }
  }
  for (const extra of extras) {
    if (extra) li.append(extra);
  }
  els.chatLog.append(li);
  scrollChatToBottom();
  if (speaker !== 'user' && text) speakGuideText(text);
  return li;
}

function renderQuickPrompts(items) {
  els.quickPrompts.replaceChildren();
  for (const prompt of items || []) {
    const btn = el('button', 'guide-chip', prompt);
    btn.type = 'button';
    btn.addEventListener('click', () => handleComposerText(prompt));
    els.quickPrompts.append(btn);
  }
}

function setStatus(text) {
  els.status.textContent = text;
}

function showError(title, message) {
  els.errorTitle.textContent = title;
  els.errorMessage.textContent = message;
  els.errorPanel.hidden = false;
  els.layout.hidden = true;
  setStatus(message);
}

function formatReceiptCode(envelopeId) {
  return String(envelopeId || '').slice(0, 12).toUpperCase();
}

function findVisibleFields(form, values) {
  return form.fields.filter((f) => isRosterFieldVisible(f, values));
}

function findNextVisibleFieldIndex(form, fromIndex, values, skipIds = null) {
  for (let i = fromIndex + 1; i < form.fields.length; i++) {
    const field = form.fields[i];
    if (!isRosterFieldVisible(field, values)) continue;
    if (skipIds && skipIds.has(field.id) && isFieldFilled(values[field.id])) continue;
    return i;
  }
  return -1;
}

function findPrevVisibleFieldIndex(form, fromIndex, values) {
  for (let i = fromIndex - 1; i >= 0; i--) {
    if (isRosterFieldVisible(form.fields[i], values)) return i;
  }
  return -1;
}

function findFirstUnfilledVisibleIndex(form, values) {
  for (let i = 0; i < form.fields.length; i++) {
    const field = form.fields[i];
    if (!isRosterFieldVisible(field, values)) continue;
    const val = values[field.id];
    if (val === undefined || val === '' || (Array.isArray(val) && val.length === 0)) return i;
  }
  return -1;
}

function isFieldFilled(value) {
  if (value === undefined || value === null || value === '') return false;
  if (Array.isArray(value)) return value.length > 0;
  return true;
}

function updateLiveSheet() {
  const proc = state.activeProcedure;
  if (!proc) {
    els.sheetPane.hidden = true;
    els.layout.classList.remove('has-sheet');
    return;
  }
  els.sheetPane.hidden = false;
  els.layout.classList.add('has-sheet');
  els.sheetTitle.textContent = proc.openForm.form.title;

  const visibleFields = findVisibleFields(proc.openForm.form, proc.values);
  const filledCount = visibleFields.filter((f) => isFieldFilled(proc.values[f.id])).length;
  els.sheetProgress.textContent = `${filledCount} / ${visibleFields.length} 項目`;
  els.sheetProgressBar.max = Math.max(1, visibleFields.length);
  els.sheetProgressBar.value = filledCount;
  els.toggleFullFormBtn.textContent = proc.mode === 'form' ? 'チャット入力に戻る' : '一覧フォームで見る';

  els.sheetFields.replaceChildren();
  const currentField = proc.openForm.form.fields[proc.fieldIndex];
  for (const field of visibleFields) {
    const btn = el('button', 'guide-sheet-row');
    btn.type = 'button';
    if (proc.mode === 'chat' && currentField && currentField.id === field.id) {
      btn.classList.add('active');
    }
    const dt = el('dt', '', `${field.label}${field.required ? ' *' : ''}`);
    const val = Object.hasOwn(proc.values, field.id) ? proc.values[field.id] : undefined;
    const dd = el('dd', '', isFieldFilled(val) ? formatApplicantAnswer(val) : '未入力');
    btn.append(dt, dd);
    btn.addEventListener('click', () => {
      const idx = proc.openForm.form.fields.findIndex((f) => f.id === field.id);
      if (idx >= 0) {
        proc.mode = 'chat';
        proc.fieldIndex = idx;
        proc.editingFieldId = field.id;
        updateLiveSheet();
        renderActiveFieldCard();
      }
    });
    els.sheetFields.append(btn);
  }
}

function buildFaqCard(hit) {
  const faq = hit.faq || hit;
  const card = el('article', 'guide-card guide-card-faq');
  card.append(el('span', 'guide-card-badge', faq.category ? `FAQ · ${faq.category}` : 'FAQ'));
  card.append(el('h3', 'guide-card-title', faq.question));
  const answerEl = el('div', 'guide-card-body guide-md');
  void renderGuideMarkdownInto(answerEl, faq.answer_markdown || faq.answer);
  card.append(answerEl);

  if (faq.contact) {
    const meta = el('p', 'guide-card-meta');
    meta.append(`窓口: ${faq.contact.label}`);
    if (faq.contact.hours) meta.append(`（${faq.contact.hours}）`);
    const telHref = safeTelHref(faq.contact.phone);
    if (telHref) {
      const a = el('a', '', faq.contact.phone);
      a.href = telHref;
      meta.append(' / ', a);
    }
    const extUrl = safeExternalHttpUrl(faq.contact.url);
    if (extUrl) {
      const a = el('a', '', '公式案内');
      a.href = extUrl;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      meta.append(' / ', a);
    }
    card.append(meta);
  }

  const metaParts = [];
  if (faq.updated_at) metaParts.push(`更新日: ${faq.updated_at}`);
  if (metaParts.length > 0) card.append(el('p', 'guide-card-meta', metaParts.join(' / ')));

  const actions = el('div', 'guide-card-actions');
  const srcUrl = safeExternalHttpUrl(faq.source_url);
  if (srcUrl) {
    const link = el('a', 'guide-btn secondary', '公式出典を確認');
    link.href = srcUrl;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    actions.append(link);
  }
  for (const pid of faq.related_procedure_ids || []) {
    const procEntry = state.portal.procedures.find((p) => p.procedure_id === pid);
    if (!procEntry) continue;
    const btn = el('button', 'guide-btn secondary', `「${procEntry.title}」を確認`);
    btn.type = 'button';
    btn.addEventListener('click', () => startProcedureById(pid));
    actions.append(btn);
  }
  if (actions.childElementCount > 0) card.append(actions);
  return card;
}

function buildTriageCard(questions) {
  const card = el('div', 'guide-card');
  card.append(el('span', 'guide-card-badge', '状況の確認'));
  card.append(el('h3', 'guide-card-title', '該当する手続きを絞り込むため教えてください'));
  for (const q of questions) {
    const wrap = el('div', 'guide-field-box');
    wrap.append(el('p', 'guide-card-body', q.prompt));
    const actions = el('div', 'guide-card-actions');
    const choices = q.type === 'boolean'
      ? [{ label: 'はい', value: true }, { label: 'いいえ', value: false }]
      : (q.options || []).map((opt) => ({ label: opt, value: opt }));
    for (const choice of choices) {
      const btn = el('button', 'guide-btn secondary', choice.label);
      btn.type = 'button';
      if (state.triageAnswers[q.id] === choice.value) {
        btn.setAttribute('aria-pressed', 'true');
      }
      btn.addEventListener('click', () => {
        state.triageAnswers[q.id] = choice.value;
        appendMessage('user', `${q.prompt}\n→ ${choice.label}`);
        runConciergeAndRender(state.lastQuery);
      });
      actions.append(btn);
    }
    wrap.append(actions);
    card.append(wrap);
  }
  return card;
}

function buildRecommendationCard(ev) {
  const p = ev.procedure;
  const card = el('article', 'guide-card guide-card-rec');
  const statusLabel = ev.status === 'matched' ? 'おすすめの手続き' : '候補の手続き（条件確認中）';
  card.append(el('span', 'guide-card-badge', statusLabel));
  if (state.completedSubmissions.some((s) => s.procedureId === p.procedure_id)) {
    card.append(el('span', 'guide-card-badge', '送信済み'));
  }
  card.append(el('h3', 'guide-card-title', p.title));
  if (p.department_id) {
    const dep = (state.portal?.delegated_departments || []).find((d) => d.department_id === p.department_id);
    if (dep) {
      card.append(el('p', 'guide-card-meta', `🏢 担当窓口（委任）: ${dep.department_name}`));
    }
  }
  card.append(el('p', 'guide-card-body', p.summary));
  card.append(el('p', 'guide-card-meta', `該当理由: ${p.match_reason}${p.estimated_minutes ? ` / 目安 ${p.estimated_minutes} 分` : ''}`));
  if (p.wallet_hints?.length) {
    card.append(el('p', 'guide-card-meta', `🪪 ウォレット連携: ${p.wallet_hints.join('・')}`));
  }
  const actions = el('div', 'guide-card-actions');
  const startBtn = el('button', 'guide-btn', 'チャットで申請を始める');
  startBtn.type = 'button';
  startBtn.addEventListener('click', () => startProcedureById(p.procedure_id));
  actions.append(startBtn);
  card.append(actions);
  return card;
}

function buildFallbackCard(fb) {
  const card = el('article', 'guide-card');
  card.append(el('span', 'guide-card-badge', '対象外のご相談'));
  const fbBody = el('div', 'guide-card-body guide-md');
  void renderGuideMarkdownInto(fbBody, fb.out_of_scope_message);
  card.append(fbBody);
  if (fb.contact_label) {
    const meta = el('p', 'guide-card-meta');
    meta.append(`代表窓口: ${fb.contact_label}`);
    const telHref = safeTelHref(fb.contact_phone);
    if (telHref) {
      const a = el('a', '', fb.contact_phone);
      a.href = telHref;
      meta.append(' / ', a);
    }
    card.append(meta);
  }
  const extUrl = safeExternalHttpUrl(fb.external_faq_url);
  if (extUrl) {
    const actions = el('div', 'guide-card-actions');
    const link = el('a', 'guide-btn secondary', '国の共通行政 FAQ（faq.sorane.dev）を開く');
    link.href = extUrl;
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
    actions.append(link);
    card.append(actions);
  }
  return card;
}

function runConciergeAndRender(query = '') {
  if (!state.portal) return;
  const reply = runPortalConciergeTurn(state.portal, {
    query,
    triageAnswers: state.triageAnswers,
  });
  const extras = [];
  for (const hit of reply.faqHits) {
    extras.push(buildFaqCard(hit));
  }
  if (reply.outOfScope && reply.fallbackGuidance) {
    extras.push(buildFallbackCard(reply.fallbackGuidance));
    appendMessage('system', 'この窓口の範囲では該当する FAQ や手続きが見つかりませんでした。', extras);
    setStatus('範囲外のご相談です。');
    return;
  }
  if (reply.nextQuestions.length > 0) {
    extras.push(buildTriageCard(reply.nextQuestions));
  }
  for (const rec of reply.recommendations) {
    extras.push(buildRecommendationCard(rec));
  }
  const summaryText = reply.recommendations.length > 0
    ? 'お伺いした内容から、こちらの案内と手続き候補をご案内します。'
    : 'こちらの案内が見つかりました。状況確認にお答えいただくと手続きを絞り込めます。';
  appendMessage('system', summaryText, extras);
  setStatus(reply.recommendations.length > 0 ? `${reply.recommendations.length} 件の手続き候補を表示しています。` : '案内を表示しました。');
}

function ensurePassphraseInputIfNeeded(container) {
  if (state.unlockedWallet) return null;
  const kdfKind = getWalletEncryptionKind();
  if (kdfKind === 'passkey-prf') {
    container.append(el('p', 'guide-hint', '次のボタンを押すと Passkey でウォレットをロック解除します。'));
    return null;
  }
  const wrap = el('div', 'guide-field-box');
  const label = el('label', '', 'ウォレット解除パスフレーズ');
  const input = el('input');
  input.type = 'password';
  input.autocomplete = 'current-password';
  input.placeholder = 'パスフレーズを入力';
  if (state.mode === 'demo') {
    input.value = DEMO_SYNTHETIC_WALLET_PASSPHRASE;
  }
  label.append(input);
  wrap.append(label);
  if (state.mode === 'demo') {
    wrap.append(el('p', 'guide-hint', '評価用デモでは合成ウォレット用パスフレーズが自動入力されています。'));
  }
  container.append(wrap);
  return input;
}

function renderWalletAttributeDisclosureCard(proc, hint) {
  const card = el('div', 'guide-card guide-card-disclosure');
  card.append(el('span', 'guide-card-badge', 'ウォレット開示確認'));
  card.append(el('h3', 'guide-card-title', `「${hint.title}」から引き出す項目を確認してください`));
  const destName = proc.target?.departmentName || state.portal.organizer_name;
  const destCode = proc.target?.organizerCode || state.organizerCode;
  const destSuffix = proc.target?.delegated ? ' / 担当課委任' : '';
  card.append(el('p', 'guide-card-meta', `送信先: ${destName}（確認コード ${destCode}${destSuffix}）`));
  const purpose = proc.openForm.form.procedure?.guidance?.purpose;
  if (purpose) card.append(el('p', 'guide-card-meta', `利用目的: ${purpose}`));

  const matchingFields = proc.openForm.form.fields.filter(
    (f) => f.from_id_claim && hint.matchedKeys.includes(f.from_id_claim),
  );
  const checklist = el('div', 'guide-checklist');
  /** @type {Array<{ field: any, cb: HTMLInputElement }>} */
  const toggles = [];
  for (const field of matchingFields) {
    const label = el('label');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = true;
    label.append(cb, el('span', '', `${field.label}（${claimDisplayLabel(field.from_id_claim)}）`));
    checklist.append(label);
    toggles.push({ field, cb });
  }
  card.append(checklist);

  const passInput = ensurePassphraseInputIfNeeded(card);
  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  card.append(errEl);

  const actions = el('div', 'guide-card-actions');
  const confirmBtn = el('button', 'guide-btn', 'この内容でウォレットから引き出す');
  confirmBtn.type = 'button';
  confirmBtn.addEventListener('click', async () => {
    errEl.hidden = true;
    const selectedFields = toggles.filter((t) => t.cb.checked).map((t) => t.field);
    if (selectedFields.length === 0) {
      errEl.textContent = '引き出す項目を 1 つ以上選んでください。';
      errEl.hidden = false;
      return;
    }
    confirmBtn.disabled = true;
    try {
      if (!state.unlockedWallet) {
        state.unlockedWallet = await unlockWalletVault({ passphrase: passInput?.value });
      }
      const claimKeys = [...new Set(selectedFields.map((f) => f.from_id_claim))];
      const disclosed = extractDisclosedClaimsFromVault(state.unlockedWallet, hint.kind, claimKeys);
      const applied = [];
      for (const field of selectedFields) {
        const val = disclosed[field.from_id_claim];
        if (val !== undefined) {
          proc.values[field.id] = val;
          proc.confirmedPrefillIds.add(field.id);
          applied.push(`${field.label}: ${val}`);
        }
      }
      if (applied.length === 0) {
        throw new Error('選択した項目がウォレットのカードに登録されていません。');
      }
      appendMessage('system', `ウォレットから ${applied.length} 項目を申請書に反映しました。\n${applied.join('\n')}`);
      const nextIdx = findFirstUnfilledVisibleIndex(proc.openForm.form, proc.values);
      updateLiveSheet();
      if (nextIdx < 0) {
        renderReviewCard(proc);
      } else {
        proc.fieldIndex = nextIdx;
        proc.editingFieldId = null;
        updateLiveSheet();
        renderActiveFieldCard();
      }
    } catch (error) {
      errEl.textContent = error.message || 'ウォレットの読み込みに失敗しました。';
      errEl.hidden = false;
      confirmBtn.disabled = false;
    }
  });
  const cancelBtn = el('button', 'guide-btn secondary', '手入力で続ける');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => renderActiveFieldCard());
  actions.append(confirmBtn, cancelBtn);
  card.append(actions);

  appendMessage('system', '本人確認カードの情報を最小限の範囲で引き出します。', [card]);
}

function renderCredentialDisclosureCard(proc, field, hint) {
  const spec = hint.spec;
  const card = el('div', 'guide-card guide-card-disclosure');
  card.append(el('span', 'guide-card-badge', 'デジタル証明書の添付確認'));
  card.append(el('h3', 'guide-card-title', `「${hint.title}」から開示する項目を確認してください`));
  const destName = proc.target?.departmentName || state.portal.organizer_name;
  const destCode = proc.target?.organizerCode || state.organizerCode;
  const destSuffix = proc.target?.delegated ? ' / 担当課委任' : '';
  card.append(el('p', 'guide-card-meta', `発行元: ${hint.issuerName || '不明'} / 提出先: ${destName}（${destCode}${destSuffix}）`));

  const checklist = el('div', 'guide-checklist');
  for (const reqKey of spec.required_claims) {
    const label = el('label');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = true;
    cb.disabled = true;
    label.append(cb, el('span', '', `${claimDisplayLabel(reqKey)}（必須）`));
    checklist.append(label);
  }
  /** @type {Array<{ key: string, cb: HTMLInputElement }>} */
  const optToggles = [];
  for (const optKey of spec.optional_claims || []) {
    const label = el('label');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = false;
    label.append(cb, el('span', '', `${claimDisplayLabel(optKey)}（任意・必要な場合のみ）`));
    checklist.append(label);
    optToggles.push({ key: optKey, cb });
  }
  card.append(checklist);

  const passInput = ensurePassphraseInputIfNeeded(card);
  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  card.append(errEl);

  const actions = el('div', 'guide-card-actions');
  const confirmBtn = el('button', 'guide-btn', 'この証明書を添付する');
  confirmBtn.type = 'button';
  confirmBtn.addEventListener('click', async () => {
    errEl.hidden = true;
    confirmBtn.disabled = true;
    try {
      if (!state.unlockedWallet) {
        state.unlockedWallet = await unlockWalletVault({ passphrase: passInput?.value });
      }
      const selectedOpt = optToggles.filter((t) => t.cb.checked).map((t) => t.key);
      const attachment = await buildCredentialAttachmentFromVault(
        state.unlockedWallet,
        hint.id,
        spec,
        selectedOpt,
      );
      proc.values[field.id] = attachment;
      appendMessage('user', `${field.label}\n→ ${formatApplicantAnswer(attachment)}`);
      advanceAfterField(proc, field);
    } catch (error) {
      errEl.textContent = error.message || '証明書の添付に失敗しました。';
      errEl.hidden = false;
      confirmBtn.disabled = false;
    }
  });
  const cancelBtn = el('button', 'guide-btn secondary', 'やめる');
  cancelBtn.type = 'button';
  cancelBtn.addEventListener('click', () => renderActiveFieldCard());
  actions.append(confirmBtn, cancelBtn);
  card.append(actions);

  appendMessage('system', 'ウォレット内のデジタル証明書を最小開示で添付します。', [card]);
}

function renderPrefillCard(proc, candidates) {
  const card = el('div', 'guide-card guide-card-disclosure');
  card.append(el('span', 'guide-card-badge', '共通項目の引き継ぎ確認'));
  card.append(el('h3', 'guide-card-title', 'これまでの回答から以下の項目を引き継げます'));

  const checklist = el('div', 'guide-checklist');
  /** @type {Array<{ candidate: any, cb: HTMLInputElement }>} */
  const toggles = [];
  for (const c of candidates) {
    const label = el('label');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = true;
    label.append(cb, el('span', '', `${c.label}: ${formatApplicantAnswer(c.value)}（${c.sourceLabel}）`));
    checklist.append(label);
    toggles.push({ candidate: c, cb });
  }
  card.append(checklist);

  const actions = el('div', 'guide-card-actions');
  const applyBtn = el('button', 'guide-btn', '選んだ項目を引き継ぐ');
  applyBtn.type = 'button';
  applyBtn.addEventListener('click', () => {
    let count = 0;
    for (const item of toggles) {
      if (item.cb.checked) {
        proc.values[item.candidate.fieldId] = item.candidate.value;
        proc.confirmedPrefillIds.add(item.candidate.fieldId);
        count++;
      }
    }
    appendMessage('system', `${count} 項目を申請書に引き継ぎました。残りの項目を順に入力します。`);
    const nextIdx = findFirstUnfilledVisibleIndex(proc.openForm.form, proc.values);
    updateLiveSheet();
    if (nextIdx < 0) {
      renderReviewCard(proc);
    } else {
      proc.fieldIndex = nextIdx;
      updateLiveSheet();
      renderActiveFieldCard();
    }
  });
  const skipBtn = el('button', 'guide-btn secondary', '引き継がず最初から入力');
  skipBtn.type = 'button';
  skipBtn.addEventListener('click', () => {
    proc.fieldIndex = Math.max(0, findNextVisibleFieldIndex(proc.openForm.form, -1, proc.values));
    updateLiveSheet();
    renderActiveFieldCard();
  });
  actions.append(applyBtn, skipBtn);
  card.append(actions);

  appendMessage('system', '同じ情報の再入力を省けます。内容をご確認のうえ選択してください。', [card]);
}

function advanceAfterField(proc, field) {
  updateLiveSheet();
  if (proc.editingFieldId === field.id) {
    proc.editingFieldId = null;
    renderReviewCard(proc);
    return;
  }
  const nextIdx = findNextVisibleFieldIndex(proc.openForm.form, proc.fieldIndex, proc.values, proc.confirmedPrefillIds);
  if (nextIdx < 0) {
    renderReviewCard(proc);
  } else {
    proc.fieldIndex = nextIdx;
    updateLiveSheet();
    renderActiveFieldCard();
  }
}

function renderActiveFieldCard() {
  const proc = state.activeProcedure;
  if (!proc) return;
  if (proc.mode === 'form') {
    renderFullFormCard(proc);
    return;
  }
  if (proc.mode === 'review') {
    renderReviewCard(proc);
    return;
  }
  const form = proc.openForm.form;
  const field = form.fields[proc.fieldIndex];
  if (!field) {
    renderReviewCard(proc);
    return;
  }

  const extras = [];

  // Offer Wallet identity claim pull once when hitting a from_id_claim field and hints exist
  if (field.from_id_claim && !proc.walletAttributesOffered && hasEncryptedWallet()) {
    const claimKeys = [...new Set(form.fields.map((f) => f.from_id_claim).filter(Boolean))];
    const hints = listWalletHintsForClaims(claimKeys);
    if (hints.length > 0) {
      const hint = hints[0];
      const walletCard = el('div', 'guide-card guide-card-disclosure');
      walletCard.append(el('span', 'guide-card-badge', 'ウォレット連携'));
      walletCard.append(el('p', 'guide-card-body', `「${hint.title}」から ${hint.matchedLabels.join('・')} をまとめて入力できます。`));
      const pullBtn = el('button', 'guide-btn secondary', '🪪 ウォレットから基本情報を引き出す');
      pullBtn.type = 'button';
      pullBtn.addEventListener('click', () => renderWalletAttributeDisclosureCard(proc, hint));
      const wActions = el('div', 'guide-card-actions');
      wActions.append(pullBtn);
      walletCard.append(wActions);
      extras.push(walletCard);
      proc.walletAttributesOffered = true;
    }
  }

  const proofField = findGitHubProofField(form);
  if (proofField && (field.id === 'github_handle' || field.id === proofField.id)) {
    const ghCard = buildGitHubOwnershipCard(proc);
    if (ghCard) extras.push(ghCard);
  }

  const card = el('form', 'guide-card guide-field-box');
  card.noValidate = true;
  card.append(el('span', 'guide-card-badge', field.required ? '必須' : '任意'));
  card.append(el('h3', 'guide-card-title', `「${field.label}」を教えてください`));

  // Offer Wallet credential attachment button on file fields with accept_credentials
  if (field.type === 'file' && field.accept_credentials?.length) {
    const credHints = listWalletHintsForCredentials(field.accept_credentials);
    if (credHints.length > 0) {
      for (const hint of credHints) {
        const box = el('div', 'guide-card guide-card-disclosure');
        box.append(el('p', 'guide-card-body', `🪪 ウォレットに「${hint.title}」があります。必要な項目だけを選んで添付できます。`));
        const pullBtn = el('button', 'guide-btn secondary', '🪪 ウォレットの証明書を添付');
        pullBtn.type = 'button';
        pullBtn.addEventListener('click', () => renderCredentialDisclosureCard(proc, field, hint));
        const a = el('div', 'guide-card-actions');
        a.append(pullBtn);
        box.append(a);
        card.append(box);
      }
    } else {
      const box = el('div', 'guide-card guide-card-disclosure');
      box.append(el('p', 'guide-card-body', '交付されたデジタル証明書（.sorane-vc.json）をお持ちの場合は、ウォレットに取り込んで最小開示で添付できます。'));
      const importBtn = el('button', 'guide-btn secondary', '🪪 証明書ファイルを取り込む');
      importBtn.type = 'button';
      importBtn.addEventListener('click', () => els.importVcInput?.click());
      const a = el('div', 'guide-card-actions');
      a.append(importBtn);
      box.append(a);
      card.append(box);
      card.append(el('p', 'guide-hint', '紙の証明書をお持ちの場合は、下から写真・PDF を選んでください。'));
    }
    if (isRosterCredentialAttachmentValue(proc.values[field.id])) {
      card.append(el('p', 'guide-card-meta', `現在の添付: ${formatApplicantAnswer(proc.values[field.id])}`));
    }
  }

  const prefix = `guide-field-${proc.fieldIndex}-`;
  const existingVal = proc.values[field.id];
  const controlVal = isRosterCredentialAttachmentValue(existingVal) ? undefined : existingVal;
  const control = renderFieldControl(field, true, {
    prefix,
    value: controlVal,
    explicitBoolean: true,
  });
  card.append(control);

  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  card.append(errEl);

  const actions = el('div', 'guide-card-actions');
  const prevIdx = findPrevVisibleFieldIndex(form, proc.fieldIndex, proc.values);
  if (prevIdx >= 0 && !proc.editingFieldId) {
    const backBtn = el('button', 'guide-btn secondary', '前の項目');
    backBtn.type = 'button';
    backBtn.addEventListener('click', () => {
      proc.fieldIndex = prevIdx;
      updateLiveSheet();
      renderActiveFieldCard();
    });
    actions.append(backBtn);
  }
  if (!field.required) {
    const skipBtn = el('button', 'guide-btn secondary', 'スキップ');
    skipBtn.type = 'button';
    skipBtn.addEventListener('click', () => {
      delete proc.values[field.id];
      appendMessage('user', `${field.label}（スキップ）`);
      advanceAfterField(proc, field);
    });
    actions.append(skipBtn);
  }
  const hasNext = findNextVisibleFieldIndex(form, proc.fieldIndex, proc.values, proc.confirmedPrefillIds) >= 0;
  const nextBtn = el('button', 'guide-btn', proc.editingFieldId ? '修正して確認に戻る' : hasNext ? '次の項目' : '入力内容を確認');
  nextBtn.type = 'submit';
  actions.append(nextBtn);
  card.append(actions);

  card.addEventListener('submit', (event) => {
    event.preventDefault();
    errEl.hidden = true;
    try {
      let raw;
      if (field.type === 'file' && isRosterCredentialAttachmentValue(proc.values[field.id])) {
        const picked = readFieldControl(control, field, prefix);
        raw = picked !== undefined ? picked : proc.values[field.id];
      } else {
        raw = readFieldControl(control, field, prefix);
      }
      const checked = checkedFieldAnswer(field, raw);
      if (checked === undefined) delete proc.values[field.id];
      else proc.values[field.id] = checked;
      appendMessage('user', `${field.label}\n→ ${formatApplicantAnswer(checked)}`);
      advanceAfterField(proc, field);
    } catch (error) {
      errEl.textContent = error.message || '入力内容を確認してください。';
      errEl.hidden = false;
    }
  });

  extras.push(card);
  appendMessage('system', field.input_help || '', extras);
  setStatus(`「${field.label}」を入力中です。`);
}

function renderFullFormCard(proc) {
  const form = proc.openForm.form;
  const card = el('form', 'guide-card guide-field-box');
  card.noValidate = true;
  card.append(el('span', 'guide-card-badge', '一覧フォーム'));
  card.append(el('h3', 'guide-card-title', form.title));
  const prefix = 'guide-full-';
  const fieldContainer = el('div');
  for (const field of form.fields) {
    const val = proc.values[field.id];
    const control = renderFieldControl(field, true, {
      prefix,
      value: isRosterCredentialAttachmentValue(val) ? undefined : val,
      explicitBoolean: true,
    });
    if (isRosterCredentialAttachmentValue(val)) {
      const note = el('p', 'guide-card-meta', `添付済み証明書: ${formatApplicantAnswer(val)}`);
      control.append(note);
    }
    fieldContainer.append(control);
  }
  syncFieldVisibility(fieldContainer, form.fields, prefix);
  fieldContainer.addEventListener('change', () => syncFieldVisibility(fieldContainer, form.fields, prefix));
  card.append(fieldContainer);

  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  card.append(errEl);

  const actions = el('div', 'guide-card-actions');
  const submitBtn = el('button', 'guide-btn', '内容を確認する');
  submitBtn.type = 'submit';
  const backBtn = el('button', 'guide-btn secondary', 'チャット入力に戻る');
  backBtn.type = 'button';
  backBtn.addEventListener('click', () => {
    proc.mode = 'chat';
    updateLiveSheet();
    renderActiveFieldCard();
  });
  actions.append(submitBtn, backBtn);
  card.append(actions);

  card.addEventListener('submit', (event) => {
    event.preventDefault();
    errEl.hidden = true;
    try {
      const rawValues = syncFieldVisibility(fieldContainer, form.fields, prefix);
      for (const field of form.fields) {
        if (!isRosterFieldVisible(field, rawValues)) {
          delete proc.values[field.id];
          continue;
        }
        const existing = proc.values[field.id];
        const raw = field.type === 'file' && isRosterCredentialAttachmentValue(existing) && rawValues[field.id] === undefined
          ? existing
          : rawValues[field.id];
        const checked = checkedFieldAnswer(field, raw);
        if (checked === undefined) delete proc.values[field.id];
        else proc.values[field.id] = checked;
      }
      checkApplicantAnswers(form.fields, proc.values);
      updateLiveSheet();
      renderReviewCard(proc);
    } catch (error) {
      errEl.textContent = error.message || '入力内容を確認してください。';
      errEl.hidden = false;
    }
  });

  appendMessage('system', '全項目をまとめて入力・確認できます。', [card]);
}

function renderReviewCard(proc) {
  proc.mode = 'review';
  updateLiveSheet();
  const form = proc.openForm.form;
  const card = el('section', 'guide-card');
  card.append(el('span', 'guide-card-badge', '最終確認'));
  card.append(el('h3', 'guide-card-title', `「${form.title}」の入力内容を確認してください`));

  if (form.procedure?.guidance?.purpose) {
    card.append(el('p', 'guide-card-meta', `利用目的: ${form.procedure.guidance.purpose}`));
  }
  const destName = proc.target?.departmentName || state.portal.organizer_name;
  const destCode = proc.target?.organizerCode || state.organizerCode;
  const destSuffix = proc.target?.delegated ? ' / 担当課委任' : '';
  card.append(el('p', 'guide-card-meta', `送信先: ${destName}（確認コード ${destCode}${destSuffix}）`));

  const dl = el('dl', 'guide-summary-dl');
  for (const field of findVisibleFields(form, proc.values)) {
    const row = el('div');
    row.append(el('dt', '', field.label));
    const dd = el('dd', '', formatApplicantAnswer(proc.values[field.id]));
    const editBtn = el('button', 'guide-util-btn', '修正');
    editBtn.type = 'button';
    editBtn.setAttribute('aria-label', `${field.label}を修正`);
    editBtn.addEventListener('click', () => {
      proc.mode = 'chat';
      proc.fieldIndex = form.fields.findIndex((f) => f.id === field.id);
      proc.editingFieldId = field.id;
      updateLiveSheet();
      renderActiveFieldCard();
    });
    dd.append(' ', editBtn);
    row.append(dd);
    dl.append(row);
  }
  card.append(dl);

  const errEl = el('p', 'guide-error-text');
  errEl.hidden = true;
  card.append(errEl);

  const actions = el('div', 'guide-card-actions');
  const approveBtn = el('button', 'guide-btn', '内容を承認して暗号化送信');
  approveBtn.type = 'button';
  approveBtn.addEventListener('click', async () => {
    if (state.busy) return;
    errEl.hidden = true;
    state.busy = true;
    approveBtn.disabled = true;
    try {
      checkApplicantAnswers(form.fields, proc.values);
      const prepared = await prepareSpotResponseV2(proc.openForm, proc.values);
      const envelopeId = await sha256Hex(TE.encode(prepared.envelope));
      const receiptCode = formatReceiptCode(envelopeId);
      let submittedOnline = false;
      let offlineNote = '';

      if (state.mode === 'portal') {
        try {
          await submitSpotResponseV2(proc.openForm, prepared.envelope, relayFetch);
          submittedOnline = true;
        } catch {
          offlineNote = '通信エラーのため送信待ちです。オフライン QR を受付へ提示してください。';
        }
      } else {
        offlineNote = '評価用デモのためリレー送信は省略し、端末内で COSE 暗号化封筒と控えを生成しました。';
      }

      state.completedSubmissions.push({
        procedureId: proc.entry.procedure_id,
        title: proc.entry.title,
        values: { ...proc.values },
        receiptCode,
        envelopeId,
      });
      state.activeProcedure = null;
      updateLiveSheet();
      renderReceiptCard(proc.entry, form.title, prepared.envelope, receiptCode, submittedOnline, offlineNote);
    } catch (error) {
      errEl.textContent = error.message || '暗号化または送信に失敗しました。';
      errEl.hidden = false;
      approveBtn.disabled = false;
    } finally {
      state.busy = false;
    }
  });
  const backBtn = el('button', 'guide-btn secondary', '相談に戻る');
  backBtn.type = 'button';
  backBtn.addEventListener('click', () => {
    state.activeProcedure = null;
    updateLiveSheet();
    setStatus('相談画面に戻りました。');
  });
  actions.append(approveBtn, backBtn);
  card.append(actions);

  appendMessage('system', '内容をご確認のうえ、承認ボタンを押して送信してください。', [card]);
  setStatus('最終確認画面を表示しています。');
}

function renderReceiptCard(entry, title, envelope, receiptCode, submittedOnline, note) {
  const card = el('section', 'guide-card guide-card-receipt');
  card.append(el('span', 'guide-card-badge', submittedOnline ? '暗号化送信完了' : '暗号化済み（受付控え）'));
  card.append(el('h3', 'guide-card-title', `「${title}」の暗号化処理が完了しました`));
  const codeLine = el('p', 'guide-card-body');
  codeLine.append('受付控え番号: ', el('code', 'guide-receipt-code', receiptCode));
  card.append(codeLine);
  if (note) card.append(el('p', 'guide-card-meta', note));

  const actions = el('div', 'guide-card-actions');
  if (canEncodeSpotResponseQr(envelope)) {
    const qrBtn = el('button', 'guide-btn secondary', '回答 QR を表示');
    qrBtn.type = 'button';
    qrBtn.addEventListener('click', () => {
      const fig = el('figure', 'guide-qr-figure');
      const canvas = document.createElement('canvas');
      canvas.setAttribute('role', 'img');
      canvas.setAttribute('aria-label', '暗号化された回答の QR コード');
      drawResponseQr(canvas, spotResponseToQr(envelope));
      fig.append(canvas, el('figcaption', 'guide-hint', '受付スタッフにこの QR を見せてください。'));
      card.append(fig);
      qrBtn.disabled = true;
    });
    actions.append(qrBtn);
  }

  // Offer remaining recommended procedures with shared prefill!
  const remaining = evaluatePortalProcedures(state.portal, state.triageAnswers)
    .filter((ev) => ev.status === 'matched' && !state.completedSubmissions.some((s) => s.procedureId === ev.procedure.procedure_id));
  for (const next of remaining) {
    const nextBtn = el('button', 'guide-btn', `続けて「${next.procedure.title}」へ（共通項目を引き継ぐ）`);
    nextBtn.type = 'button';
    nextBtn.addEventListener('click', () => startProcedureById(next.procedure.procedure_id));
    actions.append(nextBtn);
  }

  const doneBtn = el('button', 'guide-btn secondary', '相談トップに戻る');
  doneBtn.type = 'button';
  doneBtn.addEventListener('click', () => {
    setStatus('いつでも追加の相談ができます。');
    els.input.focus();
  });
  actions.append(doneBtn);
  card.append(actions);

  appendMessage('system', submittedOnline ? '送信を受け付けました。' : '暗号化済みの控えを保存しました。', [card]);
  setStatus(`「${title}」の控え番号 ${receiptCode}`);
}

function renderDraftCandidatesCard(proc, candidates, usedOnDeviceAi) {
  const card = el('div', 'guide-card guide-card-disclosure guide-card-ai-draft');
  card.append(el('span', 'guide-card-badge', usedOnDeviceAi ? '🤖 端末内 AI 下書き候補' : '下書き候補の確認'));
  card.append(el('h3', 'guide-card-title', '入力文から抽出した下書き候補を確認してください'));
  card.append(el('p', 'guide-card-meta', '自動確定・自動送信は行いません。内容を確認し、申請書に反映する項目だけを選んでください。'));

  const checklist = el('div', 'guide-checklist');
  /** @type {Array<{ candidate: any, cb: HTMLInputElement }>} */
  const toggles = [];
  for (const c of candidates) {
    const label = el('label');
    const cb = el('input');
    cb.type = 'checkbox';
    cb.checked = true;
    const valStr = Array.isArray(c.value) ? c.value.join('・') : String(c.value);
    label.append(cb, el('span', '', `${c.label}: ${valStr}${c.reason ? `（${c.reason}）` : ''}`));
    checklist.append(label);
    toggles.push({ candidate: c, cb });
  }
  card.append(checklist);

  const actions = el('div', 'guide-card-actions');
  const applyBtn = el('button', 'guide-btn', '選んだ下書き候補を反映');
  applyBtn.type = 'button';
  applyBtn.addEventListener('click', () => {
    let applied = 0;
    for (const item of toggles) {
      if (!item.cb.checked) continue;
      proc.values[item.candidate.fieldId] = item.candidate.value;
      proc.confirmedPrefillIds.add(item.candidate.fieldId);
      applied += 1;
    }
    updateLiveSheet();
    const nextIdx = findFirstUnfilledVisibleIndex(proc.openForm.form, proc.values);
    if (nextIdx < 0) {
      renderReviewCard(proc);
    } else {
      proc.fieldIndex = nextIdx;
      proc.editingFieldId = null;
      updateLiveSheet();
      renderActiveFieldCard();
    }
    setStatus(applied > 0 ? `下書き候補を ${applied} 項目反映しました。` : '下書き候補は反映せず、順番に入力します。');
  });
  const skipBtn = el('button', 'guide-btn secondary', '使わずに自分で入力する');
  skipBtn.type = 'button';
  skipBtn.addEventListener('click', () => {
    renderActiveFieldCard();
  });
  actions.append(applyBtn, skipBtn);
  card.append(actions);

  appendMessage('system', '入力内容から下書き候補が見つかりました。反映前に必ずご確認ください。', [card]);
}

async function startProcedureById(procedureId) {
  if (state.busy || !state.portal) return;
  const entry = state.portal.procedures.find((p) => p.procedure_id === procedureId);
  if (!entry) return;
  state.busy = true;
  setStatus(`「${entry.title}」を準備しています…`);
  try {
    const openForm = state.mode === 'demo' && state.demoBundle?.formsByProcedureId?.[procedureId]
      ? state.demoBundle.formsByProcedureId[procedureId]
      : await resolvePortalProcedureForm(state.portal, procedureId, relayBase, relayFetch);
    const target = await resolvePortalProcedureTarget(state.portal, procedureId);

    /** @type {ActiveProcedureState} */
    const proc = {
      entry,
      openForm,
      target,
      values: Object.create(null),
      fieldIndex: 0,
      editingFieldId: null,
      mode: 'chat',
      walletAttributesOffered: false,
      confirmedPrefillIds: new Set(),
    };
    state.activeProcedure = proc;
    updateLiveSheet();

    const prefillCandidates = extractSharedPrefillValues(openForm.form, {
      triageAnswers: state.triageAnswers,
      previousSubmissions: state.completedSubmissions,
    }, state.portal);

    const targetNote = target.delegated
      ? `（担当窓口: ${target.departmentName} / 確認コード ${target.organizerCode}）`
      : '';
    appendMessage('system', `「${openForm.form.title}」${targetNote}を始めます。チャットで順にご回答いただくか、右側（上部）の申請書シートからいつでも修正できます。`);

    if (prefillCandidates.length > 0) {
      proc.walletAttributesOffered = false;
      renderPrefillCard(proc, prefillCandidates);
    } else {
      const draftRes = state.lastQuery
        ? await extractDraftCandidatesWithOnDeviceAi({
            form: openForm.form,
            userText: state.lastQuery,
            existingValues: proc.values,
            provider: onDeviceAiProvider,
          })
        : { usedOnDeviceAi: false, candidates: [] };
      if (draftRes.candidates.length > 0) {
        renderDraftCandidatesCard(proc, draftRes.candidates, draftRes.usedOnDeviceAi);
      } else {
        renderActiveFieldCard();
      }
    }
  } catch (error) {
    appendMessage('system', `手続きを開けませんでした：${error.message}`);
    setStatus('手続きの読み込みに失敗しました。');
  } finally {
    state.busy = false;
  }
}

async function handleMidFormQuestion(text) {
  const proc = state.activeProcedure;
  if (!proc) return;
  const field = proc.openForm.form.fields[proc.fieldIndex];
  const procAnswer = answerProcedureQuestion(text, proc.openForm.form.procedure?.guidance, field);
  const faqHits = searchPortalFaqs(state.portal, text, 2);
  const extras = faqHits.map(buildFaqCard);
  appendMessage('user', text);
  appendMessage('system', procAnswer, extras, { markdown: true });

  const draftRes = await extractDraftCandidatesWithOnDeviceAi({
    form: proc.openForm.form,
    userText: text,
    existingValues: proc.values,
    provider: onDeviceAiProvider,
  });
  if (draftRes.candidates.length > 0) {
    renderDraftCandidatesCard(proc, draftRes.candidates, draftRes.usedOnDeviceAi);
    setStatus('入力文から下書き候補を抽出しました。確認後に反映できます。');
  } else {
    setStatus('質問に回答しました。申請入力を続けられます。');
  }
}

function handleComposerText(rawText) {
  const text = String(rawText || '').trim();
  if (!text || !state.portal) return;
  els.input.value = '';
  if (state.activeProcedure) {
    handleMidFormQuestion(text);
    return;
  }
  state.lastQuery = text;
  appendMessage('user', text);
  runConciergeAndRender(text);
}

function resetConversation() {
  state.triageAnswers = Object.create(null);
  state.completedSubmissions = [];
  state.activeProcedure = null;
  state.unlockedWallet = null;
  state.lastQuery = '';
  try {
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
  } catch { /* ignore */ }
  els.chatLog.replaceChildren();
  updateLiveSheet();
  if (state.portal) {
    appendMessage('system', state.portal.welcome_message, [], { markdown: true });
    renderQuickPrompts(state.portal.quick_prompts);
    setStatus('ご相談内容を入力するか、下のボタンからお選びください。');
  }
}

function setupVoiceInput() {
  const SpeechRec = /** @type {any} */ (window).SpeechRecognition || /** @type {any} */ (window).webkitSpeechRecognition;
  if (!SpeechRec) return;
  els.voiceBtn.hidden = false;
  let activeRec = null;
  els.voiceBtn.addEventListener('click', () => {
    if (activeRec) {
      activeRec.stop();
      activeRec = null;
      return;
    }
    const rec = new SpeechRec();
    rec.lang = 'ja-JP';
    rec.interimResults = false;
    rec.onresult = (event) => {
      const transcript = event.results?.[0]?.[0]?.transcript || '';
      if (transcript) {
        els.input.value = transcript;
        handleComposerText(transcript);
      }
    };
    rec.onend = () => {
      activeRec = null;
      els.voiceBtn.setAttribute('aria-pressed', 'false');
    };
    activeRec = rec;
    els.voiceBtn.setAttribute('aria-pressed', 'true');
    rec.start();
  });
}

async function loadPortalForHash(rawHash) {
  const parsed = parsePortalFragment(rawHash.startsWith('#') ? rawHash.slice(1) : rawHash);
  if (!parsed) return null;
  if (parsed.mode === 'demo') {
    if (parsed.demoId === DISASTER_DEMO_PORTAL_ID) {
      state.demoBundle = await createDisasterDemoPortalBundle(relayBase);
    } else if (parsed.demoId === SORANE_ONBOARDING_DEMO_PORTAL_ID) {
      state.demoBundle = await createSoraneOnboardingDemoPortalBundle(relayBase);
    } else {
      throw new Error(`未対応のデモ窓口です: ${parsed.demoId}`);
    }
    state.mode = 'demo';
    state.portal = state.demoBundle.portal;
    state.organizerCode = state.demoBundle.organizerCode;
    els.demoBanner.hidden = false;
    return parsed;
  }
  if (parsed.mode === 'site') {
    state.mode = 'portal';
    const minSeq = readStoredPortalSeq(parsed.site, parsed.owner);
    const loaded = await loadProcedurePortalFromSite(
      relayBase,
      parsed.site,
      parsed.owner,
      relayFetch,
      undefined,
      { packFetch, minSeq, allowLocalHttp: isLocalHost },
    );
    writeStoredPortalSeq(parsed.site, parsed.owner, loaded.pointer.seq);
    state.portal = loaded.portal;
    state.organizerCode = loaded.organizerCode;
    els.demoBanner.hidden = true;
    return parsed;
  }
  state.mode = 'portal';
  const loaded = await loadProcedurePortal(relayBase, parsed.id, relayFetch, undefined, { packFetch });
  state.portal = loaded.portal;
  state.organizerCode = loaded.organizerCode;
  els.demoBanner.hidden = true;
  return parsed;
}

async function resumeGitHubOAuthCallbackIfPresent() {
  const params = new URLSearchParams(location.search);
  const code = params.get('code');
  const returnedState = params.get('state');
  if (!code || !returnedState) return false;
  const ss = getSafeSessionStorage();
  const rawPending = ss?.getItem(STORAGE_GUIDE_GH_OAUTH_PENDING);
  if (!rawPending) return false;
  ss?.removeItem(STORAGE_GUIDE_GH_OAUTH_PENDING);

  const pending = JSON.parse(rawPending);
  if (!pending || pending.state !== returnedState) {
    throw new Error('GitHub OAuth state が一致しません。最初からやり直してください。');
  }
  const returnHash = typeof pending.returnHash === 'string' && pending.returnHash.startsWith('#')
    ? pending.returnHash
    : location.hash;
  globalThis.history?.replaceState?.({}, '', `${location.pathname}${returnHash}`);

  const loaded = await loadPortalForHash(returnHash);
  if (!loaded) throw new Error('OAuth 戻り先の窓口ポータルを検証できませんでした。');

  document.title = `${state.portal.title} | soraneSend`;
  els.portalTitle.textContent = state.portal.title;
  els.organizerCode.textContent = `確認コード: ${state.organizerCode}`;
  els.organizerCode.hidden = false;
  els.layout.hidden = false;
  els.errorPanel.hidden = true;

  state.triageAnswers = pending.triageAnswers && typeof pending.triageAnswers === 'object'
    ? pending.triageAnswers
    : Object.create(null);
  state.completedSubmissions = Array.isArray(pending.completedSubmissions)
    ? pending.completedSubmissions
    : [];

  const exchangeRes = await relayFetch(`${relayBase}/oauth/github/exchange`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      code,
      code_verifier: pending.codeVerifier,
      redirect_uri: pending.redirectUri,
      issue_attestation: true,
      omit_access_token: true,
      audience_did: state.portal.organizer_did,
      nonce: pending.nonce,
    }),
  });
  if (!exchangeRes.ok) {
    throw new Error(`GitHub 所有証明の交換に失敗しました（HTTP ${exchangeRes.status}）。`);
  }
  const exchangeData = await exchangeRes.json();
  const attToken = exchangeData?.ownership_attestation?.token;
  if (typeof attToken !== 'string' || !attToken) {
    throw new Error('リレーから GitHub 所有証明が返却されませんでした。');
  }
  const issuerRes = await relayFetch(`${relayBase}/receipt-issuer`, { method: 'GET' });
  if (!issuerRes.ok) {
    throw new Error('リレー発行者鍵を取得できませんでした。');
  }
  const { issuer } = await issuerRes.json();
  if (typeof issuer !== 'string' || !issuer.startsWith('did:jwk:')) {
    throw new Error('リレー発行者 DID が不正です。');
  }
  const verified = await verifyGitHubOwnershipAttestation(attToken, issuer, {
    expectedAudienceDid: state.portal.organizer_did,
    expectedNonce: pending.nonce,
  });

  const entry = state.portal.procedures.find((p) => p.procedure_id === pending.procedureId);
  if (!entry) throw new Error('OAuth 戻り先の手続きが見つかりません。');
  const openForm = state.mode === 'demo' && state.demoBundle?.formsByProcedureId?.[entry.procedure_id]
    ? state.demoBundle.formsByProcedureId[entry.procedure_id]
    : await resolvePortalProcedureForm(state.portal, entry.procedure_id, relayBase, relayFetch);

  const target = await resolvePortalProcedureTarget(state.portal, entry.procedure_id);
  /** @type {ActiveProcedureState} */
  const proc = {
    entry,
    openForm,
    target,
    values: pending.draftValues && typeof pending.draftValues === 'object' ? { ...pending.draftValues } : Object.create(null),
    fieldIndex: 0,
    editingFieldId: null,
    mode: 'chat',
    walletAttributesOffered: false,
    confirmedPrefillIds: new Set(),
  };
  state.activeProcedure = proc;
  els.chatLog.replaceChildren();
  appendMessage('system', state.portal.welcome_message, [], { markdown: true });
  renderQuickPrompts(state.portal.quick_prompts);
  await applyVerifiedGitHubOwnership(proc, attToken, verified.attestation);
  return true;
}

async function init() {
  els.fontSizeBtn.addEventListener('click', () => {
    const isLarge = document.documentElement.getAttribute('data-font-size') === 'large';
    if (isLarge) {
      document.documentElement.removeAttribute('data-font-size');
      els.fontSizeBtn.setAttribute('aria-pressed', 'false');
      els.fontSizeBtn.textContent = '文字を大きく';
    } else {
      document.documentElement.setAttribute('data-font-size', 'large');
      els.fontSizeBtn.setAttribute('aria-pressed', 'true');
      els.fontSizeBtn.textContent = '文字を標準に戻す';
    }
  });
  if (typeof window !== 'undefined' && 'speechSynthesis' in window && els.ttsToggleBtn) {
    els.ttsToggleBtn.hidden = false;
    els.ttsToggleBtn.addEventListener('click', () => {
      state.ttsEnabled = !state.ttsEnabled;
      els.ttsToggleBtn.setAttribute('aria-pressed', state.ttsEnabled ? 'true' : 'false');
      els.ttsToggleBtn.textContent = state.ttsEnabled ? '🔇 読み上げ中' : '🔊 読み上げ';
      if (!state.ttsEnabled) {
        try { window.speechSynthesis.cancel(); } catch { /* ignore */ }
      }
    });
  }
  onDeviceAiProvider.isAvailable().then((avail) => {
    state.onDeviceAiAvailable = avail;
    if (avail && els.aiBadge) {
      els.aiBadge.textContent = '🤖 端末内 AI';
      els.aiBadge.hidden = false;
    }
  }).catch(() => {});
  els.importVcBtn?.addEventListener('click', () => els.importVcInput?.click());
  els.importVcInput?.addEventListener('change', async (event) => {
    const file = event.target?.files?.[0];
    if (event.target) event.target.value = '';
    if (!file) return;
    try {
      const raw = JSON.parse(await file.text());
      const hasWallet = hasEncryptedWallet();
      const promptMsg = hasWallet
        ? '既存の端末内ウォレットに追加するためのパスフレーズを入力してください（キャンセルで中止）：'
        : '証明書を保護するウォレット用パスフレーズを設定してください：';
      const defaultPass = state.mode === 'demo' ? DEMO_SYNTHETIC_WALLET_PASSPHRASE : '';
      const pass = window.prompt(promptMsg, defaultPass);
      if (pass === null) return;
      const res = await importIssuedCredentialToWallet(raw, { passphrase: pass.trim() || defaultPass });
      state.unlockedWallet = null;
      setStatus(`証明書「${res.credential.title}」の署名を検証し、端末内ウォレットへ保存しました（合計 ${res.credentialCount} 件）。`);
      appendMessage('assistant', `🪪 証明書「${res.credential.title}」の暗号署名を検証し、端末内ウォレットへ取り込みました。対応する申請の添付欄から最小開示で提出できます。`);
      if (state.activeProcedure) renderActiveFieldCard();
    } catch (error) {
      setStatus(`証明書の取り込みに失敗しました：${error?.message || 'ファイル形式または署名を確認してください。'}`);
    }
  });
  els.resetBtn.addEventListener('click', resetConversation);
  els.composer.addEventListener('submit', (event) => {
    event.preventDefault();
    handleComposerText(els.input.value);
  });
  els.toggleFullFormBtn.addEventListener('click', () => {
    const proc = state.activeProcedure;
    if (!proc) return;
    proc.mode = proc.mode === 'form' ? 'chat' : 'form';
    updateLiveSheet();
    renderActiveFieldCard();
  });
  els.sheetReviewBtn.addEventListener('click', () => {
    if (state.activeProcedure) renderReviewCard(state.activeProcedure);
  });
  els.sheetCloseBtn.addEventListener('click', () => {
    state.activeProcedure = null;
    updateLiveSheet();
    setStatus('相談画面に戻りました。');
  });
  els.seedDemoWalletBtn.addEventListener('click', async () => {
    if (state.mode !== 'demo') return;
    els.seedDemoWalletBtn.disabled = true;
    try {
      const res = await seedDemoSyntheticWallet(DEMO_SYNTHETIC_WALLET_PASSPHRASE);
      els.demoWalletStatus.textContent = `追加済み（本人確認カード ${res.cardCount} 件・証明書 VC ${res.credentialCount} 件）`;
    } catch (error) {
      els.demoWalletStatus.textContent = `追加に失敗しました：${error.message}`;
      els.seedDemoWalletBtn.disabled = false;
    }
  });
  setupVoiceInput();
  window.addEventListener('hashchange', () => location.reload());

  state.githubOAuthConfig = await loadGitHubOAuthConfig();

  try {
    const resumed = await resumeGitHubOAuthCallbackIfPresent();
    if (resumed) return;
  } catch (error) {
    showError('GitHub 所有証明の確認に失敗しました', error.message || '最初からやり直してください。');
    return;
  }

  const parsed = parsePortalFragment(location.hash.slice(1));
  if (!parsed) {
    showError(
      '窓口 URL が指定されていません',
      '署名付きの窓口リンク（/app/guide/#<portal_id>）から開くか、防災デモ窓口をお試しください。',
    );
    return;
  }

  try {
    await loadPortalForHash(location.hash);

    document.title = `${state.portal.title} | soraneSend`;
    els.portalTitle.textContent = state.portal.title;
    els.organizerCode.textContent = `確認コード: ${state.organizerCode}`;
    els.organizerCode.hidden = false;
    els.layout.hidden = false;
    els.errorPanel.hidden = true;
    resetConversation();
  } catch (error) {
    showError('窓口情報を検証できませんでした', error.message || 'リンクの有効期限や署名を確認してください。');
  }
}

init();
