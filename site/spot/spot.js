// SPDX-License-Identifier: MIT OR Apache-2.0
import {
  canEncodeSpotResponseQr, inspectSpotInvitationUnverified, loadSpotForm, loadSpotFormV2, prepareSpotResponse,
  prepareSpotResponseV2, spotOrganizerCode, spotResponseToQr, submitSpotResponse,
  submitSpotResponseV2, uploadSpotAttachmentBlob,
} from '../app/protocol/spot-intake.js';
import { isRosterFieldVisible } from '../app/protocol/roster.js';
import { loadOnlineForm, ONLINE_FORM_PAGE } from '../app/protocol/online-form.js';
import { parseOnlineFormFragment } from '../app/protocol/online-form-link.js';
import { DEFAULT_PUBLIC_RELAY_URL, formatSendUri } from '../app/protocol/findability.js';
import { keyHashFromDid } from '../app/protocol/delivery-envelope.js';
import { presentDigitalCredentialBrowser } from '../app/protocol/oid4vp-mdoc.js';
import { verifySpotOid4vpRequest } from '../app/protocol/spot-oid4vp.js';
import { answerProcedureQuestion } from '../app/protocol/procedure-guidance.js';
import { openSpotStorage, spotState } from './storage.js';
import {
  checkApplicantAnswers, checkedFieldAnswer, formatApplicantAnswer, isPendingBlobUpload,
  readFieldControl, readLocalPublicAccount, renderAnswerSummary, renderApplicantGuidance,
  renderFieldControl, renderV2Options, syncFieldVisibility,
} from './form-view.js';

/** @type {(id: string) => any} */
const element = (id) => document.getElementById(id);
const status = element('status');
const invitationPanel = element('invitation-panel');
const responsePanel = element('response-panel');
const fields = element('fields');
const responseForm = element('response-form');
const qrPanel = element('qr-panel');
const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
const online = location.pathname === ONLINE_FORM_PAGE;
const fragment = online ? location.hash.slice(1) : '';
const onlineLink = online ? parseOnlineFormFragment(fragment) : null;
// Each correction has an independent retry queue, even on the original browser.
const readIntakeState = (change) => spotState(db, change, online ? fragment : 'active');
if (online) window.addEventListener('hashchange', () => location.reload());
let db;
let state;
let actionInProgress = false;
let downloadUrl;
let draft = { values: Object.create(null), options: {}, oid4vpPresentation: null };
let reviewed = null;
let inputMode = 'chat';
let questionIndex = 0;
let editingFromReview = false;
const chatFieldPrefix = 'chat-answer-';

function isV2Form(openForm) {
  return openForm?.form?.schema === 'sorane.spot.form.v2';
}

function relayFetch(input, options) {
  const url = new URL(input);
  const allowedOrigin = url.origin === DEFAULT_PUBLIC_RELAY_URL || url.origin === location.origin;
  if (!allowedOrigin) throw new Error('この帳票のリレーには接続できません。');
  const target = local && url.origin === DEFAULT_PUBLIC_RELAY_URL
    ? new URL(url.pathname + url.search, location.origin)
    : url;
  return fetch(target, { ...options, credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000) });
}

function collectV2FormValues(form, validate = true) {
  const deferIdClaim = Boolean(draft.oid4vpPresentation);
  const rawValues = Object.create(null);
  for (const field of form.fields) {
    const raw = readFieldControl(fields, field);
    if (raw !== undefined) rawValues[field.id] = raw;
  }
  const values = Object.create(null);
  for (const field of form.fields) {
    if (!isRosterFieldVisible(field, rawValues)) continue;
    const raw = rawValues[field.id];
    const value = validate ? checkedFieldAnswer(field, raw, { deferIdClaim }) : raw;
    if (value !== undefined) values[field.id] = value;
  }
  const householdId = element('opt-household-id')?.value?.trim() || undefined;
  const proxyRelation = element('opt-proxy-relation')?.value?.trim() || undefined;
  const replyDid = element('opt-reply-did')?.value?.trim() || undefined;
  const options = {
    ...(householdId ? { householdId } : {}),
    ...(proxyRelation ? { proxyBy: { relation: proxyRelation } } : {}),
    ...(replyDid ? { replyTarget: { did: replyDid } } : {}),
  };
  return { values, options, oid4vpPresentation: draft.oid4vpPresentation };
}

function visibleFieldIndices(form, values = draft.values) {
  const out = [];
  for (let i = 0; i < form.fields.length; i++) {
    if (isRosterFieldVisible(form.fields[i], values)) out.push(i);
  }
  return out;
}

function findNextVisibleIndex(form, fromIndex, values = draft.values) {
  for (let i = fromIndex + 1; i < form.fields.length; i++) {
    if (isRosterFieldVisible(form.fields[i], values)) return i;
  }
  return -1;
}

function findPrevVisibleIndex(form, fromIndex, values = draft.values) {
  for (let i = fromIndex - 1; i >= 0; i--) {
    if (isRosterFieldVisible(form.fields[i], values)) return i;
  }
  return -1;
}

function openReview(answers) {
  const form = state.openForm.form;
  const oid4vpPresentation = answers.oid4vpPresentation ?? draft.oid4vpPresentation ?? null;
  if (form.identityVerification?.required && !oid4vpPresentation) {
    throw new Error('先に「マイナンバーカード / OS ウォレットで本人確認」を完了してください。');
  }
  const deferIdClaim = Boolean(oid4vpPresentation);
  const pruned = Object.create(null);
  for (const field of form.fields) {
    if (isRosterFieldVisible(field, answers.values) && Object.hasOwn(answers.values, field.id)) {
      pruned[field.id] = answers.values[field.id];
    }
  }
  const cleanAnswers = { ...answers, values: pruned, oid4vpPresentation };
  checkApplicantAnswers(form.fields, cleanAnswers.values, { deferIdClaim });
  draft = cleanAnswers;
  reviewed = { invitation: state.invitation, ...structuredClone(draft) };
  element('review-procedure').textContent = `${form.title} · 版 ${form.procedure.version}`;
  const purpose = form.procedure.guidance?.purpose;
  element('review-purpose-text').textContent = purpose ?? '';
  element('review-purpose').hidden = !purpose;
  element('review-recipient').textContent = form.receiverDid;
  element('review-answers').replaceChildren(renderAnswerSummary(form.fields, reviewed.values, reviewed.options, (fieldId) => {
    questionIndex = form.fields.findIndex((field) => field.id === fieldId);
    reviewed = null;
    inputMode = 'chat';
    editingFromReview = true;
    status.textContent = '回答を修正できます。';
    render();
    focusChatField();
  }, { deferIdClaim }));
  status.textContent = '送信先と回答内容を確認し、承認してください。';
  render();
  element('review-title').focus();
}

function resetDraft() {
  const form = state?.openForm?.form;
  const localAccount = form?.allowReplyChannel !== false ? readLocalPublicAccount() : null;
  draft = {
    values: Object.create(null),
    options: localAccount ? { replyTarget: { did: localAccount.did } } : {},
    oid4vpPresentation: null,
  };
  reviewed = null;
  inputMode = 'chat';
  questionIndex = 0;
  editingFromReview = false;
  element('review-answers').replaceChildren();
  element('chat-log').replaceChildren();
  element('chat-field').replaceChildren();
  element('chat-help').reset();
  element('applicant-guidance').replaceChildren();
  const guidance = renderApplicantGuidance(form?.procedure?.guidance);
  if (guidance) element('applicant-guidance').append(guidance);
}

async function showReviewOrganizerCode(openForm) {
  const form = openForm?.form;
  element('review-organizer-code').textContent = form?.procedure ? await spotOrganizerCode(form.receiverDid) : '';
}

function focusChatField() {
  element('chat-field').querySelector('input, select, textarea')?.focus();
}

function renderChatQuestion(form) {
  const deferIdClaim = Boolean(draft.oid4vpPresentation);
  const vis = visibleFieldIndices(form, draft.values);
  if (vis.length && !vis.includes(questionIndex)) {
    questionIndex = vis[0];
  }
  const field = form.fields[questionIndex];
  const stepPos = Math.max(0, vis.indexOf(questionIndex));
  const totalVisible = Math.max(1, vis.length);
  element('chat-progress').textContent = `${stepPos + 1} / ${totalVisible} 項目`;
  const progressBar = element('chat-progress-bar');
  if (progressBar) {
    progressBar.max = totalVisible;
    progressBar.value = stepPos + 1;
  }
  const isDeferred = deferIdClaim && Boolean(field.from_id_claim);
  const requirement = isDeferred ? '本人確認カードから自動転記できます（手入力で照合も可）。'
    : field.required ? '必須です。' : '任意です。後から確認画面でも修正できます。';
  element('chat-prompt').textContent = `「${field.label}」を教えてください。${requirement}`;
  element('chat-field').replaceChildren(renderFieldControl(field, true, {
    prefix: chatFieldPrefix, value: draft.values[field.id], explicitBoolean: true, deferIdClaim,
  }));
  element('chat-back').hidden = findPrevVisibleIndex(form, questionIndex, draft.values) < 0 || editingFromReview;
  element('chat-skip').hidden = field.required && !isDeferred;
  const hasNext = findNextVisibleIndex(form, questionIndex, draft.values) >= 0;
  element('chat-next').textContent = editingFromReview ? '修正して確認に戻る'
    : !hasNext ? '入力内容を確認' : '次の項目';
}

function appendChat(text, speaker) {
  const log = element('chat-log');
  const item = document.createElement('li');
  item.className = `chat-message chat-${speaker}`;
  item.textContent = text;
  log.append(item);
  if (log.childElementCount > 10) log.firstElementChild.remove();
  log.scrollTop = log.scrollHeight;
}

function storeChatField(field, value) {
  if (value === undefined) delete draft.values[field.id];
  else draft.values[field.id] = value;
}

function activeProcedureForm() {
  const form = state?.openForm.form;
  return form?.procedure && !reviewed && !state.pending && !state.sent && !actionInProgress ? form : null;
}

function proceedFromChat(skip = false) {
  const form = activeProcedureForm();
  if (!form) return;
  const deferIdClaim = Boolean(draft.oid4vpPresentation);
  const field = form.fields[questionIndex];
  try {
    const value = checkedFieldAnswer(field, skip ? undefined : readFieldControl(element('chat-field'), field, chatFieldPrefix), { deferIdClaim });
    storeChatField(field, value);
    const nextIdx = findNextVisibleIndex(form, questionIndex, draft.values);
    if (editingFromReview || nextIdx < 0) {
      for (const [index, item] of form.fields.entries()) {
        if (!isRosterFieldVisible(item, draft.values)) {
          delete draft.values[item.id];
          continue;
        }
        try {
          checkedFieldAnswer(item, draft.values[item.id], { deferIdClaim });
        } catch (error) {
          questionIndex = index;
          throw error;
        }
      }
      openReview(draft);
    } else {
      appendChat(`${field.label}　${formatApplicantAnswer(value)}`, 'applicant');
      questionIndex = nextIdx;
      status.textContent = '次の項目を入力してください。';
      renderChatQuestion(form);
      focusChatField();
    }
  } catch (error) {
    status.textContent = error.message;
    if (form.fields[questionIndex] !== field) renderChatQuestion(form);
    focusChatField();
  }
}

const RECEIPT_TIME_FORMAT = new Intl.DateTimeFormat('ja-JP', {
  year: 'numeric',
  month: 'numeric',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
});

function updateStepper(stage) {
  const stepper = element('spot-stepper');
  if (!stepper) return;
  const order = ['input', 'review', 'done'];
  const activeIdx = order.indexOf(stage);
  for (const item of stepper.querySelectorAll('[data-step]')) {
    const idx = order.indexOf(item.dataset.step);
    item.classList.toggle('active', idx === activeIdx);
    item.classList.toggle('done', idx >= 0 && idx < activeIdx);
  }
}

function render() {
  invitationPanel.hidden = online || !!state;
  responsePanel.hidden = !state;
  if (!state) return;

  const v2 = isV2Form(state.openForm);
  const form = state.openForm.form;
  const editing = !state.pending && !state.sent;
  const guided = editing && !reviewed && Boolean(form.procedure);
  const chat = guided && inputMode === 'chat';
  updateStepper(!editing ? 'done' : reviewed ? 'review' : 'input');
  element('form-title').textContent = form.title;
  element('resubmission-note').hidden = !onlineLink?.correctionRequestId;
  element('applicant-guidance').hidden = !guided;
  const idVer = form.identityVerification;
  const idPanel = element('spot-identity-panel');
  const showIdPanel = editing && !reviewed && Boolean(idVer?.required || idVer?.oid4vp_request);
  if (idPanel) {
    idPanel.hidden = !showIdPanel;
    if (showIdPanel) {
      const basisEl = element('spot-id-basis');
      if (basisEl) {
        if (idVer?.statutory_basis) {
          basisEl.textContent = `法定根拠: ${idVer.statutory_basis.law}（${idVer.statutory_basis.purpose}）`;
          basisEl.hidden = false;
        } else {
          basisEl.textContent = '';
          basisEl.hidden = true;
        }
      }
      const claimsEl = element('spot-id-claims');
      if (claimsEl) {
        const claimLabels = form.fields.filter((f) => f.from_id_claim).map((f) => f.label);
        claimsEl.textContent = claimLabels.length > 0
          ? `提示・自動転記対象: ${claimLabels.join('、')}`
          : '';
      }
      const idStatusEl = element('spot-id-status');
      if (idStatusEl) {
        idStatusEl.textContent = draft.oid4vpPresentation
          ? '🪪 本人確認済み（OS ウォレット mdoc 暗号化提示を添付済み・該当項目は自動転記/照合されます）'
          : 'この手続きには本人確認が必要です。下のボタンからウォレットで提示してください。';
      }
      const verifyBtn = element('btn-spot-verify-id');
      if (verifyBtn) {
        verifyBtn.textContent = draft.oid4vpPresentation
          ? '🪪 本人確認をやり直す'
          : '🪪 マイナンバーカード / OS ウォレットで本人確認';
      }
    }
  }
  element('input-modes').hidden = !guided;
  element('procedure-draft-note').hidden = !guided;
  element('mode-chat').setAttribute('aria-pressed', String(chat));
  element('mode-form').setAttribute('aria-pressed', String(guided && !chat));
  element('intake-chat').hidden = !chat;
  responseForm.hidden = !editing || Boolean(reviewed) || chat;
  element('response-next').textContent = form.procedure ? '入力内容を確認' : '回答を暗号化して送信';
  element('review-panel').hidden = !editing || !reviewed;
  element('queued-panel').hidden = !state.pending && !state.sent;
  element('switch').hidden = online || !!state.pending;
  element('queue-title').textContent = state.sent ? '送信済み' : '送信待ち';
  const fitsQr = !online && !!state.pending && canEncodeSpotResponseQr(state.pending);
  element('queue-details').textContent = state.sent
    ? '暗号化した回答をリレーが受け付けました。'
    : online
      ? '暗号化した回答をこの端末に保存しました。接続が戻ると再送できます。'
      : fitsQr
        ? '暗号化した回答をこの端末に保存しました。接続が戻ると再送でき、回答 QR の提示にも対応しています。'
        : '暗号化した回答をこの端末に保存しました。オンライン送信または暗号化ファイル保存で提出してください。';
  const receiptBox = element('queue-receipt');
  if (receiptBox) {
    const hasReceipt = Boolean((state.sent || state.pending) && state.entryId);
    receiptBox.hidden = !hasReceipt;
    if (hasReceipt) {
      element('queue-form-title').textContent = form.title || '受付フォーム';
      element('queue-receipt-code').textContent = String(state.entryId).slice(0, 12).toUpperCase();
      const ts = typeof state.submittedAt === 'number' ? state.submittedAt : null;
      element('queue-timestamp').textContent = ts ? RECEIPT_TIME_FORMAT.format(new Date(ts)) : '—';
      element('queue-receipt-note').textContent = state.sent
        ? 'この画面のスクリーンショットや控え番号を手元に残してください。'
        : fitsQr
          ? 'オフライン時は「回答 QR を表示」を押して、受付スタッフのカメラに見せてください。'
          : 'オンラインになったら「送信を再試行」を押すか、暗号化済み回答をファイル保存して提出してください。';
    }
  }
  element('retry').hidden = !state.pending;
  element('download').hidden = online || !state.pending;
  const showQrBtn = element('show-qr');
  showQrBtn.hidden = !fitsQr;
  showQrBtn.classList.toggle('secondary', !fitsQr);
  const connectDetails = element('connect-organizer-details');
  const connectBox = element('connect-organizer-box');
  const connectLink = element('connect-organizer-app');
  if (connectBox && connectLink) {
    const showConnect = Boolean(state.sent && form.receiverDid);
    if (connectDetails) connectDetails.hidden = !showConnect;
    connectBox.hidden = !showConnect;
    if (showConnect) {
      const targetDid = form.receiverDid;
      const targetRelay = form.relay ? new URL(form.relay).origin : DEFAULT_PUBLIC_RELAY_URL;
      void keyHashFromDid(targetDid).then((keyHash) => {
        const uri = formatSendUri({
          keyHash,
          did: targetDid,
          relays: [targetRelay],
          displayName: form.title || '主催者',
        });
        connectLink.href = `/lab/#${new URLSearchParams({ contact: uri }).toString()}`;
      }).catch(() => {
        if (connectDetails) connectDetails.hidden = true;
        connectBox.hidden = true;
      });
    }
  }

  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  if (state.pending) {
    if (!online) {
      downloadUrl = URL.createObjectURL(new Blob([state.pending], { type: 'text/plain;charset=utf-8' }));
      element('download').href = downloadUrl;
    }
  } else {
    downloadUrl = undefined;
    element('download').removeAttribute('href');
    qrPanel.hidden = true;
    if (chat) {
      renderChatQuestion(form);
    } else if (!responseForm.hidden) {
      const deferIdClaim = Boolean(draft.oid4vpPresentation);
      const nodes = form.fields.map((field) => renderFieldControl(field, v2, {
        value: draft.values[field.id], explicitBoolean: Boolean(form.procedure), deferIdClaim,
      }));
      if (v2) {
        const optPanel = renderV2Options(form, draft.options);
        if (optPanel) nodes.push(optPanel);
      }
      fields.replaceChildren(...nodes);
      if (v2) syncFieldVisibility(fields, form.fields);
    }
  }
}

fields.addEventListener('change', () => {
  if (state && isV2Form(state.openForm)) syncFieldVisibility(fields, state.openForm.form.fields);
});
fields.addEventListener('input', () => {
  if (state && isV2Form(state.openForm)) syncFieldVisibility(fields, state.openForm.form.fields);
});

async function sendPending() {
  if (!navigator.onLine) {
    status.textContent = 'オフラインです。暗号化済みの回答をこの端末に保存しています。';
    return;
  }
  state = await readIntakeState();
  const pending = state?.pending;
  if (!pending) { render(); return; }
  status.textContent = '送信しています…';
  try {
    const result = isV2Form(state.openForm)
      ? await submitSpotResponseV2(state.openForm, pending, relayFetch)
      : await submitSpotResponse(state.openForm, pending, relayFetch);
    if (!result.succeeded.length) throw new Error('The relay did not accept the response');
  } catch {
    status.textContent = '送信できませんでした。回答は保存されています。接続を確認して再試行できます。';
    return;
  }
  state = await readIntakeState((current) => current?.pending === pending
    ? { ...current, pending: null, sent: true }
    : current);
  render();
  status.textContent = '送信しました。';
}

async function act(run, errorMessage) {
  if (!db || actionInProgress) return;
  actionInProgress = true;
  document.querySelectorAll('button').forEach((button) => { button.disabled = true; });
  try {
    await run();
  } catch {
    status.textContent = errorMessage;
  } finally {
    document.querySelectorAll('button').forEach((button) => { button.disabled = false; });
    actionInProgress = false;
  }
}

async function openInvitation(invitation, recipient) {
  if (invitation.startsWith('sorane-spot-ref:')) {
    return loadSpotFormV2(invitation, recipient, relayFetch);
  }
  try {
    return await loadSpotFormV2(invitation, recipient, relayFetch);
  } catch {
    return loadSpotForm(invitation, recipient, relayFetch);
  }
}

element('invitation-form').addEventListener('submit', (event) => {
  event.preventDefault();
  void act(async () => {
    const invitation = element('invitation').value.trim();
    const recipient = element('recipient').value.trim();
    const openForm = await openInvitation(invitation, recipient);
    state = await readIntakeState((current) => {
      if (current?.pending) throw new Error('Pending response');
      return { invitation, openForm, pending: null, sent: false };
    });
    resetDraft();
    await showReviewOrganizerCode(openForm);
    status.textContent = isV2Form(openForm)
      ? '主催者の署名を確認しました（Spot v2 帳票）。'
      : '主催者の署名を確認しました。';
    render();
  }, '帳票を開けませんでした。招待コード、主催者の宛先 DID、接続を確認してください。');
});

let inviteScanner = null;

function stopInviteCamera() {
  if (inviteScanner) {
    inviteScanner.stop();
    inviteScanner = null;
  }
  const video = element('invite-camera-video');
  if (video) video.hidden = true;
  const stopBtn = element('btn-invite-camera-stop');
  if (stopBtn) stopBtn.hidden = true;
}

function extractInvitationParts(raw) {
  const text = String(raw || '').trim();
  if (text.startsWith('sorane-spot:') || text.startsWith('sorane-spot-ref:')) {
    return { invite: text, recipient: '' };
  }
  try {
    const url = new URL(text);
    const hash = url.hash.startsWith('#') ? url.hash.slice(1) : '';
    if (hash) {
      const params = new URLSearchParams(hash);
      const invite = (params.get('invite') || '').trim();
      const recipient = (params.get('recipient') || '').trim();
      if (invite.startsWith('sorane-spot:') || invite.startsWith('sorane-spot-ref:')) {
        return { invite, recipient };
      }
    }
  } catch {
    // not a URL
  }
  return { invite: text, recipient: '' };
}

function extractInvitationToken(raw) {
  return extractInvitationParts(raw).invite;
}

async function applyInvitationToken(rawToken, explicitRecipient = '') {
  const parts = extractInvitationParts(rawToken);
  const token = parts.invite;
  const recipient = (explicitRecipient || parts.recipient || '').trim();
  element('invitation').value = token;
  if (recipient && !element('recipient').value.trim()) {
    element('recipient').value = recipient;
  }
  const fpEl = element('organizer-fingerprint');
  const manualDetails = element('invitation-manual-details');
  try {
    const preview = await inspectSpotInvitationUnverified(token);
    if (!element('recipient').value.trim()) {
      element('recipient').value = preview.receiverDid;
    }
    if (fpEl) {
      fpEl.textContent = `宛先フォーム${preview.title ? `「${preview.title}」` : ''} · 主催者確認コード: ${preview.keyHashShort}。主催者から案内されたコードと照合して「このフォームを開く」を押してください。`;
      fpEl.hidden = false;
    }
    if (manualDetails) manualDetails.open = false;
    status.textContent = '招待を読み込みました。主催者確認コードを確認して「このフォームを開く」を押してください。';
  } catch {
    if (fpEl) fpEl.hidden = true;
    if (manualDetails) manualDetails.open = true;
    status.textContent = '招待 QR を読み取りました。主催者の宛先 DID を入力してください。';
  }
}

element('btn-invite-camera')?.addEventListener('click', () => {
  void act(async () => {
    stopInviteCamera();
    const { startCameraQrScanner } = await import('./qr.js');
    const video = element('invite-camera-video');
    video.hidden = false;
    element('btn-invite-camera-stop').hidden = false;
    status.textContent = 'カメラを起動しました。掲示板の招待 QR を映してください。';
    inviteScanner = await startCameraQrScanner(video, {
      acceptPrefixes: ['sorane-spot:', 'sorane-spot-ref:', 'https://', 'http://'],
      onDetect: async (data) => {
        const parts = extractInvitationParts(data);
        if (!parts.invite.startsWith('sorane-spot:') && !parts.invite.startsWith('sorane-spot-ref:')) return;
        stopInviteCamera();
        await applyInvitationToken(parts.invite, parts.recipient);
      },
    });
  }, 'カメラを起動できませんでした。権限を確認するか、画像ファイルを選択してください。');
});

element('btn-invite-camera-stop')?.addEventListener('click', () => {
  stopInviteCamera();
  status.textContent = 'カメラを停止しました。';
});

element('invite-image').addEventListener('change', (event) => {
  const [file] = event.target.files;
  if (!file) return;
  event.target.value = '';
  void act(async () => {
    const { readInvitationImage } = await import('./qr.js');
    const token = await readInvitationImage(file);
    await applyInvitationToken(token);
  }, '招待 QR を読み取れませんでした。画像を選び直すか、招待コードを入力してください。');
});

// Support one-scan URL fragment: /spot/#invite=sorane-spot:...&recipient=did:...
if (location.hash.includes('invite=')) {
  const hashParams = new URLSearchParams(location.hash.slice(1));
  const rawInvite = (hashParams.get('invite') || '').trim();
  const rawRecipient = (hashParams.get('recipient') || '').trim();
  if (rawInvite.startsWith('sorane-spot:') || rawInvite.startsWith('sorane-spot-ref:')) {
    void applyInvitationToken(rawInvite, rawRecipient);
  }
}

async function uploadPendingBlobFields(openForm, values) {
  const resolved = { ...values };
  const fieldById = new Map(openForm.form.fields.map((f) => [f.id, f]));
  const uploadOne = async (item, field) => {
    if (!isPendingBlobUpload(item)) return item;
    status.textContent = `添付ファイル「${item.name}」を端末内で暗号化してアップロードしています…`;
    return uploadSpotAttachmentBlob(openForm, {
      name: item.name,
      mimeType: item.mime_type,
      bytes: item.bytes,
      capturedAt: item.captured_at,
    }, {
      fetchImpl: relayFetch,
      maxBytes: field?.max_file_bytes,
    });
  };
  for (const [k, v] of Object.entries(resolved)) {
    const field = fieldById.get(k);
    if (isPendingBlobUpload(v)) {
      resolved[k] = await uploadOne(v, field);
    } else if (Array.isArray(v) && v.some(isPendingBlobUpload)) {
      const uploaded = [];
      for (const item of v) uploaded.push(await uploadOne(item, field));
      resolved[k] = uploaded;
    }
  }
  return resolved;
}

async function encryptAndSend(answers, invitation = state.invitation) {
  const oid4vpPresentation = answers.oid4vpPresentation ?? draft.oid4vpPresentation ?? undefined;
  const preparedValues = isV2Form(state.openForm)
    ? await uploadPendingBlobFields(state.openForm, answers.values)
    : answers;
  let pending;
  let entryId = null;
  if (isV2Form(state.openForm)) {
    const prepared = await prepareSpotResponseV2(state.openForm, preparedValues, {
      ...answers.options,
      ...(oid4vpPresentation ? { oid4vpPresentation } : {}),
      correctionRequestId: onlineLink?.correctionRequestId,
    });
    pending = prepared.envelope;
    entryId = prepared.entryId || null;
  } else {
    pending = await prepareSpotResponse(state.openForm, answers);
  }
  const submittedAt = Date.now();
  state = await readIntakeState((current) => {
    if (current?.invitation !== invitation || current.pending || current.sent) {
      throw new Error('Intake state changed');
    }
    return { ...current, pending, entryId, submittedAt };
  });
  resetDraft();
  fields.replaceChildren();
  render();
  await sendPending();
}

element('btn-spot-verify-id')?.addEventListener('click', () => {
  if (!state?.openForm?.form || actionInProgress) return;
  void act(async () => {
    const form = state.openForm.form;
    if (!responseForm.hidden && isV2Form(state.openForm)) {
      draft = { ...draft, ...collectV2FormValues(form, false), oid4vpPresentation: draft.oid4vpPresentation };
    } else if (!element('intake-chat').hidden && form.fields[questionIndex]) {
      storeChatField(form.fields[questionIndex], readFieldControl(element('chat-field'), form.fields[questionIndex], chatFieldPrefix));
    }
    const req = await verifySpotOid4vpRequest(form, location.origin);
    const presentation = await presentDigitalCredentialBrowser(req);
    draft.oid4vpPresentation = presentation;
    status.textContent = '🪪 本人確認が完了しました（該当項目は空欄のままでもカードから自動転記されます）。';
    render();
  }, '本人確認を完了できませんでした。OS ウォレットまたはブラウザ対応状況を確認してください。');
});

responseForm.addEventListener('submit', (event) => {
  event.preventDefault();
  if (!state || reviewed || state.sent || state.pending || actionInProgress) return;
  let answers;
  try {
    answers = isV2Form(state.openForm)
      ? collectV2FormValues(state.openForm.form) : Object.fromEntries(new FormData(responseForm));
    if (state.openForm.form.procedure) {
      openReview(answers);
      return;
    }
    if (state.openForm.form.identityVerification?.required && !draft.oid4vpPresentation) {
      throw new Error('先に「マイナンバーカード / OS ウォレットで本人確認」を完了してください。');
    }
  } catch (error) {
    status.textContent = error.message;
    return;
  }
  void act(() => encryptAndSend(answers), '回答を暗号化できませんでした。入力内容を確認してください。');
});

element('review-edit').addEventListener('click', () => {
  reviewed = null;
  editingFromReview = false;
  status.textContent = '回答を修正できます。';
  render();
  if (inputMode === 'chat') focusChatField();
  else fields.querySelector('input, textarea, select')?.focus();
});

element('review-approve').addEventListener('click', () => {
  const approval = reviewed;
  if (!approval || state?.invitation !== approval.invitation || state.pending || state.sent) return;
  void act(() => encryptAndSend(approval, approval.invitation), '暗号化送信を開始できませんでした。回答内容を確認してください。');
});

element('mode-form').addEventListener('click', () => {
  const form = activeProcedureForm();
  if (!form || inputMode === 'form') return;
  const field = form.fields[questionIndex];
  storeChatField(field, readFieldControl(element('chat-field'), field, chatFieldPrefix));
  inputMode = 'form';
  editingFromReview = false;
  render();
  fields.querySelector('input, textarea, select')?.focus();
});

element('mode-chat').addEventListener('click', () => {
  const form = activeProcedureForm();
  if (!form || inputMode === 'chat') return;
  draft = collectV2FormValues(form, false);
  inputMode = 'chat';
  render();
  focusChatField();
});

element('chat-answer').addEventListener('submit', (event) => {
  event.preventDefault();
  proceedFromChat();
});
element('chat-skip').addEventListener('click', () => proceedFromChat(true));
element('chat-back').addEventListener('click', () => {
  const form = activeProcedureForm();
  if (!form) return;
  const field = form.fields[questionIndex];
  storeChatField(field, readFieldControl(element('chat-field'), field, chatFieldPrefix));
  const prevIdx = findPrevVisibleIndex(form, questionIndex, draft.values);
  if (prevIdx < 0) return;
  questionIndex = prevIdx;
  renderChatQuestion(form);
  focusChatField();
});

function askAboutProcedure(question) {
  const form = activeProcedureForm();
  if (!form || !question) return;
  appendChat(question, 'applicant');
  appendChat(answerProcedureQuestion(question, form.procedure.guidance, form.fields[questionIndex]), 'guide');
}

element('chat-help').addEventListener('submit', (event) => {
  event.preventDefault();
  const question = element('chat-question');
  askAboutProcedure(question.value.trim());
  question.value = '';
});
element('chat-help').addEventListener('click', (event) => {
  const button = event.target.closest('[data-procedure-question]');
  if (button) askAboutProcedure(button.dataset.procedureQuestion);
});

element('show-qr').addEventListener('click', () => {
  void act(async () => {
    const { drawResponseQr } = await import('./qr.js');
    drawResponseQr(element('qr'), spotResponseToQr(state.pending));
    qrPanel.hidden = false;
  }, 'QR を表示できませんでした。暗号化済み回答をファイルとして保存できます。');
});

element('switch').addEventListener('click', () => {
  void act(async () => {
    state = await readIntakeState((current) => {
      if (current?.pending) throw new Error('Pending response');
      return null;
    });
    resetDraft();
    element('invitation-form').reset();
    status.textContent = '新しい帳票の招待コードを入力してください。';
    render();
  }, '帳票を切り替えられませんでした。');
});

const retry = () => (state?.pending ? act(sendPending, '送信できませんでした。接続を確認してください。') : undefined);
element('retry').addEventListener('click', retry);
window.addEventListener('online', retry);

async function initialize() {
  if (online && !onlineLink) {
    status.textContent = '依頼者から受け取った回答リンクを開いてください。';
    return;
  }
  try {
    db = await openSpotStorage(online ? 'sorane-send-forms' : undefined);
    state = await readIntakeState();
  } catch {
    status.textContent = '端末の保存領域を開けませんでした。ブラウザーの設定を確認してください。';
    return;
  }

  if (online && !state?.pending && !state?.sent) {
    try {
      const openForm = await loadOnlineForm(`${DEFAULT_PUBLIC_RELAY_URL}/api/delivery/v1`, onlineLink.id, relayFetch);
      state = await readIntakeState((current) => current ?? {
        invitation: fragment, openForm, pending: null, sent: false,
      });
    } catch (error) {
      status.textContent = error.message;
      return;
    }
  }

  resetDraft();
  await showReviewOrganizerCode(state?.openForm);
  render();
  status.textContent = online && !state?.pending && !state?.sent
    ? ''
    : state ? '保存済みの帳票を開きました。' : '主催者から受け取った招待を入力してください。';
  if (!online && 'serviceWorker' in navigator) {
    const offlineReady = element('offline-ready');
    function showOfflineReady() {
      if (!navigator.serviceWorker.controller) return;
      offlineReady.textContent = 'オフラインでの再読み込みに対応しています。';
      offlineReady.hidden = false;
    }
    navigator.serviceWorker.addEventListener('controllerchange', showOfflineReady);
    showOfflineReady();
    void navigator.serviceWorker.register('./sw.js').catch(() => {
      offlineReady.textContent = 'オフラインでの再読み込みを準備できませんでした。このページを開いたままにしてください。';
      offlineReady.hidden = false;
    });
  }
  await retry();
}

await initialize();
