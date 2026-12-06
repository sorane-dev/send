// SPDX-License-Identifier: MIT OR Apache-2.0
import {
  inspectSpotInvitationUnverified, loadSpotForm, loadSpotFormV2, prepareSpotResponse,
  prepareSpotResponseV2, SPOT_QR_MAX_BYTES, spotResponseToQr, submitSpotResponse, submitSpotResponseV2,
} from '../app/protocol/spot-intake.js';
import { DEFAULT_PUBLIC_RELAY_URL } from '../app/protocol/findability.js';
import { openSpotStorage, spotState } from './storage.js';

const element = (id) => document.getElementById(id);
const status = element('status');
const invitationPanel = element('invitation-panel');
const responsePanel = element('response-panel');
const fields = element('fields');
const responseForm = element('response-form');
const qrPanel = element('qr-panel');
const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
let db;
let state;
let actionInProgress = false;
let downloadUrl;

function isV2Form(openForm) {
  return openForm?.form?.schema === 'sorane.spot.form.v2';
}

function relayFetch(input, options) {
  const url = new URL(input);
  if (url.origin !== DEFAULT_PUBLIC_RELAY_URL) throw new Error('この帳票のリレーには接続できません。');
  const target = local ? new URL(url.pathname + url.search, location.origin) : url;
  return fetch(target, { ...options, credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000) });
}

function renderFieldControl(field, isV2) {
  const type = isV2 ? field.type : 'textarea';
  const row = document.createElement('div');
  const id = 'answer-' + field.id;

  const badge = isV2 && field.sensitivity === 'restricted'
    ? Object.assign(document.createElement('span'), {
        className: 'role-badge',
        textContent: `🔒 限定閲覧 (${(field.allowed_roles || []).join(', ')})`,
      })
    : null;

  if (type === 'boolean') {
    const label = document.createElement('label');
    label.className = 'check-row';
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.id = id;
    input.name = field.id;
    label.append(input, document.createTextNode(field.label));
    if (badge) label.append(badge);
    row.append(label);
    return row;
  }

  if (type === 'multiselect') {
    const fieldset = document.createElement('fieldset');
    fieldset.className = 'multi-group';
    const legend = document.createElement('legend');
    legend.textContent = field.label + (field.required ? '（必須）' : '');
    if (badge) legend.append(badge);
    fieldset.append(legend);
    for (const opt of field.options || []) {
      const optLabel = document.createElement('label');
      optLabel.className = 'check-row';
      const cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.name = field.id;
      cb.value = opt;
      optLabel.append(cb, document.createTextNode(opt));
      fieldset.append(optLabel);
    }
    row.append(fieldset);
    return row;
  }

  const label = document.createElement('label');
  label.htmlFor = id;
  label.textContent = field.label + (field.required ? '（必須）' : '');
  if (badge) label.append(badge);

  let input;
  if (type === 'select') {
    input = document.createElement('select');
    const blank = document.createElement('option');
    blank.value = '';
    blank.textContent = '選択してください';
    input.append(blank);
    for (const opt of field.options || []) {
      const option = document.createElement('option');
      option.value = opt;
      option.textContent = opt;
      input.append(option);
    }
  } else if (type === 'textarea') {
    input = document.createElement('textarea');
    input.rows = 2;
    input.maxLength = 2048;
  } else {
    input = document.createElement('input');
    input.type = type === 'number' ? 'number' : type === 'date' ? 'date' : 'text';
    if (type === 'text') input.maxLength = 2048;
  }
  input.id = id;
  input.name = field.id;
  input.required = !!field.required;
  input.spellcheck = false;
  row.append(label, input);
  return row;
}

function renderV2Options(form) {
  if (!form.allowProxy && !form.allowReplyChannel) return null;
  const details = document.createElement('details');
  details.className = 'spot-options';
  const summary = document.createElement('summary');
  summary.textContent = '任意設定（世帯・代理登録 / 返信先 DID）';
  details.append(summary);

  if (form.allowProxy !== false) {
    const hhLabel = document.createElement('label');
    hhLabel.htmlFor = 'opt-household-id';
    hhLabel.textContent = '世帯・グループ ID（家族まとめ登録用・任意）';
    const hhInput = document.createElement('input');
    hhInput.type = 'text';
    hhInput.id = 'opt-household-id';
    hhInput.placeholder = '例: hh-yamada-01';
    hhInput.spellcheck = false;

    const proxyLabel = document.createElement('label');
    proxyLabel.htmlFor = 'opt-proxy-relation';
    proxyLabel.textContent = '代理登録の続柄・担当（本人以外が入力する場合・任意）';
    const proxyInput = document.createElement('input');
    proxyInput.type = 'text';
    proxyInput.id = 'opt-proxy-relation';
    proxyInput.placeholder = '例: 家族代表 / 受付スタッフ';
    proxyInput.spellcheck = false;

    details.append(hhLabel, hhInput, proxyLabel, proxyInput);
  }

  if (form.allowReplyChannel !== false) {
    const replyLabel = document.createElement('label');
    replyLabel.htmlFor = 'opt-reply-did';
    replyLabel.textContent = '返信・証明証（VC）受取用の宛先 DID（任意）';
    const replyInput = document.createElement('input');
    replyInput.type = 'text';
    replyInput.id = 'opt-reply-did';
    replyInput.placeholder = 'did:jwk:...';
    replyInput.spellcheck = false;
    details.append(replyLabel, replyInput);
  }
  return details;
}

function collectV2FormValues(form) {
  const values = {};
  for (const field of form.fields) {
    if (field.type === 'boolean') {
      const el = element('answer-' + field.id);
      values[field.id] = !!el?.checked;
    } else if (field.type === 'multiselect') {
      const checked = [...responseForm.querySelectorAll(`input[name="${field.id}"]:checked`)].map((i) => i.value);
      if (checked.length > 0 || field.required) values[field.id] = checked;
    } else if (field.type === 'number') {
      const raw = element('answer-' + field.id)?.value?.trim() ?? '';
      if (raw !== '') {
        const num = Number(raw);
        if (!Number.isFinite(num)) throw new Error(`数値が不正です: ${field.label}`);
        values[field.id] = num;
      }
    } else {
      const raw = element('answer-' + field.id)?.value ?? '';
      if (raw !== '' || field.required) values[field.id] = raw;
    }
  }
  const householdId = element('opt-household-id')?.value?.trim() || undefined;
  const proxyRelation = element('opt-proxy-relation')?.value?.trim() || undefined;
  const replyDid = element('opt-reply-did')?.value?.trim() || undefined;
  const options = {
    ...(householdId ? { householdId } : {}),
    ...(proxyRelation ? { proxyBy: { relation: proxyRelation } } : {}),
    ...(replyDid ? { replyTarget: { did: replyDid } } : {}),
  };
  return { values, options };
}

function render() {
  invitationPanel.hidden = !!state;
  responsePanel.hidden = !state;
  if (!state) return;

  const v2 = isV2Form(state.openForm);
  element('form-title').textContent = state.openForm.form.title;
  responseForm.hidden = !!state.pending || state.sent;
  element('queued-panel').hidden = !state.pending && !state.sent;
  element('switch').hidden = !!state.pending;
  element('queue-title').textContent = state.sent ? '送信済み' : '送信待ち';
  const fitsQr = !!state.pending && state.pending.length <= SPOT_QR_MAX_BYTES;
  element('queue-details').textContent = state.sent
    ? '暗号化した回答をリレーが受け付けました。'
    : fitsQr
      ? '暗号化した回答をこの端末に保存しました。接続が戻ると再送でき、回答 QR の提示にも対応しています。'
      : '暗号化した回答をこの端末に保存しました（機微項目または耐量子複数鍵を含むため、オンライン送信または暗号化ファイル保存で提出してください）。';
  element('retry').hidden = !state.pending;
  element('download').hidden = !state.pending;
  element('show-qr').hidden = !fitsQr;

  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  if (state.pending) {
    downloadUrl = URL.createObjectURL(new Blob([state.pending], { type: 'text/plain;charset=utf-8' }));
    element('download').href = downloadUrl;
  } else {
    downloadUrl = undefined;
    element('download').removeAttribute('href');
    qrPanel.hidden = true;
    if (!state.sent) {
      const nodes = state.openForm.form.fields.map((field) => renderFieldControl(field, v2));
      if (v2) {
        const optPanel = renderV2Options(state.openForm.form);
        if (optPanel) nodes.push(optPanel);
      }
      fields.replaceChildren(...nodes);
    }
  }
}

async function sendPending() {
  if (!navigator.onLine) {
    status.textContent = 'オフラインです。暗号化済みの回答をこの端末に保存しています。';
    return;
  }
  state = await spotState(db);
  const pending = state?.pending;
  if (!pending) { render(); return; }
  status.textContent = '送信しています…';
  try {
    if (isV2Form(state.openForm)) {
      await submitSpotResponseV2(state.openForm, pending, relayFetch);
    } else {
      await submitSpotResponse(state.openForm, pending, relayFetch);
    }
  } catch {
    status.textContent = '送信できませんでした。回答は保存されています。接続を確認して再試行できます。';
    return;
  }
  state = await spotState(db, (current) => current?.pending === pending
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
    state = await spotState(db, (current) => {
      if (current?.pending) throw new Error('Pending response');
      return { invitation, openForm, pending: null, sent: false };
    });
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

async function applyInvitationToken(token) {
  element('invitation').value = token;
  const fpEl = element('organizer-fingerprint');
  try {
    const preview = await inspectSpotInvitationUnverified(token);
    if (!element('recipient').value.trim()) {
      element('recipient').value = preview.receiverDid;
    }
    if (fpEl) {
      fpEl.textContent = `主催者確認コード: ${preview.keyHashShort}${preview.title ? `（${preview.title}）` : ''}。主催者から案内されたコードと照合して「帳票を開く」を押してください。`;
      fpEl.hidden = false;
    }
    status.textContent = '招待 QR を読み取りました。主催者確認コードを確認して「帳票を開く」を押してください。';
  } catch {
    if (fpEl) fpEl.hidden = true;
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
      acceptPrefixes: ['sorane-spot:', 'sorane-spot-ref:'],
      onDetect: async (data) => {
        stopInviteCamera();
        await applyInvitationToken(data);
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

// Support one-scan URL fragment: /spot/#invite=sorane-spot:...
if (location.hash.startsWith('#invite=')) {
  const raw = decodeURIComponent(location.hash.slice('#invite='.length)).trim();
  if (raw.startsWith('sorane-spot:') || raw.startsWith('sorane-spot-ref:')) {
    void applyInvitationToken(raw);
  }
}

responseForm.addEventListener('submit', (event) => {
  event.preventDefault();
  void act(async () => {
    const invitation = state.invitation;
    let pending;
    try {
      if (isV2Form(state.openForm)) {
        const { values, options } = collectV2FormValues(state.openForm.form);
        const prepared = await prepareSpotResponseV2(state.openForm, values, options);
        pending = prepared.envelope;
      } else {
        const answers = Object.fromEntries(new FormData(responseForm));
        pending = await prepareSpotResponse(state.openForm, answers);
      }
    } catch {
      status.textContent = '回答を暗号化できませんでした。必須項目や入力形式を確認してください。';
      return;
    }
    state = await spotState(db, (current) => {
      if (current?.invitation !== invitation || current.pending || current.sent) {
        throw new Error('Intake state changed');
      }
      return { ...current, pending };
    });
    fields.replaceChildren();
    render();
    await sendPending();
  }, '処理を完了できませんでした。回答の状態を確認するにはページを開き直してください。');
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
    state = await spotState(db, (current) => {
      if (current?.pending) throw new Error('Pending response');
      return null;
    });
    element('invitation-form').reset();
    status.textContent = '新しい帳票の招待コードを入力してください。';
    render();
  }, '帳票を切り替えられませんでした。');
});

const retry = () => (state?.pending ? act(sendPending, '送信できませんでした。接続を確認してください。') : undefined);
element('retry').addEventListener('click', retry);
window.addEventListener('online', retry);

try {
  db = await openSpotStorage();
  state = await spotState(db);
  render();
  status.textContent = state ? '保存済みの帳票を開きました。' : '主催者から受け取った招待を入力してください。';
  if ('serviceWorker' in navigator) {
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
} catch {
  status.textContent = '端末の保存領域を開けませんでした。ブラウザーの設定を確認してください。';
}
