// SPDX-License-Identifier: MIT OR Apache-2.0
import { loadSpotForm, prepareSpotResponse, spotResponseToQr, submitSpotResponse } from '../app/protocol/spot-intake.js';
import { openSpotStorage, spotState } from './storage.js';

const element = (id) => document.getElementById(id);
const status = element('status');
const invitationPanel = element('invitation-panel');
const responsePanel = element('response-panel');
const fields = element('fields');
const responseForm = element('response-form');
const qrPanel = element('qr-panel');
const publicRelay = 'https://send.sorane.dev';
const local = ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
let db;
let state;
let actionInProgress = false;
let downloadUrl;

function relayFetch(input, options) {
  const url = new URL(input);
  if (url.origin !== publicRelay) throw new Error('この帳票のリレーには接続できません。');
  const target = local ? new URL(url.pathname + url.search, location.origin) : url;
  return fetch(target, { ...options, credentials: 'omit', redirect: 'error', signal: AbortSignal.timeout(10000) });
}

function render() {
  invitationPanel.hidden = !!state;
  responsePanel.hidden = !state;
  if (!state) return;

  element('form-title').textContent = state.openForm.form.title;
  responseForm.hidden = !!state.pending || state.sent;
  element('queued-panel').hidden = !state.pending && !state.sent;
  element('switch').hidden = !!state.pending;
  element('queue-title').textContent = state.sent ? '送信済み' : '送信待ち';
  element('queue-details').textContent = state.sent
    ? '暗号化した回答をリレーが受け付けました。'
    : '暗号化した回答をこの端末に保存しました。接続が戻ると、このページから再送します。';
  for (const id of ['retry', 'show-qr', 'download']) element(id).hidden = !state.pending;

  if (downloadUrl) URL.revokeObjectURL(downloadUrl);
  if (state.pending) {
    downloadUrl = URL.createObjectURL(new Blob([state.pending], { type: 'text/plain;charset=utf-8' }));
    element('download').href = downloadUrl;
  } else {
    downloadUrl = undefined;
    element('download').removeAttribute('href');
    qrPanel.hidden = true;
    if (!state.sent) {
      fields.replaceChildren(...state.openForm.form.fields.map((field) => {
        const row = document.createElement('div');
        const label = document.createElement('label');
        const input = document.createElement('textarea');
        input.id = 'answer-' + field.id;
        input.name = field.id;
        input.required = field.required;
        input.spellcheck = false;
        input.rows = 2;
        input.maxLength = 2048;
        label.htmlFor = input.id;
        label.textContent = field.label + (field.required ? '（必須）' : '');
        row.append(label, input);
        return row;
      }));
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
    await submitSpotResponse(state.openForm, pending, relayFetch);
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

element('invitation-form').addEventListener('submit', (event) => {
  event.preventDefault();
  void act(async () => {
    const invitation = element('invitation').value.trim();
    const recipient = element('recipient').value.trim();
    const openForm = await loadSpotForm(invitation, recipient, relayFetch);
    state = await spotState(db, (current) => {
      if (current?.pending) throw new Error('Pending response');
      return { invitation, openForm, pending: null, sent: false };
    });
    status.textContent = '主催者の署名を確認しました。';
    render();
  }, '帳票を開けませんでした。招待コード、主催者の宛先 DID、接続を確認してください。');
});

element('invite-image').addEventListener('change', (event) => {
  const [file] = event.target.files;
  if (!file) return;
  event.target.value = '';
  void act(async () => {
    const { readInvitationImage } = await import('./qr.js');
    element('invitation').value = await readInvitationImage(file);
    status.textContent = '招待 QR を読み取りました。主催者の宛先 DID を入力してください。';
  }, '招待 QR を読み取れませんでした。画像を選び直すか、招待コードを入力してください。');
});

responseForm.addEventListener('submit', (event) => {
  event.preventDefault();
  void act(async () => {
    const invitation = state.invitation;
    const answers = Object.fromEntries(new FormData(responseForm));
    let pending;
    try {
      pending = await prepareSpotResponse(state.openForm, answers);
    } catch {
      status.textContent = '回答を暗号化できませんでした。必須項目を確認し、長い回答を短くしてください。';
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
