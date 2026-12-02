import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
} from './protocol/delivery-client.js';
import {
  DEFAULT_PUBLIC_RELAY_URL,
  createPasskeyWithPrf,
  evaluatePasskeyPrf,
  formatSendUri,
  isWebAuthnSupported,
  parseSendUri,
  resolveWebFingerAcct,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from './protocol/findability.js';

const STORAGE_STATE = 'sorane_send_signal_v1';
const STORAGE_VAULT = 'sorane_send_wrapped_vault_v1';

const state = {
  identity: null, // { displayName, relayUrl, signing, encryption, did, keyHash, manifest }
  contacts: {},   // keyHash -> { keyHash, alias, label, did, relays, manifest }
  messages: {},   // peerKeyHash -> [{ id, dir: 'in'|'out', text, ts }]
  activePeer: null,
};

const $ = (id) => document.getElementById(id);

function toast(msg, kind = 'ok') {
  const el = $('toast');
  el.textContent = msg;
  el.className = `toast ${kind}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add('hidden'), 3800);
}

function saveState() {
  localStorage.setItem(STORAGE_STATE, JSON.stringify({
    identity: state.identity,
    contacts: state.contacts,
    messages: state.messages,
  }));
}

function loadState() {
  try {
    const raw = localStorage.getItem(STORAGE_STATE);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    state.identity = parsed.identity || null;
    state.contacts = parsed.contacts || {};
    state.messages = parsed.messages || {};
  } catch {
    state.identity = null;
  }
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString('ja-JP', { hour: '2-digit', minute: '2-digit' });
}

function getRelayApiBase(relayUrl) {
  const base = (relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  return base.endsWith('/api/delivery/v1') ? base : `${base}/api/delivery/v1`;
}

async function publishManifest(identity) {
  const apiBase = getRelayApiBase(identity.relayUrl);
  const headers = await buildChallengeHeaders(
    identity.signing.privateJwk,
    identity.signing.publicJwk,
    apiBase,
  );
  const res = await fetch(`${apiBase}/manifests/${identity.keyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(identity.manifest),
  });
  if (!res.ok) throw new Error(`Manifest 公開失敗 (${res.status})`);
}

async function fetchManifest(relays, keyHash) {
  for (const r of relays) {
    const apiBase = getRelayApiBase(r.url);
    try {
      const res = await fetch(`${apiBase}/manifests/${keyHash}`);
      if (res.ok) {
        const m = await res.json();
        await verifySignedManifest(m);
        return m;
      }
    } catch {
      // try next relay
    }
  }
  return null;
}

function renderShell() {
  if (!state.identity) {
    $('onboarding').classList.remove('hidden');
    $('app-shell').classList.add('hidden');
    return;
  }
  $('onboarding').classList.add('hidden');
  $('app-shell').classList.remove('hidden');

  const name = state.identity.displayName || 'S';
  $('me-avatar').textContent = name.slice(0, 1).toUpperCase();
  $('settings-keyhash').value = state.identity.keyHash;
  $('settings-relay-url').value = state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
  $('settings-send-uri').value = formatSendUri({
    keyHash: state.identity.keyHash,
    did: state.identity.did,
    relays: [state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL],
    displayName: state.identity.displayName,
  });

  renderChatList();
  renderActiveChat();
}

function renderChatList() {
  const list = $('chat-list');
  const q = ($('chat-search').value || '').trim().toLowerCase();
  list.innerHTML = '';

  const peers = Object.values(state.contacts).filter((c) => {
    if (!q) return true;
    return (c.label || '').toLowerCase().includes(q) || c.alias.toLowerCase().includes(q);
  });

  if (peers.length === 0) {
    const li = document.createElement('li');
    li.className = 'muted small';
    li.style.padding = '1rem';
    li.textContent = q ? '一致する相手がいません' : '「＋」から相手を追加してください';
    list.appendChild(li);
    return;
  }

  for (const c of peers) {
    const msgs = state.messages[c.keyHash] || [];
    const last = msgs[msgs.length - 1];
    const display = c.label || c.alias;

    const li = document.createElement('li');
    li.className = `chat-item${state.activePeer === c.keyHash ? ' active' : ''}`;
    li.addEventListener('click', () => openChat(c.keyHash));

    const avatar = document.createElement('div');
    avatar.className = 'avatar';
    avatar.textContent = display.slice(0, 1).toUpperCase();

    const meta = document.createElement('div');
    meta.className = 'chat-meta';
    const nameEl = document.createElement('div');
    nameEl.className = 'chat-name';
    nameEl.textContent = display;
    const prevEl = document.createElement('div');
    prevEl.className = 'chat-preview';
    prevEl.textContent = last ? last.text : 'タップしてメッセージを送信';

    meta.append(nameEl, prevEl);
    li.append(avatar, meta);
    list.appendChild(li);
  }
}

function renderActiveChat() {
  const peer = state.activePeer ? state.contacts[state.activePeer] : null;
  if (!peer) {
    $('empty-chat').classList.remove('hidden');
    $('active-chat').classList.add('hidden');
    $('app-shell').classList.remove('chat-open');
    return;
  }

  $('empty-chat').classList.add('hidden');
  $('active-chat').classList.remove('hidden');
  $('app-shell').classList.add('chat-open');
  $('peer-name').textContent = peer.label || peer.alias;

  const box = $('messages');
  box.innerHTML = '';
  const msgs = state.messages[peer.keyHash] || [];
  for (const m of msgs) {
    const bubble = document.createElement('div');
    bubble.className = `msg ${m.dir}`;
    const body = document.createElement('div');
    body.textContent = m.text;
    const time = document.createElement('div');
    time.className = 'msg-time';
    time.textContent = formatTime(m.ts);
    bubble.append(body, time);
    box.appendChild(bubble);
  }
  box.scrollTop = box.scrollHeight;
}

function openChat(keyHash) {
  state.activePeer = keyHash;
  renderChatList();
  renderActiveChat();
}

async function startNewAccount() {
  const displayName = $('onboard-name').value.trim() || 'Sorane User';
  const relayUrl = DEFAULT_PUBLIC_RELAY_URL;
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const keyHash = await keyHashFromDid(did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    encryptionKeys: [
      {
        id: encryption.id,
        alg: encryption.alg,
        publicKeyJwk: encryption.publicJwk,
      },
    ],
    relays: [{ priority: 1, url: relayUrl, provider: 'cloudflare' }],
    seq: 1,
  });

  state.identity = { displayName, relayUrl, signing, encryption, did, keyHash, manifest };
  saveState();
  renderShell();

  try {
    await publishManifest(state.identity);
    toast('準備が完了しました');
  } catch {
    toast('鍵を作成しました（リレー公開は後ほど設定から行えます）');
  }
}

function pinContact({ keyHash, did, alias, label, relays, manifest }) {
  const existing = state.contacts[keyHash];
  if (existing && existing.did !== did) {
    throw new Error('TOFU 警告: 相手の鍵が以前と異なります');
  }
  state.contacts[keyHash] = {
    keyHash,
    did,
    alias,
    label: label || existing?.label || '',
    relays: relays?.length ? relays : existing?.relays || [],
    manifest: manifest || existing?.manifest || null,
  };
  saveState();
}

async function resolveNewChat(e) {
  e.preventDefault();
  const query = $('new-peer-query').value.trim();
  const label = $('new-peer-label').value.trim();
  if (!query) return;

  let contact;
  if (query.startsWith('send://v1/')) {
    const parsed = parseSendUri(query);
    if (!parsed.did) throw new Error('send:// リンクに did が含まれていません');
    const kh = await keyHashFromDid(parsed.did);
    if (kh !== parsed.keyHash) throw new Error('リンクの鍵ハッシュが一致しません');
    const relays = (parsed.relays.length ? parsed.relays : [DEFAULT_PUBLIC_RELAY_URL]).map((url, idx) => ({
      priority: idx + 1,
      url,
      provider: 'cloudflare',
    }));
    const manifest = await fetchManifest(relays, kh);
    contact = {
      keyHash: kh,
      did: parsed.did,
      alias: `send:${kh.slice(0, 10)}`,
      label: label || parsed.displayName || '',
      relays,
      manifest,
    };
  } else if (query.startsWith('acct:') || query.includes('@')) {
    const acct = query.startsWith('acct:') ? query : `acct:${query}`;
    const res = await resolveWebFingerAcct(acct);
    const d = res.descriptor;
    const relays = Array.isArray(d.relays) ? d.relays : [];
    const manifest = await fetchManifest(relays, String(d.key_hash));
    contact = { keyHash: String(d.key_hash), did: String(d.did), alias: acct, label, relays, manifest };
  } else if (query.startsWith('web:')) {
    const domain = query.slice('web:'.length).trim();
    const res = await fetch(`https://${domain}/.well-known/sorane-send.json`);
    if (!res.ok) throw new Error(`ドメインの解決に失敗 (${res.status})`);
    const d = await res.json();
    const relays = Array.isArray(d.relays) ? d.relays : [];
    const manifest = await fetchManifest(relays, d.key_hash);
    contact = { keyHash: d.key_hash, did: d.did, alias: query, label, relays, manifest };
  } else {
    throw new Error('send://... または acct:user@domain / web:domain を入力してください');
  }

  pinContact(contact);
  $('new-peer-query').value = '';
  $('new-peer-label').value = '';
  $('modal-new-chat').close();
  openChat(contact.keyHash);
  toast('相手を追加しました');
}

async function sendMessage(e) {
  e.preventDefault();
  if (!state.identity || !state.activePeer) return;
  const text = $('composer-input').value.trim();
  if (!text) return;

  const peer = state.contacts[state.activePeer];
  if (!peer.manifest) {
    peer.manifest = await fetchManifest(peer.relays, peer.keyHash);
    if (!peer.manifest) {
      throw new Error('相手の公開鍵 (Manifest) がリレーに見つかりません');
    }
    saveState();
  }

  const ts = Date.now();
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: state.identity.signing.privateJwk,
    senderPublicJwk: state.identity.signing.publicJwk,
    senderDid: state.identity.did,
    recipientManifest: peer.manifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { body: text, sent_at: new Date(ts).toISOString() },
  });

  const result = await deliverEnvelopeToRelays(peer.manifest, sealed, { mode: 'fallback' });
  if (result.succeeded.length === 0) {
    throw new Error(result.failed[0]?.error || '送信に失敗しました');
  }

  state.messages[peer.keyHash] = state.messages[peer.keyHash] || [];
  state.messages[peer.keyHash].push({ id: result.envelopeId, dir: 'out', text, ts });
  saveState();
  $('composer-input').value = '';
  renderChatList();
  renderActiveChat();
}

async function syncInbox() {
  if (!state.identity) return;
  const apiBase = getRelayApiBase(state.identity.relayUrl);
  const collected = await collectInboxFromRelays(
    [{ priority: 1, url: apiBase, provider: 'cloudflare' }],
    state.identity.signing.privateJwk,
    state.identity.signing.publicJwk,
  );

  let added = 0;
  for (const item of collected.items) {
    try {
      const opened = await openDeliveryEnvelope(item.envelope, {
        recipientPrivateJwk: state.identity.encryption.privateJwk,
        recipientDid: state.identity.did,
      });
      const senderKh = await keyHashFromDid(opened.senderDid);
      if (!state.contacts[senderKh]) {
        pinContact({
          keyHash: senderKh,
          did: opened.senderDid,
          alias: `sender:${senderKh.slice(0, 10)}`,
          label: '',
          relays: [{ priority: 1, url: state.identity.relayUrl, provider: 'cloudflare' }],
          manifest: null,
        });
      }
      const list = (state.messages[senderKh] = state.messages[senderKh] || []);
      if (!list.some((m) => m.id === item.envelope_id)) {
        const text = opened.payload?.body ?? JSON.stringify(opened.payload);
        list.push({
          id: item.envelope_id,
          dir: 'in',
          text: String(text),
          ts: (item.received_at || Math.floor(Date.now() / 1000)) * 1000,
        });
        added++;
      }
    } catch {
      // ignore undecryptable envelopes
    }
  }
  saveState();
  renderChatList();
  renderActiveChat();
  toast(added > 0 ? `${added} 件のメッセージを受信しました` : '新着はありません');
}

async function protectWithPasskey() {
  if (!state.identity) return;
  const payload = JSON.stringify({
    identity: state.identity,
    contacts: state.contacts,
    messages: state.messages,
  });
  const created = await createPasskeyWithPrf(state.identity.displayName);
  if (!created.prfSupported || !created.prfSecret) {
    throw new Error('この端末/ブラウザの Passkey は PRF 拡張に未対応です。下のバックアップ保存をご利用ください。');
  }
  const wrapped = await wrapVaultWithPrfSecret(created.prfSecret, payload, {
    credentialId: created.credentialId,
    rpId: location.hostname,
  });
  localStorage.setItem(STORAGE_VAULT, JSON.stringify(wrapped));
  toast('Passkey で鍵を保護しました');
}

async function restoreWithPasskey() {
  const raw = localStorage.getItem(STORAGE_VAULT);
  const envelope = raw ? JSON.parse(raw) : null;
  const res = await evaluatePasskeyPrf(envelope?.credentialId);
  if (!envelope) {
    throw new Error('このブラウザに暗号化 Vault がありません。別の端末からバックアップ読込後に Passkey で復元できます。');
  }
  const plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  const parsed = JSON.parse(plaintext);
  state.identity = parsed.identity;
  state.contacts = parsed.contacts || {};
  state.messages = parsed.messages || {};
  saveState();
  renderShell();
  $('modal-settings').close();
  toast('Passkey から復元しました');
}

async function exportBackup() {
  if (!state.identity) return;
  const pass = $('settings-passphrase').value;
  if (!pass) throw new Error('バックアップ用パスフレーズを入力してください');
  const payload = JSON.stringify({
    identity: state.identity,
    contacts: state.contacts,
    messages: state.messages,
  });
  const envelope = await wrapVaultWithPassphrase(pass, payload);
  const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `sorane-send-backup-${state.identity.keyHash.slice(0, 8)}.json`;
  a.click();
  toast('バックアップを保存しました');
}

async function importBackupFile(file) {
  const envelope = JSON.parse(await file.text());
  localStorage.setItem(STORAGE_VAULT, JSON.stringify(envelope));
  let plaintext;
  if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
    const res = await evaluatePasskeyPrf(envelope.credentialId);
    plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  } else {
    const pass = $('settings-passphrase')?.value || prompt('バックアップのパスフレーズを入力してください');
    if (!pass) return;
    plaintext = await unwrapVaultWithPassphrase(pass, envelope);
  }
  const parsed = JSON.parse(plaintext);
  state.identity = parsed.identity;
  state.contacts = parsed.contacts || {};
  state.messages = parsed.messages || {};
  saveState();
  renderShell();
  $('modal-settings').close();
  toast('バックアップから復元しました');
}

function init() {
  loadState();
  renderShell();

  $('passkey-hint').textContent = isWebAuthnSupported()
    ? `WebAuthn 利用可能 (RP ID: ${location.hostname || 'localhost'})。同期済み Passkey で同じ鍵を復元できます。`
    : 'この環境では WebAuthn を利用できません（下のバックアップをご利用ください）。';

  $('btn-start').addEventListener('click', () => startNewAccount().catch((e) => toast(e.message, 'err')));
  $('btn-onboard-passkey').addEventListener('click', () => restoreWithPasskey().catch((e) => toast(e.message, 'err')));
  $('input-onboard-import').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    if (f) importBackupFile(f).catch((err) => toast(err.message, 'err'));
  });

  $('chat-search').addEventListener('input', renderChatList);
  $('btn-back-list').addEventListener('click', () => {
    state.activePeer = null;
    renderChatList();
    renderActiveChat();
  });

  $('btn-open-new-chat').addEventListener('click', () => $('modal-new-chat').showModal());
  $('btn-open-settings').addEventListener('click', () => $('modal-settings').showModal());
  $('me-avatar').addEventListener('click', () => $('modal-settings').showModal());
  for (const btn of document.querySelectorAll('.close-modal')) {
    btn.addEventListener('click', () => $(btn.dataset.close).close());
  }

  $('form-new-chat').addEventListener('submit', (e) => resolveNewChat(e).catch((err) => toast(err.message, 'err')));
  $('composer-form').addEventListener('submit', (e) => sendMessage(e).catch((err) => toast(err.message, 'err')));
  $('btn-sync-inbox').addEventListener('click', () => syncInbox().catch((err) => toast(err.message, 'err')));

  $('btn-copy-uri').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('settings-send-uri').value);
    toast('共有リンクをコピーしました');
  });
  $('btn-passkey-protect').addEventListener('click', () => protectWithPasskey().catch((e) => toast(e.message, 'err')));
  $('btn-passkey-restore').addEventListener('click', () => restoreWithPasskey().catch((e) => toast(e.message, 'err')));
  $('btn-export-backup').addEventListener('click', () => exportBackup().catch((e) => toast(e.message, 'err')));
  $('input-import-backup').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    if (f) importBackupFile(f).catch((err) => toast(err.message, 'err'));
  });
  $('btn-republish-manifest').addEventListener('click', () => {
    if (!state.identity) return;
    state.identity.relayUrl = $('settings-relay-url').value.trim() || DEFAULT_PUBLIC_RELAY_URL;
    saveState();
    publishManifest(state.identity).then(() => toast('Manifest を再公開しました')).catch((e) => toast(e.message, 'err'));
  });

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

init();
