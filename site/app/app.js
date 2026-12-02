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

const STORAGE_LOCAL_STATE = 'sorane_send_pwa_state_v1';
const STORAGE_WRAPPED_VAULT = 'sorane_send_wrapped_vault_v1';
const STORAGE_TOFU_CONTACTS = 'sorane_send_tofu_contacts_v1';

const state = {
  identity: null, // { displayName, relayUrl, signing, encryption, did, keyHash, manifest }
  contacts: {}, // alias -> { alias, did, keyHash, relays, manifest, pinnedAt }
};

const $ = (id) => document.getElementById(id);

function showStatus(message, kind = 'ok') {
  const el = $('status-banner');
  el.textContent = message;
  el.className = `status-banner ${kind}`;
  el.classList.remove('hidden');
}

function loadContacts() {
  try {
    const raw = localStorage.getItem(STORAGE_TOFU_CONTACTS);
    if (raw) state.contacts = JSON.parse(raw);
  } catch {
    state.contacts = {};
  }
}

function saveContacts() {
  localStorage.setItem(STORAGE_TOFU_CONTACTS, JSON.stringify(state.contacts));
}

function saveLocalIdentity() {
  if (!state.identity) return;
  localStorage.setItem(STORAGE_LOCAL_STATE, JSON.stringify(state.identity));
}

function loadLocalIdentity() {
  try {
    const raw = localStorage.getItem(STORAGE_LOCAL_STATE);
    if (raw) state.identity = JSON.parse(raw);
  } catch {
    state.identity = null;
  }
}

function renderIdentity() {
  const pill = $('identity-pill');
  if (!state.identity) {
    pill.textContent = '未初期化';
    $('my-keyhash').value = '';
    $('my-send-uri').value = '';
    $('my-contact-json').value = '';
    return;
  }
  const { keyHash, did, relayUrl, displayName, manifest } = state.identity;
  pill.textContent = `KeyHash: ${keyHash.slice(0, 12)}...`;
  $('display-name').value = displayName || 'Sorane User';
  $('relay-url').value = relayUrl || DEFAULT_PUBLIC_RELAY_URL;
  $('my-keyhash').value = keyHash;
  $('my-send-uri').value = formatSendUri({
    keyHash,
    did,
    relays: [relayUrl || DEFAULT_PUBLIC_RELAY_URL],
    displayName,
  });
  $('my-contact-json').value = JSON.stringify(manifest, null, 2);
}

function renderContacts() {
  const list = $('contact-list');
  const select = $('send-recipient');
  list.innerHTML = '';
  select.innerHTML = '';

  const entries = Object.values(state.contacts);
  if (entries.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'ピン留めされた連絡先はまだありません。';
    list.appendChild(li);
    const opt = document.createElement('option');
    opt.value = '';
    opt.textContent = '（連絡先を追加してください）';
    select.appendChild(opt);
    return;
  }

  for (const c of entries) {
    const li = document.createElement('li');
    const title = document.createElement('strong');
    title.textContent = c.label ? `${c.label} (${c.alias})` : c.alias;
    const meta = document.createElement('div');
    meta.className = 'item-meta';
    meta.textContent = `key_hash=${c.keyHash} | relays=${(c.relays || []).map((r) => r.url).join(', ')}`;
    li.append(title, meta);
    list.appendChild(li);

    const opt = document.createElement('option');
    opt.value = c.alias;
    opt.textContent = c.label ? `${c.label} — ${c.keyHash.slice(0, 10)}...` : `${c.alias} (${c.keyHash.slice(0, 10)}...)`;
    select.appendChild(opt);
  }
}

function pinTofuContact(alias, { did, keyHash, relays, manifest, label }) {
  const existing = state.contacts[alias];
  if (existing && existing.keyHash !== keyHash) {
    throw new Error(`TOFU 鍵不一致警告: ${alias} の既存 KeyHash (${existing.keyHash.slice(0, 12)}...) と一致しません！`);
  }
  state.contacts[alias] = {
    alias,
    label: label || existing?.label || '',
    did,
    keyHash,
    relays: relays || existing?.relays || [],
    manifest: manifest || existing?.manifest || null,
    pinnedAt: existing?.pinnedAt || Math.floor(Date.now() / 1000),
  };
  saveContacts();
  renderContacts();
}

async function fetchManifestFromRelays(relays, keyHash) {
  for (const r of relays) {
    const base = r.url.replace(/\/+$/, '');
    const apiBase = base.endsWith('/api/delivery/v1') ? base : `${base}/api/delivery/v1`;
    try {
      const res = await fetch(`${apiBase}/manifests/${keyHash}`);
      if (res.ok) {
        const manifest = await res.json();
        await verifySignedManifest(manifest);
        return manifest;
      }
    } catch {
      // try next relay
    }
  }
  return null;
}

async function generateNewIdentity() {
  const displayName = $('display-name').value.trim() || 'Sorane User';
  const relayUrl = ($('relay-url').value.trim() || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const keyHash = await keyHashFromDid(did);
  const manifest = await createSignedManifest({
    signingPrivateJwk: signing.privateJwk,
    signingPublicJwk: signing.publicJwk,
    encryptionPublicJwk: encryption.publicJwk,
    relays: [{ priority: 1, url: relayUrl, provider: 'cloudflare' }],
    seq: 1,
  });

  state.identity = { displayName, relayUrl, signing, encryption, did, keyHash, manifest };
  saveLocalIdentity();
  renderIdentity();
  showStatus(`新しい鍵ペア (did:jwk / KeyHash ${keyHash.slice(0, 12)}...) を生成しました。`);
}

async function publishManifestToRelay() {
  if (!state.identity) return showStatus('先に鍵を生成または復号してください。', 'err');
  const relayBase = (state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const apiBase = relayBase.endsWith('/api/delivery/v1') ? relayBase : `${relayBase}/api/delivery/v1`;
  const headers = await buildChallengeHeaders(
    state.identity.signing.privateJwk,
    state.identity.signing.publicJwk,
    apiBase,
  );
  const res = await fetch(`${apiBase}/manifests/${state.identity.keyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(state.identity.manifest),
  });
  if (!res.ok) {
    throw new Error(`Manifest 公開失敗 (${res.status}): ${await res.text()}`);
  }
  showStatus('リレーへ EndpointManifest を公開しました。');
}

async function protectWithPasskey() {
  if (!state.identity) return showStatus('先に鍵を生成してください。', 'err');
  const payload = JSON.stringify({ identity: state.identity, contacts: state.contacts });
  const created = await createPasskeyWithPrf(state.identity.displayName);
  if (created.prfSupported && created.prfSecret) {
    const wrapped = await wrapVaultWithPrfSecret(created.prfSecret, payload, {
      credentialId: created.credentialId,
      rpId: location.hostname,
    });
    localStorage.setItem(STORAGE_WRAPPED_VAULT, JSON.stringify(wrapped));
    showStatus('Passkey (WebAuthn PRF) で Vault を暗号化保存しました。同期済み Passkey 端末で復号できます。');
  } else {
    showStatus('この認証器は WebAuthn PRF 出力を返しませんでした。下のパスフレーズ暗号化をご利用ください。', 'err');
  }
}

async function unlockWithPasskey() {
  const raw = localStorage.getItem(STORAGE_WRAPPED_VAULT);
  if (!raw) return showStatus('暗号化済み Vault が見つかりません。JSON を読み込むか先に登録してください。', 'err');
  const envelope = JSON.parse(raw);
  let plaintext;
  if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
    const res = await evaluatePasskeyPrf(envelope.credentialId);
    plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  } else {
    const pass = $('vault-passphrase').value;
    if (!pass) return showStatus('パスフレーズを入力してください。', 'err');
    plaintext = await unwrapVaultWithPassphrase(pass, envelope);
  }
  const parsed = JSON.parse(plaintext);
  if (parsed.identity) {
    state.identity = parsed.identity;
    saveLocalIdentity();
    renderIdentity();
  }
  if (parsed.contacts) {
    state.contacts = parsed.contacts;
    saveContacts();
    renderContacts();
  }
  showStatus('Vault を復号し、鍵と TOFU 連絡先を復元しました。');
}

async function exportEncryptedVault() {
  if (!state.identity) return showStatus('先に鍵を生成してください。', 'err');
  const payload = JSON.stringify({ identity: state.identity, contacts: state.contacts });
  const pass = $('vault-passphrase').value;
  let envelope;
  const existingRaw = localStorage.getItem(STORAGE_WRAPPED_VAULT);
  if (existingRaw && !pass) {
    envelope = JSON.parse(existingRaw);
  } else if (pass) {
    envelope = await wrapVaultWithPassphrase(pass, payload);
    localStorage.setItem(STORAGE_WRAPPED_VAULT, JSON.stringify(envelope));
  } else {
    return showStatus('バックアップ用のパスフレーズを入力するか、先に Passkey 保護を実行してください。', 'err');
  }
  const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `sorane-send-vault-${state.identity.keyHash.slice(0, 8)}.json`;
  a.click();
  showStatus('暗号化済み Vault JSON をダウンロードしました。');
}

async function importEncryptedVaultFile(file) {
  const text = await file.text();
  const envelope = JSON.parse(text);
  localStorage.setItem(STORAGE_WRAPPED_VAULT, JSON.stringify(envelope));
  await unlockWithPasskey();
}

async function resolveAndPinContact() {
  const query = $('contact-query').value.trim();
  const label = $('contact-label').value.trim();
  if (!query) return showStatus('識別子・URI・JSON を入力してください。', 'err');

  if (query.startsWith('{')) {
    const obj = JSON.parse(query);
    await verifySignedManifest(obj);
    const keyHash = await keyHashFromDid(obj.subject_did);
    pinTofuContact(`manifest:${keyHash.slice(0, 12)}`, {
      did: obj.subject_did,
      keyHash,
      relays: obj.relays || [],
      manifest: obj,
      label,
    });
    return showStatus(`EndpointManifest を検証し、KeyHash ${keyHash.slice(0, 12)}... をピン留めしました。`);
  }

  if (query.startsWith('send://v1/')) {
    const parsed = parseSendUri(query);
    if (!parsed.did) throw new Error('send:// URI に did パラメータが必要です。');
    const kh = await keyHashFromDid(parsed.did);
    if (kh !== parsed.keyHash) throw new Error('send:// URI の did と key_hash が一致しません。');
    const relays = (parsed.relays.length ? parsed.relays : [DEFAULT_PUBLIC_RELAY_URL]).map((url, idx) => ({
      priority: idx + 1,
      url,
      provider: 'cloudflare',
    }));
    const manifest = await fetchManifestFromRelays(relays, kh);
    pinTofuContact(`send:${kh.slice(0, 12)}`, {
      did: parsed.did,
      keyHash: kh,
      relays,
      manifest,
      label: label || parsed.displayName || '',
    });
    return showStatus(`send:// URI を解決し TOFU ピン留めしました。`);
  }

  if (query.startsWith('acct:') || (query.includes('@') && !query.startsWith('matrix:'))) {
    const acct = query.startsWith('acct:') ? query : `acct:${query}`;
    const res = await resolveWebFingerAcct(acct);
    const d = res.descriptor;
    const relays = Array.isArray(d.relays) ? d.relays : [];
    const manifest = d.key_hash ? await fetchManifestFromRelays(relays, String(d.key_hash)) : null;
    pinTofuContact(acct, {
      did: String(d.did),
      keyHash: String(d.key_hash),
      relays,
      manifest,
      label,
    });
    return showStatus(`WebFinger (${acct}) を解決し TOFU ピン留めしました。`);
  }

  if (query.startsWith('web:')) {
    const domain = query.slice('web:'.length).trim();
    const res = await fetch(`https://${domain}/.well-known/sorane-send.json`);
    if (!res.ok) throw new Error(`well-known 取得失敗: ${res.status}`);
    const d = await res.json();
    const relays = Array.isArray(d.relays) ? d.relays : [];
    const manifest = d.key_hash ? await fetchManifestFromRelays(relays, String(d.key_hash)) : null;
    pinTofuContact(query, { did: d.did, keyHash: d.key_hash, relays, manifest, label });
    return showStatus(`web:${domain} を解決し TOFU ピン留めしました。`);
  }

  throw new Error('対応形式: send://v1/..., acct:user@domain, web:domain, または EndpointManifest JSON');
}

async function sendEnvelope() {
  if (!state.identity) return showStatus('先に鍵を生成してください。', 'err');
  const alias = $('send-recipient').value;
  const contact = state.contacts[alias];
  if (!contact) return showStatus('宛先を選択してください。', 'err');
  let manifest = contact.manifest;
  if (!manifest) {
    manifest = await fetchManifestFromRelays(contact.relays || [], contact.keyHash);
    if (!manifest) {
      throw new Error('宛先の EndpointManifest をリレーから取得できませんでした（相手がリレーへ Manifest を公開しているか確認してください）。');
    }
    contact.manifest = manifest;
    saveContacts();
  }

  const subject = $('send-subject').value.trim() || '(無題)';
  const body = $('send-body').value;
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: state.identity.signing.privateJwk,
    senderPublicJwk: state.identity.signing.publicJwk,
    senderDid: state.identity.did,
    recipientManifest: manifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { subject, body, sent_at: new Date().toISOString() },
  });

  const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
  if (result.succeeded.length === 0) {
    throw new Error(`送信失敗: ${result.failed.map((f) => f.error).join('; ')}`);
  }
  $('send-body').value = '';
  showStatus(`暗号化送信完了 (envelope_id: ${result.envelopeId.slice(0, 12)}...)`);
}

async function refreshInbox() {
  if (!state.identity) return showStatus('先に鍵を生成または復号してください。', 'err');
  const relayBase = (state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const apiBase = relayBase.endsWith('/api/delivery/v1') ? relayBase : `${relayBase}/api/delivery/v1`;
  const collected = await collectInboxFromRelays(
    [{ priority: 1, url: apiBase, provider: 'cloudflare' }],
    state.identity.signing.privateJwk,
    state.identity.signing.publicJwk,
  );

  const list = $('inbox-list');
  list.innerHTML = '';
  if (collected.items.length === 0) {
    const li = document.createElement('li');
    li.textContent = '新着メッセージはありません。';
    list.appendChild(li);
    return showStatus('受信箱を更新しました（新着 0 件）。');
  }

  for (const item of collected.items) {
    const li = document.createElement('li');
    try {
      const opened = await openDeliveryEnvelope(item.envelope, {
        recipientPrivateJwk: state.identity.encryption.privateJwk,
        recipientDid: state.identity.did,
      });
      const title = document.createElement('strong');
      title.textContent = opened.payload?.subject || '(件名なし)';
      const meta = document.createElement('div');
      meta.className = 'item-meta';
      meta.textContent = `from=${opened.senderDid.slice(0, 28)}... | id=${item.envelope_id.slice(0, 12)}...`;
      const pre = document.createElement('p');
      pre.textContent = opened.payload?.body ?? JSON.stringify(opened.payload);
      li.append(title, meta, pre);
    } catch (err) {
      li.textContent = `復号失敗 (${item.envelope_id.slice(0, 12)}...): ${err.message}`;
    }
    list.appendChild(li);
  }
  showStatus(`受信箱を更新しました（${collected.items.length} 件取得）。`);
}

function initTabs() {
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.tab')) {
        b.classList.remove('active');
        b.setAttribute('aria-selected', 'false');
      }
      for (const p of document.querySelectorAll('.panel')) p.classList.remove('active');
      btn.classList.add('active');
      btn.setAttribute('aria-selected', 'true');
      $(`tab-${btn.dataset.tab}`).classList.add('active');
    });
  }
}

function init() {
  initTabs();
  loadLocalIdentity();
  loadContacts();
  renderIdentity();
  renderContacts();

  $('webauthn-status').textContent = isWebAuthnSupported()
    ? `WebAuthn 利用可能 (RP ID: ${location.hostname || 'localhost'})`
    : 'この環境では WebAuthn が利用できません（パスフレーズ保護を使用してください）。';

  $('btn-gen-identity').addEventListener('click', () => generateNewIdentity().catch((e) => showStatus(e.message, 'err')));
  $('btn-publish-manifest').addEventListener('click', () => publishManifestToRelay().catch((e) => showStatus(e.message, 'err')));
  $('btn-passkey-create').addEventListener('click', () => protectWithPasskey().catch((e) => showStatus(e.message, 'err')));
  $('btn-passkey-unlock').addEventListener('click', () => unlockWithPasskey().catch((e) => showStatus(e.message, 'err')));
  $('btn-export-vault').addEventListener('click', () => exportEncryptedVault().catch((e) => showStatus(e.message, 'err')));
  $('input-import-vault').addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (file) importEncryptedVaultFile(file).catch((err) => showStatus(err.message, 'err'));
  });
  $('btn-copy-uri').addEventListener('click', async () => {
    const uri = $('my-send-uri').value;
    if (!uri) return;
    await navigator.clipboard.writeText(uri);
    showStatus('send:// URI をクリップボードにコピーしました。');
  });
  $('btn-resolve-contact').addEventListener('click', () => resolveAndPinContact().catch((e) => showStatus(e.message, 'err')));
  $('btn-send-envelope').addEventListener('click', () => sendEnvelope().catch((e) => showStatus(e.message, 'err')));
  $('btn-refresh-inbox').addEventListener('click', () => refreshInbox().catch((e) => showStatus(e.message, 'err')));

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

init();
