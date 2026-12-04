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
  downloadBlobToWritable,
  requestStorageBuckets,
  sealAndDeliverDocumentAuto,
  validateSafeHttpsUrl,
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
import {
  approveAgentRequest,
  grantAgentDelegationInManifest,
  listDelegatedAgents,
  parseApprovalRequestPayload,
  revokeAgentDelegationInManifest,
} from './protocol/agent-workflow.js';
import {
  DEFAULT_GITHUB_MODEL,
  GitHubModelsProvider,
  LocalHelpSearchProvider,
  OnDeviceLanguageModelProvider,
  bindGitHubAliasWithOAuthSession,
  buildGitHubAppAuthorizeUrl,
  buildGuardedMessages,
  createPkceChallenge,
  exchangeGitHubAppCode,
  isGitHubTokenExpired,
} from './protocol/ai-assistant.js';

const STORAGE_STATE = 'sorane_send_signal_v1';
const STORAGE_VAULT = 'sorane_send_wrapped_vault_v1';
const STORAGE_GH_OAUTH_PENDING = 'sorane_send_gh_pkce_pending_v1';
const HEX_SHA256_RE = /^[0-9a-f]{64}$/;
const PUBLIC_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const state = {
  identity: null, // { displayName, relayUrl, signing, encryption, did, keyHash, manifest, passkeyProtected? }
  contacts: {},   // keyHash -> { keyHash, alias, label, did, relays, manifest, manifestSeq?, trustLevel?, tofuPinned? }
  messages: {},   // peerKeyHash -> [{ id, dir: 'in'|'out', text, ts, actorBadge? }]
  pendingApprovals: [], // AgentApprovalRequest[]
  activePeer: null,
  activeMode: 'chat', // 'chat' | 'ai' | 'wallet'
  aiMessages: [], // [{ role: 'user'|'assistant', content: string, meta?: string }]
  aiProviderMode: 'auto',
  githubAiSession: null, // In-memory only (short-lived GitHub App expiring user token; never persisted in plain localStorage)
};

const $ = (id) => document.getElementById(id);

function toast(msg, kind = 'ok') {
  const el = $('toast');
  el.textContent = msg;
  el.className = `toast ${kind}`;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.add('hidden'), 3800);
}

function serializeIdentityForStorage(identity) {
  if (!identity) return null;
  if (!identity.passkeyProtected) return identity;
  const stripPrivate = (keyObj) => {
    if (!keyObj || typeof keyObj !== 'object') return keyObj;
    const { privateJwk: _priv, ...rest } = keyObj;
    return rest;
  };
  return {
    ...identity,
    passkeyProtected: true,
    signing: stripPrivate(identity.signing),
    encryption: stripPrivate(identity.encryption),
  };
}

function saveState() {
  localStorage.setItem(STORAGE_STATE, JSON.stringify({
    identity: serializeIdentityForStorage(state.identity),
    contacts: state.contacts,
    messages: state.messages,
    pendingApprovals: state.pendingApprovals,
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
    state.pendingApprovals = Array.isArray(parsed.pendingApprovals) ? parsed.pendingApprovals : [];
  } catch {
    state.identity = null;
  }
}

function formatTime(ts) {
  return new Date(ts).toLocaleTimeString('en', { hour: '2-digit', minute: '2-digit' });
}

function getRelayApiBase(relayUrl) {
  const base = (relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  return base.endsWith('/api/delivery/v1') ? base : `${base}/api/delivery/v1`;
}

function ensureUnlockedPrivateKeys() {
  if (!state.identity) {
    throw new Error('No identity is loaded');
  }
  if (!state.identity.signing?.privateJwk || !state.identity.encryption?.privateJwk) {
    throw new Error('Keys are locked by your passkey. Click "Restore from a passkey" to unlock.');
  }
}

async function publishManifest(identity) {
  if (!identity?.signing?.privateJwk) {
    throw new Error('Keys are locked by your passkey. Unlock with your passkey before publishing.');
  }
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
  if (!res.ok) throw new Error(`Manifest publication failed (${res.status})`);
}

async function fetchManifest(relays, keyHash) {
  const normalizedKeyHash = String(keyHash || '').trim().toLowerCase();
  if (!HEX_SHA256_RE.test(normalizedKeyHash)) return null;
  const relayList = Array.isArray(relays) ? relays : [{ url: relays }];
  for (const r of relayList) {
    if (!r?.url) continue;
    const apiBase = getRelayApiBase(r.url);
    try {
      const res = await fetch(`${apiBase}/manifests/${normalizedKeyHash}`, { redirect: 'error' });
      if (res.ok) {
        const m = await res.json();
        await verifySignedManifest(m);
        const computedKeyHash = await keyHashFromDid(m.subject_did);
        if (computedKeyHash !== normalizedKeyHash) {
          throw new Error(`Manifest key_hash mismatch: expected ${normalizedKeyHash}, got ${computedKeyHash}`);
        }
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
  renderAgentManagement();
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
    li.className = 'muted small empty-list-note';
    li.textContent = q ? 'No matching contacts' : 'Select ＋ to add a contact';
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
    prevEl.textContent = last ? last.text : 'Select to send a message';

    meta.append(nameEl, prevEl);
    li.append(avatar, meta);
    list.appendChild(li);
  }
}

function formatPeerTrustBadge(peer) {
  const seqSuffix = typeof peer.manifestSeq === 'number' ? ` · seq ${peer.manifestSeq}` : '';
  if (peer.trustLevel === 'vc_attested') {
    return { text: `✓ VC attested · TOFU pinned${seqSuffix}`, className: 'trust-pill trust-verified' };
  }
  if (peer.trustLevel === 'idp_verified') {
    return { text: `✓ IdP verified · TOFU pinned${seqSuffix}`, className: 'trust-pill trust-verified' };
  }
  if (peer.manifest) {
    return {
      text: peer.tofuPinned ? `🔒 Trust on first use (pinned${seqSuffix})` : `🔒 Trust on first use${seqSuffix}`,
      className: 'trust-pill',
    };
  }
  return { text: '⚠ Unverified key (manifest pending)', className: 'trust-pill trust-warn' };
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
  const trustEl = $('peer-trust');
  if (trustEl) {
    const badge = formatPeerTrustBadge(peer);
    trustEl.textContent = badge.text;
    trustEl.className = badge.className;
  }

  const box = $('messages');
  box.innerHTML = '';
  const msgs = state.messages[peer.keyHash] || [];
  for (const m of msgs) {
    const bubble = document.createElement('div');
    bubble.className = `msg ${m.dir}`;
    if (m.actorBadge) {
      const tag = document.createElement('div');
      tag.className = 'actor-tag';
      tag.textContent = m.actorBadge;
      bubble.appendChild(tag);
    }
    const body = document.createElement('div');
    body.textContent = m.text;
    const time = document.createElement('div');
    time.className = 'msg-time';
    time.textContent = formatTime(m.ts);
    bubble.append(body, time);
    if (m.dir === 'in' && m.attachment) {
      const save = document.createElement('button');
      save.type = 'button';
      save.className = 'btn';
      save.textContent = 'Save attachment';
      save.addEventListener('click', async () => {
        save.disabled = true;
        try {
          await saveAttachment(m.attachment);
        } catch (error) {
          if (error.name !== 'AbortError') toast(error.message, 'err');
        } finally {
          save.disabled = false;
        }
      });
      bubble.appendChild(save);
    }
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

  state.identity = { displayName, relayUrl, signing, encryption, did, keyHash, manifest, passkeyProtected: false };
  saveState();
  renderShell();

  try {
    await publishManifest(state.identity);
    toast('Your identity is ready');
  } catch {
    toast('Keys created. You can publish them later from Settings.');
  }
}

function pinContact({ keyHash, did, alias, label, relays, manifest, trustLevel }) {
  const existing = state.contacts[keyHash];
  if (existing && existing.did !== did) {
    throw new Error('The recipient key differs from the key you pinned');
  }
  const existingSeq = typeof existing?.manifestSeq === 'number'
    ? existing.manifestSeq
    : typeof existing?.manifest?.seq === 'number'
      ? existing.manifest.seq
      : null;
  const incomingSeq = typeof manifest?.seq === 'number' ? manifest.seq : null;
  if (existingSeq !== null && incomingSeq !== null && incomingSeq < existingSeq) {
    throw new Error(`Manifest sequence rollback detected (${incomingSeq} < ${existingSeq})`);
  }
  const manifestSeq = incomingSeq !== null ? incomingSeq : existingSeq;
  state.contacts[keyHash] = {
    keyHash,
    did,
    alias,
    label: label || existing?.label || '',
    relays: relays?.length ? relays : existing?.relays || [],
    manifest: manifest || existing?.manifest || null,
    ...(manifestSeq !== null ? { manifestSeq } : {}),
    trustLevel: trustLevel || existing?.trustLevel || 'self_asserted',
    tofuPinned: Boolean(existing),
  };
  saveState();
}

function validateSafePublicHostname(rawDomain) {
  const trimmed = String(rawDomain || '').trim();
  if (!trimmed || /[\s/?#@:\\[\]%]/.test(trimmed)) {
    throw new Error('Invalid domain hostname');
  }
  const host = trimmed.replace(/\.+$/, '').toLowerCase();
  if (
    !PUBLIC_HOSTNAME_RE.test(host)
    || host === 'localhost'
    || host.endsWith('.localhost')
    || host.endsWith('.local')
    || host.endsWith('.internal')
    || /^(\d+\.){3}\d+$/.test(host)
  ) {
    throw new Error(`Blocked unsafe hostname: ${host}`);
  }
  validateSafeHttpsUrl(`https://${host}/.well-known/sorane-send.json`);
  return host;
}

async function verifyWellKnownDescriptor(descriptor) {
  if (!descriptor || typeof descriptor !== 'object') {
    throw new Error('Invalid well-known descriptor');
  }
  const did = String(descriptor.subject_did || descriptor.did || '').trim();
  const keyHash = String(descriptor.key_hash || '').trim().toLowerCase();
  if (!did.startsWith('did:jwk:') || !HEX_SHA256_RE.test(keyHash)) {
    throw new Error('Well-known descriptor is missing a valid did:jwk or key_hash');
  }
  const computedKeyHash = await keyHashFromDid(did);
  if (computedKeyHash !== keyHash) {
    throw new Error('Well-known descriptor key_hash does not match subject DID');
  }
  let manifest = null;
  if (descriptor.manifest && typeof descriptor.manifest === 'object') {
    await verifySignedManifest(descriptor.manifest);
    if (descriptor.manifest.subject_did !== did) {
      throw new Error('Well-known descriptor manifest subject_did mismatch');
    }
    manifest = descriptor.manifest;
  }
  const rawRelays = Array.isArray(descriptor.relays)
    ? descriptor.relays
    : Array.isArray(manifest?.relays)
      ? manifest.relays
      : [];
  const relays = rawRelays.filter((r) => {
    if (!r || typeof r.url !== 'string') return false;
    try {
      validateSafeHttpsUrl(r.url);
      return true;
    } catch {
      return false;
    }
  });
  const trustLevel = descriptor.trust_level === 'vc_attested' || descriptor.trust_level === 'idp_verified'
    ? descriptor.trust_level
    : 'self_asserted';
  return { did, keyHash, relays, manifest, trustLevel };
}

async function resolveNewChat(e) {
  e.preventDefault();
  const query = $('new-peer-query').value.trim();
  const label = $('new-peer-label').value.trim();
  if (!query) return;

  let contact;
  if (query.startsWith('send://v1/')) {
    const parsed = parseSendUri(query);
    if (!parsed.did) throw new Error('The send:// link is missing a DID');
    const kh = await keyHashFromDid(parsed.did);
    if (kh !== parsed.keyHash) throw new Error('The link key hash does not match');
    const relays = (parsed.relays.length ? parsed.relays : [DEFAULT_PUBLIC_RELAY_URL]).map((url, idx) => ({
      priority: idx + 1,
      url,
      provider: 'cloudflare',
    }));
    const manifest = await fetchManifest(relays, kh);
    if (manifest && manifest.subject_did !== parsed.did) {
      throw new Error('Manifest subject DID does not match send:// link');
    }
    contact = {
      keyHash: kh,
      did: parsed.did,
      alias: `send:${kh.slice(0, 10)}`,
      label: label || parsed.displayName || '',
      relays,
      manifest,
      trustLevel: 'self_asserted',
    };
  } else if (query.startsWith('acct:') || query.includes('@')) {
    const acct = query.startsWith('acct:') ? query : `acct:${query}`;
    const res = await resolveWebFingerAcct(acct);
    const verified = await verifyWellKnownDescriptor(res.descriptor);
    const manifest = verified.manifest || await fetchManifest(verified.relays, verified.keyHash);
    if (manifest && manifest.subject_did !== verified.did) {
      throw new Error('Fetched manifest DID does not match WebFinger descriptor');
    }
    contact = {
      keyHash: verified.keyHash,
      did: verified.did,
      alias: acct,
      label,
      relays: verified.relays,
      manifest,
      trustLevel: verified.trustLevel,
    };
  } else if (query.startsWith('web:')) {
    const domain = validateSafePublicHostname(query.slice('web:'.length));
    const res = await fetch(`https://${domain}/.well-known/sorane-send.json`, { redirect: 'error' });
    if (!res.ok) throw new Error(`Could not resolve the domain (${res.status})`);
    const d = await res.json();
    const verified = await verifyWellKnownDescriptor(d);
    const manifest = verified.manifest || await fetchManifest(verified.relays, verified.keyHash);
    if (manifest && manifest.subject_did !== verified.did) {
      throw new Error('Fetched manifest DID does not match well-known descriptor');
    }
    contact = {
      keyHash: verified.keyHash,
      did: verified.did,
      alias: `web:${domain}`,
      label,
      relays: verified.relays,
      manifest,
      trustLevel: verified.trustLevel,
    };
  } else {
    throw new Error('Enter a send:// link, acct:user@domain, or web:domain');
  }

  pinContact(contact);
  $('new-peer-query').value = '';
  $('new-peer-label').value = '';
  $('modal-new-chat').close();
  openChat(contact.keyHash);
  toast('Contact added');
}

function storageContext(identity) {
  return {
    relay: { priority: 1, url: getRelayApiBase(identity.relayUrl), provider: 'custom' },
    auth: { rootPrivateJwk: identity.signing.privateJwk, rootPublicJwk: identity.signing.publicJwk },
  };
}

async function refreshStorageBuckets() {
  if (!state.identity) return;
  const { relay, auth } = storageContext(state.identity);
  const { buckets, default_id } = await requestStorageBuckets(relay, { method: 'GET' }, { auth });
  const chooser = $('composer-storage');
  const selected = chooser.value;
  chooser.replaceChildren(new Option('Default', ''));
  const list = $('storage-buckets');
  list.replaceChildren();
  const mutate = async (method, storage_id) => {
    await requestStorageBuckets(relay, { method, body: { storage_id } }, { auth });
    await refreshStorageBuckets();
  };
  const button = (label, action) => {
    const element = document.createElement('button');
    element.type = 'button';
    element.className = 'btn';
    element.textContent = label;
    element.addEventListener('click', () => action().catch((error) => toast(error.message, 'err')));
    return element;
  };
  for (const profile of buckets.filter((item) => item.active)) {
    chooser.add(new Option(profile.label, profile.id));
    const row = document.createElement('div');
    const title = document.createElement('p');
    title.textContent = `${profile.label} · ${profile.maxFileBytes / 1_000_000_000} GB`;
    row.append(title);
    if (profile.id === default_id) {
      row.append(button('Clear default', () => mutate('PATCH', null)));
    } else {
      row.append(button('Set as default', () => mutate('PATCH', profile.id)));
    }
    row.append(button('Disable', () => mutate('DELETE', profile.id)));
    list.append(row);
  }
  if ([...chooser.options].some((option) => option.value === selected)) chooser.value = selected;
}

async function sendAttachment(file) {
  const identity = state.identity;
  const peer = state.contacts[state.activePeer];
  if (!identity || !peer) return;
  if (!peer.manifest) peer.manifest = await fetchManifest(peer.relays, peer.keyHash);
  if (!peer.manifest) throw new Error('Recipient public key not found');
  const { relay, auth } = storageContext(identity);
  const primary = [...peer.manifest.relays].sort((a, b) => a.priority - b.priority)[0];
  if (!primary || getRelayApiBase(primary.url) !== relay.url) {
    throw new Error('Choose the recipient’s relay before sending an attachment');
  }
  const { result } = await sealAndDeliverDocumentAuto({
    senderPrivateJwk: auth.rootPrivateJwk,
    senderPublicJwk: auth.rootPublicJwk,
    recipientManifest: peer.manifest,
    docId: crypto.randomUUID(),
    source: file,
    filename: file.name,
    mimeType: file.type || 'application/octet-stream',
    storageBucketId: $('composer-storage').value || 'default',
  });
  if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');
  (state.messages[peer.keyHash] ||= []).push({
    id: result.envelopeId, dir: 'out', text: file.name, ts: Date.now(),
  });
  saveState();
  renderChatList();
  renderActiveChat();
}

function attachmentFileName(name) {
  const part = name.split(/[\\/]/).at(-1);
  return part && part !== '.' && part !== '..' ? part : 'attachment.bin';
}

async function saveAttachment(attachment) {
  const identity = state.identity;
  if (!identity) return;
  const { relay, auth } = storageContext(identity);
  const filename = attachmentFileName(attachment.name);
  const write = async (output) => {
    if (attachment.ref) {
      return downloadBlobToWritable([relay], attachment.ref, attachment.docId, output, {
        auth,
      });
    }
    const writer = output.getWriter();
    try {
      const data = Uint8Array.from(atob(attachment.inline.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0));
      await writer.write(data);
      await writer.close();
    } catch (error) {
      await writer.abort(error).catch(() => {});
      throw error;
    } finally {
      writer.releaseLock();
    }
  };
  if (typeof window.showSaveFilePicker === 'function') {
    const selected = await window.showSaveFilePicker({ suggestedName: filename });
    await write(await selected.createWritable());
    return;
  }
  if (!attachment.ref) {
    const chunks = [];
    await write(new WritableStream({ write(chunk) { chunks.push(chunk); } }));
    downloadFile(new Blob(chunks), filename);
    return;
  }
  const root = await navigator.storage?.getDirectory?.();
  if (!root) throw new Error('This browser cannot save large files');
  const now = Date.now();
  for await (const name of root.keys()) {
    const time = /^send-download-(\d{13})-[0-9a-f-]+$/.exec(name)?.[1];
    if (time && now - Number(time) > 24 * 60 * 60 * 1000) {
      await root.removeEntry(name).catch(() => {});
    }
  }
  const temp = `send-download-${now}-${crypto.randomUUID()}`;
  const entry = await root.getFileHandle(temp, { create: true });
  try {
    await write(await entry.createWritable());
    downloadFile(await entry.getFile(), filename, () => root.removeEntry(temp).catch(() => {}));
  } catch (error) {
    await root.removeEntry(temp).catch(() => {});
    throw error;
  }
}

function downloadFile(file, filename, cleanup) {
  const url = URL.createObjectURL(file);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => {
    URL.revokeObjectURL(url);
    cleanup?.();
  }, 60 * 60 * 1000);
}

async function sendMessage(e) {
  e.preventDefault();
  if (!state.identity || !state.activePeer) return;
  ensureUnlockedPrivateKeys();
  const text = $('composer-input').value.trim();
  if (!text) return;

  const peer = state.contacts[state.activePeer];
  if (!peer.manifest) {
    const fetched = await fetchManifest(peer.relays, peer.keyHash);
    if (!fetched) {
      throw new Error('Recipient manifest not found at the relay');
    }
    pinContact({ ...peer, manifest: fetched });
  }

  const ts = Date.now();
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: state.identity.signing.privateJwk,
    senderPublicJwk: state.identity.signing.publicJwk,
    senderDid: state.identity.did,
    recipientManifest: state.contacts[state.activePeer].manifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { kind: 'text', body: { type: 'text', text } },
  });

  const result = await deliverEnvelopeToRelays(state.contacts[state.activePeer].manifest, sealed, { mode: 'fallback' });
  if (result.succeeded.length === 0) {
    throw new Error(result.failed[0]?.error || 'Delivery failed');
  }

  state.messages[peer.keyHash] = state.messages[peer.keyHash] || [];
  state.messages[peer.keyHash].push({ id: result.envelopeId, dir: 'out', text, ts });
  saveState();
  $('composer-input').value = '';
  renderChatList();
  renderActiveChat();
}

function isActiveDelegatedAgentInManifest(senderDid, verifiedActor) {
  const nowSec = Math.floor(Date.now() / 1000);
  const signingKeys = Array.isArray(state.identity?.manifest?.signing_keys)
    ? state.identity.manifest.signing_keys
    : [];
  const activeAgentKeys = signingKeys.filter((sk) =>
    (sk.actor_type === 'ai_agent' || sk.actor_type === 'service_bot')
    && typeof sk.actor_did === 'string'
    && sk.actor_did.startsWith('did:jwk:')
    && (sk.expires_at === undefined || sk.expires_at > nowSec),
  );
  if (activeAgentKeys.some((sk) => sk.actor_did === senderDid)) {
    return true;
  }
  if (
    verifiedActor?.kind === 'delegated_agent'
    && verifiedActor.principalDid === state.identity?.did
    && activeAgentKeys.some((sk) => sk.actor_did === verifiedActor.actorDid)
  ) {
    return true;
  }
  return false;
}

async function openEnvelopeWithManifestFallback(rawEnvelope) {
  try {
    return await openDeliveryEnvelope(rawEnvelope, {
      recipientPrivateJwk: state.identity.encryption.privateJwk,
      recipientDid: state.identity.did,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    const subkeyMatch = msg.match(/Sender manifest required to verify operational subkey (\S+)/);
    if (!subkeyMatch) throw err;

    const sign1Kid = subkeyMatch[1];
    const hashIdx = sign1Kid.indexOf('#');
    const kidSenderDid = hashIdx > 0 && sign1Kid.startsWith('did:jwk:') ? sign1Kid.slice(0, hashIdx) : null;
    const defaultRelays = [{ priority: 1, url: state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL, provider: 'cloudflare' }];
    const candidates = [];

    if (kidSenderDid) {
      if (kidSenderDid === state.identity.did && state.identity.manifest) {
        candidates.push(state.identity.manifest);
      } else {
        const senderKh = await keyHashFromDid(kidSenderDid);
        const contact = state.contacts[senderKh];
        const relays = contact?.relays?.length ? contact.relays : defaultRelays;
        const fresh = await fetchManifest(relays, senderKh);
        if (fresh) {
          candidates.push(fresh);
        } else if (contact?.manifest) {
          candidates.push(contact.manifest);
        }
      }
    } else {
      if (state.identity.manifest) candidates.push(state.identity.manifest);
      for (const c of Object.values(state.contacts)) {
        const fresh = await fetchManifest(c.relays?.length ? c.relays : defaultRelays, c.keyHash);
        if (fresh) candidates.push(fresh);
        else if (c.manifest) candidates.push(c.manifest);
      }
    }

    let lastErr = err;
    for (const senderManifest of candidates) {
      try {
        return await openDeliveryEnvelope(rawEnvelope, {
          recipientPrivateJwk: state.identity.encryption.privateJwk,
          recipientDid: state.identity.did,
          senderManifest,
        });
      } catch (retryErr) {
        lastErr = retryErr;
      }
    }
    throw lastErr;
  }
}

async function ackProcessedEnvelopes(apiBase, envelopeIds) {
  const uniqueIds = Array.from(new Set(envelopeIds.filter((id) => HEX_SHA256_RE.test(id))));
  for (let i = 0; i < uniqueIds.length; i += 50) {
    const batch = uniqueIds.slice(i, i + 50);
    const headers = await buildChallengeHeaders(
      state.identity.signing.privateJwk,
      state.identity.signing.publicJwk,
      apiBase,
    );
    const res = await fetch(`${apiBase}/inbox/ack`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({ envelope_ids: batch }),
    });
    if (!res.ok) {
      throw new Error(`Inbox ACK failed (${res.status})`);
    }
  }
}

async function syncInbox() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  const apiBase = getRelayApiBase(state.identity.relayUrl);

  const MAX_INBOX_PAGES = 32;
  const allItems = [];
  const seenEnvelopeIds = new Set();
  const seenCursors = new Set();
  let cursor;
  for (let page = 0; page < MAX_INBOX_PAGES; page++) {
    const headers = await buildChallengeHeaders(
      state.identity.signing.privateJwk,
      state.identity.signing.publicJwk,
      apiBase,
    );
    const query = new URLSearchParams({ since: '0' });
    if (cursor) query.set('cursor', cursor);
    const res = await fetch(`${apiBase}/inbox?${query.toString()}`, { headers });
    if (!res.ok) throw new Error(`Inbox sync failed (${res.status})`);
    const data = await res.json();
    const pageItems = Array.isArray(data?.items) ? data.items : [];
    for (const item of pageItems) {
      if (item?.envelope_id && !seenEnvelopeIds.has(item.envelope_id)) {
        seenEnvelopeIds.add(item.envelope_id);
        allItems.push(item);
      }
    }
    const nextCursor = typeof data?.next_cursor === 'string' && data.next_cursor ? data.next_cursor : undefined;
    if (!nextCursor || seenCursors.has(nextCursor)) break;
    seenCursors.add(nextCursor);
    cursor = nextCursor;
  }

  let added = 0;
  let approvalAdded = 0;
  const processedIds = [];
  for (const item of allItems) {
    try {
      const opened = await openEnvelopeWithManifestFallback(item.envelope);
      const approvalReq = parseApprovalRequestPayload(opened.payload, opened.senderDid);
      if (approvalReq) {
        if (!isActiveDelegatedAgentInManifest(opened.senderDid, opened.verifiedActor)) {
          // Reject spoofed approval requests from undelegated or revoked senders.
          continue;
        }
        if (approvalReq.reply_to_did && !isActiveDelegatedAgentInManifest(approvalReq.reply_to_did, null)) {
          continue;
        }
        if (!state.pendingApprovals.some((p) => p.request_id === approvalReq.request_id)) {
          state.pendingApprovals.push(approvalReq);
          approvalAdded++;
        }
        processedIds.push(item.envelope_id);
        continue;
      }
      const senderKh = await keyHashFromDid(opened.senderDid);
      if (!state.contacts[senderKh]) {
        pinContact({
          keyHash: senderKh,
          did: opened.senderDid,
          alias: `sender:${senderKh.slice(0, 10)}`,
          label: '',
          relays: [{ priority: 1, url: state.identity.relayUrl, provider: 'cloudflare' }],
          manifest: null,
          trustLevel: 'self_asserted',
        });
      }
      const list = (state.messages[senderKh] = state.messages[senderKh] || []);
      if (!list.some((m) => m.id === item.envelope_id)) {
        const ref = opened.payload?.blob_ref ?? opened.payload?.body?.blob_ref;
        const inline = opened.payload?.body_bytes ?? opened.payload?.body?.bytes_b64;
        const attachment = ref ? { name: ref.filename || opened.payload?.filename || 'attachment.bin', ref, docId: opened.docId }
          : typeof inline === 'string' ? { name: opened.payload?.filename || 'attachment.bin', inline }
          : undefined;
        const text = attachment?.name
          ?? opened.payload?.text
          ?? opened.payload?.body?.text
          ?? (typeof opened.payload?.body === 'string' ? opened.payload.body : undefined)
          ?? JSON.stringify(opened.payload);
        let actorBadge = '';
        if (opened.verifiedActor?.kind === 'delegated_agent') {
          const lbl = opened.verifiedActor.agentLabel || 'AI Agent';
          actorBadge = opened.verifiedActor.humanApproved
            ? `AI agent (${lbl}) · Human approved`
            : `AI agent (${lbl})`;
        }
        list.push({
          id: item.envelope_id,
          dir: 'in',
          text: String(text),
          ts: typeof item.received_at === 'number' && Number.isFinite(item.received_at) ? item.received_at : Date.now(),
          ...(actorBadge ? { actorBadge } : {}),
          ...(attachment ? { attachment } : {}),
        });
        added++;
      }
      processedIds.push(item.envelope_id);
    } catch {
      // ignore undecryptable envelopes
    }
  }
  saveState();
  if (processedIds.length > 0) {
    try {
      await ackProcessedEnvelopes(apiBase, processedIds);
    } catch {
      // Best-effort ACK; already saved locally and deduplicated by envelope_id on retry
    }
  }
  renderChatList();
  renderActiveChat();
  renderAgentManagement();
  if (approvalAdded > 0) {
    toast(`Received ${approvalAdded} approval requests and ${added} messages`);
  } else {
    toast(added > 0 ? `Received ${added} messages` : 'No new messages');
  }
}

async function verifyPrincipalPresenceIfPasskeyProtected() {
  const isProtected = Boolean(state.identity?.passkeyProtected);
  const raw = localStorage.getItem(STORAGE_VAULT);
  if (isProtected) {
    if (!raw) {
      throw new Error('Passkey vault is missing while passkey protection is enabled');
    }
    if (!isWebAuthnSupported()) {
      throw new Error('WebAuthn is unavailable; cannot verify passkey-protected identity');
    }
    let envelope;
    try {
      envelope = JSON.parse(raw);
    } catch {
      throw new Error('Passkey vault is corrupted');
    }
    if (envelope?.kdf !== 'webauthn-prf-hkdf-sha256') {
      throw new Error('Passkey vault has an unsupported key derivation format');
    }
    try {
      const res = await evaluatePasskeyPrf(envelope.credentialId);
      const plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
      const parsed = JSON.parse(plaintext);
      if (parsed?.identity?.signing?.privateJwk && state.identity && !state.identity.signing?.privateJwk) {
        state.identity.signing = parsed.identity.signing;
      }
      if (parsed?.identity?.encryption?.privateJwk && state.identity && !state.identity.encryption?.privateJwk) {
        state.identity.encryption = parsed.identity.encryption;
      }
      return 'passkey_prf';
    } catch (err) {
      throw new Error(`Passkey verification failed: ${err?.message || err}`);
    }
  }
  if (!raw || !isWebAuthnSupported()) return 'local_key';
  try {
    const envelope = JSON.parse(raw);
    if (envelope?.kdf === 'webauthn-prf-hkdf-sha256') {
      const res = await evaluatePasskeyPrf(envelope.credentialId);
      await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
      return 'passkey_prf';
    }
  } catch (err) {
    throw new Error(`Passkey verification failed: ${err?.message || err}`);
  }
  return 'local_key';
}

function renderAgentManagement() {
  const badge = $('approval-badge');
  if (badge) {
    const count = state.pendingApprovals.length;
    badge.textContent = String(count);
    badge.classList.toggle('hidden', count === 0);
  }

  const approvalList = $('approval-list');
  if (approvalList) {
    approvalList.innerHTML = '';
    if (state.pendingApprovals.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = 'No pending approval requests.';
      approvalList.appendChild(empty);
    } else {
      for (const req of state.pendingApprovals) {
        const card = document.createElement('div');
        card.className = 'approval-card';

        const head = document.createElement('div');
        head.className = 'agent-card-head';
        const title = document.createElement('strong');
        title.textContent = req.agent_label ? `🤖 ${req.agent_label}` : 'Agent delivery approval request';
        const reqId = document.createElement('span');
        reqId.className = 'scope-chip';
        reqId.textContent = req.request_id;
        head.append(title, reqId);

        card.appendChild(head);
        if (req.summary) {
          const sum = document.createElement('div');
          sum.textContent = req.summary;
          card.appendChild(sum);
        }

        const metaLines = [
          `recipient: ${req.recipient_label ? `${req.recipient_label} (${req.recipient_did.slice(0, 28)}...)` : `${req.recipient_did.slice(0, 40)}...`}`,
          `doc_sha256: ${req.doc_sha256}`,
          `delegation: ${req.delegation_digest}`,
        ];
        for (const line of metaLines) {
          const p = document.createElement('div');
          p.className = 'kv-meta';
          p.textContent = line;
          card.appendChild(p);
        }

        const actions = document.createElement('div');
        actions.className = 'btn-row mt-sm';
        const btnApprove = document.createElement('button');
        btnApprove.type = 'button';
        btnApprove.className = 'btn primary small-btn';
        btnApprove.textContent = 'Approve and countersign';
        btnApprove.addEventListener('click', () => {
          handleApproveRequest(req.request_id).catch((e) => toast(e.message, 'err'));
        });
        const btnReject = document.createElement('button');
        btnReject.type = 'button';
        btnReject.className = 'btn danger small-btn';
        btnReject.textContent = 'Reject';
        btnReject.addEventListener('click', () => handleRejectRequest(req.request_id));
        actions.append(btnApprove, btnReject);
        card.appendChild(actions);
        approvalList.appendChild(card);
      }
    }
  }

  const agentList = $('delegated-agent-list');
  if (agentList) {
    agentList.innerHTML = '';
    const agents = listDelegatedAgents(state.identity?.manifest);
    if (agents.length === 0) {
      const empty = document.createElement('p');
      empty.className = 'muted small';
      empty.textContent = 'No registered agents.';
      agentList.appendChild(empty);
    } else {
      for (const ag of agents) {
        const card = document.createElement('div');
        card.className = 'agent-card';

        const head = document.createElement('div');
        head.className = 'agent-card-head';
        const title = document.createElement('strong');
        title.textContent = `${ag.agentLabel} (${ag.id})${ag.expired ? ' [expired]' : ''}`;
        const btnRevoke = document.createElement('button');
        btnRevoke.type = 'button';
        btnRevoke.className = 'btn danger small-btn';
        btnRevoke.textContent = 'Revoke';
        btnRevoke.addEventListener('click', () => {
          handleRevokeAgent(ag.id).catch((e) => toast(e.message, 'err'));
        });
        head.append(title, btnRevoke);

        const didEl = document.createElement('div');
        didEl.className = 'kv-meta';
        didEl.textContent = ag.actorDid ? `DID: ${ag.actorDid.slice(0, 44)}...` : 'DID unavailable';

        const chips = document.createElement('div');
        chips.className = 'scope-chips';
        for (const sc of ag.scopes) {
          const span = document.createElement('span');
          span.className = 'scope-chip';
          span.textContent = sc;
          chips.appendChild(span);
        }

        card.append(head, didEl, chips);
        agentList.appendChild(card);
      }
    }
  }
}

async function handleGrantAgent(e) {
  e.preventDefault();
  if (!state.identity) return;
  const agentDid = $('grant-agent-did').value.trim();
  const agentLabel = $('grant-agent-label').value.trim();
  const ttlHours = Number($('grant-ttl-hours').value.trim() || '24');
  const scopeInputs = $('grant-scopes').querySelectorAll('input[type="checkbox"]:checked');
  const scopes = Array.from(scopeInputs).map((el) => el.value);
  const requireHitl = $('grant-require-hitl').checked;
  const allowedRaw = $('grant-allowed-recipients').value.trim();
  const allowedRecipients = allowedRaw ? allowedRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];
  const allowedClaimsRaw = $('grant-allowed-oid4vp-claims')?.value.trim() || '';
  const allowedOid4vpClaims = allowedClaimsRaw ? allowedClaimsRaw.split(',').map((s) => s.trim()).filter(Boolean) : [];

  await verifyPrincipalPresenceIfPasskeyProtected();
  ensureUnlockedPrivateKeys();

  const granted = await grantAgentDelegationInManifest({
    identity: state.identity,
    agentDid,
    agentLabel,
    scopes,
    ttlHours,
    requireHumanCountersignFor: requireHitl && scopes.includes('envelope:send') ? ['envelope:send'] : [],
    allowedRecipients,
    ...(allowedOid4vpClaims.length > 0 ? { allowedOid4vpClaims } : {}),
  });

  state.identity.manifest = granted.manifest;
  saveState();
  renderAgentManagement();

  $('delegation-digest-out').textContent = granted.delegationDigest;
  $('delegation-vc-output').value = JSON.stringify(granted.delegationVc, null, 2);
  $('delegation-result-wrap').classList.remove('hidden');

  try {
    await publishManifest(state.identity);
    toast(`Delegation issued and manifest published (seq=${granted.manifest.seq})`);
  } catch {
    toast(`Delegation issued. Manifest seq=${granted.manifest.seq} was saved locally.`);
  }
}

async function handleRevokeAgent(signingKeyId) {
  if (!state.identity) return;
  await verifyPrincipalPresenceIfPasskeyProtected();
  ensureUnlockedPrivateKeys();
  const revoked = await revokeAgentDelegationInManifest({
    identity: state.identity,
    signingKeyIdOrActorDid: signingKeyId,
  });
  state.identity.manifest = revoked.manifest;
  saveState();
  renderAgentManagement();
  try {
    await publishManifest(state.identity);
    toast(`Revoked ${signingKeyId} and published manifest seq=${revoked.manifest.seq}`);
  } catch {
    toast(`Removed ${signingKeyId} from the local manifest at seq=${revoked.manifest.seq}`);
  }
}

function handleImportApprovalJson() {
  const rawText = $('input-approval-json').value.trim();
  if (!rawText) throw new Error('Enter the approval request JSON');
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error('Invalid JSON');
  }
  const req = parseApprovalRequestPayload(parsed);
  if (!req) {
    throw new Error('Required fields are missing or invalid (recipient_did, doc_sha256, delegation_digest)');
  }
  if (!state.pendingApprovals.some((p) => p.request_id === req.request_id)) {
    state.pendingApprovals.push(req);
    saveState();
  }
  $('input-approval-json').value = '';
  renderAgentManagement();
  toast(`Added approval request ${req.request_id} to the queue`);
}

async function handleApproveRequest(requestId) {
  if (!state.identity) return;
  const req = state.pendingApprovals.find((p) => p.request_id === requestId);
  if (!req) return;

  const authMode = await verifyPrincipalPresenceIfPasskeyProtected();
  ensureUnlockedPrivateKeys();
  const { attestation, responsePayload } = await approveAgentRequest({
    identity: state.identity,
    request: req,
  });

  state.pendingApprovals = state.pendingApprovals.filter((p) => p.request_id !== requestId);
  saveState();
  renderAgentManagement();

  $('approval-output').value = JSON.stringify(attestation, null, 2);
  $('approval-result-wrap').classList.remove('hidden');

  let sentToAgent = false;
  if (req.reply_to_did) {
    try {
      const agentKh = await keyHashFromDid(req.reply_to_did);
      const relays = [{ priority: 1, url: state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL, provider: 'cloudflare' }];
      const agentManifest = await fetchManifest(relays, agentKh);
      if (agentManifest) {
        const sealed = await sealDeliveryEnvelope({
          senderPrivateJwk: state.identity.signing.privateJwk,
          senderPublicJwk: state.identity.signing.publicJwk,
          senderDid: state.identity.did,
          recipientManifest: agentManifest,
          docId: crypto.randomUUID(),
          contentType: 'application/json',
          payload: responsePayload,
        });
        const delivery = await deliverEnvelopeToRelays(agentManifest, sealed, { mode: 'fallback' });
        sentToAgent = delivery.succeeded.length > 0;
      }
    } catch {
      sentToAgent = false;
    }
  }

  const via = authMode === 'passkey_prf' ? 'passkey verified' : 'root key signed';
  toast(sentToAgent
    ? `Approved (${via}) and sent an encrypted reply to the agent`
    : `Approved (${via}). Copy the ApprovalAttestation JSON below.`);
}

function handleRejectRequest(requestId) {
  state.pendingApprovals = state.pendingApprovals.filter((p) => p.request_id !== requestId);
  saveState();
  renderAgentManagement();
  toast(`Rejected approval request ${requestId}`);
}

async function protectWithPasskey() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  const identityForVault = { ...state.identity, passkeyProtected: true };
  const payload = JSON.stringify({
    identity: identityForVault,
    contacts: state.contacts,
    messages: state.messages,
    pendingApprovals: state.pendingApprovals,
  });
  const created = await createPasskeyWithPrf(state.identity.displayName);
  if (!created.prfSupported || !created.prfSecret) {
    throw new Error('Passkey PRF is unavailable on this device or browser. Use the backup option below.');
  }
  const wrapped = await wrapVaultWithPrfSecret(created.prfSecret, payload, {
    credentialId: created.credentialId,
    rpId: location.hostname,
  });
  localStorage.setItem(STORAGE_VAULT, JSON.stringify(wrapped));
  state.identity.passkeyProtected = true;
  // Strip plaintext privateJwk from STORAGE_STATE while keeping unlocked keys only in RAM for this session
  saveState();
  toast('Keys protected by your passkey');
}

async function restoreWithPasskey() {
  const raw = localStorage.getItem(STORAGE_VAULT);
  const envelope = raw ? JSON.parse(raw) : null;
  if (!envelope) {
    throw new Error('No encrypted vault was found in this browser. Import a backup before restoring with a passkey.');
  }
  const res = await evaluatePasskeyPrf(envelope.credentialId);
  const plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  const parsed = JSON.parse(plaintext);
  if (!parsed?.identity?.did || !parsed.identity.signing?.privateJwk || !parsed.identity.encryption?.privateJwk) {
    throw new Error('Decrypted passkey vault is missing required key material');
  }
  state.identity = { ...parsed.identity, passkeyProtected: true };
  state.contacts = parsed.contacts || {};
  state.messages = parsed.messages || {};
  state.pendingApprovals = Array.isArray(parsed.pendingApprovals) ? parsed.pendingApprovals : [];
  saveState();
  renderShell();
  $('modal-settings').close();
  toast('Restored from a passkey');
}

async function exportBackup() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  const pass = $('settings-passphrase').value;
  if (!pass) throw new Error('Enter your backup passphrase');
  const payload = JSON.stringify({
    identity: state.identity,
    contacts: state.contacts,
    messages: state.messages,
    pendingApprovals: state.pendingApprovals,
  });
  const envelope = await wrapVaultWithPassphrase(pass, payload);
  const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sorane-send-backup-${state.identity.keyHash.slice(0, 8)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Backup saved');
}

async function importBackupFile(file) {
  const envelope = JSON.parse(await file.text());
  if (!envelope || typeof envelope !== 'object' || envelope.schema !== 'sorane.send.wrapped-vault.v1') {
    throw new Error('Invalid backup file format');
  }
  let plaintext;
  if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
    const res = await evaluatePasskeyPrf(envelope.credentialId);
    plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  } else if (envelope.kdf === 'pbkdf2-sha256') {
    const pass = $('settings-passphrase')?.value || prompt('Enter your backup passphrase');
    if (!pass) return;
    plaintext = await unwrapVaultWithPassphrase(pass, envelope);
  } else {
    throw new Error('Unsupported backup key derivation algorithm');
  }
  const parsed = JSON.parse(plaintext);
  if (
    !parsed
    || typeof parsed !== 'object'
    || !parsed.identity
    || typeof parsed.identity.did !== 'string'
    || !parsed.identity.did.startsWith('did:jwk:')
    || !parsed.identity.signing?.publicJwk
    || !parsed.identity.encryption?.publicJwk
  ) {
    throw new Error('Backup payload failed identity validation');
  }
  const passkeyProtected = envelope.kdf === 'webauthn-prf-hkdf-sha256';
  localStorage.setItem(STORAGE_VAULT, JSON.stringify(envelope));
  state.identity = { ...parsed.identity, passkeyProtected };
  state.contacts = parsed.contacts || {};
  state.messages = parsed.messages || {};
  state.pendingApprovals = Array.isArray(parsed.pendingApprovals) ? parsed.pendingApprovals : [];
  saveState();
  renderShell();
  $('modal-settings').close();
  toast('Restored from backup');
}

async function republishManifest() {
  if (!state.identity) return;
  await verifyPrincipalPresenceIfPasskeyProtected();
  ensureUnlockedPrivateKeys();
  const relayUrl = $('settings-relay-url').value.trim() || DEFAULT_PUBLIC_RELAY_URL;
  const prevManifest = state.identity.manifest;
  const nextSeq = (prevManifest?.seq ?? 0) + 1;
  const relays = [{ priority: 1, url: relayUrl, provider: 'cloudflare' }];
  const encryptionKeys = Array.isArray(prevManifest?.encryption_keys) && prevManifest.encryption_keys.length > 0
    ? prevManifest.encryption_keys
    : [{
        id: state.identity.encryption.id,
        alg: state.identity.encryption.alg,
        publicKeyJwk: state.identity.encryption.publicJwk,
      }];
  const signingKeys = Array.isArray(prevManifest?.signing_keys) ? prevManifest.signing_keys : [];
  const updatedManifest = await createSignedManifest({
    rootPrivateJwk: state.identity.signing.privateJwk,
    rootPublicJwk: state.identity.signing.publicJwk,
    encryptionKeys,
    signingKeys,
    relays,
    seq: nextSeq,
    submissionPolicy: prevManifest?.submission_policy,
  });
  state.identity.relayUrl = relayUrl;
  state.identity.manifest = updatedManifest;
  saveState();
  renderShell();
  await publishManifest(state.identity);
  toast(`Manifest republished (seq=${nextSeq})`);
}

function init() {
  loadState();
  renderShell();

  $('passkey-hint').textContent = isWebAuthnSupported()
    ? `WebAuthn is available (RP ID: ${location.hostname || 'localhost'}). Use a synced passkey to restore your keys.`
    : 'WebAuthn is unavailable. Use the backup option below.';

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

  $('btn-open-agents').addEventListener('click', () => {
    renderAgentManagement();
    $('modal-agents').showModal();
  });
  $('btn-open-new-chat').addEventListener('click', () => $('modal-new-chat').showModal());
  $('btn-open-settings').addEventListener('click', () => $('modal-settings').showModal());
  $('me-avatar').addEventListener('click', () => $('modal-settings').showModal());
  for (const btn of document.querySelectorAll('.close-modal')) {
    btn.addEventListener('click', () => $(btn.dataset.close).close());
  }

  $('form-new-chat').addEventListener('submit', (e) => resolveNewChat(e).catch((err) => toast(err.message, 'err')));
  $('composer-form').addEventListener('submit', (e) => sendMessage(e).catch((err) => toast(err.message, 'err')));
  $('btn-attach').addEventListener('click', () => $('composer-file').click());
  $('composer-file').addEventListener('change', async (event) => {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    $('btn-attach').disabled = true;
    try {
      toast('Sending attachment');
      await sendAttachment(file);
      toast('Attachment sent');
    } catch (error) {
      toast(error.message, 'err');
    } finally {
      $('btn-attach').disabled = false;
    }
  });
  $('storage-details').addEventListener('toggle', () => {
    if ($('storage-details').open) refreshStorageBuckets().catch((error) => toast(error.message, 'err'));
  });
  $('storage-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.identity) return;
    const form = event.currentTarget;
    const body = Object.fromEntries(new FormData(form));
    body.force_path_style = form.elements.force_path_style.checked;
    const { relay, auth } = storageContext(state.identity);
    form.querySelector('button[type="submit"]').disabled = true;
    try {
      await requestStorageBuckets(relay, { method: 'POST', body }, { auth });
      form.reset();
      await refreshStorageBuckets();
    } catch (error) {
      toast(error.message, 'err');
    } finally {
      form.elements.secret_access_key.value = '';
      form.querySelector('button[type="submit"]').disabled = false;
    }
  });
  $('btn-sync-inbox').addEventListener('click', () => syncInbox().catch((err) => toast(err.message, 'err')));

  $('form-grant-agent').addEventListener('submit', (e) => handleGrantAgent(e).catch((err) => toast(err.message, 'err')));
  $('btn-import-approval').addEventListener('click', () => {
    try {
      handleImportApprovalJson();
    } catch (err) {
      toast(err.message, 'err');
    }
  });
  $('btn-copy-delegation-vc').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('delegation-vc-output').value);
    toast('Delegation credential JSON copied');
  });
  $('btn-copy-approval').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('approval-output').value);
    toast('Approval JSON copied');
  });

  $('btn-copy-uri').addEventListener('click', async () => {
    await navigator.clipboard.writeText($('settings-send-uri').value);
    toast('Sharing link copied');
  });
  $('btn-passkey-protect').addEventListener('click', () => protectWithPasskey().catch((e) => toast(e.message, 'err')));
  $('btn-passkey-restore').addEventListener('click', () => restoreWithPasskey().catch((e) => toast(e.message, 'err')));
  $('btn-export-backup').addEventListener('click', () => exportBackup().catch((e) => toast(e.message, 'err')));
  $('input-import-backup').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    if (f) return importBackupFile(f).catch((err) => toast(err.message, 'err'));
  });
  $('btn-republish-manifest').addEventListener('click', () => {
    republishManifest().catch((e) => toast(e.message, 'err'));
  });

  initAiAndWalletModes();

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

// ============================================================================
// 3-Mode Workspace (Chat — AI — Wallet) & Built-in AI Assistant (Tier 0–2)
// ============================================================================

const localHelpProvider = new LocalHelpSearchProvider();
const onDeviceProvider = new OnDeviceLanguageModelProvider();
const githubModelsProvider = new GitHubModelsProvider({
  getSession: () => state.githubAiSession,
});

function getSafeSessionStorage() {
  try {
    return typeof globalThis.sessionStorage !== 'undefined' ? globalThis.sessionStorage : null;
  } catch {
    return null;
  }
}

function setWorkspaceMode(mode) {
  const next = mode === 'ai' || mode === 'wallet' ? mode : 'chat';
  state.activeMode = next;

  const shell = $('app-shell');
  if (shell) {
    shell.classList.remove('mode-chat', 'mode-ai', 'mode-wallet');
    shell.classList.add(`mode-${next}`);
  }

  $('chat-pane')?.classList.toggle('hidden', next !== 'chat');
  $('ai-pane')?.classList.toggle('hidden', next !== 'ai');
  $('wallet-pane')?.classList.toggle('hidden', next !== 'wallet');

  const modeButtons = [
    ['chat', $('btn-mode-chat')],
    ['ai', $('btn-mode-ai')],
    ['wallet', $('btn-mode-wallet')],
  ];
  for (const [key, btn] of modeButtons) {
    if (!btn) continue;
    const isActive = key === next;
    btn.classList.toggle('active', isActive);
    btn.setAttribute?.('aria-pressed', isActive ? 'true' : 'false');
  }

  const titleEl = $('sidebar-title');
  if (titleEl) {
    titleEl.textContent = next === 'ai' ? 'AI Hub' : next === 'wallet' ? 'Wallet' : 'Chats';
  }

  if (next === 'wallet') {
    renderWalletView();
  } else if (next === 'ai') {
    renderAiMessages();
    updateAiTrustUi().catch(() => {});
  }
}

function renderWalletView() {
  const id = state.identity;
  const setText = (elId, text) => {
    const el = $(elId);
    if (el) el.textContent = text;
  };
  setText('wallet-display-name', id?.displayName || '—');
  setText('wallet-did', id?.did || '—');
  setText('wallet-keyhash', id?.keyHash || '—');
  setText(
    'wallet-passkey-status',
    id?.passkeyProtected
      ? (id.signing?.privateJwk ? 'Passkey PRF protected (Unlocked)' : 'Passkey PRF protected (Locked)')
      : 'Local browser key (Not passkey-protected)',
  );
  const agents = id?.manifest ? listDelegatedAgents(id.manifest) : [];
  setText('wallet-agent-count', String(agents.length));
  setText('wallet-approval-count', String(state.pendingApprovals.length));
  const verifiedAliases = Array.isArray(id?.verifiedAliases) ? id.verifiedAliases : [];
  const ghAlias = verifiedAliases.find((a) => String(a).startsWith('github:'));
  setText('wallet-github-status', ghAlias ? `${ghAlias} (idp_verified)` : 'Not bound (private)');
}

async function resolveActiveAiProvider() {
  const mode = state.aiProviderMode || 'auto';
  if (mode === 'local-search') return localHelpProvider;
  if (mode === 'github-models') return githubModelsProvider;
  if (mode === 'on-device') {
    if (await onDeviceProvider.isAvailable()) return onDeviceProvider;
    return localHelpProvider;
  }
  // auto: prefer Tier 1 on-device LLM when available, otherwise Tier 0 local BM25 help
  if (await onDeviceProvider.isAvailable()) return onDeviceProvider;
  return localHelpProvider;
}

async function updateAiTrustUi() {
  const provider = await resolveActiveAiProvider();
  const isCloud = provider.capabilities.trustZone === 'external_cloud';
  const badge = $('ai-trust-badge');
  if (badge) {
    badge.className = `trust-badge ${isCloud ? 'cloud' : 'local'}`;
    if (isCloud) {
      badge.textContent = '☁️ GitHub Models (External Cloud)';
    } else if (provider.capabilities.id === 'on-device') {
      badge.textContent = '🔒 On-device AI (Offline)';
    } else {
      badge.textContent = '🔒 Local Guide Search (Offline)';
    }
  }

  const attachChat = Boolean($('ai-attach-chat')?.checked);
  const attachWallet = Boolean($('ai-attach-wallet')?.checked);
  const needsConsent = isCloud && (attachChat || attachWallet);
  $('ai-cloud-consent-row')?.classList.toggle('hidden', !needsConsent);
  if (!needsConsent && $('ai-cloud-consent')) {
    $('ai-cloud-consent').checked = false;
  }

  const ghConnected = Boolean(state.githubAiSession && !isGitHubTokenExpired(state.githubAiSession));
  const summaryEl = $('ai-github-summary');
  if (summaryEl) {
    summaryEl.textContent = ghConnected
      ? `GitHub App BYOAI (Connected${state.githubAiSession.login ? `: @${state.githubAiSession.login}` : ''} — short-lived token in memory)`
      : 'GitHub App BYOAI (Not connected — optional)';
  }
  $('btn-github-disconnect')?.classList.toggle('hidden', !ghConnected);
}

function renderAiMessages() {
  const box = $('ai-messages');
  if (!box) return;
  box.textContent = '';

  const list = state.aiMessages.length > 0
    ? state.aiMessages
    : [{
      role: 'assistant',
      meta: '🔒 Local-first AI',
      content: 'Sorane Send の使い方・暗号設計・Wallet・Profile E 委任について質問できます。\nデフォルトでは端末内（オフライン）で動作し、高度なモデルが必要な場合のみ GitHub App で BYOAI 接続できます。',
    }];

  for (const msg of list) {
    const row = document.createElement('div');
    row.className = `msg ${msg.role === 'user' ? 'out' : 'in'}`;
    const bubble = document.createElement('div');
    bubble.className = 'bubble';
    if (msg.meta) {
      const metaEl = document.createElement('div');
      metaEl.className = 'ai-meta-tag';
      metaEl.textContent = msg.meta;
      bubble.appendChild(metaEl);
    }
    const textEl = document.createElement('div');
    textEl.textContent = msg.content;
    bubble.appendChild(textEl);
    row.appendChild(bubble);
    box.appendChild(row);
  }
  box.scrollTop = box.scrollHeight;
}

function collectSelectedAiContext() {
  const context = { activeMode: state.activeMode };

  if ($('ai-attach-chat')?.checked && state.activePeer) {
    const peer = state.contacts[state.activePeer];
    const msgs = state.messages[state.activePeer] || [];
    const latest = msgs[msgs.length - 1];
    if (latest?.text) {
      context.selectedMessage = {
        senderLabel: latest.dir === 'in' ? (peer?.label || peer?.alias || 'Peer') : 'You',
        text: latest.text,
        ts: latest.ts,
      };
    }
  }

  if ($('ai-attach-wallet')?.checked && state.identity) {
    const agents = state.identity.manifest ? listDelegatedAgents(state.identity.manifest) : [];
    context.walletMetadata = {
      didPrefix: state.identity.did?.slice(0, 28),
      passkeyProtected: Boolean(state.identity.passkeyProtected),
      delegatedAgentCount: agents.length,
      pendingApprovalCount: state.pendingApprovals.length,
    };
  }

  return context;
}

async function handleAiQuestion(rawQuestion) {
  const question = String(rawQuestion || '').trim();
  if (!question) return;

  const provider = await resolveActiveAiProvider();
  const context = collectSelectedAiContext();
  const cloudConsentGranted = Boolean($('ai-cloud-consent')?.checked);

  const { messages, contextLevel } = buildGuardedMessages({
    userQuery: question,
    trustZone: provider.capabilities.trustZone,
    context,
    cloudConsentGranted,
    history: state.aiMessages.map((m) => ({ role: m.role, content: m.content })),
  });

  state.aiMessages.push({ role: 'user', content: question });
  const assistantEntry = {
    role: 'assistant',
    meta: `${provider.capabilities.trustZone === 'external_cloud' ? '☁️' : '🔒'} ${provider.capabilities.label} · ${contextLevel}`,
    content: '…',
  };
  state.aiMessages.push(assistantEntry);
  renderAiMessages();

  const sendBtn = $('btn-ai-send');
  if (sendBtn) sendBtn.disabled = true;
  try {
    let accumulated = '';
    const model = $('ai-github-model')?.value || DEFAULT_GITHUB_MODEL;
    for await (const chunk of provider.complete({ messages, model })) {
      accumulated += chunk;
      assistantEntry.content = accumulated;
      renderAiMessages();
    }
    if (!accumulated) {
      assistantEntry.content = '(No response returned)';
      renderAiMessages();
    }
  } catch (err) {
    assistantEntry.content = `Error: ${err.message}`;
    renderAiMessages();
    toast(err.message, 'err');
  } finally {
    if (sendBtn) sendBtn.disabled = false;
  }
}

async function startGitHubAppConnect(purpose = 'ai_inference') {
  const clientId = $('ai-github-client-id')?.value?.trim() || '';
  const exchangeUrl = $('ai-github-exchange-url')?.value?.trim()
    || `${getRelayApiBase(state.identity?.relayUrl)}/oauth/github/exchange`;
  if (!clientId) {
    throw new Error('GitHub App Client ID is required (configure it in AI -> GitHub App BYOAI).');
  }
  if (purpose === 'wallet_github_alias' && !state.identity?.manifest) {
    throw new Error('Create or restore your Send identity before binding github:<login>.');
  }
  const redirectUri = `${location.origin}${location.pathname}`;
  const pkce = await createPkceChallenge();
  const ss = getSafeSessionStorage();
  ss?.setItem(STORAGE_GH_OAUTH_PENDING, JSON.stringify({
    codeVerifier: pkce.codeVerifier,
    state: pkce.state,
    exchangeUrl,
    redirectUri,
    purpose,
  }));
  const authUrl = buildGitHubAppAuthorizeUrl({
    clientId,
    redirectUri,
    state: pkce.state,
    codeChallenge: pkce.codeChallenge,
  });
  location.assign(authUrl);
}

async function handleGitHubOAuthCallbackIfPresent() {
  const search = typeof location !== 'undefined' ? location?.search : '';
  if (!search) return;
  const params = new URLSearchParams(search);
  const code = params.get('code');
  const returnedState = params.get('state');
  if (!code || !returnedState) return;

  const ss = getSafeSessionStorage();
  const rawPending = ss?.getItem(STORAGE_GH_OAUTH_PENDING);
  if (!rawPending) return;
  ss?.removeItem(STORAGE_GH_OAUTH_PENDING);

  try {
    const pending = JSON.parse(rawPending);
    if (pending.state !== returnedState) {
      throw new Error('GitHub OAuth state mismatch');
    }
    const purpose = pending.purpose === 'wallet_github_alias' ? 'wallet_github_alias' : 'ai_inference';
    const session = await exchangeGitHubAppCode({
      exchangeEndpoint: pending.exchangeUrl,
      code,
      codeVerifier: pending.codeVerifier,
      redirectUri: pending.redirectUri,
      purpose,
    });
    globalThis.history?.replaceState?.({}, '', location.pathname);

    if (purpose === 'wallet_github_alias') {
      if (!state.identity?.manifest) {
        throw new Error('No active Send identity to bind github:<login>.');
      }
      const bound = await bindGitHubAliasWithOAuthSession({
        relayApiBase: getRelayApiBase(state.identity.relayUrl),
        session,
        manifest: state.identity.manifest,
        displayName: state.identity.displayName,
      });
      const existing = Array.isArray(state.identity.verifiedAliases) ? state.identity.verifiedAliases : [];
      state.identity.verifiedAliases = [...new Set([...existing, bound.aliasKey])];
      saveState();
      setWorkspaceMode('wallet');
      renderWalletView();
      toast(`Verified and bound ${bound.aliasKey} (${bound.trustLevel})`);
      return;
    }

    state.githubAiSession = session;
    state.aiProviderMode = 'github-models';
    if ($('ai-provider-select')) $('ai-provider-select').value = 'github-models';
    setWorkspaceMode('ai');
    await updateAiTrustUi();
    toast('GitHub App connected for private BYOAI (short-lived token in memory)');
  } catch (err) {
    toast(err.message, 'err');
  }
}

function initAiAndWalletModes() {
  $('btn-mode-chat')?.addEventListener('click', () => setWorkspaceMode('chat'));
  $('btn-mode-ai')?.addEventListener('click', () => setWorkspaceMode('ai'));
  $('btn-mode-wallet')?.addEventListener('click', () => setWorkspaceMode('wallet'));

  $('btn-ask-ai-chat')?.addEventListener('click', () => {
    if ($('ai-attach-chat')) $('ai-attach-chat').checked = true;
    setWorkspaceMode('ai');
  });
  $('btn-wallet-ask-ai')?.addEventListener('click', () => {
    if ($('ai-attach-wallet')) $('ai-attach-wallet').checked = true;
    setWorkspaceMode('ai');
  });
  $('btn-ai-open-agents')?.addEventListener('click', () => {
    renderAgentManagement();
    $('modal-agents')?.showModal();
  });
  $('btn-wallet-open-agents')?.addEventListener('click', () => {
    renderAgentManagement();
    $('modal-agents')?.showModal();
  });
  $('btn-wallet-passkey')?.addEventListener('click', () => protectWithPasskey().then(() => renderWalletView()).catch((e) => toast(e.message, 'err')));
  $('btn-wallet-settings')?.addEventListener('click', () => $('modal-settings')?.showModal());
  $('btn-wallet-verify-github')?.addEventListener('click', () => {
    startGitHubAppConnect('wallet_github_alias').catch((err) => toast(err.message, 'err'));
  });

  $('ai-provider-select')?.addEventListener('change', (e) => {
    state.aiProviderMode = e.target.value;
    updateAiTrustUi().catch(() => {});
  });
  $('ai-attach-chat')?.addEventListener('change', () => updateAiTrustUi().catch(() => {}));
  $('ai-attach-wallet')?.addEventListener('change', () => updateAiTrustUi().catch(() => {}));

  $('btn-github-connect')?.addEventListener('click', () => {
    startGitHubAppConnect('ai_inference').catch((err) => toast(err.message, 'err'));
  });
  $('btn-github-disconnect')?.addEventListener('click', () => {
    state.githubAiSession = null;
    if (state.aiProviderMode === 'github-models') {
      state.aiProviderMode = 'auto';
      if ($('ai-provider-select')) $('ai-provider-select').value = 'auto';
    }
    updateAiTrustUi().catch(() => {});
    toast('GitHub App disconnected and in-memory token cleared');
  });

  for (const chip of document.querySelectorAll('.chip-btn')) {
    chip.addEventListener('click', () => {
      const prompt = chip.dataset?.aiPrompt;
      if (prompt) handleAiQuestion(prompt).catch((err) => toast(err.message, 'err'));
    });
  }

  $('ai-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const input = $('ai-input');
    const q = input?.value || '';
    if (input) input.value = '';
    handleAiQuestion(q).catch((err) => toast(err.message, 'err'));
  });

  handleGitHubOAuthCallbackIfPresent().catch(() => {});
}

init();

