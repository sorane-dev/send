import { SPOT_RESPONSE_CONTENT_TYPE, SPOT_RESPONSE_CONTENT_TYPE_V2 } from '../app/protocol/spot-intake.js';
import { ROSTER_EVENT_CONTENT_TYPE, ROSTER_RESTRICTED_CONTENT_TYPE, ROSTER_SNAPSHOT_MIME_TYPE } from '../app/protocol/roster.js';
import { captureVault, commitVault, readVault, restoreVaultRecords, VAULT_CONFLICT } from '../app/vault-store.js';
import { initPqcUi } from './pqc-ui.js';
import { initRosterUi } from './roster-ui.js';
import { ONLINE_FORM_PAGE, parseOnlineFormFragment } from '../app/protocol/online-form-link.js';
import { createAliasVaultStore, normalizeQueryToAliasKey, resolveAliasWithVaultCache } from '../app/protocol/alias-vault.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from '../app/protocol/delivery-envelope.js';
import {
  buildChallengeHeaders,
  collectInboxFromRelays,
  deliverEnvelopeToRelays,
  downloadBlobToWritable,
  fetchDeliveryReceipts,
  requestStorageBuckets,
  sealAndDeliverDocumentAuto,
  StorageBucketRequestError,
  validateSafeHttpsUrl,
} from '../app/protocol/delivery-client.js';
import { issueDeliveryReceiptCredential } from '../app/protocol/delivery-receipt.js';
import {
  buildReceiptEvidenceBundle,
  buildRecipientReceiptSubject,
  computeReceiptBundleSha256,
  renderReceiptEvidenceMarkdown,
  verifyReceiptEvidenceBundle,
} from '../app/protocol/receipt-bundle.js';
import {
  MAX_PREVIEW_ATTACHMENT_BYTES,
  buildSandboxedPreviewDocument,
  classifyPreviewKind,
  disarmGovXmlAttachment,
  escapeHtmlText,
  previewGovXmlAttachment,
  previewMarkdownAttachment,
} from '../app/protocol/attachment-preview.js';
import {
  createBunsenFontProvider,
  extractDocumentFontCoverage,
  injectFontCssIntoSandboxedHtml,
} from '../app/protocol/bunsen-font.js';
import {
  assessAttachmentSafety,
  sanitizeAttachmentFilename,
} from '../app/protocol/file-safety.js';
import {
  VALID_ABUSE_REASON_CODES,
  createVerifiedAbuseReport,
} from '../app/protocol/abuse-report.js';
import {
  DEFAULT_PUBLIC_RELAY_URL,
  createPasskeyWithPrf,
  evaluatePasskeyPrf,
  formatSendUri,
  isWebAuthnSupported,
  parseSendUri,
  resolveWebFingerAcct,
  unlockVaultSession,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from '../app/protocol/findability.js';
import {
  approveAgentRequest,
  grantAgentDelegationInManifest,
  listDelegatedAgents,
  parseApprovalRequestPayload,
  revokeAgentDelegationInManifest,
} from '../app/protocol/agent-workflow.js';
import { isIndividualNumberClaim, presentDigitalCredentialBrowser, validateDcqlPolicy } from '../app/protocol/oid4vp-mdoc.js';
import { checkChatMdocRequest, consumeChatMdocResponse, createChatMdocRequest } from '../app/protocol/chat-oid4vp.js';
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
} from '../app/protocol/ai-assistant.js';
import {
  DEFAULT_GOVBOT_PACK_MANIFEST_URL,
  fetchVerifiedKnowledgePack,
  prepareKnowledgePack,
  safeExternalHttpUrl,
  safeTelHref,
  searchKnowledgePack,
} from '../app/protocol/knowledge-pack.js';
import {
  deleteKnowledgePack,
  readKnowledgePack,
  saveKnowledgePack,
} from './knowledge-pack-store.js';

import {
  CARD_KINDS,
  KIND_SELECTIVE_DISCLOSURE,
  buildNonPiiWalletIndex,
  buildOid4vpRequestEnvelopePayload,
  cardKindTitle,
  decodeSelectiveDisclosure,
  encodeSelectiveDisclosure,
  formatMyNumberDigits,
  formatSexLabel,
  friendlyClaimLabel,
  isSensitiveClaimKey,
  parseOid4vpRequestPayload,
  readCredentialMessageText,
} from './wallet-codec.js';

const STORAGE_STATE = 'sorane_send_signal_v1';
const STORAGE_WALLET_VAULT = 'sorane_send_wallet_vault_v1';
const STORAGE_WALLET_INDEX = 'sorane_send_wallet_index_v1';
const STORAGE_GH_OAUTH_PENDING = 'sorane_send_gh_pkce_pending_v1';
const STORAGE_ADMIN_CONTACT = 'sorane_send_admin_contact_v1';
const FIRST_CONTACT_POLL_MS = 10_000;
const MAX_BUFFERED_ATTACHMENT_DOWNLOAD_BYTES = 10 * 1024 * 1024;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/;
const PUBLIC_HOSTNAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

function formatFileSize(bytes) {
  if (typeof bytes !== 'number' || !Number.isFinite(bytes) || bytes < 0) return '';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function getAdminContactUri() {
  try {
    return (localStorage.getItem(STORAGE_ADMIN_CONTACT) || '').trim();
  } catch {
    return '';
  }
}

async function openAdminContact() {
  const raw = getAdminContactUri();
  if (!raw) {
    toast('システム管理者の窓口が未設定です。設定画面から登録するか、使い方ガイドをご利用ください。');
    setWorkspaceMode('ai');
    return;
  }
  let query = raw;
  let requireManifest = false;
  if (query.startsWith('https://')) {
    const url = new URL(query);
    if (url.origin !== location.origin || url.pathname !== location.pathname) {
      throw new Error('Paste a contact link from this soraneSend site.');
    }
    query = parseBrowserContactLink(url.hash.slice(1)).uri;
    requireManifest = true;
  }
  await addContactForChat(query, 'システム管理者', requireManifest);
}

const STORAGE_PUBLIC_DID = 'sorane_send_public_did_v1';

const state = {
  pendingContactLink: null,
  inboxSyncInFlight: false,
  identity: null, // { displayName, relayUrl, signing, encryption, did, keyHash, manifest, passkeyProtected? }
  contacts: {},   // keyHash -> { keyHash, alias, label, did, relays, manifest, manifestSeq?, trustLevel?, tofuPinned? }
  rosters: {},    // roster_id -> { roster, events, invitation? }
  procedureTemplates: [],
  mdocSessions: {},
  messages: {},   // peerKeyHash -> [{ id, dir: 'in'|'out', kind?, text, ts, actorBadge?, rawPayload?, disclosedClaims?, disclosureSource?, fulfilled? }]
  unreadCounts: {}, // peerKeyHash -> unread count
  stagedFile: null, // File staged before send
  pendingApprovals: [], // AgentApprovalRequest[]
  activePeer: null,
  activeMode: 'chat', // 'chat' | 'roster' | 'ai' | 'wallet'
  walletIndex: [],     // non-PII summaries for locked silhouettes
  walletCards: null,   // decrypted in memory only while unlocked: { MY_NUMBER_CARD?, DRIVING_LICENCE?, PASSPORT? }
  myNumberFlipped: false,
  myNumberRevealed: false,
  disclosureContext: null,
  aiMessages: [],
  aiQuestionInFlight: false,
  aiProviderMode: 'auto',
  knowledgeScope: 'all',
  knowledgePack: null,
  knowledgePackLoadAttempted: false,
  knowledgePackBusy: false,
  githubAiSession: null, // In-memory only (short-lived GitHub App expiring user token; never persisted in plain localStorage)
};

/** @type {(id: string) => any} */
const $ = (id) => document.getElementById(id);

function updateUnreadBadge() {
  const total = Object.values(state.unreadCounts || {}).reduce((sum, n) => sum + (Number(n) > 0 ? Number(n) : 0), 0);
  const badge = $('chat-unread-badge');
  if (!badge) return;
  badge.textContent = total > 99 ? '99+' : String(total);
  badge.classList.toggle('hidden', total === 0);
}

function clearStagedFile() {
  state.stagedFile = null;
  const bar = $('staged-file-bar');
  const info = $('staged-file-info');
  if (info) info.textContent = '';
  if (bar) bar.classList.add('hidden');
}

function stageFileForChat(file) {
  if (!file) return;
  state.stagedFile = file;
  const bar = $('staged-file-bar');
  const info = $('staged-file-info');
  const safety = assessAttachmentSafety({ filename: file.name, declaredMimeType: file.type || undefined });
  const sizeText = formatFileSize(file.size);
  if (info) {
    info.textContent = `📎 送信待ち: ${safety.sanitizedFilename}${sizeText ? ` (${sizeText})` : ''}${safety.risk === 'high' ? ' · ⚠ 要注意形式' : ''}`;
  }
  if (bar) bar.classList.remove('hidden');
  $('composer-input')?.focus?.();
}

let toastTimer = null;
function toast(msg, kind = 'ok') {
  const el = $('toast');
  el.textContent = msg;
  el.className = `toast ${kind}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3800);
}

let vaultSession = null;
// The exact ciphertext read on unlock (or written by this tab) is our revision.
// The timestamp alone cannot distinguish two writes in the same second.
let vaultRevision = null;
let storedVault = null;
let vaultWrites = Promise.resolve();
let onboardingBusy = false;
let composerSendInFlight = false;

function snapshot({ backup = false } = {}) {
  return {
    identity: state.identity,
    contacts: state.contacts,
    rosters: state.rosters,
    procedureTemplates: state.procedureTemplates,
    // Keep verifier secrets out of chat logs and portable backups.
    ...(!backup ? { mdocSessions: liveMdocSessions(state.mdocSessions) } : {}),
    messages: state.messages,
    pendingApprovals: state.pendingApprovals,
  };
}

function liveMdocSessions(sessions) {
  const now = Date.now() / 1000;
  return Object.fromEntries(Object.entries(sessions || {}).filter(([, session]) =>
    session?.verifier?.expires_at > now && !session.verifier.consumed));
}

function writeVault(payload, session, expectedVault) {
  const captured = captureVault(payload, session);
  const write = vaultWrites.catch(() => {}).then(async () => {
    const ordinaryWrite = expectedVault === undefined;
    if (ordinaryWrite && session !== vaultSession) throw new Error(VAULT_CONFLICT);
    const expected = ordinaryWrite ? vaultRevision : expectedVault;
    vaultRevision = await commitVault(captured, session, expected);
    storedVault = vaultRevision;
    vaultSession = session;
  });
  vaultWrites = write;
  return write;
}

function saveState({ reportError = true } = {}) {
  const write = vaultSession
    ? writeVault(snapshot(), vaultSession)
    : Promise.reject(new Error('Unlock the local vault to save changes.'));
  if (reportError) write.catch((error) => toast(error.message, 'err'));
  return write;
}

function readLegacyState() {
  const raw = localStorage.getItem(STORAGE_STATE);
  if (!raw) return null;
  const parsed = JSON.parse(raw);
  return parsed?.identity?.did ? parsed : null;
}

function parseLocalVault(raw) {
  try {
    const envelope = JSON.parse(raw);
    return envelope?.schema === 'sorane.send.wrapped-vault.v1' ? envelope : null;
  } catch {
    return null;
  }
}

function applySnapshot(parsed) {
  state.identity = parsed.identity;
  state.contacts = parsed.contacts || {};
  state.rosters = parsed.rosters && typeof parsed.rosters === 'object' ? parsed.rosters : {};
  if (Array.isArray(parsed.procedureTemplates)) {
    state.procedureTemplates = parsed.procedureTemplates;
  } else {
    const templates = new Map();
    for (const record of Object.values(state.rosters)) {
      const procedure = record?.procedure;
      if (!procedure?.template || typeof procedure.source !== 'string') continue;
      const { id, title, version } = procedure.template;
      templates.set(JSON.stringify([id, version]), { id, title, version, source: procedure.source });
    }
    state.procedureTemplates = [...templates.values()];
  }
  state.messages = parsed.messages || {};
  state.mdocSessions = liveMdocSessions(parsed.mdocSessions);
  state.pendingApprovals = Array.isArray(parsed.pendingApprovals) ? parsed.pendingApprovals : [];
  state.activePeer = null;
}

function loadState() {
  try {
    const idxRaw = localStorage.getItem(STORAGE_WALLET_INDEX);
    state.walletIndex = idxRaw && localStorage.getItem(STORAGE_WALLET_VAULT) ? JSON.parse(idxRaw) : [];
  } catch {
    state.walletIndex = [];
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
  const relayList = Array.isArray(relays) ? relays : [relays];
  for (const relay of relayList) {
    const url = typeof relay === 'string' ? relay : relay?.url;
    if (!url) continue;
    const apiBase = getRelayApiBase(url);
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
    const locked = storedVault !== null;
    const usesPassphrase = parseLocalVault(storedVault)?.kdf === 'pbkdf2-sha256';
    const pending = state.pendingContactLink;
    const contactNote = locked ? 'やり取りを開くにはロックを解除してください。' : 'やり取りを始めるために鍵を作成します。';
    $('onboard-contact-note').textContent = pending ? `「${pending.name}」さんとの${contactNote}` : '';
    $('onboard-contact-note').classList.toggle('hidden', !pending);
    $('btn-start').textContent = pending ? '鍵を作成してチャットを開く' : 'はじめる';
    if (!locked && localStorage.getItem(STORAGE_STATE)) $('btn-start').textContent = '既存アカウントを暗号化保護して移行';
    $('onboard-create').classList.toggle('hidden', locked);
    $('form-onboard-unlock').classList.toggle('hidden', !locked);
    $('onboard-unlock-passphrase-field').classList.toggle('hidden', !usesPassphrase);
    $('onboard-unlock-passphrase').disabled = !usesPassphrase;
    $('onboard-unlock-passphrase').required = usesPassphrase;
    $('btn-onboard-passkey').textContent = usesPassphrase ? 'ロックを解除' : 'パスキーでロックを解除';
    $('onboarding').classList.remove('hidden');
    $('app-shell').classList.add('hidden');
    $('btn-start').disabled = locked || onboardingBusy;
    return;
  }
  $('onboarding').classList.add('hidden');
  $('app-shell').classList.remove('hidden');

  const name = state.identity.displayName || 'S';
  $('me-avatar').textContent = name.slice(0, 1).toUpperCase();
  try {
    if (state.identity.did) {
      localStorage.setItem(STORAGE_PUBLIC_DID, JSON.stringify({
        did: state.identity.did,
        displayName: state.identity.displayName || '',
      }));
    }
  } catch {
    // ignore storage errors
  }
  $('settings-keyhash').value = state.identity.keyHash;
  $('settings-relay-url').value = state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
  const adminInput = $('settings-admin-contact');
  if (adminInput) adminInput.value = getAdminContactUri();
  $('settings-send-uri').value = formatSendUri({
    keyHash: state.identity.keyHash,
    did: state.identity.did,
    relays: [state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL],
    displayName: state.identity.displayName,
  });

  renderChatList();
  renderActiveChat();
  renderWallet();
  renderAgentManagement();
  if (state.activeMode !== 'roster') openProcedureTemplatesFromLink();
}

function renderChatList() {
  renderManagedEvents();
  const list = $('chat-list');
  const firstContact = Object.keys(state.contacts).length === 0;
  $('first-contact').classList.toggle('hidden', !firstContact);
  const q = ($('chat-search').value || '').trim().toLowerCase();
  list.innerHTML = '';

  // Always show built-in support/guide & system admin entries so the chat list is never a dead end
  if (!q || '使い方ガイド'.includes(q) || 'guide'.includes(q) || 'サポート'.includes(q) || '管理者'.includes(q)) {
    const secLabel = document.createElement('li');
    secLabel.className = 'chat-section-label';
    secLabel.textContent = 'サポート・質問';
    list.appendChild(secLabel);

    if (!q || '使い方ガイド'.includes(q) || 'guide'.includes(q) || 'サポート'.includes(q)) {
      const guideLi = document.createElement('li');
      const guideButton = document.createElement('button');
      guideButton.id = 'btn-guide-thread';
      guideButton.type = 'button';
      guideButton.className = `chat-item system-item${state.activeMode === 'ai' ? ' active' : ''}`;
      guideButton.setAttribute?.('aria-current', state.activeMode === 'ai' ? 'true' : 'false');
      guideButton.addEventListener('click', () => openGuide());
      const gAv = document.createElement('div');
      gAv.className = 'avatar guide-avatar';
      gAv.textContent = '🛡';
      const gMeta = document.createElement('div');
      gMeta.className = 'chat-meta';
      const gName = document.createElement('div');
      gName.className = 'chat-name';
      gName.textContent = '使い方ガイド（オフライン可）';
      const gPrev = document.createElement('div');
      gPrev.className = 'chat-preview';
      gPrev.textContent = 'ファイル送信や暗号化の仕組みを質問できます';
      gMeta.append(gName, gPrev);
      guideButton.append(gAv, gMeta);
      guideLi.appendChild(guideButton);
      list.appendChild(guideLi);
    }

    if (!q || 'システム管理者'.includes(q) || '管理者'.includes(q) || 'サポート'.includes(q)) {
      const hasAdmin = Boolean(getAdminContactUri());
      const adminLi = document.createElement('li');
      adminLi.className = 'chat-item system-item';
      adminLi.addEventListener('click', () => {
        openAdminContact().catch((err) => toast(err.message, 'err'));
      });
      const aAv = document.createElement('div');
      aAv.className = 'avatar admin-avatar';
      aAv.textContent = '🧑‍💼';
      const aMeta = document.createElement('div');
      aMeta.className = 'chat-meta';
      const aName = document.createElement('div');
      aName.className = 'chat-name';
      aName.textContent = 'システム管理者（お問い合わせ）';
      const aPrev = document.createElement('div');
      aPrev.className = 'chat-preview';
      aPrev.textContent = hasAdmin ? '暗号化チャットで直接質問できます' : '設定から組織の窓口を登録できます';
      aMeta.append(aName, aPrev);
      adminLi.append(aAv, aMeta);
      list.appendChild(adminLi);
    }
  }

  const peers = Object.values(state.contacts).filter((c) => {
    if (!q) return true;
    return (c.label || '').toLowerCase().includes(q) || c.alias.toLowerCase().includes(q);
  });

  if (firstContact) return;
  const peerLabel = document.createElement('li');
  peerLabel.className = 'chat-section-label';
  peerLabel.textContent = '連絡先';
  list.appendChild(peerLabel);

  if (peers.length === 0) {
    const li = document.createElement('li');
    li.className = 'muted small empty-list-note';
    li.textContent = '一致する連絡先がありません';
    list.appendChild(li);
    return;
  }

  for (const c of peers) {
    const msgs = state.messages[c.keyHash] || [];
    const last = msgs[msgs.length - 1];
    const display = c.label || c.alias;

    const li = document.createElement('li');
    li.className = `chat-item${state.activeMode === 'chat' && state.activePeer === c.keyHash ? ' active' : ''}`;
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
    if (!last) {
      prevEl.textContent = 'タップしてメッセージ・ファイルを送信';
    } else if (last.kind === 'oid4vp.request') {
      prevEl.textContent = last.fulfilled ? '✓ 証明書を提示しました' : '🪪 証明書提示リクエスト待機中';
    } else if (last.kind === 'oid4vp.response' && last.dir === 'in') {
      prevEl.textContent = verificationLabel(last);
    } else if (last.kind === KIND_SELECTIVE_DISCLOSURE) {
      const labels = Object.keys(last.disclosedClaims || {}).map(friendlyClaimLabel).join('・');
      prevEl.textContent = `🪪 自己申告（${labels}）`;
    } else if (last.attachment || last.fileMeta) {
      prevEl.textContent = `📎 ${last.attachment?.name || last.fileMeta?.name || last.text}`;
    } else {
      prevEl.textContent = last.text;
    }

    meta.append(nameEl, prevEl);
    li.append(avatar, meta);
    const unread = Number(state.unreadCounts?.[c.keyHash] || 0);
    if (unread > 0) {
      const ub = document.createElement('span');
      ub.className = 'unread-badge';
      ub.textContent = unread > 99 ? '99+' : String(unread);
      li.append(ub);
    }
    list.appendChild(li);
  }
  updateUnreadBadge();
}

function formatPeerTrustBadge(peer) {
  const seqSuffix = typeof peer.manifestSeq === 'number' ? ` · seq ${peer.manifestSeq}` : '';
  if (peer.manifest && (peer.trustLevel === 'idp_verified' || peer.trustLevel === 'vc_attested')) {
    const evidence = peer.trustLevel === 'idp_verified' ? 'Identity provider verified' : 'Credential verified';
    return { text: `🔒 ${evidence}${seqSuffix}`, className: 'trust-pill' };
  }
  if (peer.manifest) {
    return {
      text: peer.tofuPinned ? `🔒 Trust on first use (pinned${seqSuffix})` : `🔒 Trust on first use${seqSuffix}`,
      className: 'trust-pill',
    };
  }
  return { text: '⚠ Unverified key (manifest pending)', className: 'trust-pill trust-warn' };
}

function onlineFormLink(text) {
  const url = typeof text === 'string' ? URL.parse(text.trim()) : null;
  if (!url || ![location.origin, DEFAULT_PUBLIC_RELAY_URL].includes(url.origin)
    || url.pathname !== ONLINE_FORM_PAGE || url.search || url.username || url.password
    || !parseOnlineFormFragment(url.hash.slice(1))) return null;
  return url.href;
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

    if (m.kind === 'oid4vp.request') {
      const parsed = parseOid4vpRequestPayload(m.rawPayload || m.text);
      const wrap = document.createElement('div');
      wrap.className = 'cred-bubble-card';
      const title = document.createElement('strong');
      title.textContent = m.dir === 'out'
        ? (m.verificationRequested ? '📋 mdoc の提示を依頼しました（署名検証あり）' : '📋 証明書提示をリクエストしました')
        : '🪪 証明書提示リクエスト';
      wrap.appendChild(title);
      if (parsed.docType) {
        const dt = document.createElement('div');
        dt.className = 'small muted';
        dt.textContent = `種別: ${parsed.docType}`;
        wrap.appendChild(dt);
      }
      if (parsed.statutoryLawName || parsed.statutoryPurpose) {
        const legal = document.createElement('div');
        legal.className = 'small';
        legal.textContent = `法定利用目的: ${[parsed.statutoryLawName, parsed.statutoryPurpose].filter(Boolean).join(' / ')}`;
        wrap.appendChild(legal);
      }
      if (parsed.claims.length) {
        const chips = document.createElement('div');
        chips.className = 'cred-chips';
        for (const c of parsed.claims) {
          const span = document.createElement('span');
          span.className = `cred-chip${c.sensitive ? ' sensitive' : ''}`;
          span.textContent = `${c.sensitive ? '⚠ ' : ''}${c.label}`;
          chips.appendChild(span);
        }
        wrap.appendChild(chips);
      }
      if (m.dir === 'in') {
        if (m.fulfilled) {
          const done = document.createElement('div');
          done.className = 'small text-ok';
          done.textContent = '✓ 提示済み';
          wrap.appendChild(done);
        } else {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn primary small-btn';
          btn.textContent = 'ウォレットから選択して提示';
          btn.addEventListener('click', () => openSelectiveDisclosureModal(m).catch((err) => toast(err.message, 'err')));
          wrap.appendChild(btn);
        }
      }
      bubble.appendChild(wrap);
    } else if (m.kind === 'oid4vp.response' && m.dir === 'in') {
      const wrap = document.createElement('div');
      wrap.className = 'cred-bubble-card';
      const title = document.createElement('strong');
      title.textContent = verificationLabel(m);
      wrap.append(title);
      if (m.verifiedMdoc) {
        const detail = document.createElement('div');
        detail.className = 'small muted';
        detail.textContent = `${m.verifiedMdoc.docType} · 指定した IACA の SHA-256 ${m.verifiedMdoc.rootSha256} · 失効状態は未確認`;
        wrap.append(detail);
        for (const field of m.verifiedMdoc.fields) {
          const line = document.createElement('div');
          line.textContent = `${friendlyClaimLabel(field.name)}　${field.value}`;
          wrap.append(line);
        }
      }
      bubble.append(wrap);
    } else if (m.kind === KIND_SELECTIVE_DISCLOSURE) {
      const wrap = document.createElement('div');
      wrap.className = 'cred-bubble-card';
      const title = document.createElement('strong');
      title.textContent = m.dir === 'out' ? '🪪 自己申告の項目を送信しました' : '🪪 自己申告を受信しました（発行者署名なし）';
      wrap.appendChild(title);
      if (m.disclosureSource) {
        const src = document.createElement('div');
        src.className = 'small text-soft';
        src.textContent = `ソース: ${m.disclosureSource}`;
        wrap.appendChild(src);
      }
      const claims = m.disclosedClaims || {};
      const table = document.createElement('div');
      table.className = 'disclosure-table';
      for (const [k, v] of Object.entries(claims)) {
        const sensitive = isIndividualNumberClaim(k);
        const row = document.createElement('div');
        row.className = 'disclosure-row';
        const lbl = document.createElement('span');
        lbl.textContent = friendlyClaimLabel(k);
        const right = document.createElement('span');
        right.className = 'inline-reveal';
        const valEl = document.createElement('strong');
        let revealed = false;
        valEl.textContent = sensitive ? '•••• •••• ••••' : String(v);
        right.appendChild(valEl);
        if (sensitive) {
          const eye = document.createElement('button');
          eye.type = 'button';
          eye.className = 'btn small-btn';
          eye.textContent = '表示';
          eye.addEventListener('click', () => {
            revealed = !revealed;
            valEl.textContent = revealed ? formatMyNumberDigits(v) : '•••• •••• ••••';
            eye.textContent = revealed ? '隠す' : '表示';
          });
          right.appendChild(eye);
        }
        row.append(lbl, right);
        table.appendChild(row);
      }
      wrap.appendChild(table);
      bubble.appendChild(wrap);
    } else if (m.attachment || m.fileMeta) {
      const card = document.createElement('div');
      card.className = 'attachment-card';
      const fileName = m.attachment?.name || m.fileMeta?.name || m.text || 'attachment';
      const fileSize = m.attachment?.ref?.plain_size ?? m.fileMeta?.size ?? (m.attachment?.inline ? Math.floor((m.attachment.inline.length * 3) / 4) : null);
      const mimeType = m.attachment?.ref?.mime_type || m.fileMeta?.mimeType || '';
      const safety = assessAttachmentSafety({ filename: fileName, declaredMimeType: mimeType || undefined });

      const head = document.createElement('div');
      head.className = 'attachment-card-head';
      head.textContent = `📎 ${safety.sanitizedFilename || fileName}`;
      card.appendChild(head);

      const meta = document.createElement('div');
      meta.className = 'attachment-meta';
      if (fileSize !== null) {
        const sizeSpan = document.createElement('span');
        sizeSpan.textContent = formatFileSize(fileSize);
        meta.appendChild(sizeSpan);
      }
      const badge = document.createElement('span');
      badge.className = `attachment-badge ${safety.risk === 'high' ? 'risk-high' : 'risk-safe'}`;
      badge.textContent = safety.risk === 'high' ? '⚠ 要注意ファイル' : '🔒 E2EE';
      meta.appendChild(badge);
      card.appendChild(meta);
      bubble.appendChild(card);
    } else {
      const formUrl = onlineFormLink(m.text);
      if (formUrl) {
        const link = document.createElement('a');
        link.className = 'btn small-btn';
        link.href = formUrl;
        link.target = '_blank';
        link.rel = 'noopener';
        link.textContent = 'フォームに回答';
        bubble.appendChild(link);
      } else {
        const body = document.createElement('div');
        body.textContent = m.text;
        bubble.appendChild(body);
      }
    }

    const time = document.createElement('div');
    time.className = 'msg-time';
    time.textContent = formatTime(m.ts);
    bubble.appendChild(time);

    if (m.dir === 'in' && m.attachment) {
      const save = document.createElement('button');
      save.type = 'button';
      save.className = 'btn primary small-btn';
      save.textContent = '安全に保存';
      save.addEventListener('click', async () => {
        save.disabled = true;
        try {
          await saveAttachment(m.attachment);
          toast('ファイルを保存しました');
        } catch (error) {
          if (error.name !== 'AbortError') toast(error.message, 'err');
        } finally {
          save.disabled = false;
        }
      });
      bubble.appendChild(save);
      if (classifyPreviewKind({ filename: m.attachment.name, mimeType: m.attachment.ref?.mime_type })) {
        const previewBtn = document.createElement('button');
        previewBtn.type = 'button';
        previewBtn.className = 'btn small-btn';
        previewBtn.textContent = '👁 プレビュー';
        previewBtn.title = 'ブラウザ内 WASM でローカル閲覧（サーバー送信なし）';
        previewBtn.addEventListener('click', () => {
          openAttachmentPreviewModal(m.attachment).catch((error) => toast(error.message, 'err'));
        });
        bubble.appendChild(previewBtn);
      }
    }

    if (m.id && HEX_SHA256_RE.test(m.id)) {
      const receiptBtn = document.createElement('button');
      receiptBtn.type = 'button';
      receiptBtn.className = 'btn small-btn';
      receiptBtn.textContent = '🧾 証跡';
      receiptBtn.title = '3層 PQC 受領証（受付・引渡・受領確認）の検証と証跡バンドル出力';
      receiptBtn.addEventListener('click', () => {
        openReceiptEvidenceModal(m, peer).catch((error) => toast(error.message, 'err'));
      });
      bubble.appendChild(receiptBtn);
    }

    if (m.dir === 'in') {
      const reportBtn = document.createElement('button');
      reportBtn.type = 'button';
      reportBtn.className = 'btn small-btn';
      reportBtn.textContent = '報告';
      reportBtn.title = 'このメッセージについて署名付きE2EE不適切報告を送信します';
      reportBtn.addEventListener('click', async () => {
        reportBtn.disabled = true;
        try {
          await reportMessage(m, peer);
        } catch (error) {
          toast(error.message, 'err');
        } finally {
          reportBtn.disabled = false;
        }
      });
      bubble.appendChild(reportBtn);
    }
    box.appendChild(bubble);
  }
  box.scrollTop = box.scrollHeight;
}

function openChat(keyHash) {
  if (state.activePeer !== keyHash) clearStagedFile();
  state.activePeer = keyHash;
  if (state.unreadCounts?.[keyHash]) {
    delete state.unreadCounts[keyHash];
    updateUnreadBadge();
  }
  setWorkspaceMode('chat');
}

function openHome() {
  state.activePeer = null;
  clearStagedFile();
  setWorkspaceMode('chat');
}

async function startNewAccount() {
  if ((await readVault()).raw !== null) throw new Error('Unlock the existing account.');
  const legacy = readLegacyState();
  if (legacy) {
    await initializeVault(legacy);
    renderShell();
    toast('Account and history migrated to the encrypted vault');
    showPendingContact();
    return;
  }
  const displayName = $('onboard-name').value.trim() || 'Sorane User';
  const relayUrl = $('onboard-relay-url')?.value.trim() || DEFAULT_PUBLIC_RELAY_URL;
  const relay = validateSafeHttpsUrl(relayUrl);
  if (relay.search || relay.hash) throw new Error('Relay URL must not contain a query or fragment');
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
    relays: [{ priority: 1, url: getRelayApiBase(relayUrl), provider: 'cloudflare' }],
    seq: 1,
  });

  await initializeVault({ identity: { displayName, relayUrl, signing, encryption, did, keyHash, manifest } });

  try {
    await publishManifest(state.identity);
    renderShell();
    toast('Your identity is ready');
  } catch {
    renderShell();
    if (state.pendingContactLink) {
      showPendingContact();
      throw new Error('Your keys were created, but publication failed. Retry to open the chat.');
    }
    toast('Keys created. You can publish them later from Settings.');
    return;
  }
  if (state.pendingContactLink) {
    const pending = state.pendingContactLink;
    try {
      await addContactForChat(pending.uri, '', true, () => state.pendingContactLink === pending);
    } catch (error) {
      showPendingContact();
      throw error;
    }
  }
}

function pinContact({ keyHash, did, alias, label, relays, manifest, trustLevel }, persist = true) {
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
  if (persist) return saveState();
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
  return { did, keyHash, relays, manifest, trustLevel: 'self_asserted' };
}

function parseBrowserContactLink(value) {
  if (value.length > 8192) throw new Error('This contact link is too long.');
  const uri = new URLSearchParams(value).get('contact');
  if (!uri) throw new Error('This contact link is incomplete.');
  const parsed = parseSendUri(uri);
  if (!parsed.did) throw new Error('This contact link is missing its recipient key.');
  return { uri, name: parsed.displayName?.trim().slice(0, 80) || 'this contact' };
}

function readPendingContact() {
  const fragment = location.hash?.slice(1);
  state.pendingContactLink = null;
  if (!fragment || !new URLSearchParams(fragment).has('contact')) return;
  state.pendingContactLink = parseBrowserContactLink(fragment);
}

function clearPendingContact() {
  if (!state.pendingContactLink) return;
  state.pendingContactLink = null;
  history.replaceState(history.state, '', location.pathname + location.search);
}

function openNewChat(pending = null) {
  $('new-chat-title').textContent = pending ? `Chat with ${pending.name}` : 'New chat';
  $('new-chat-help').textContent = pending
    ? 'Continue if you received this link from the person you intend to contact.'
    : 'Paste a Send link, verified alias, or account address.';
  $('new-peer-query').value = pending?.uri || '';
  $('new-peer-label').value = '';
  $('new-peer-query').readOnly = Boolean(pending);
  const modal = $('modal-new-chat');
  if (!modal.open) modal.showModal();
}

function showPendingContact() {
  if (state.identity && state.pendingContactLink) openNewChat(state.pendingContactLink);
}

async function shareContactLink(button) {
  const identity = state.identity;
  if (!identity) return;
  button.disabled = true;
  try {
    const relay = identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
    if (!await fetchManifest(relay, identity.keyHash)) await republishManifest();
    if (state.identity?.did !== identity.did) return;
    const url = new URL(location.pathname, location.origin);
    url.hash = new URLSearchParams({ contact: $('settings-send-uri').value }).toString();
    $('invite-contact-url').value = url.href;
    $('modal-settings').close();
    $('modal-invite-contact').showModal();
  } finally {
    button.disabled = false;
  }
}

async function resolveNewChat(e) {
  e.preventDefault();
  let query = $('new-peer-query').value.trim();
  const label = $('new-peer-label').value.trim();
  if (!query) return;
  let requireManifest = $('new-peer-query').readOnly;
  const button = $('btn-confirm-new-chat');
  const modal = $('modal-new-chat');
  const enteredQuery = $('new-peer-query').value;
  const stillConfirming = () => modal.open && $('new-peer-query').value === enteredQuery;
  if (button.disabled) return;
  button.disabled = true;
  try {
    if (query.startsWith('https://')) {
      const url = new URL(query);
      if (url.origin !== location.origin || url.pathname !== location.pathname) {
        throw new Error('Paste a contact link from this soraneSend site.');
      }
      query = parseBrowserContactLink(url.hash.slice(1)).uri;
      requireManifest = true;
    }
    if (requireManifest) {
      const identity = state.identity;
      const relay = identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
      if (!await fetchManifest(relay, identity.keyHash)) await republishManifest();
    }
    if (stillConfirming()) await addContactForChat(query, label, requireManifest, stillConfirming);
  } finally {
    button.disabled = false;
  }
}

async function addContactForChat(query, label, requireManifest = false, stillConfirming = () => true) {
  const identity = state.identity;

  let contact;
  if (query.toLowerCase() === 'self' && state.identity) {
    contact = {
      keyHash: state.identity.keyHash,
      did: state.identity.did,
      alias: `self:${state.identity.keyHash.slice(0, 10)}`,
      label: label || `${state.identity.displayName || '自分'} (自分)`,
      relays: [{ priority: 1, url: state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL, provider: 'cloudflare' }],
      manifest: state.identity.manifest,
    };
  } else if (query.startsWith('send://v1/')) {
    const parsed = parseSendUri(query);
    if (!parsed.did) throw new Error('The send:// link is missing a DID');
    const kh = await keyHashFromDid(parsed.did);
    if (kh !== parsed.keyHash) throw new Error('The link key hash does not match');
    if (requireManifest && kh === identity?.keyHash) throw new Error('This is your own contact link.');
    const relays = (parsed.relays.length ? parsed.relays : [DEFAULT_PUBLIC_RELAY_URL]).map((url, idx) => ({
      priority: idx + 1,
      url,
      provider: 'cloudflare',
    }));
    if (requireManifest) {
      for (const relay of relays) {
        const url = validateSafeHttpsUrl(relay.url);
        if (url.search || url.hash) throw new Error('The contact link contains an invalid relay URL.');
      }
    }
    const manifest = await fetchManifest(relays, kh);
    if (requireManifest && !manifest) throw new Error('This contact is not reachable yet. Check the link and try again.');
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
  } else if (/^(google:(email|hd):|corp:jp:|oidc:sub:|digital-auth:sub:|gbizid:)/.test(query)) {
    const alias = normalizeQueryToAliasKey(query);
    if (!alias) throw new Error('Enter a valid verified alias.');
    const vault = createAliasVaultStore(null);
    const pinned = Object.values(state.contacts).find((entry) => entry.alias === alias && entry.manifest);
    if (pinned) {
      vault.pin({
        aliasKey: alias, did: pinned.did, manifest: pinned.manifest, trustLevel: pinned.trustLevel,
        verifiedName: pinned.label, cachedAt: Date.now(), pinned: true, source: 'relay',
      });
    }
    const resolved = await resolveAliasWithVaultCache(alias, {
      vault,
      forceRefresh: true,
      relayUrls: [getRelayApiBase(identity.relayUrl)],
      fetchImpl: (url, options) => fetch(url, { ...options, redirect: 'error' }),
    });
    if (!resolved || (resolved.trustLevel !== 'idp_verified' && resolved.trustLevel !== 'vc_attested')) {
      throw new Error('This alias could not be verified at your Send relay.');
    }
    for (const relay of resolved.manifest.relays) validateSafeHttpsUrl(relay.url);
    contact = {
      keyHash: await keyHashFromDid(resolved.did),
      did: resolved.did,
      alias,
      label: label || resolved.verifiedName,
      relays: resolved.manifest.relays,
      manifest: resolved.manifest,
      trustLevel: resolved.trustLevel,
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
    throw new Error('Enter a Send link, verified alias, acct:user@domain, web:domain, or self');
  }

  if (!stillConfirming() || state.identity?.did !== identity?.did) return;
  const existing = state.contacts[contact.keyHash];
  if (requireManifest && existing) {
    await pinContact({ ...contact, alias: existing.alias, label: label || existing.label || contact.label, trustLevel: existing.trustLevel });
  } else {
    await pinContact(contact);
  }
  if (state.pendingContactLink?.uri === query) clearPendingContact();
  $('new-peer-query').value = '';
  $('new-peer-label').value = '';
  $('modal-new-chat').close();
  openChat(contact.keyHash);
  toast('Contact added');
}

function storageContext(identity) {
  return {
    relay: { priority: 1, url: getRelayApiBase(identity.relayUrl), provider: /** @type {const} */ ('custom') },
    auth: { rootPrivateJwk: identity.signing.privateJwk, rootPublicJwk: identity.signing.publicJwk },
  };
}

async function refreshStorageBuckets() {
  if (!state.identity) return;
  const { relay, auth } = storageContext(state.identity);
  const { buckets, default_id } = await requestStorageBuckets(relay, { method: 'GET' }, { auth });
  const chooser = $('composer-storage');
  const selected = chooser.value;
  chooser.replaceChildren(new Option('標準ストレージ', ''));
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
  const activeBuckets = buckets.filter((item) => item.active);
  for (const profile of activeBuckets) {
    chooser.add(new Option(profile.label, profile.id));
    const row = document.createElement('div');
    const title = document.createElement('p');
    title.textContent = `${profile.label} · ${profile.maxFileBytes / 1_000_000_000} GB`;
    row.append(title);
    if (profile.id === default_id) {
      row.append(button('既定を解除', () => mutate('PATCH', null)));
    } else {
      row.append(button('既定に設定', () => mutate('PATCH', profile.id)));
    }
    row.append(button('無効化', () => mutate('DELETE', profile.id)));
    list.append(row);
  }
  chooser.classList.toggle('hidden', activeBuckets.length === 0);
  if ([...chooser.options].some((option) => option.value === selected)) chooser.value = selected;
}

async function defaultAttachmentStorage(relay, auth) {
  try {
    const { default_id } = await requestStorageBuckets(relay, { method: 'GET' }, { auth });
    return default_id ?? undefined;
  } catch (error) {
    if (error instanceof StorageBucketRequestError && [404, 501].includes(error.status)) return undefined;
    throw error;
  }
}

async function sendAttachment(file, identity, peer, manifest, storageBucketId) {
  const statusEl = $('upload-status');
  const sizeLabel = formatFileSize(file.size);
  if (statusEl) {
    statusEl.textContent = `🔒 暗号化して送信中: ${file.name}${sizeLabel ? ` (${sizeLabel})` : ''} ...`;
    statusEl.classList.remove('hidden');
  }
  try {
    const { relay, auth } = storageContext(identity);
    const primary = [...manifest.relays].sort((a, b) => a.priority - b.priority)[0];
    if (!primary || getRelayApiBase(primary.url) !== relay.url) {
      throw new Error('Choose the recipient’s relay before sending an attachment');
    }
    const { result, blobRef } = await sealAndDeliverDocumentAuto({
      senderPrivateJwk: auth.rootPrivateJwk,
      senderPublicJwk: auth.rootPublicJwk,
      recipientManifest: manifest,
      docId: crypto.randomUUID(),
      source: file,
      filename: file.name,
      mimeType: file.type || 'application/octet-stream',
      storageBucketId: storageBucketId ?? await defaultAttachmentStorage(relay, auth),
    });
    if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');
    if (state.identity !== identity) return;
    (state.messages[peer.keyHash] ||= []).push({
      id: result.envelopeId,
      dir: 'out',
      text: file.name,
      fileMeta: {
        name: file.name,
        size: file.size,
        mimeType: file.type || 'application/octet-stream',
        ...(blobRef?.plain_sha256 ? { docSha256: blobRef.plain_sha256 } : {}),
      },
      ts: Date.now(),
    });
    saveState();
    renderChatList();
    renderActiveChat();
  } finally {
    if (statusEl) {
      statusEl.textContent = '';
      statusEl.classList.add('hidden');
    }
  }
}

function attachmentFileName(name) {
  return sanitizeAttachmentFilename(name).sanitized;
}

function confirmRiskyAttachment(assessment) {
  if (assessment.risk !== 'high') return true;
  if (typeof window.confirm !== 'function') return false;
  const detail = assessment.reasons.join(', ');
  return window.confirm(
    `セキュリティ警告:「${assessment.sanitizedFilename}」は高リスクと判定されました（${detail}）。\n`
    + 'soraneSend はエンドツーエンド暗号化を使用しているため、サーバー側でマルウェア検査を行えません。\n'
    + '送信元を信頼できる場合のみ保存してください。このまま保存しますか？',
  );
}

async function saveAttachment(attachment) {
  const identity = state.identity;
  if (!identity) return;
  const { relay, auth } = storageContext(identity);
  const preAssessment = assessAttachmentSafety({
    filename: attachment.name || 'attachment.bin',
    declaredMimeType: attachment.ref?.mime_type,
  });
  if (!confirmRiskyAttachment(preAssessment)) throw new DOMException('Cancelled by user', 'AbortError');
  const filename = preAssessment.sanitizedFilename;
  let highRiskConfirmed = preAssessment.risk === 'high';
  const write = async (output) => {
    if (attachment.ref) {
      return downloadBlobToWritable([relay], attachment.ref, attachment.docId, output, {
        auth,
        onBeforeSaveScan: ({ assessment }) => {
          if (assessment.risk === 'high' && !highRiskConfirmed) {
            highRiskConfirmed = confirmRiskyAttachment(assessment);
            if (!highRiskConfirmed) {
              return { allowed: false, reason: 'User declined saving high-risk attachment after magic-byte inspection' };
            }
          }
          return { allowed: true };
        },
      });
    }
    const writer = output.getWriter();
    try {
      const data = Uint8Array.from(atob(attachment.inline.replace(/-/g, '+').replace(/_/g, '/')), (char) => char.charCodeAt(0));
      const postAssessment = assessAttachmentSafety({
        filename,
        headBytes: data.subarray(0, Math.min(data.length, 512)),
      });
      if (postAssessment.risk === 'high' && !highRiskConfirmed && !confirmRiskyAttachment(postAssessment)) {
        throw new DOMException('Cancelled by user', 'AbortError');
      }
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
  if (!attachment.ref || attachment.ref.size <= MAX_BUFFERED_ATTACHMENT_DOWNLOAD_BYTES) {
    const chunks = [];
    await write(new WritableStream({ write(chunk) { chunks.push(chunk); } }));
    downloadFile(new Blob(chunks, { type: 'application/octet-stream' }), filename);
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
  const identity = state.identity;
  const peer = state.contacts[state.activePeer];
  if (composerSendInFlight || !identity || !peer) return;
  ensureUnlockedPrivateKeys();
  const composer = $('composer-input');
  const draft = composer.value;
  const message = draft.trim();
  const staged = state.stagedFile;
  if (!message && !staged) return;
  const storageBucketId = $('composer-storage').value || undefined;

  composerSendInFlight = true;
  $('btn-send').disabled = true;
  try {
    const manifest = await ensurePeerManifest(peer);
    if (state.identity !== identity || state.activePeer !== peer.keyHash) return;
    if (message) {
      const sealed = await sealDeliveryEnvelope({
        senderPrivateJwk: identity.signing.privateJwk,
        senderPublicJwk: identity.signing.publicJwk,
        senderDid: identity.did,
        recipientManifest: manifest,
        docId: crypto.randomUUID(),
        contentType: 'application/json',
        payload: { kind: 'text', body: { type: 'text', text: message } },
      });
      if (state.identity !== identity || state.activePeer !== peer.keyHash) return;
      const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
      if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');
      if (state.identity !== identity) return;
      (state.messages[peer.keyHash] ||= []).push({ id: result.envelopeId, dir: 'out', text: message, ts: Date.now() });
      await saveState();
      if (state.activePeer === peer.keyHash && composer.value === draft) composer.value = '';
      renderChatList();
      renderActiveChat();
    }

    if (staged && state.identity === identity && state.activePeer === peer.keyHash && state.stagedFile === staged) {
      $('btn-attach').disabled = true;
      $('btn-clear-staged-file').disabled = true;
      try {
        await sendAttachment(staged, identity, peer, manifest, storageBucketId);
        if (state.stagedFile === staged) clearStagedFile();
        if (state.identity === identity) toast('ファイルを暗号化送信しました');
      } finally {
        $('btn-attach').disabled = false;
        $('btn-clear-staged-file').disabled = false;
      }
    }
  } finally {
    composerSendInFlight = false;
    $('btn-send').disabled = false;
  }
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

async function ackProcessedEnvelopes(apiBase, processedItems) {
  const byId = new Map();
  for (const entry of processedItems) {
    const id = typeof entry === 'string' ? entry : entry?.envelopeId;
    if (typeof id === 'string' && HEX_SHA256_RE.test(id) && !byId.has(id)) {
      byId.set(id, typeof entry === 'string' ? { envelopeId: id } : entry);
    }
  }
  const entries = Array.from(byId.values());
  for (let i = 0; i < entries.length; i += 50) {
    const batch = entries.slice(i, i + 50);
    const recipientReceipts = {};
    const ackMs = Date.now();
    for (const item of batch) {
      recipientReceipts[item.envelopeId] = await issueDeliveryReceiptCredential({
        receiptType: 'RecipientReceiptCredential',
        subject: buildRecipientReceiptSubject({
          recipientDid: state.identity.did,
          envelopeId: item.envelopeId,
          verifiedAtMs: ackMs,
          senderDid: item.senderDid,
          docSha256: item.docSha256,
        }),
        issuerPrivateJwk: state.identity.signing.privateJwk,
        issuerPublicJwk: state.identity.signing.publicJwk,
        issuedAtMs: ackMs,
      });
    }
    const headers = await buildChallengeHeaders(
      state.identity.signing.privateJwk,
      state.identity.signing.publicJwk,
      apiBase,
    );
    const res = await fetch(`${apiBase}/inbox/ack`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...headers },
      body: JSON.stringify({
        envelope_ids: batch.map((item) => item.envelopeId),
        recipient_receipts: recipientReceipts,
      }),
    });
    if (!res.ok) throw new Error(`Inbox ACK failed (${res.status})`);
  }
}

let activeReceiptContext = null;
let activeReceiptBundle = null;
let activeReceiptReport = null;

async function refreshReceiptEvidence() {
  const ctx = activeReceiptContext;
  if (!ctx || !state.identity) return;
  const summaryEl = $('receipt-evidence-summary');
  const layersEl = $('receipt-evidence-layers');
  const dlBtn = $('btn-download-receipt-bundle');
  const mdBtn = $('btn-download-receipt-markdown');
  const prevBtn = $('btn-preview-receipt-markdown');
  const profileName = $('receipt-verify-profile')?.value || 'gov-pqc-2027';

  if (summaryEl) summaryEl.textContent = 'リレーから3層受領証を取得・検証中...';
  if (layersEl) layersEl.textContent = '';
  if (dlBtn) dlBtn.disabled = true;
  if (mdBtn) mdBtn.disabled = true;
  if (prevBtn) prevBtn.disabled = true;
  activeReceiptBundle = null;
  activeReceiptReport = null;

  const identity = state.identity;
  const apiBase = getRelayApiBase(ctx.relayUrl || identity.relayUrl);
  const issuerRes = await fetch(`${apiBase}/receipt-issuer`);
  if (!issuerRes.ok) throw new Error(`Failed to fetch /receipt-issuer (${issuerRes.status})`);
  const { issuer: relayIssuerDid } = await issuerRes.json();
  const rawReceipts = await fetchDeliveryReceipts(
    { priority: 1, url: apiBase, provider: 'custom' },
    ctx.envelopeId,
    { rootPrivateJwk: identity.signing.privateJwk, rootPublicJwk: identity.signing.publicJwk },
    fetch,
    ctx.recipientBucket,
  );
  const expectedRecipientDid = ctx.dir === 'out' ? ctx.peerDid : identity.did;
  const bundle = buildReceiptEvidenceBundle({
    envelopeId: ctx.envelopeId,
    relayBase: apiBase,
    relayIssuerDid,
    senderDid: ctx.dir === 'out' ? identity.did : ctx.peerDid,
    recipientDid: expectedRecipientDid,
    docSha256: ctx.docSha256,
    profile: profileName,
    submissionReceipt: rawReceipts.submission_receipt,
    deliveryReceipt: rawReceipts.delivery_receipt,
    recipientReceipt: rawReceipts.recipient_receipt,
  });
  const report = await verifyReceiptEvidenceBundle(bundle, {
    profileName,
    pinnedRelayIssuerDid: relayIssuerDid,
    expectedRecipientDid,
    expectedDocSha256: ctx.docSha256 || undefined,
  });

  const verifiedCount = report.layers.filter((r) => r.verified).length;
  if (summaryEl) {
    summaryEl.textContent = report.allThreeLayersVerified
      ? `✅ 3層すべての PQC 受領証を検証済み（${report.profile}）`
      : `⚠ ${verifiedCount}/3 層を検証済み（${report.profile}）`;
  }
  if (layersEl) {
    layersEl.textContent = '';
    for (const r of report.layers) {
      const card = document.createElement('div');
      card.className = 'cred-bubble-card mt-sm';
      const head = document.createElement('strong');
      head.textContent = `${r.verified ? '✅' : r.present ? '❌' : '⏳'} ${r.label}`;
      const detail = document.createElement('div');
      detail.className = 'small muted';
      detail.textContent = r.verified
        ? [
          `alg: ${r.alg || 'unknown'}`,
          `validFrom: ${r.validFrom}`,
          r.receiptLevel ? `level: ${r.receiptLevel}` : null,
          r.docSha256 ? `doc_sha256: ${r.docSha256.slice(0, 16)}…` : null,
          r.tsVerified ? `TSA: ${r.tsGenTime || 'verified'}` : null,
        ].filter(Boolean).join(' · ')
        : (r.error || '未検証');
      card.append(head, detail);
      layersEl.appendChild(card);
    }
  }
  activeReceiptBundle = bundle;
  activeReceiptReport = report;
  if (dlBtn) dlBtn.disabled = false;
  if (mdBtn) mdBtn.disabled = false;
  if (prevBtn) prevBtn.disabled = false;
}

async function openReceiptEvidenceModal(msg, peer) {
  const modal = $('modal-receipt-evidence');
  if (!modal) return;
  const peerRelay = peer?.relays?.[0]?.url || state.identity?.relayUrl;
  activeReceiptContext = {
    envelopeId: msg.id,
    dir: msg.dir,
    peerDid: peer?.did || null,
    recipientBucket: msg.dir === 'out' ? peer?.keyHash : undefined,
    docSha256: msg.fileMeta?.docSha256 || msg.attachment?.ref?.plain_sha256 || null,
    relayUrl: msg.dir === 'out' ? peerRelay : state.identity?.relayUrl,
  };
  const eidEl = $('receipt-envelope-id');
  if (eidEl) eidEl.textContent = msg.id;
  if (!modal.open) modal.showModal();
  await refreshReceiptEvidence();
}

let activePreviewResult = null;
let activePreviewSource = null;

function applyBadgeTone(el, tone) {
  if (!el) return;
  el.classList.remove('tone-ok', 'tone-warn', 'tone-danger');
  if (tone) el.classList.add(tone);
}

async function readAttachmentBytes(attachment) {
  const identity = state.identity;
  if (!identity) throw new Error('Account not unlocked');
  if (attachment.ref) {
    if (attachment.ref.plain_size > MAX_PREVIEW_ATTACHMENT_BYTES) {
      throw new Error('ファイルサイズがローカルプレビュー上限 (16 MiB) を超えています');
    }
    const { relay, auth } = storageContext(identity);
    const chunks = [];
    await downloadBlobToWritable([relay], attachment.ref, attachment.docId, new WritableStream({
      write(chunk) { chunks.push(chunk instanceof Uint8Array ? chunk : new Uint8Array(chunk)); },
    }), { auth });
    const total = chunks.reduce((n, c) => n + c.byteLength, 0);
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { out.set(c, off); off += c.byteLength; }
    return out;
  }
  return Uint8Array.from(atob(attachment.inline.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0));
}

const bunsenFontProvider = createBunsenFontProvider();
let previewBunsenEnabled = false;
let activePreviewHtmlMode = 'doc';

async function renderActivePreviewFrame() {
  const frame = $('preview-sandbox-frame');
  const fontBadge = $('preview-font-badge');
  const bunsenBtn = $('btn-preview-toggle-bunsen');
  if (!activePreviewResult || !frame) return;
  const baseHtml = activePreviewHtmlMode === 'form' && activePreviewResult.formHtml
    ? activePreviewResult.formHtml
    : activePreviewResult.sandboxHtml;
  const coverage = extractDocumentFontCoverage(baseHtml, { isHtml: true });
  const ivsCount = coverage.ivs_analysis.total_occurrences;
  if (bunsenBtn) {
    bunsenBtn.classList.toggle('primary', previewBunsenEnabled);
  }
  if (previewBunsenEnabled) {
    const resolved = await bunsenFontProvider.resolveCssForHtml(baseHtml);
    frame.srcdoc = injectFontCssIntoSandboxedHtml(baseHtml, resolved.css, resolved.usesDataFont);
    if (fontBadge) {
      fontBadge.hidden = false;
      const modeLabel = resolved.mode === 'local-file'
        ? 'ローカル読込'
        : resolved.mode === 'embedded'
          ? '埋込'
          : resolved.mode === 'dynamic-subset-proxy'
            ? '動的サブセット'
            : resolved.mode === 'static-woff2-bundle'
              ? '静的チャンク'
              : 'システム';
      fontBadge.textContent = `文選明朝 (${modeLabel}) · IVS/外字 ${ivsCount} 件`;
    }
    return;
  }
  frame.srcdoc = baseHtml;
  if (fontBadge) {
    fontBadge.hidden = ivsCount === 0;
    fontBadge.textContent = ivsCount > 0 ? `IVS/外字 ${ivsCount} 件（文選明朝推奨）` : '';
  }
}

function showPreviewResult(result, source = null) {
  activePreviewResult = result;
  activePreviewSource = source;
  activePreviewHtmlMode = 'doc';
  const modal = $('modal-attachment-preview');
  const titleEl = $('modal-preview-title');
  const statusEl = $('preview-status');
  const engineEl = $('preview-engine-badge');
  const fmtEl = $('preview-format-badge');
  const secEl = $('preview-security-badge');
  const cdrEl = $('preview-cdr-badge');
  const sigEl = $('preview-signature-badge');
  const barEl = $('preview-mode-bar');
  const formBtn = $('btn-preview-mode-form');
  const jsonBtn = $('btn-preview-mode-json');
  const printBtn = $('btn-preview-save-printable');
  const disarmBtn = $('btn-preview-save-disarmed');
  const frame = $('preview-sandbox-frame');
  if (titleEl) titleEl.textContent = `ローカルプレビュー: ${result.title}`;
  if (engineEl) engineEl.textContent = result.engine;
  if (fmtEl) { fmtEl.hidden = !result.formatName; fmtEl.textContent = result.formatName || ''; }
  if (secEl) {
    secEl.hidden = !result.securityAudit;
    secEl.textContent = result.securityAudit?.label || '';
    // Align with soraneMark v0.13.1: static security audit findings are surfaced as caution
    // (`tone-warn`); red (`tone-danger`) is reserved strictly for signature/authenticity failure.
    applyBadgeTone(
      secEl,
      !result.securityAudit
        ? ''
        : result.securityAudit.safe
          ? 'tone-ok'
          : 'tone-warn',
    );
  }
  if (cdrEl) {
    cdrEl.hidden = !result.cdr;
    cdrEl.textContent = result.cdr?.label || '';
    applyBadgeTone(
      cdrEl,
      !result.cdr
        ? ''
        : result.cdr.signatureInvalidated || !result.cdr.outputSafe || result.cdr.strippedCount > 0 || result.cdr.rewrittenCount > 0
          ? 'tone-warn'
          : 'tone-ok',
    );
  }
  if (sigEl) {
    sigEl.hidden = !result.signatures;
    sigEl.textContent = result.signatures?.label || '';
    applyBadgeTone(
      sigEl,
      !result.signatures || !result.signatures.present
        ? ''
        : result.signatures.allValid
          ? 'tone-ok'
          : 'tone-danger',
    );
  }
  if (statusEl) statusEl.textContent = result.notice || '✅ ブラウザ内で復号・解析が完了しました（外部送信なし）';
  if (barEl) barEl.hidden = false;
  if (formBtn) formBtn.hidden = !result.formHtml;
  if (jsonBtn) jsonBtn.hidden = !result.structuredJson;
  if (printBtn) printBtn.hidden = !result.printableHtml;
  if (disarmBtn) {
    const canDisarm = Boolean(
      source?.bytes
      && result.kind === 'gov-xml'
      && result.wasmLoaded
      && result.formatId !== 'pdf'
      && !result.securityAudit?.blockedByStrictParser,
    );
    disarmBtn.hidden = !canDisarm;
  }
  if (frame) {
    void renderActivePreviewFrame().catch((err) => {
      toast(err instanceof Error ? err.message : 'フォント適用に失敗しました', 'err');
    });
  }
  if (modal && !modal.open) modal.showModal();
}

async function openAttachmentPreviewModal(attachment) {
  const modal = $('modal-attachment-preview');
  const statusEl = $('preview-status');
  const frame = $('preview-sandbox-frame');
  if (statusEl) statusEl.textContent = 'E2EE 添付をメモリ内で復号・WASM 解析中...';
  if (frame) frame.srcdoc = '';
  if (modal && !modal.open) modal.showModal();
  const bytes = await readAttachmentBytes(attachment);
  const kind = classifyPreviewKind({ filename: attachment.name, mimeType: attachment.ref?.mime_type, bytes });
  const filename = attachment.name || (kind === 'markdown' ? 'document.md' : 'document.xml');
  const result = kind === 'markdown'
    ? await previewMarkdownAttachment(bytes, filename)
    : await previewGovXmlAttachment(bytes, filename);
  showPreviewResult(result, kind === 'gov-xml' ? { bytes, filename } : null);
}

async function checkInbox(quiet = false) {
  if (state.inboxSyncInFlight) return;
  state.inboxSyncInFlight = true;
  try {
    await syncInbox(quiet);
  } catch (error) {
    if (!quiet) toast(error.message, 'err');
  } finally {
    state.inboxSyncInFlight = false;
  }
}

function checkForFirstMessage() {
  if (document.visibilityState !== 'visible') return;
  if (state.identity?.signing?.privateJwk && state.identity?.encryption?.privateJwk) checkInbox(true);
}

function verificationLabel(message) {
  if (message.verifiedMdoc) return 'mdoc の発行者署名と端末署名を検証済み';
  if (message.verificationFailed) return 'mdoc の検証に失敗しました';
  return '証明書の応答を受信しました（未検証）';
}

async function checkMdocReply(rawPayload, senderDid, identity) {
  let reply;
  try { reply = JSON.parse(rawPayload); } catch { return {}; }
  const id = reply?.in_reply_to;
  if (typeof id !== 'string' || !Object.hasOwn(state.mdocSessions, id)) return {};
  const session = state.mdocSessions[id];
  if (session.verifier.expected_holder_did !== senderDid || session.verifier.verifier_did !== identity.did) return {};
  // The verifier mutates its session. Concurrent vault snapshots must retain the
  // key until the matching response is ready to be persisted alongside its removal.
  try {
    const verifiedMdoc = await consumeChatMdocResponse(structuredClone(session), senderDid, reply.credential_json);
    return { id, result: { verifiedMdoc } };
  } catch {
    return { id, result: { verificationFailed: true } };
  }
}

async function syncInbox(quiet = false) {
  const identity = state.identity;
  if (!identity) return;
  ensureUnlockedPrivateKeys();
  const apiBase = getRelayApiBase(identity.relayUrl);

  const MAX_INBOX_PAGES = 32;
  const allItems = [];
  const seenEnvelopeIds = new Set();
  const seenCursors = new Set();
  let cursor;
  for (let page = 0; page < MAX_INBOX_PAGES; page++) {
    if (state.identity !== identity) return;
    const headers = await buildChallengeHeaders(
      identity.signing.privateJwk,
      identity.signing.publicJwk,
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
  const responses = [];
  for (const item of allItems) {
    if (state.identity !== identity) return;
    try {
      const opened = await openEnvelopeWithManifestFallback(item.envelope);
      if (state.identity !== identity) return;
      // Specialized inbox consumers own both persistence and ACK for these envelopes.
      if (opened.contentType === SPOT_RESPONSE_CONTENT_TYPE_V2) {
        responses.push({ opened, relayId: item.envelope_id });
        continue;
      }
      if ([SPOT_RESPONSE_CONTENT_TYPE, ROSTER_EVENT_CONTENT_TYPE, ROSTER_RESTRICTED_CONTENT_TYPE,
        ROSTER_SNAPSHOT_MIME_TYPE].includes(opened.contentType)) continue;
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
        }, false);
      }
      const payload = /** @type {any} */ (opened.payload);
      const list = (state.messages[senderKh] = state.messages[senderKh] || []);
      if (!list.some((m) => m.id === item.envelope_id)) {
        const ref = payload?.blob_ref ?? payload?.body?.blob_ref;
        const inline = payload?.body_bytes ?? payload?.body?.bytes_b64;
        const attachment = ref ? { name: ref.filename || payload?.filename || 'attachment.bin', ref, docId: opened.docId }
          : typeof inline === 'string' ? { name: payload?.filename || 'attachment.bin', inline }
          : undefined;
        const payloadKind = payload?.kind || null;
        let actorBadge = '';
        if (opened.verifiedActor?.kind === 'delegated_agent') {
          const lbl = opened.verifiedActor.agentLabel || 'AI Agent';
          actorBadge = opened.verifiedActor.humanApproved
            ? `AI agent (${lbl}) · Human approved`
            : `AI agent (${lbl})`;
        }

        const ts = typeof item.received_at === 'number' && Number.isFinite(item.received_at) ? item.received_at : Date.now();
        if (payloadKind === 'oid4vp.request') {
          const rawPayload = readCredentialMessageText(payload);
          list.push({
            id: item.envelope_id,
            dir: 'in',
            kind: 'oid4vp.request',
            text: '証明書提示リクエスト',
            rawPayload,
            fulfilled: false,
            ts,
            ...(actorBadge ? { actorBadge } : {}),
          });
        } else if (payloadKind === KIND_SELECTIVE_DISCLOSURE) {
          const rawPayload = readCredentialMessageText(payload);
          const decoded = decodeSelectiveDisclosure(rawPayload);
          list.push({
            id: item.envelope_id,
            dir: 'in',
            kind: KIND_SELECTIVE_DISCLOSURE,
            text: '証明書の選択的開示',
            disclosedClaims: decoded.claims,
            disclosureSource: decoded.source || (decoded.documentKind ? cardKindTitle(decoded.documentKind) : 'ウォレット'),
            rawPayload,
            ts,
            ...(actorBadge ? { actorBadge } : {}),
          });
        } else if (payloadKind === 'oid4vp.response') {
          const rawPayload = readCredentialMessageText(payload);
          const { id, result: verification = /** @type {any} */ ({}) } = await checkMdocReply(rawPayload, opened.senderDid, identity);
          if (state.identity !== identity) return;
          if (id) delete state.mdocSessions[id];
          list.push({
            id: item.envelope_id,
            dir: 'in',
            kind: 'oid4vp.response',
            text: verificationLabel(verification),
            ...verification,
            ...(!verification.verifiedMdoc ? { rawPayload } : {}),
            ts,
            ...(actorBadge ? { actorBadge } : {}),
          });
        } else {
          const text = attachment?.name
            ?? payload?.text
            ?? payload?.body?.text
            ?? (typeof payload?.body === 'string' ? payload.body : undefined)
            ?? JSON.stringify(payload);
          list.push({
            id: item.envelope_id,
            dir: 'in',
            text: String(text),
            ts,
            ...(actorBadge ? { actorBadge } : {}),
            ...(attachment ? { attachment } : {}),
          });
        }
        added++;
        if (!(state.activeMode === 'chat' && state.activePeer === senderKh)) {
          state.unreadCounts[senderKh] = (state.unreadCounts[senderKh] || 0) + 1;
        }
      }
      const ackRef = payload?.blob_ref ?? payload?.body?.blob_ref;
      processedIds.push({
        envelopeId: item.envelope_id,
        senderDid: opened.senderDid,
        ...(ackRef?.plain_sha256 ? { docSha256: ackRef.plain_sha256 } : {}),
      });
    } catch {
      // ignore undecryptable envelopes
    }
  }
  if (state.identity !== identity) return;
  if (processedIds.length > 0) {
    await saveState();
    if (state.identity !== identity) return;
    try {
      await ackProcessedEnvelopes(apiBase, processedIds);
    } catch {
      // Best-effort ACK; already saved locally and deduplicated by envelope_id on retry
    }
  }
  if (state.identity !== identity) return;
  const collected = responses.length ? await rosterUi.ingestInboxResponses(identity, responses) : 0;
  if (state.identity !== identity) return;
  renderChatList();
  renderActiveChat();
  renderAgentManagement();
  if (collected > 0) {
    toast(`新しい回答を ${collected} 件、受付に保存しました`);
  } else if (approvalAdded > 0) {
    toast(`Received ${approvalAdded} approval requests and ${added} messages`);
  } else if (added > 0 || !quiet) {
    toast(added > 0 ? `Received ${added} messages` : 'No new messages');
  }
}

async function verifyPrincipalPresenceIfPasskeyProtected() {
  const isProtected = Boolean(state.identity?.passkeyProtected);
  const { raw } = await readVault();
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
      const session = await unlockEnvelope(envelope);
      const parsed = JSON.parse(await session.open());
      if (parsed?.identity?.did !== state.identity?.did) throw new Error('Vault identity mismatch');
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
  await saveState();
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
  await saveState();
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

async function initializeVault(parsed, passphrase = $('onboard-vault-passphrase').value, expectedVault = null) {
  if (passphrase && passphrase.length < 12) throw new Error('Use a vault passphrase of at least 12 characters.');
  if (!parsed.identity.signing?.privateJwk || !parsed.identity.encryption?.privateJwk) {
    throw new Error('The account is missing private keys. Restore an encrypted backup.');
  }
  const payload = { ...parsed, identity: { ...parsed.identity, passkeyProtected: !passphrase } };
  // Only derive the new protection key here. commitVault seals the actual snapshot.
  let envelope;
  let session;
  if (passphrase) {
    envelope = await wrapVaultWithPassphrase(passphrase, '{}');
    session = await unlockVaultSession(envelope, passphrase);
  } else {
    const credential = await createPasskeyWithPrf(payload.identity.displayName);
    if (!credential.prfSupported || !credential.prfSecret) {
      throw new Error('Passkey PRF is unavailable. Enter a vault passphrase and try again.');
    }
    try {
      envelope = await wrapVaultWithPrfSecret(credential.prfSecret, '{}', {
        credentialId: credential.credentialId, rpId: location.hostname,
      });
      session = await unlockVaultSession(envelope, credential.prfSecret);
    } finally {
      credential.prfSecret.fill(0);
    }
  }
  await writeVault(payload, session, expectedVault);
  applySnapshot(payload);
  $('onboard-vault-passphrase').value = '';
}

async function protectWithPasskey() {
  ensureUnlockedPrivateKeys();
  await initializeVault(snapshot(), '', vaultRevision);
  toast('Keys and history protected by your passkey');
}

async function unlockEnvelope(envelope, passphrase) {
  if (envelope.kdf === 'pbkdf2-sha256') {
    if (!passphrase) throw new Error('Enter the vault passphrase.');
    return unlockVaultSession(envelope, passphrase);
  }
  if (envelope.kdf !== 'webauthn-prf-hkdf-sha256') throw new Error('Unsupported vault protection');
  const res = await evaluatePasskeyPrf(envelope.credentialId);
  try {
    return await unlockVaultSession(envelope, res.prfSecret);
  } finally {
    res.prfSecret.fill(0);
  }
}

async function unlockLocalAccount(passphrase) {
  const { raw, legacy: fromLocalStorage } = await readVault();
  if (raw === null) throw new Error('No encrypted vault was found. Import a backup to restore an account.');
  const envelope = parseLocalVault(raw);
  if (!envelope) throw new Error('ローカルアカウントを読み込めません。バックアップから復元してください。');
  const session = await unlockEnvelope(envelope, passphrase);
  const parsed = JSON.parse(await session.open());
  if (!parsed?.identity?.did || !parsed.identity.signing?.privateJwk || !parsed.identity.encryption?.privateJwk) {
    throw new Error('Decrypted vault is missing required key material');
  }
  if (!fromLocalStorage) await restoreVaultRecords(parsed, session, raw);
  const legacy = fromLocalStorage ? readLegacyState() : null;
  if (legacy && legacy.identity.did !== parsed.identity.did) {
    throw new Error('The old local account differs from the vault. Restore its backup before migrating.');
  }
  const payload = legacy ? {
    ...parsed, ...legacy,
    identity: { ...parsed.identity, ...legacy.identity, signing: parsed.identity.signing, encryption: parsed.identity.encryption },
  } : parsed;
  payload.identity.passkeyProtected = envelope.kdf === 'webauthn-prf-hkdf-sha256';
  if (fromLocalStorage) {
    await writeVault(payload, session, raw);
  } else {
    if ((await readVault()).raw !== raw) throw new Error(VAULT_CONFLICT);
    vaultRevision = raw;
    vaultSession = session;
  }
  applySnapshot(payload);
  $('onboard-vault-passphrase').value = '';
  $('onboard-unlock-passphrase').value = '';
  renderShell();
  $('modal-settings').close();
  toast('Local account unlocked');
  showPendingContact();
  await handleGitHubOAuthCallbackIfPresent();
  await handleOidcRegistrationResult().catch((error) => toast(error.message, 'err'));
}

async function runOnboardingAction(action, { automatic = false } = {}) {
  if (onboardingBusy) return;
  onboardingBusy = true;
  const createButton = $('btn-start');
  const unlockButton = $('btn-onboard-passkey');
  const backupInput = $('input-onboard-import');
  const status = $('onboard-unlock-status');
  createButton.disabled = unlockButton.disabled = backupInput.disabled = true;
  status.textContent = automatic ? 'パスキーの確認を待っています…' : '';
  try {
    await action();
  } catch (error) {
    if (automatic) status.textContent = '認証を完了できませんでした。ボタンから再試行できます。';
    else toast(error.message, 'err');
  } finally {
    onboardingBusy = false;
    createButton.disabled = storedVault !== null;
    unlockButton.disabled = backupInput.disabled = false;
  }
}

function tryAutomaticLocalUnlock() {
  if (document.visibilityState === 'hidden') return;
  document.removeEventListener?.('visibilitychange', tryAutomaticLocalUnlock);
  if (state.identity || !isWebAuthnSupported()) return;
  const envelope = parseLocalVault(storedVault);
  if (
    envelope?.kdf !== 'webauthn-prf-hkdf-sha256'
    || typeof envelope.credentialId !== 'string'
    || !envelope.credentialId
    || (envelope.rpId && envelope.rpId !== location.hostname)
  ) return;
  return runOnboardingAction(() => unlockLocalAccount(), { automatic: true });
}

async function exportBackup() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  const pass = $('settings-passphrase').value;
  if (!pass) throw new Error('Enter your backup passphrase');
  await vaultWrites.catch(() => {});
  if ((await readVault()).raw !== vaultRevision) throw new Error(VAULT_CONFLICT);
  const payload = JSON.stringify(snapshot({ backup: true }));
  const envelope = await wrapVaultWithPassphrase(pass, payload);
  const blob = new Blob([JSON.stringify(envelope, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sorane-send-backup-${state.identity.keyHash.slice(0, 8)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  $('settings-passphrase').value = '';
  toast('暗号化バックアップを作成しました');
}

async function exportRelayData() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  const base = (state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const headers = await buildChallengeHeaders(
    state.identity.signingPrivateJwk,
    state.identity.signingPublicJwk,
    base,
  );
  const res = await fetch(`${base}/self/export`, { headers });
  if (!res.ok) throw new Error(`Relay export failed (${res.status})`);
  const data = await res.json();
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `sorane-send-relay-data-${state.identity.keyHash.slice(0, 8)}.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast('Relay data exported');
}

async function deleteRelayData() {
  if (!state.identity) return;
  ensureUnlockedPrivateKeys();
  if (typeof window.confirm === 'function' && !window.confirm(
    'Delete your published manifest, notification subscriptions, and pending envelopes from the relay? '
    + 'Items under an active legal hold cannot be erased.',
  )) {
    return;
  }
  const base = (state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const headers = await buildChallengeHeaders(
    state.identity.signingPrivateJwk,
    state.identity.signingPublicJwk,
    base,
  );
  const res = await fetch(`${base}/self`, { method: 'DELETE', headers });
  if (res.status === 423) {
    throw new Error('Erasure deferred: account is currently under an active legal hold');
  }
  if (!res.ok) throw new Error(`Relay erasure failed (${res.status})`);
  toast('Relay data deleted');
}

async function reportMessage(msg, peer) {
  if (!state.identity || !msg || !peer) return;
  ensureUnlockedPrivateKeys();
  const validCodes = Array.from(VALID_ABUSE_REASON_CODES);
  const rawReason = typeof window.prompt === 'function'
    ? window.prompt(`Reason code (${validCodes.join(', ')}):`, 'phishing')
    : 'other';
  if (rawReason === null) return;
  const reasonCode = rawReason.trim().toLowerCase();
  if (!VALID_ABUSE_REASON_CODES.has(reasonCode)) {
    throw new Error(`Invalid reason code: ${reasonCode}`);
  }
  const description = typeof window.prompt === 'function'
    ? (window.prompt('Optional description for reviewers (max 2000 chars):', '') || '').trim()
    : '';
  const senderDid = peer.did || `did:key:${peer.keyHash}`;
  const report = await createVerifiedAbuseReport({
    envelopeId: msg.id || crypto.randomUUID(),
    reporterPrivateJwk: state.identity.signingPrivateJwk,
    reporterPublicJwk: state.identity.signingPublicJwk,
    senderDid,
    reasonCode: /** @type {import('../app/protocol/abuse-report.js').AbuseReasonCode} */ (reasonCode),
    ...(description ? { description } : {}),
    ...(msg.attachment?.sha256 ? { attachmentSha256: msg.attachment.sha256 } : {}),
    ...(typeof msg.text === 'string' && msg.text ? { excerpt: msg.text.slice(0, 500) } : {}),
  });
  const base = (state.identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  const headers = await buildChallengeHeaders(
    state.identity.signingPrivateJwk,
    state.identity.signingPublicJwk,
    base,
  );
  const res = await fetch(`${base}/abuse/report`, {
    method: 'POST',
    headers: { ...headers, 'content-type': 'application/json' },
    body: JSON.stringify(report),
  });
  if (!res.ok) throw new Error(`Abuse report failed (${res.status})`);
  const out = await res.json().catch(() => ({}));
  toast(`Abuse report submitted (${out.report_id || report.body.report_id})`);
}

async function importBackupFile(file) {
  const { raw: expectedVault } = await readVault();
  const envelope = JSON.parse(await file.text());
  if (!envelope || typeof envelope !== 'object' || envelope.schema !== 'sorane.send.wrapped-vault.v1') {
    throw new Error('Invalid backup file format');
  }
  const pass = envelope.kdf === 'pbkdf2-sha256'
    ? ($('settings-passphrase').value || $('onboard-vault-passphrase').value || prompt('Enter your backup passphrase'))
    : undefined;
  const session = await unlockEnvelope(envelope, pass);
  const parsed = JSON.parse(await session.open());
  if (
    !parsed
    || typeof parsed !== 'object'
    || !parsed.identity
    || typeof parsed.identity.did !== 'string'
    || !parsed.identity.did.startsWith('did:jwk:')
    || !parsed.identity.signing?.publicJwk
    || !parsed.identity.encryption?.publicJwk
    || !parsed.identity.signing?.privateJwk
    || !parsed.identity.encryption?.privateJwk
  ) {
    throw new Error('Backup payload failed identity validation');
  }
  if (parsed.rosters !== undefined && (!parsed.rosters || typeof parsed.rosters !== 'object'
    || Array.isArray(parsed.rosters) || Object.entries(parsed.rosters).some(([id, rec]) =>
      rec?.roster?.roster_id !== id || !Array.isArray(rec.events) || typeof rec.roster.title !== 'string'))) {
    throw new Error('バックアップ内の受付データを読み込めません。');
  }
  if (parsed.procedureTemplates !== undefined && (!Array.isArray(parsed.procedureTemplates)
    || parsed.procedureTemplates.some((entry) => typeof entry?.source !== 'string' || typeof entry.title !== 'string'))) {
    throw new Error('バックアップ内のテンプレートを読み込めません。');
  }
  if (expectedVault !== null || localStorage.getItem(STORAGE_STATE) !== null) {
    if (state.identity && expectedVault !== vaultRevision) throw new Error(VAULT_CONFLICT);
    const summary = parsed.rosters === undefined
      ? 'この旧形式のファイルには受付台帳が含まれていません。'
      : `ファイル内の受付は ${Object.keys(parsed.rosters).length} 件です。`;
    if (!window.confirm(`${summary}この端末のアカウント・トーク・受付台帳・テンプレートを置き換えます。復元しますか？`)) return;
  }
  parsed.identity.passkeyProtected = envelope.kdf === 'webauthn-prf-hkdf-sha256';
  delete parsed.mdocSessions;
  await writeVault(parsed, session, expectedVault);
  $('settings-passphrase').value = '';
  applySnapshot(parsed);
  $('onboard-vault-passphrase').value = '';
  renderShell();
  $('modal-settings').close();
  toast('Restored from backup');
  showPendingContact();
}

function isDigitalCredentialsSupported() {
  return typeof navigator !== 'undefined'
    && typeof navigator.credentials?.get === 'function'
    && (typeof window !== 'undefined' && 'DigitalCredential' in window);
}

function updateDcApiStatus() {
  const el = $('wallet-dc-status-text');
  if (!el) return;
  if (isDigitalCredentialsSupported()) {
    el.textContent = '✓ Digital Credentials API に対応しています。OS / ブラウザウォレットから直接提示できます。';
  } else {
    el.textContent = 'このブラウザでは Digital Credentials API は未対応です。端末内暗号化ウォレットから選択的開示できます。';
  }
}

async function persistWalletCards(cards, passphrase = '') {
  const index = buildNonPiiWalletIndex(cards);
  const hasAny = index.length > 0;
  if (!hasAny) {
    localStorage.removeItem(STORAGE_WALLET_VAULT);
    localStorage.removeItem(STORAGE_WALLET_INDEX);
    state.walletIndex = [];
    state.walletCards = {};
    renderWallet();
    return;
  }

  const plaintext = JSON.stringify({ v: 1, cards });
  const existingRaw = localStorage.getItem(STORAGE_WALLET_VAULT);
  const existingEnv = existingRaw ? JSON.parse(existingRaw) : null;
  let envelope = null;

  const trimmedPass = (passphrase || '').trim();
  if (trimmedPass) {
    envelope = await wrapVaultWithPassphrase(trimmedPass, plaintext);
  } else if (existingEnv?.kdf === 'webauthn-prf-hkdf-sha256' && isWebAuthnSupported()) {
    const res = await evaluatePasskeyPrf(existingEnv.credentialId);
    envelope = await wrapVaultWithPrfSecret(res.prfSecret, plaintext, {
      credentialId: existingEnv.credentialId,
      rpId: location.hostname,
    });
  } else if (isWebAuthnSupported()) {
    try {
      const created = await createPasskeyWithPrf(state.identity?.displayName || 'Sorane Wallet');
      if (created.prfSupported && created.prfSecret) {
        envelope = await wrapVaultWithPrfSecret(created.prfSecret, plaintext, {
          credentialId: created.credentialId,
          rpId: location.hostname,
        });
      }
    } catch {
      // fall through to passphrase prompt
    }
  }

  if (!envelope) {
    const fallbackPass = prompt('ウォレットを暗号化するためのパスフレーズを入力してください（Passkey PRF非対応環境）');
    if (!fallbackPass) {
      throw new Error('ウォレット保存には Passkey またはパスフレーズが必要です');
    }
    envelope = await wrapVaultWithPassphrase(fallbackPass, plaintext);
  }

  localStorage.setItem(STORAGE_WALLET_VAULT, JSON.stringify(envelope));
  localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify(index));
  state.walletIndex = index;
  state.walletCards = cards;
  renderWallet();
}

async function unlockWallet() {
  const raw = localStorage.getItem(STORAGE_WALLET_VAULT);
  if (!raw) {
    state.walletCards = {};
    renderWallet();
    return state.walletCards;
  }
  const envelope = JSON.parse(raw);
  let plaintext;
  if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
    const res = await evaluatePasskeyPrf(envelope.credentialId);
    plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  } else {
    const pass = $('card-vault-passphrase')?.value?.trim()
      || prompt('ウォレット保護パスフレーズを入力してください');
    if (!pass) throw new Error('パスフレーズがキャンセルされました');
    plaintext = await unwrapVaultWithPassphrase(pass, envelope);
  }
  const parsed = JSON.parse(plaintext);
  state.walletCards = parsed.cards || {};
  state.walletIndex = buildNonPiiWalletIndex(state.walletCards);
  localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify(state.walletIndex));
  renderWallet();
  toast('ウォレットのロックを解除しました');
  return state.walletCards;
}

function lockWallet(silent = false) {
  state.walletCards = null;
  state.myNumberFlipped = false;
  state.myNumberRevealed = false;
  if (state.disclosureContext?.source === 'dcapi') {
    $('disclosure-claims-list').replaceChildren();
  } else {
    clearDisclosure();
    const dialog = $('modal-disclosure');
    if (dialog?.open) dialog.close();
  }
  renderWallet();
  if (!silent) toast('ウォレットをロックしました');
}

function buildCardField(label, value, prominent = false) {
  const wrap = document.createElement('div');
  const l = document.createElement('span');
  l.className = 'id-card-label';
  l.textContent = label;
  const v = document.createElement('span');
  v.className = `id-card-val${prominent ? ' prominent' : ''}`;
  v.textContent = value || '—';
  wrap.append(l, v);
  return wrap;
}

function buildLockedCardElement(summary) {
  const card = document.createElement('article');
  const isMyNumber = summary.kind === CARD_KINDS.MY_NUMBER_CARD;
  const isLicence = summary.kind === CARD_KINDS.DRIVING_LICENCE;
  const isPassport = summary.kind === CARD_KINDS.PASSPORT;

  card.className = isMyNumber
    ? 'id-card id-card-mynumber'
    : isLicence
      ? 'id-card id-card-licence'
      : 'id-card id-card-passport';

  if (isLicence) {
    const bar = document.createElement('div');
    bar.className = 'id-card-licence-bar';
    bar.innerHTML = '<span>運転免許証</span><span class="id-card-pill">🔒 ロック中</span>';
    const body = document.createElement('div');
    body.className = 'id-card-licence-body';
    const grid = document.createElement('div');
    grid.className = 'id-card-grid';
    const photo = document.createElement('div');
    photo.className = 'id-card-photo';
    photo.textContent = '🔒';
    const fields = document.createElement('div');
    fields.className = 'id-card-fields';
    fields.append(
      buildCardField('氏名', '•••• ••••', true),
      buildCardField('状態', 'Passkey / パスフレーズ保護中'),
    );
    grid.append(photo, fields);
    const actions = document.createElement('div');
    actions.className = 'id-card-actions';
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = 'id-card-btn primary';
    btn.textContent = 'ロック解除して券面を表示';
    btn.addEventListener('click', () => unlockWallet().catch((e) => toast(e.message, 'err')));
    actions.appendChild(btn);
    body.append(grid, actions);
    card.append(bar, body);
    return card;
  }

  const head = document.createElement('div');
  head.className = 'id-card-head';
  const titleWrap = document.createElement('div');
  const kicker = document.createElement('div');
  kicker.className = 'id-card-kicker';
  kicker.textContent = isPassport ? 'JAPAN PASSPORT' : 'INDIVIDUAL NUMBER CARD';
  const title = document.createElement('div');
  title.className = 'id-card-title';
  title.textContent = cardKindTitle(summary.kind);
  titleWrap.append(kicker, title);
  const pill = document.createElement('span');
  pill.className = 'id-card-pill';
  pill.textContent = '🔒 ロック中';
  head.append(titleWrap, pill);

  const grid = document.createElement('div');
  grid.className = 'id-card-grid';
  const photo = document.createElement('div');
  photo.className = 'id-card-photo';
  photo.textContent = isPassport ? '🛂' : '🔒';
  const fields = document.createElement('div');
  fields.className = 'id-card-fields';
  fields.append(
    buildCardField(isPassport ? '旅券データ' : '氏名', '•••• ••••', true),
    buildCardField('保護状態', summary.hasIndividualNumber ? '個人番号含む暗号化保存済み' : '暗号化保存済み'),
  );
  grid.append(photo, fields);

  const actions = document.createElement('div');
  actions.className = 'id-card-actions';
  const btn = document.createElement('button');
  btn.type = 'button';
  btn.className = 'id-card-btn primary';
  btn.textContent = 'ロック解除して券面を表示';
  btn.addEventListener('click', () => unlockWallet().catch((e) => toast(e.message, 'err')));
  actions.appendChild(btn);

  card.append(head, grid, actions);
  return card;
}

function buildUnlockedCardElement(kind, data) {
  const card = document.createElement('article');

  const buildFooterActions = (extraButtons = []) => {
    const actions = document.createElement('div');
    actions.className = 'id-card-actions';
    for (const b of extraButtons) actions.appendChild(b);

    const presentBtn = document.createElement('button');
    presentBtn.type = 'button';
    presentBtn.className = 'id-card-btn primary';
    presentBtn.textContent = 'トークで提示';
    presentBtn.addEventListener('click', () => {
      if (!state.activePeer) {
        setWorkspaceMode('chat');
        toast('提示先のトークを選択してから 🪪 を押してください');
        return;
      }
      openSelectiveDisclosureModal(null, kind).catch((e) => toast(e.message, 'err'));
    });

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'id-card-btn danger';
    delBtn.textContent = '削除';
    delBtn.addEventListener('click', () => deleteWalletCard(kind).catch((e) => toast(e.message, 'err')));

    actions.append(presentBtn, delBtn);
    return actions;
  };

  if (kind === CARD_KINDS.MY_NUMBER_CARD) {
    const flipped = state.myNumberFlipped;
    card.className = flipped ? 'id-card id-card-mynumber-back' : 'id-card id-card-mynumber';

    const head = document.createElement('div');
    head.className = 'id-card-head';
    const titleWrap = document.createElement('div');
    const kicker = document.createElement('div');
    kicker.className = 'id-card-kicker';
    kicker.textContent = flipped ? '個人番号カード（裏面）' : '個人番号カード（表面）';
    const title = document.createElement('div');
    title.className = 'id-card-title';
    title.textContent = 'マイナンバーカード';
    titleWrap.append(kicker, title);

    const flipBtn = document.createElement('button');
    flipBtn.type = 'button';
    flipBtn.className = 'id-card-btn';
    flipBtn.textContent = flipped ? '表面を表示' : '裏面（個人番号）';
    flipBtn.addEventListener('click', () => {
      state.myNumberFlipped = !state.myNumberFlipped;
      if (!state.myNumberFlipped) state.myNumberRevealed = false;
      renderWallet();
    });
    head.append(titleWrap, flipBtn);
    card.appendChild(head);

    if (!flipped) {
      const grid = document.createElement('div');
      grid.className = 'id-card-grid';
      const photo = document.createElement('div');
      photo.className = 'id-card-photo';
      photo.textContent = '🪪';
      const fields = document.createElement('div');
      fields.className = 'id-card-fields';
      fields.append(
        buildCardField('氏名', data.name, true),
        buildCardField('住所', data.address || '—'),
        buildCardField('生年月日 / 性別', `${data.dateOfBirth || '—'} · ${formatSexLabel(data.sex)}`),
      );
      if (data.expiryDate) fields.append(buildCardField('有効期限', data.expiryDate));
      grid.append(photo, fields);
      card.appendChild(grid);
    } else {
      const box = document.createElement('div');
      box.className = 'id-card-mynumber-box';
      const topRow = document.createElement('div');
      topRow.className = 'id-card-mynumber-top';
      const chip = document.createElement('span');
      chip.className = 'id-card-chip';
      const lbl = document.createElement('span');
      lbl.className = 'id-card-label';
      lbl.textContent = '個人番号（12桁）';
      topRow.append(lbl, chip);
      box.appendChild(topRow);

      const digits = document.createElement('div');
      digits.className = 'id-card-digits';
      const hasNum = Boolean(data.individualNumber && String(data.individualNumber).trim());
      digits.textContent = !hasNum
        ? '未保存'
        : (state.myNumberRevealed ? formatMyNumberDigits(data.individualNumber) : '•••• •••• ••••');
      box.appendChild(digits);

      if (hasNum) {
        const revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'id-card-btn mt-xs';
        revBtn.textContent = state.myNumberRevealed ? '番号を隠す' : '個人番号を表示';
        revBtn.addEventListener('click', () => {
          state.myNumberRevealed = !state.myNumberRevealed;
          renderWallet();
        });
        box.appendChild(revBtn);
      }
      card.appendChild(box);
    }

    card.appendChild(buildFooterActions());
    return card;
  }

  if (kind === CARD_KINDS.DRIVING_LICENCE) {
    card.className = 'id-card id-card-licence';
    const bar = document.createElement('div');
    bar.className = 'id-card-licence-bar';
    bar.innerHTML = '<span>運転免許証</span><span class="id-card-pill">優良 / 本人確認</span>';
    const body = document.createElement('div');
    body.className = 'id-card-licence-body';
    const grid = document.createElement('div');
    grid.className = 'id-card-grid';
    const photo = document.createElement('div');
    photo.className = 'id-card-photo';
    photo.textContent = '🚗';
    const fields = document.createElement('div');
    fields.className = 'id-card-fields';
    fields.append(
      buildCardField('氏名', data.name, true),
      buildCardField('住所', data.address || '—'),
      buildCardField('生年月日', data.dateOfBirth || '—'),
    );
    if (data.expiryDate) fields.append(buildCardField('有効期限', data.expiryDate));
    grid.append(photo, fields);
    body.append(grid, buildFooterActions());
    card.append(bar, body);
    return card;
  }

  // Electronic Passport (unlocked data page)
  card.className = 'id-card id-card-passport-unlocked';
  const head = document.createElement('div');
  head.className = 'id-card-head';
  const titleWrap = document.createElement('div');
  const kicker = document.createElement('div');
  kicker.className = 'id-card-kicker';
  kicker.textContent = 'JAPAN PASSPORT / eMRTD';
  const title = document.createElement('div');
  title.className = 'id-card-title';
  title.textContent = '電子旅券（パスポート）';
  titleWrap.append(kicker, title);
  const pill = document.createElement('span');
  pill.className = 'id-card-pill';
  pill.textContent = data.nationality || 'JPN';
  head.append(titleWrap, pill);

  const grid = document.createElement('div');
  grid.className = 'id-card-grid';
  const photo = document.createElement('div');
  photo.className = 'id-card-photo';
  photo.textContent = '🛂';
  const fields = document.createElement('div');
  fields.className = 'id-card-fields';
  fields.append(
    buildCardField('氏名', data.name, true),
    buildCardField('生年月日 / 性別', `${data.dateOfBirth || '—'} · ${formatSexLabel(data.sex)}`),
    buildCardField('有効期限', data.expiryDate || '—'),
  );
  grid.append(photo, fields);
  card.append(head, grid, buildFooterActions());
  return card;
}

function renderWallet() {
  const stage = $('wallet-cards-stage');
  if (!stage) return;
  const unlocked = state.walletCards !== null;
  const hasVault = Boolean(localStorage.getItem(STORAGE_WALLET_VAULT));

  const lockLabel = $('wallet-lock-label');
  const lockBtn = $('btn-wallet-lock-toggle');
  const headerStatus = $('wallet-header-status');
  if (lockLabel) lockLabel.textContent = unlocked ? '🔓 ロック解除中（タブ非表示で自動ロック）' : '🔒 ロック中';
  if (lockBtn) {
    lockBtn.textContent = unlocked ? 'ロック' : 'ロック解除';
    lockBtn.disabled = !hasVault && !unlocked;
  }
  if (headerStatus) {
    headerStatus.textContent = unlocked
      ? '🔓 券面イメージ表示中（鍵・DID非露出）'
      : '🔒 タップして券面イメージを表示';
  }

  stage.innerHTML = '';

  if (!unlocked) {
    if (state.walletIndex.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'wallet-empty';
      empty.innerHTML = '<div style="font-size:2rem;margin-bottom:0.5rem;">🪪</div><strong>ウォレットに証明書がありません</strong><p class="muted small">マイナンバーカード・運転免許証・パスポートの券面データを端末内で暗号化保存し、トーク内で必要な項目だけ選択的開示できます。</p>';
      const addBtn = document.createElement('button');
      addBtn.type = 'button';
      addBtn.className = 'btn primary';
      addBtn.textContent = '＋ 最初の証明書を追加';
      addBtn.addEventListener('click', () => openAddCardModal());
      empty.appendChild(addBtn);
      stage.appendChild(empty);
      return;
    }
    for (const summary of state.walletIndex) {
      stage.appendChild(buildLockedCardElement(summary));
    }
    return;
  }

  const entries = Object.values(CARD_KINDS)
    .filter((k) => Boolean(state.walletCards[k]))
    .map((k) => [k, state.walletCards[k]]);

  if (entries.length === 0) {
    const empty = document.createElement('div');
    empty.className = 'wallet-empty';
    empty.innerHTML = '<div style="font-size:2rem;margin-bottom:0.5rem;">🪪</div><strong>証明書が登録されていません</strong><p class="muted small">「＋ 追加」から評価用の合成カードを追加して券面表示と選択的開示を試せます。</p>';
    const addBtn = document.createElement('button');
    addBtn.type = 'button';
    addBtn.className = 'btn primary';
    addBtn.textContent = '＋ 証明書を追加';
    addBtn.addEventListener('click', () => openAddCardModal());
    empty.appendChild(addBtn);
    stage.appendChild(empty);
    return;
  }

  for (const [kind, cardData] of entries) {
    stage.appendChild(buildUnlockedCardElement(kind, cardData));
  }
}

function updateAddCardFieldVisibility() {
  const kind = $('card-kind').value;
  const isMyNumber = kind === CARD_KINDS.MY_NUMBER_CARD;
  const isPassport = kind === CARD_KINDS.PASSPORT;
  $('field-card-address').classList.toggle('hidden', isPassport);
  $('field-card-nationality').classList.toggle('hidden', !isPassport);
  $('field-card-mynumber').classList.toggle('hidden', !isMyNumber);
  $('card-mynumber-input-wrap').classList.toggle('hidden', !isMyNumber || !$('card-include-mynumber').checked);
}

function openAddCardModal() {
  state.pendingReturnToDisclosure = null;
  updateAddCardFieldVisibility();
  $('modal-add-card').showModal();
}

/** @param {{ preferredKind?: string }} [opts] */
function openAddCardForDisclosure({ preferredKind = CARD_KINDS.MY_NUMBER_CARD } = {}) {
  state.pendingReturnToDisclosure = {
    requestMsg: state.disclosureContext?.requestMsg || null,
    preferredKind,
  };
  const discDialog = $('modal-disclosure');
  if (discDialog?.open) discDialog.close();
  const kindEl = $('card-kind');
  if (kindEl) kindEl.value = preferredKind;
  const existing = state.walletCards?.[preferredKind];
  if (existing) {
    if ($('card-name')) $('card-name').value = existing.name || '';
    if ($('card-dob')) $('card-dob').value = existing.dateOfBirth || '';
    if ($('card-address')) $('card-address').value = existing.address || '';
    if ($('card-sex') && existing.sex) $('card-sex').value = existing.sex;
    if ($('card-expiry')) $('card-expiry').value = existing.expiryDate || '';
    if ($('card-nationality') && existing.nationality) $('card-nationality').value = existing.nationality;
  }
  updateAddCardFieldVisibility();
  $('modal-add-card').showModal();
}

function fillSampleCard() {
  const kind = $('card-kind').value;
  if (kind === CARD_KINDS.MY_NUMBER_CARD) {
    $('card-name').value = '空音 太郎';
    $('card-dob').value = '1992-05-14';
    $('card-address').value = '東京都千代田区霞が関 1-2-3';
    $('card-sex').value = 'M';
    $('card-expiry').value = '2031-05-14';
    $('card-include-mynumber').checked = true;
    $('card-mynumber').value = '123456789012';
  } else if (kind === CARD_KINDS.DRIVING_LICENCE) {
    $('card-name').value = '空音 太郎';
    $('card-dob').value = '1992-05-14';
    $('card-address').value = '東京都千代田区霞が関 1-2-3';
    $('card-sex').value = 'M';
    $('card-expiry').value = '2029-06-14';
  } else {
    $('card-name').value = 'SORANE TARO';
    $('card-dob').value = '1992-05-14';
    $('card-sex').value = 'M';
    $('card-nationality').value = 'JPN';
    $('card-expiry').value = '2033-05-14';
  }
  updateAddCardFieldVisibility();
}

async function saveWalletCard(e) {
  e.preventDefault();
  const kind = $('card-kind').value;
  const name = $('card-name').value.trim();
  const dateOfBirth = $('card-dob').value.trim();
  if (!name || !dateOfBirth) throw new Error('氏名と生年月日は必須です');

  const includeNum = kind === CARD_KINDS.MY_NUMBER_CARD && $('card-include-mynumber').checked;
  const rawNum = $('card-mynumber').value.replace(/\D/g, '');
  if (includeNum && rawNum.length !== 12) {
    throw new Error('個人番号は12桁の数字で入力してください');
  }

  let baseCards = state.walletCards ? { ...state.walletCards } : null;
  if (!baseCards && localStorage.getItem(STORAGE_WALLET_VAULT)) {
    baseCards = { ...(await unlockWallet()) };
  }
  baseCards = baseCards || {};

  baseCards[kind] = {
    kind,
    name,
    dateOfBirth,
    address: kind === CARD_KINDS.PASSPORT ? '' : $('card-address').value.trim(),
    sex: $('card-sex').value,
    expiryDate: $('card-expiry').value.trim(),
    nationality: kind === CARD_KINDS.PASSPORT ? ($('card-nationality').value.trim() || 'JPN') : '',
    individualNumber: includeNum ? rawNum : '',
    savedAt: Date.now(),
  };

  const pass = $('card-vault-passphrase').value;
  const returnCtx = state.pendingReturnToDisclosure;
  state.pendingReturnToDisclosure = null;
  await persistWalletCards(baseCards, pass);
  $('card-mynumber').value = '';
  $('modal-add-card').close();
  if (returnCtx && state.activePeer && state.contacts[state.activePeer]) {
    toast(`${cardKindTitle(kind)}を暗号化保存しました。提示画面に戻ります`);
    await openSelectiveDisclosureModal(returnCtx.requestMsg, kind);
    return;
  }
  setWorkspaceMode('wallet');
  toast(`${cardKindTitle(kind)}を暗号化保存しました`);
}

async function deleteWalletCard(kind) {
  if (!state.walletCards || !state.walletCards[kind]) return;
  const next = { ...state.walletCards };
  delete next[kind];
  await persistWalletCards(next);
  toast(`${cardKindTitle(kind)}を削除しました`);
}

function setDisclosureSource(source) {
  if (!state.disclosureContext) return;
  if (state.disclosureContext.signed && source !== 'dcapi') return;
  state.disclosureContext.source = source === 'dcapi' ? 'dcapi' : 'local';
  const isDc = state.disclosureContext.source === 'dcapi';
  $('btn-disc-src-local').classList.toggle('primary', !isDc);
  $('btn-disc-src-dcapi').classList.toggle('primary', isDc);
  $('disclosure-local-body').classList.toggle('hidden', isDc);
  $('disclosure-dcapi-body').classList.toggle('hidden', !isDc);
  const dcStatus = $('disclosure-dcapi-status');
  if (dcStatus && isDc) {
    const supported = isDigitalCredentialsSupported();
    dcStatus.classList.toggle('warn', !supported);
    dcStatus.textContent = supported
      ? 'OS ウォレットで提示先と項目を確認してください。'
      : 'このブラウザでは Digital Credentials API を利用できません。';
  }
  $('btn-submit-disclosure').textContent = isDc
    ? 'OS / ブラウザウォレットから提示'
    : '選択した項目をE2EE送信';
}

function clearDisclosure() {
  state.disclosureContext = null;
  $('disclosure-claims-list')?.replaceChildren();
}

function getDisclosureClaims(card) {
  return {
    name: card.name,
    date_of_birth: card.dateOfBirth,
    address: card.address,
    sex: card.sex ? formatSexLabel(card.sex) : '',
    nationality: card.nationality,
    expiry_date: card.expiryDate,
    individual_number: card.individualNumber,
  };
}

function renderDisclosureCardClaims() {
  const list = $('disclosure-claims-list');
  const warn = $('disclosure-sensitive-warning');
  list.replaceChildren();
  warn.classList.add('hidden');

  const reqParsed = state.disclosureContext?.requestMsg
    ? parseOid4vpRequestPayload(state.disclosureContext.requestMsg.rawPayload || state.disclosureContext.requestMsg.text)
    : null;
  const requestedKeys = new Set((reqParsed?.claims || []).map((c) => c.key.toLowerCase()));
  const requestedDt = (reqParsed?.docType || '').toLowerCase();
  const preferredKind = requestedDt.includes('18013')
    ? CARD_KINDS.DRIVING_LICENCE
    : CARD_KINDS.MY_NUMBER_CARD;

  const kind = $('disclosure-card-select').value;
  const card = state.walletCards?.[kind];
  if (!card) {
    const box = document.createElement('div');
    box.className = 'disclosure-empty-box';
    const p = document.createElement('p');
    p.className = 'muted small';
    p.textContent = 'ウォレットに証明書がまだ登録されていません。下のボタンから証明書を暗号化保存すると、そのままこの提示画面に戻れます。';
    const cta = document.createElement('button');
    cta.type = 'button';
    cta.className = 'btn primary small-btn';
    cta.textContent = '＋ 証明書を今すぐ登録して提示へ進む';
    cta.addEventListener('click', () => {
      openAddCardForDisclosure({ preferredKind });
    });
    box.append(p, cta);
    list.appendChild(box);
    return;
  }

  const updateWarning = () => {
    const checkedSensitive = Array.from(list.querySelectorAll('input[type="checkbox"]:checked'))
      .some((el) => isSensitiveClaimKey(el.dataset.claimKey));
    warn.classList.toggle('hidden', !checkedSensitive);
  };

  for (const [key, value] of Object.entries(getDisclosureClaims(card))) {
    if (!value || !String(value).trim()) continue;
    if (reqParsed && !requestedKeys.has(key)) continue;
    const sensitive = isSensitiveClaimKey(key);
    const label = document.createElement('label');
    label.className = `disclosure-claim-opt${sensitive ? ' sensitive' : ''}`;

    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.dataset.claimKey = key;
    // Pre-select requested non-sensitive claims, or name/dob by default; keep individual_number opt-in unless explicitly checked
    if (requestedKeys.size > 0) {
      cb.checked = requestedKeys.has(key) && !sensitive;
    } else {
      cb.checked = key === 'name' || key === 'date_of_birth';
    }
    cb.addEventListener('change', updateWarning);

    const textWrap = document.createElement('div');
    textWrap.className = 'flex-1';
    const title = document.createElement('div');
    title.className = 'fw-600';
    title.textContent = `${sensitive ? '⚠ ' : ''}${friendlyClaimLabel(key)}`;
    const preview = document.createElement('div');
    preview.className = 'muted small';
    preview.textContent = sensitive ? '•••• •••• ••••（選択時のみ送信）' : String(value);
    textWrap.append(title, preview);

    label.append(cb, textWrap);
    list.appendChild(label);
  }
  if (reqParsed && !list.children.length) {
    list.textContent = 'このカードに要求された項目がありません。提示元を確認してください。';
  }
  updateWarning();
}

async function checkedDisclosureRequest(requestMsg, peer) {
  const req = JSON.parse(requestMsg.rawPayload);
  if (typeof req.dcql_query_json !== 'string' && req.dcql_query) req.dcql_query_json = JSON.stringify(req.dcql_query);
  try {
    validateDcqlPolicy(req.dcql_query_json, false);
  } catch {
    throw new Error('個人番号を含む要求や、提示項目を確認できない要求には対応していません。');
  }
  if (req.protocol !== 'openid4vp-v1-unsigned' || req.signed_request_jwt) {
    await checkChatMdocRequest(req, peer.did, location.origin);
  }
  return req;
}

async function openSelectiveDisclosureModal(requestMsg = null, preferredKind = null) {
  if (!state.activePeer) throw new Error('提示先のトークを選択してください');
  const peer = state.contacts[state.activePeer];
  if (!peer) throw new Error('提示先のトークを選択してください');
  const identity = state.identity;
  const req = requestMsg ? await checkedDisclosureRequest(requestMsg, peer) : null;
  const signed = req?.protocol === 'openid4vp-v1-signed';
  if (!signed && state.walletCards === null && localStorage.getItem(STORAGE_WALLET_VAULT)) {
    await unlockWallet();
  }

  if (state.activePeer !== peer.keyHash || state.identity !== identity) {
    throw new Error('提示先を選び直してください');
  }
  state.disclosureContext = { identity, peer, requestMsg, source: 'local', signed };
  $('btn-disc-src-local').disabled = signed;
  $('disclosure-peer-summary').textContent = `提示先　${peer.label || peer.alias}`;
  if (signed) {
    const fields = parseOid4vpRequestPayload(req).claims.map(c => c.label).join('、');
    $('disclosure-peer-summary').textContent += `　依頼者の鍵で要求の署名を確認済み　${fields}`;
    setDisclosureSource('dcapi');
    $('modal-disclosure').showModal();
    return;
  }
  setDisclosureSource('local');
  const select = $('disclosure-card-select');
  select.replaceChildren();
  const available = Object.values(CARD_KINDS).filter((k) => Boolean(state.walletCards?.[k]));
  for (const k of available) {
    select.add(new Option(cardKindTitle(k), k));
  }
  if (preferredKind && available.includes(preferredKind)) {
    select.value = preferredKind;
  } else if (requestMsg) {
    const parsed = parseOid4vpRequestPayload(requestMsg.rawPayload || requestMsg.text);
    const dt = (parsed.docType || '').toLowerCase();
    if (dt.includes('18013') && available.includes(CARD_KINDS.DRIVING_LICENCE)) {
      select.value = CARD_KINDS.DRIVING_LICENCE;
    } else if (dt.includes('mynumber') && available.includes(CARD_KINDS.MY_NUMBER_CARD)) {
      select.value = CARD_KINDS.MY_NUMBER_CARD;
    }
  }
  renderDisclosureCardClaims();
  $('modal-disclosure').showModal();
}

async function ensurePeerManifest(peer) {
  if (!peer.manifest) {
    peer.manifest = await fetchManifest(peer.relays, peer.keyHash);
    if (!peer.manifest) {
      throw new Error('Recipient manifest not found at the relay');
    }
    saveState();
  }
  return peer.manifest;
}

async function submitSelectiveDisclosure(e) {
  e.preventDefault();
  const context = state.disclosureContext;
  if (!context || !context.identity) return;
  const { identity, peer, requestMsg, source } = context;
  const dialog = $('modal-disclosure');
  const requireSameDisclosure = () => {
    if (!dialog.open || state.disclosureContext !== context || context.source !== source
      || state.identity !== identity || state.activePeer !== peer.keyHash) {
      throw new Error('提示を中止しました。提示先と開示項目を選び直してください');
    }
  };
  requireSameDisclosure();

  const usesDcApi = source === 'dcapi';
  const req = requestMsg ? await checkedDisclosureRequest(requestMsg, peer) : null;
  requireSameDisclosure();
  let disclosedClaims;
  let disclosureSource;
  let rawPayload;
  if (!usesDcApi) {
    const kind = $('disclosure-card-select').value;
    const card = state.walletCards?.[kind];
    if (!card) throw new Error('カードが選択されていません');
    const values = getDisclosureClaims(card);
    const checked = $('disclosure-claims-list').querySelectorAll('input[type="checkbox"]:checked');
    disclosedClaims = Object.fromEntries(Array.from(checked, ({ dataset }) => [dataset.claimKey, values[dataset.claimKey]]));
    if (!Object.keys(disclosedClaims).length) throw new Error('開示する項目を1つ以上選択してください');
    disclosureSource = `${cardKindTitle(kind)} (Webウォレット)`;
    rawPayload = encodeSelectiveDisclosure({
      source: disclosureSource,
      documentKind: kind,
      claims: disclosedClaims,
      requestEnvelopeId: requestMsg?.id,
    });
  }

  const manifest = await ensurePeerManifest(peer);
  requireSameDisclosure();

  if (usesDcApi) {
    if (!isDigitalCredentialsSupported()) {
      throw new Error('このブラウザは Digital Credentials API に未対応です');
    }
    if (!requestMsg?.rawPayload) {
      throw new Error('OS / ブラウザウォレットで提示するには、相手の証明書提示リクエストを開いてください');
    }
    rawPayload = JSON.stringify({
      ...await presentDigitalCredentialBrowser(req),
      in_reply_to: requestMsg.id,
    });
  }

  const kind = usesDcApi ? 'oid4vp.response' : KIND_SELECTIVE_DISCLOSURE;
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: identity.signing.privateJwk,
    senderPublicJwk: identity.signing.publicJwk,
    senderDid: identity.did,
    recipientManifest: manifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { kind, text: rawPayload },
  });
  requireSameDisclosure();
  const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
  if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');

  if (requestMsg) requestMsg.fulfilled = true;
  (state.messages[peer.keyHash] ||= []).push({
    id: result.envelopeId,
    dir: 'out',
    kind,
    text: usesDcApi ? '✓ OS / ブラウザウォレットからクレデンシャルを提示しました' : '証明書の選択的開示',
    ...(disclosedClaims ? { disclosedClaims, disclosureSource } : {}),
    rawPayload,
    ts: Date.now(),
  });
  saveState();
  if (state.disclosureContext === context) dialog.close();
  renderChatList();
  renderActiveChat();
  toast(usesDcApi ? 'Digital Credentials API で提示しました' : '選択した項目をE2EE送信しました');
}

function syncOid4vpClaimChecksFromInput() {
  const claimNames = new Set(
    ($('req-claims')?.value || '').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
  );
  const picker = $('req-claims-picker');
  const docType = ($('req-doctype')?.value || '').toLowerCase();
  if (picker) {
    picker.classList.toggle('hidden', docType !== '' && !docType.includes('mynumber'));
  }
  for (const cb of /** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('.req-claim-cb'))) {
    const key = cb.dataset?.reqClaim;
    if (key) cb.checked = claimNames.has(key);
  }
}

function syncOid4vpInputFromClaimChecks() {
  const knownKeys = new Set();
  const checkedKeys = [];
  for (const cb of /** @type {NodeListOf<HTMLInputElement>} */ (document.querySelectorAll('.req-claim-cb'))) {
    const key = cb.dataset?.reqClaim;
    if (!key) continue;
    knownKeys.add(key);
    if (cb.checked) checkedKeys.push(key);
  }
  const existing = ($('req-claims')?.value || '')
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s && !knownKeys.has(s.toLowerCase()));
  const merged = [...checkedKeys, ...existing];
  if ($('req-claims')) $('req-claims').value = merged.join(', ');
  syncOid4vpClaimChecksFromInput();
}

function applyOid4vpPreset(preset) {
  if (preset === 'id-basic') {
    $('req-doctype').value = 'jp.go.digital.mynumber.1';
    $('req-namespace').value = 'jp.go.digital.mynumber.1';
    $('req-claims').value = 'name, date_of_birth, address';
  } else if (preset === 'mdl') {
    $('req-doctype').value = 'org.iso.18013.5.1.mDL';
    $('req-namespace').value = 'org.iso.18013.5.1';
    $('req-claims').value = 'family_name, given_name, birth_date';
  } else {
    $('req-doctype').value = 'eu.europa.ec.eudi.pid.1';
    $('req-namespace').value = 'eu.europa.ec.eudi.pid.1';
    $('req-claims').value = 'family_name, given_name, birth_date';
  }
  syncOid4vpClaimChecksFromInput();
}

function openOid4vpRequest() {
  const peer = state.contacts[state.activePeer];
  if (!peer) return;
  $('oid4vp-request-peer').textContent = `依頼先: ${peer.label || peer.alias}`;
  $('req-error').textContent = '';
  $('req-iaca-root').value = '';
  applyOid4vpPreset('id-basic');
  $('modal-oid4vp-request').showModal();
}

function chooseHomeRecipient(requestCredential) {
  const peers = Object.values(state.contacts);
  if (!peers.length) {
    openNewChat();
    return;
  }
  const identity = state.identity;
  const dialog = $('modal-home-recipient');
  const list = $('home-recipient-list');
  list.replaceChildren(...peers.map((peer) => {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn full';
    button.textContent = `${peer.label || peer.alias} · ${peer.keyHash.slice(0, 10)}`;
    button.addEventListener('click', () => {
      dialog.close();
      if (state.identity !== identity || !state.contacts[peer.keyHash]) return;
      openChat(peer.keyHash);
      if (requestCredential) openOid4vpRequest();
      else $('btn-attach').focus();
    });
    return button;
  }));
  dialog.showModal();
}

async function submitOid4vpRequest() {
  const identity = state.identity;
  const peer = state.contacts[state.activePeer];
  const dialog = $('modal-oid4vp-request');
  const stillCurrent = () => dialog.open && state.identity === identity && state.activePeer === peer.keyHash;
  if (!identity || !peer || !stillCurrent()) return;
  const claimNames = $('req-claims').value.split(',').map((s) => s.trim()).filter(Boolean);
  if (!claimNames.length) throw new Error('依頼する項目を選んでください。');
  if (claimNames.some(isIndividualNumberClaim)) throw new Error('Web 版では個人番号を要求できません。');
  let request = buildOid4vpRequestEnvelopePayload({
    docType: $('req-doctype').value.trim(), namespace: $('req-namespace').value.trim(),
    claimNames, clientId: location.origin,
  });
  validateDcqlPolicy(request.dcql_query_json, false);
  const file = $('req-iaca-root').files?.[0];
  let session;
  if (file) {
    if (file.size > 65536) throw new Error('IACA 証明書は64 KiB以内の DER ファイルを指定してください。');
    const signed = await createChatMdocRequest({
      signing: identity.signing, verifierDid: identity.did, holderDid: peer.did, origin: location.origin,
      dcql: request.dcql_query_json, iacaRoot: new Uint8Array(await file.arrayBuffer()),
    });
    request = signed.request;
    session = signed.session;
  }
  const rawPayload = JSON.stringify(request);
  const manifest = await ensurePeerManifest(peer);
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: identity.signing.privateJwk,
    senderPublicJwk: identity.signing.publicJwk,
    senderDid: identity.did,
    recipientManifest: manifest,
    docId: crypto.randomUUID(),
    contentType: 'application/json',
    payload: { kind: 'oid4vp.request', text: rawPayload },
  });
  if (!stillCurrent()) return;
  if (session) {
    // Commit the response key before the peer can receive this request.
    state.mdocSessions = { ...liveMdocSessions(state.mdocSessions), [sealed.envelopeId]: session };
    try {
      await saveState();
    } catch (error) {
      if (state.identity === identity) delete state.mdocSessions[sealed.envelopeId];
      throw error;
    }
    if (!stillCurrent()) return;
  }
  const result = await deliverEnvelopeToRelays(manifest, sealed, { mode: 'fallback' });
  if (!result.succeeded.length) throw new Error(result.failed[0]?.error || 'Delivery failed');
  if (state.identity !== identity) return;

  (state.messages[peer.keyHash] ||= []).push({
    id: result.envelopeId,
    dir: 'out',
    kind: 'oid4vp.request',
    text: '証明書提示リクエスト',
    verificationRequested: Boolean(session),
    rawPayload,
    fulfilled: false,
    ts: Date.now(),
  });
  dialog.close();
  await saveState();
  renderChatList();
  renderActiveChat();
  toast('証明書提示リクエストを送信しました');
}

async function republishManifest() {
  if (!state.identity) return;
  await verifyPrincipalPresenceIfPasskeyProtected();
  ensureUnlockedPrivateKeys();
  const relayUrl = $('settings-relay-url').value.trim() || DEFAULT_PUBLIC_RELAY_URL;
  const prevManifest = state.identity.manifest;
  const nextSeq = (prevManifest?.seq ?? 0) + 1;
  const relays = [{ priority: 1, url: getRelayApiBase(relayUrl), provider: /** @type {const} */ ('cloudflare') }];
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
  await saveState();
  renderShell();
  await publishManifest(state.identity);
  toast(`Manifest republished (seq=${nextSeq})`);
}

async function init() {
  try {
    storedVault = (await readVault()).raw;
  } catch {
    // Never present a fresh account when the existing database is inaccessible.
    $('onboarding').classList.remove('hidden');
    $('onboard-create').classList.add('hidden');
    $('onboard-contact-note').classList.remove('hidden');
    $('onboard-contact-note').textContent = '端末の保存領域を開けません。ブラウザのサイトデータ設定を確認して再読み込みしてください。';
    $('input-onboard-import').disabled = true;
    return;
  }
  loadState();
  try { readPendingContact(); } catch (error) { toast(error.message, 'err'); }
  updateDcApiStatus();
  renderShell();

  $('passkey-hint').textContent = isWebAuthnSupported()
    ? 'このブラウザに保存したデータをパスキーで保護します。他の端末に移すにはバックアップファイルが必要です。'
    : 'このブラウザはパスキーを使えません。以下のバックアップをご利用ください。';

  $('btn-start').addEventListener('click', () => runOnboardingAction(startNewAccount));
  $('form-onboard-unlock').addEventListener('submit', (event) => {
    event.preventDefault();
    return runOnboardingAction(() => unlockLocalAccount($('onboard-unlock-passphrase').value));
  });
  $('input-onboard-import').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (f) return runOnboardingAction(() => importBackupFile(f));
  });

  // Wallet controls
  $('btn-wallet-lock-toggle')?.addEventListener('click', () => {
    if (state.walletCards !== null) {
      lockWallet();
    } else {
      unlockWallet().catch((err) => toast(err.message, 'err'));
    }
  });
  $('btn-open-add-card')?.addEventListener('click', () => openAddCardModal());
  $('btn-wallet-add-top')?.addEventListener('click', () => openAddCardModal());
  $('card-kind')?.addEventListener('change', updateAddCardFieldVisibility);
  $('card-include-mynumber')?.addEventListener('change', updateAddCardFieldVisibility);
  $('btn-fill-sample-card')?.addEventListener('click', fillSampleCard);
  $('modal-add-card')?.addEventListener('close', () => {
    $('card-vault-passphrase').value = '';
    $('card-mynumber').value = '';
    state.pendingReturnToDisclosure = null;
  });
  $('form-add-card')?.addEventListener('submit', (e) => saveWalletCard(e).catch((err) => toast(err.message, 'err')));

  // Selective disclosure & OID4VP request controls
  $('btn-open-disclosure')?.addEventListener('click', () => {
    openSelectiveDisclosureModal(null, null).catch((err) => toast(err.message, 'err'));
  });
  $('btn-disc-src-local')?.addEventListener('click', () => {
    setDisclosureSource('local');
    renderDisclosureCardClaims();
  });
  $('btn-disc-src-dcapi')?.addEventListener('click', () => setDisclosureSource('dcapi'));
  $('disclosure-card-select')?.addEventListener('change', renderDisclosureCardClaims);
  $('modal-disclosure')?.addEventListener('close', (event) => {
    if (!event.currentTarget.open) clearDisclosure();
  });
  $('form-disclosure')?.addEventListener('submit', (e) => submitSelectiveDisclosure(e).catch((err) => toast(err.message, 'err')));

  $('btn-open-oid4vp-req')?.addEventListener('click', openOid4vpRequest);
  $('preset-req-id-basic')?.addEventListener('click', () => applyOid4vpPreset('id-basic'));
  $('preset-req-mdl')?.addEventListener('click', () => applyOid4vpPreset('mdl'));
  $('preset-req-pid')?.addEventListener('click', () => applyOid4vpPreset('pid'));
  $('req-claims')?.addEventListener('input', syncOid4vpClaimChecksFromInput);
  $('req-doctype')?.addEventListener('input', syncOid4vpClaimChecksFromInput);
  for (const cb of document.querySelectorAll('.req-claim-cb') || []) {
    cb.addEventListener('change', syncOid4vpInputFromClaimChecks);
  }
  $('form-oid4vp-request')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = $('btn-send-oid4vp');
    if (button.disabled) return;
    button.disabled = true;
    $('req-error').textContent = '';
    try {
      await submitOid4vpRequest();
    } catch (error) {
      $('req-error').textContent = error.message;
      toast(error.message, 'err');
    } finally {
      button.disabled = false;
    }
  });

  // Auto-lock decrypted Wallet cards when tab goes into the background
  document.addEventListener?.('visibilitychange', () => {
    if (document.visibilityState === 'hidden' && state.walletCards !== null) {
      lockWallet(true);
    }
  });

  $('chat-search').addEventListener('input', renderChatList);
  $('btn-back-list').addEventListener('click', openHome);

  $('btn-open-agents').addEventListener('click', () => {
    renderAgentManagement();
    $('modal-agents').showModal();
  });
  $('btn-open-new-chat').addEventListener('click', () => $('modal-new-action').showModal());
  $('btn-new-action-chat')?.addEventListener('click', () => {
    $('modal-new-action').close();
    openNewChat();
  });
  $('btn-new-action-event')?.addEventListener('click', () => {
    $('modal-new-action').close();
    setWorkspaceMode('roster');
    rosterUi?.showNewEvent();
  });
  $('btn-add-contact-link').addEventListener('click', () => openNewChat());
  $('btn-check-first-inbox').addEventListener('click', () => checkInbox());
  for (const id of ['btn-invite-first-contact', 'btn-invite-from-settings']) {
    $(id).addEventListener('click', () => shareContactLink($(id)).catch((error) => toast(error.message, 'err')));
  }
  $('btn-copy-invite-link').addEventListener('click', async () => {
    const input = $('invite-contact-url');
    try {
      await navigator.clipboard.writeText(input.value);
      toast('Contact link copied');
    } catch {
      input.select();
      toast('Copy the selected link.');
    }
  });
  $('modal-new-chat').addEventListener('close', () => {
    if ($('new-peer-query').readOnly) clearPendingContact();
  });
  const pqcUi = initPqcUi({
    $,
    state,
    toast,
    saveState,
    renderShell,
    getRelayApiBase,
    defaultRelayUrl: DEFAULT_PUBLIC_RELAY_URL,
    verifyPrincipalPresenceIfPasskeyProtected,
    ensureUnlockedPrivateKeys,
  });
  const openSettingsModal = () => {
    pqcUi.refresh();
    $('modal-settings').showModal();
  };
  $('btn-open-settings').addEventListener('click', openSettingsModal);
  $('me-avatar').addEventListener('click', openSettingsModal);
  for (const btn of /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('.close-modal'))) {
    btn.addEventListener('click', () => $(btn.dataset.close).close());
  }

  $('form-new-chat').addEventListener('submit', (e) => resolveNewChat(e).catch((err) => toast(err.message, 'err')));
  $('composer-form').addEventListener('submit', (e) => sendMessage(e).catch((err) => toast(err.message, 'err')));

  $('btn-clear-staged-file')?.addEventListener('click', () => {
    clearStagedFile();
    toast('添付を取り消しました');
  });
  $('btn-attach').addEventListener('click', () => $('composer-file').click());
  $('composer-file').addEventListener('change', (event) => {
    const file = event.target.files[0];
    event.target.value = '';
    if (file) stageFileForChat(file);
  });

  // Drag-and-drop file staging on active chat pane
  const activeChatEl = $('active-chat');
  const dropOverlay = $('chat-drop-overlay');
  if (activeChatEl && dropOverlay) {
    let dragDepth = 0;
    activeChatEl.addEventListener('dragenter', (e) => {
      if (!state.activePeer) return;
      e.preventDefault();
      dragDepth += 1;
      dropOverlay.classList.remove('hidden');
    });
    activeChatEl.addEventListener('dragover', (e) => {
      if (!state.activePeer) return;
      e.preventDefault();
    });
    activeChatEl.addEventListener('dragleave', (e) => {
      e.preventDefault();
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) dropOverlay.classList.add('hidden');
    });
    activeChatEl.addEventListener('drop', (e) => {
      e.preventDefault();
      dragDepth = 0;
      dropOverlay.classList.add('hidden');
      const file = e.dataTransfer?.files?.[0];
      if (file && state.activePeer) stageFileForChat(file);
    });
  }

  // Web Share API for contact invite link (mobile OS share sheet)
  const shareInviteBtn = $('btn-share-invite-link');
  if (shareInviteBtn && typeof navigator?.share === 'function') {
    shareInviteBtn.classList.remove('hidden');
    shareInviteBtn.addEventListener('click', async () => {
      const url = $('invite-contact-url')?.value;
      if (!url) return;
      try {
        await navigator.share({
          title: 'soraneSend 招待リンク',
          text: '暗号化チャット・ファイル送信用の招待リンクです。',
          url,
        });
      } catch (err) {
        if (err?.name !== 'AbortError') toast(err.message || '共有できませんでした', 'err');
      }
    });
  }

  $('btn-home-send-file').addEventListener('click', () => chooseHomeRecipient(false));
  $('btn-home-request-id').addEventListener('click', () => chooseHomeRecipient(true));
  $('btn-home-invite').addEventListener('click', (event) => {
    shareContactLink(event.currentTarget).catch((err) => toast(err.message, 'err'));
  });
  $('btn-home-open-forms').addEventListener('click', openEventOverview);
  $('btn-home-open-guide')?.addEventListener('click', () => openGuide());
  $('btn-home-sync')?.addEventListener('click', () => checkInbox());
  $('btn-home-open-settings')?.addEventListener('click', openSettingsModal);
  $('btn-home-open-wallet')?.addEventListener('click', () => setWorkspaceMode('wallet'));

  // System administrator contact settings
  $('btn-save-admin-contact')?.addEventListener('click', () => {
    const val = ($('settings-admin-contact')?.value || '').trim();
    if (!val) {
      localStorage.removeItem(STORAGE_ADMIN_CONTACT);
      renderChatList();
      toast('システム管理者の窓口設定をクリアしました');
      return;
    }
    localStorage.setItem(STORAGE_ADMIN_CONTACT, val);
    renderChatList();
    toast('システム管理者の窓口を保存しました');
  });
  $('btn-clear-admin-contact')?.addEventListener('click', () => {
    localStorage.removeItem(STORAGE_ADMIN_CONTACT);
    const input = $('settings-admin-contact');
    if (input) input.value = '';
    renderChatList();
    toast('システム管理者の窓口設定をクリアしました');
  });

  $('storage-details').addEventListener('toggle', () => {
    if ($('storage-details').open) refreshStorageBuckets().catch((error) => toast(error.message, 'err'));
  });
  $('storage-form').addEventListener('submit', async (event) => {
    event.preventDefault();
    if (!state.identity) return;
    const form = /** @type {any} */ (event.currentTarget);
    const body = /** @type {any} */ (Object.fromEntries(new FormData(form)));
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
  $('btn-sync-inbox').addEventListener('click', () => checkInbox());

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
    toast('共有アドレスをコピーしました');
  });
  $('btn-passkey-protect').addEventListener('click', () => protectWithPasskey().catch((e) => toast(e.message, 'err')));
  $('btn-passkey-restore').addEventListener('click', () => unlockLocalAccount($('settings-passphrase').value).catch((e) => toast(e.message, 'err')));
  $('btn-export-backup').addEventListener('click', () => exportBackup().catch((e) => toast(e.message, 'err')));
  $('btn-export-relay-data')?.addEventListener('click', () => exportRelayData().catch((e) => toast(e.message, 'err')));
  $('btn-delete-relay-data')?.addEventListener('click', () => deleteRelayData().catch((e) => toast(e.message, 'err')));
  $('input-import-backup').addEventListener('change', (e) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (f) return importBackupFile(f).catch((err) => toast(err.message, 'err'));
  });
  $('btn-republish-manifest').addEventListener('click', () => republishManifest().catch((e) => toast(e.message, 'err')));

  initAiAndWalletModes();
  showPendingContact();
  checkForFirstMessage();
  window.addEventListener?.('hashchange', () => {
    try {
      readPendingContact();
      openProcedureTemplatesFromLink();
      if (state.identity) showPendingContact();
      else renderShell();
    } catch (error) {
      toast(error.message, 'err');
    }
  });
  document.addEventListener?.('visibilitychange', checkForFirstMessage);
  window.setInterval?.(checkForFirstMessage, FIRST_CONTACT_POLL_MS);
  document.addEventListener?.('visibilitychange', tryAutomaticLocalUnlock);
  tryAutomaticLocalUnlock();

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

let rosterUi = null;
let procedureGuide = null;
let guideBackMode = 'home';

function openGuide(backMode = 'home') {
  guideBackMode = backMode;
  setWorkspaceMode('ai');
  $('guide-title')?.focus?.();
}

function renderManagedEvents() {
  const list = $('chat-event-list');
  const count = state.identity && rosterUi?.renderEventList(list, {
    search: ($('chat-search')?.value || '').trim().toLocaleLowerCase(),
    onOpen(id) {
      setWorkspaceMode('roster');
      rosterUi?.openRecord(id);
    },
  });
  $('app-shell')?.classList.toggle('has-managed-events', Boolean(state.identity && Object.keys(state.rosters).length));
  $('chat-events')?.classList.toggle('hidden', !count);
  if (!state.identity) list?.replaceChildren();
}

function openEventOverview() {
  setWorkspaceMode('roster');
  rosterUi?.showOverview();
}

function openProcedureTemplatesFromLink() {
  if (location.hash !== '#procedure-template' || !state.identity || !rosterUi) return;
  setWorkspaceMode('roster');
  rosterUi.showTemplates();
}

function setWorkspaceMode(mode) {
  const next = mode === 'ai' || mode === 'wallet' || mode === 'roster' ? mode : 'chat';
  state.activeMode = next;

  const shell = $('app-shell');
  if (shell) {
    shell.classList.remove('mode-chat', 'mode-roster', 'mode-ai', 'mode-wallet');
    shell.classList.add(`mode-${next}`);
  }

  $('chat-pane')?.classList.toggle('hidden', next !== 'chat');
  $('roster-pane')?.classList.toggle('hidden', next !== 'roster');
  $('ai-pane')?.classList.toggle('hidden', next !== 'ai');
  $('wallet-pane')?.classList.toggle('hidden', next !== 'wallet');

  const modeButtons = [
    ['chat', $('btn-mode-chat')],
    ['roster', $('btn-mode-roster')],
    ['wallet', $('btn-mode-wallet')],
  ];
  const activeTab = next === 'ai' ? 'chat' : next;
  for (const [key, btn] of modeButtons) {
    if (!btn) continue;
    const isActive = key === activeTab;
    btn.classList.toggle('active', isActive);
    btn.setAttribute?.('aria-pressed', isActive ? 'true' : 'false');
  }

  if (state.identity) renderChatList();
  if (next === 'roster') {
    rosterUi?.renderRosterView();
  } else if (next === 'wallet') {
    renderWalletView();
  } else if (next === 'ai') {
    renderAiMessages();
    updateAiTrustUi().catch(() => {});
    ensureKnowledgePackLoaded().catch(() => {});
  } else if (state.identity) {
    renderActiveChat();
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
  setText('wallet-oidc-status', id?.oidcAlias || 'Not bound (private)');
  showOidcRegistrationIfAvailable().catch(() => {});
  renderWallet();
}

async function resolveActiveAiProvider() {
  const mode = state.aiProviderMode || 'auto';
  if (mode === 'local-search') return localHelpProvider;
  if (mode === 'github-models') return githubModelsProvider;
  if (mode === 'on-device') {
    if (await onDeviceProvider.isAvailable(true)) return onDeviceProvider;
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
  const attachProcedure = Boolean($('ai-attach-procedure')?.checked && procedureGuide);
  const needsConsent = isCloud && (attachChat || attachWallet || attachProcedure);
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

const GOVBOT_PACK_ID = 'govbot-ja';

function updateKnowledgePackUi() {
  const summary = $('ai-pack-summary');
  const status = $('ai-pack-status');
  const syncBtn = $('btn-pack-sync');
  const delBtn = $('btn-pack-delete');
  const scopeSelect = $('ai-knowledge-scope');
  const packOption = scopeSelect?.querySelector('option[value="knowledge-pack"]');
  const pack = state.knowledgePack;

  if (syncBtn) syncBtn.disabled = state.knowledgePackBusy;
  if (delBtn) {
    delBtn.classList.toggle('hidden', !pack);
    delBtn.disabled = state.knowledgePackBusy;
  }
  if (packOption) {
    packOption.disabled = !pack;
  }
  if (!pack && state.knowledgeScope === 'knowledge-pack') {
    state.knowledgeScope = 'all';
    if (scopeSelect) scopeSelect.value = 'all';
  }

  if (pack) {
    const m = pack.manifest;
    const total = m.counts.total.toLocaleString('ja-JP');
    const faqCount = m.counts.faq.toLocaleString('ja-JP');
    const contactCount = m.counts.contact.toLocaleString('ja-JP');
    const checkedDate = m.checkedAt.slice(0, 10);
    const totalMb = ((m.files.records.bytes + m.files.index.bytes) / (1024 * 1024)).toFixed(1);
    if (summary) {
      summary.textContent = `行政FAQ オフラインパック (Govbot — ${m.source.workbookDate}版 / ${total}件)`;
    }
    if (status) {
      status.textContent = state.knowledgePackBusy
        ? '更新を確認中…'
        : `保存済み：FAQ ${faqCount}件・窓口 ${contactCount}件（${m.source.workbookDate}版 / 確認日 ${checkedDate} / ${totalMb} MiB raw）`;
    }
  } else {
    if (summary) {
      summary.textContent = '行政FAQ オフラインパック (Govbot — 未取得)';
    }
    if (status) {
      status.textContent = state.knowledgePackBusy
        ? 'パックを取得・検証中…'
        : '未取得（オンライン時に「パックを取得 / 更新」で保存できます）';
    }
  }
}

async function ensureKnowledgePackLoaded() {
  if (state.knowledgePackLoadAttempted) return state.knowledgePack;
  state.knowledgePackLoadAttempted = true;
  try {
    const saved = await readKnowledgePack(GOVBOT_PACK_ID);
    if (saved && saved.manifest && Array.isArray(saved.records) && saved.index) {
      state.knowledgePack = prepareKnowledgePack(saved);
    }
  } catch (err) {
    console.warn('Failed to load offline knowledge pack:', err);
  }
  updateKnowledgePackUi();
  return state.knowledgePack;
}

async function syncGovbotKnowledgePack() {
  if (state.knowledgePackBusy) return;
  state.knowledgePackBusy = true;
  updateKnowledgePackUi();
  try {
    await ensureKnowledgePackLoaded();
    const existingVersion = state.knowledgePack?.manifest?.version;
    const result = await fetchVerifiedKnowledgePack(DEFAULT_GOVBOT_PACK_MANIFEST_URL, { existingVersion });
    if (result.status === 'up-to-date') {
      toast(`行政FAQパックは最新です（${result.manifest.source.workbookDate}版）`);
      return;
    }
    const saved = await saveKnowledgePack(result.pack);
    state.knowledgePack = prepareKnowledgePack(saved || result.pack);
    state.knowledgePackLoadAttempted = true;
    toast(`行政FAQパックを保存しました（${result.pack.manifest.counts.total.toLocaleString('ja-JP')}件）`);
  } catch (err) {
    toast(`パック取得に失敗しました: ${err.message}`, 'err');
  } finally {
    state.knowledgePackBusy = false;
    updateKnowledgePackUi();
  }
}

async function removeGovbotKnowledgePack() {
  if (state.knowledgePackBusy) return;
  state.knowledgePackBusy = true;
  updateKnowledgePackUi();
  try {
    await deleteKnowledgePack(GOVBOT_PACK_ID);
    state.knowledgePack = null;
    if (state.knowledgeScope === 'knowledge-pack') {
      state.knowledgeScope = 'all';
      if ($('ai-knowledge-scope')) $('ai-knowledge-scope').value = 'all';
    }
    toast('行政FAQパックを削除しました');
  } catch (err) {
    toast(`パック削除に失敗しました: ${err.message}`, 'err');
  } finally {
    state.knowledgePackBusy = false;
    updateKnowledgePackUi();
  }
}

function appendSafeExternalLink(parent, href, label) {
  const safe = safeExternalHttpUrl(href);
  if (!safe) return false;
  const a = document.createElement('a');
  a.href = safe;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  a.textContent = label;
  parent.appendChild(a);
  return true;
}

function buildKnowledgePackReferenceCards(references) {
  const manifest = references?.manifest;
  const hits = references?.hits;
  if (!manifest || !Array.isArray(hits) || hits.length === 0) return null;

  const container = document.createElement('div');
  container.className = 'ai-references';

  const heading = document.createElement('div');
  heading.className = 'ai-ref-heading';
  heading.textContent = `参照元（${manifest.title}）`;
  container.appendChild(heading);

  hits.forEach((hit, idx) => {
    const r = hit.record;
    const card = document.createElement('div');
    card.className = 'ai-ref-card';

    const head = document.createElement('div');
    head.className = 'ai-ref-head';
    const num = document.createElement('span');
    num.className = 'ai-ref-num';
    num.textContent = `[${idx + 1}]`;
    head.appendChild(num);

    if (!appendSafeExternalLink(head, r.pageUrl, r.question)) {
      const titleSpan = document.createElement('span');
      titleSpan.textContent = r.question;
      head.appendChild(titleSpan);
    }

    const badge = document.createElement('span');
    badge.className = 'ai-ref-badge';
    badge.textContent = r.kind === 'contact' ? '相談窓口' : (r.agency ? `${r.topic} · ${r.agency}` : r.topic);
    head.appendChild(badge);
    card.appendChild(head);

    if (r.answerStatus === 'official-referral' && r.answerReferralUrl) {
      const warn = document.createElement('div');
      warn.className = 'ai-ref-referral';
      warn.append('※ 公式案内をご確認ください: ');
      appendSafeExternalLink(warn, r.answerReferralUrl, r.answerReferralUrl);
      card.appendChild(warn);
    }

    const details = document.createElement('details');
    details.className = 'ai-ref-details';
    const sum = document.createElement('summary');
    sum.textContent = r.kind === 'contact' ? '窓口の詳細を表示' : '原文を表示';
    details.appendChild(sum);
    const body = document.createElement('div');
    body.className = 'ai-ref-body';
    body.textContent = r.answer;
    details.appendChild(body);
    card.appendChild(details);

    const linksRow = document.createElement('div');
    linksRow.className = 'ai-ref-links';
    if (r.agencyUrl) {
      appendSafeExternalLink(linksRow, r.agencyUrl, `${r.agency || '所管機関'}の公式案内`);
    }
    if (Array.isArray(r.links)) {
      for (const link of r.links.slice(0, 3)) {
        appendSafeExternalLink(linksRow, link.url, link.label || '関連リンク');
      }
    }
    if (r.contact) {
      for (const ch of r.contact.channels || []) {
        if (ch.kind === 'phone') {
          const tel = safeTelHref(ch.number);
          if (tel) {
            const a = document.createElement('a');
            a.href = tel;
            a.textContent = `☎ ${ch.label || ch.number}`;
            linksRow.appendChild(a);
          }
        } else {
          appendSafeExternalLink(linksRow, ch.url, ch.label || 'Web窓口');
        }
      }
      if (r.contact.hours) {
        const hoursEl = document.createElement('span');
        hoursEl.className = 'small muted';
        hoursEl.textContent = `受付: ${r.contact.hours}`;
        linksRow.appendChild(hoursEl);
      }
    }
    if (linksRow.childNodes.length > 0) {
      card.appendChild(linksRow);
    }

    container.appendChild(card);
  });

  const footer = document.createElement('div');
  footer.className = 'ai-ref-footer';
  const roleLabel = manifest.source.role === 'distribution' ? '（配布元）' : '';
  footer.append(
    `出典: ${manifest.source.publisher} Govbot${roleLabel} · ${manifest.source.workbookDate}版 · 確認日 ${manifest.checkedAt.slice(0, 10)} · `,
  );
  appendSafeExternalLink(footer, manifest.source.licenseUrl, '利用条件');
  container.appendChild(footer);

  return container;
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
      content: 'soraneSend の使い方・暗号設計・Wallet・Profile E 委任について質問できます。\n「行政FAQ オフラインパック」を取得すると、総務省 Govbot 由来の公開FAQ・相談窓口も端末内（オフライン）で検索できます。',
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
    textEl.className = 'ai-message-content';
    textEl.textContent = msg.content;
    bubble.appendChild(textEl);
    const refsEl = buildKnowledgePackReferenceCards(msg.references);
    if (refsEl) bubble.appendChild(refsEl);
    row.appendChild(bubble);
    box.appendChild(row);
  }
  if (list.at(-1)?.references) {
    box.lastElementChild.scrollIntoView({ block: 'start' });
  } else {
    box.scrollTop = box.scrollHeight;
  }
}

function collectSelectedAiContext() {
  /** @type {import('../app/protocol/ai-assistant.js').AiContextInput & Record<string, any>} */
  const context = { activeMode: /** @type {'chat' | 'wallet' | 'ai'} */ (state.activeMode) };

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
  if ($('ai-attach-procedure')?.checked && procedureGuide) context.procedureGuide = procedureGuide;

  return context;
}

async function handleAiQuestion(rawQuestion) {
  const question = String(rawQuestion || '').trim();
  if (!question || state.aiQuestionInFlight) return;

  const sendBtn = $('btn-ai-send');
  let assistantEntry;
  let summarizing = false;
  state.aiQuestionInFlight = true;
  if (sendBtn) sendBtn.disabled = true;
  try {
    await ensureKnowledgePackLoaded();
    const context = collectSelectedAiContext();
    const scope = state.knowledgeScope || 'all';
    context.knowledgeScope = /** @type {import('../app/protocol/ai-assistant.js').KnowledgeScope} */ (scope);

    let packReferences = null;
    if (state.knowledgePack && scope !== 'send-guide') {
      const hits = searchKnowledgePack(state.knowledgePack, question, { limit: 3 });
      if (hits.length > 0) {
        context.knowledgePack = { manifest: state.knowledgePack.manifest, hits };
        packReferences = { manifest: state.knowledgePack.manifest, hits };
      }
    }

    const consent = $('ai-cloud-consent');
    const cloudConsentGranted = Boolean(consent?.checked);
    if (consent) consent.checked = false;

    const provider = scope === 'knowledge-pack' && !packReferences
      ? localHelpProvider : await resolveActiveAiProvider();
    summarizing = provider === onDeviceProvider && Boolean(packReferences)
      && !context.selectedMessage && !context.walletMetadata && !context.procedureGuide;
    const { trustZone, label } = provider.capabilities;
    const { messages, contextLevel } = buildGuardedMessages({
      userQuery: question,
      trustZone,
      context,
      cloudConsentGranted,
      history: state.aiMessages,
    });

    state.aiMessages.push({ role: 'user', content: question, trustZone, contextLevel });
    assistantEntry = {
      role: 'assistant',
      meta: summarizing ? '🔒 端末内AI要約（参考） · Govbot' : `${trustZone === 'external_cloud' ? '☁️' : '🔒'} ${label} · ${contextLevel}${packReferences ? ' · Govbot' : ''}`,
      content: summarizing ? '端末内AIで要約中…' : '…',
      trustZone,
      contextLevel,
      references: packReferences,
    };
    state.aiMessages.push(assistantEntry);
    renderAiMessages();

    let accumulated = '';
    const model = $('ai-github-model')?.value || DEFAULT_GITHUB_MODEL;
    for await (const chunk of provider.complete({ messages, model })) {
      accumulated += chunk;
      assistantEntry.content = accumulated;
      const box = $('ai-messages');
      const content = box?.lastElementChild?.querySelector('.ai-message-content');
      if (content) {
        content.textContent = accumulated;
        if (!packReferences) box.scrollTop = box.scrollHeight;
      }
    }
    if (!accumulated.trim()) {
      if (summarizing) throw new Error('Empty FAQ summary');
      assistantEntry.content = '(No response returned)';
      renderAiMessages();
    }
  } catch (err) {
    if (summarizing && assistantEntry) {
      assistantEntry.meta = '🔒 行政FAQ検索 · Govbot';
      assistantEntry.content = '要約を生成できませんでした。下の参照元で回答をご確認ください。';
      renderAiMessages();
      const source = $('ai-messages')?.lastElementChild?.querySelector('.ai-ref-details');
      if (source) source.open = true;
      return;
    }
    if (assistantEntry) {
      assistantEntry.content = `Error: ${err.message}`;
      assistantEntry.trustZone = undefined;
      renderAiMessages();
    }
    toast(err.message, 'err');
  } finally {
    state.aiQuestionInFlight = false;
    if (sendBtn) sendBtn.disabled = false;
  }
}

const OIDC_REGISTRATION_PENDING = 'sorane-send-oidc-registration';
const OIDC_REGISTRATION_MESSAGES = {
  canceled: 'OpenID Connect verification was canceled.',
  verification_failed: 'The provider response could not be verified. Try again.',
  alias_mismatch: 'The verified account does not match the requested alias.',
  organization_authorization_required: 'This account is not authorized to publish that organization alias.',
  organization_authorization_unavailable: 'Organization authorization is temporarily unavailable. Try again later.',
  suspended: 'This Send identity or alias is suspended.',
  manifest_changed: 'Your published Send identity changed. Start verification again.',
  alias_already_bound: 'That alias is already bound to another Send identity.',
};

function oidcRegistrationBase(identity) {
  const base = new URL(getRelayApiBase(identity.relayUrl), location.origin);
  return base.origin === location.origin ? base.href : null;
}

async function showOidcRegistrationIfAvailable() {
  const card = $('wallet-oidc-registration');
  if (!card) return;
  const identity = state.identity;
  const base = identity && oidcRegistrationBase(identity);
  if (!base) {
    card.hidden = true;
    return;
  }
  const response = await fetch(`${base}/oauth/oidc/config`, { redirect: 'error' });
  if (state.identity === identity) card.hidden = !response.ok;
}

async function startOidcAliasRegistration() {
  ensureUnlockedPrivateKeys();
  const identity = state.identity;
  const base = oidcRegistrationBase(identity);
  const session = getSafeSessionStorage();
  if (!base || !session) throw new Error('OpenID Connect verification requires this Send relay and browser session.');
  const alias = $('wallet-oidc-alias').value.trim();
  const auth = await buildChallengeHeaders(identity.signing.privateJwk, identity.signing.publicJwk, base);
  const response = await fetch(`${base}/oauth/oidc/start`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...auth }, redirect: 'error',
    body: JSON.stringify(alias ? { alias_key: alias } : {}),
  });
  const result = await response.json();
  if (!response.ok) {
    throw new Error(result.error === 'published_manifest_required'
      ? 'Publish your Send identity in Settings before verifying an alias.'
      : `OpenID Connect verification could not start (${response.status}).`);
  }
  const next = new URL(result.authorization_url);
  if (next.protocol !== 'https:') throw new Error('Invalid OpenID Connect provider URL.');
  session.setItem(OIDC_REGISTRATION_PENDING, identity.keyHash);
  location.assign(next);
}

async function handleOidcRegistrationResult() {
  const params = new URLSearchParams(location.hash.slice(1));
  const status = params.get('oidc_registration');
  if (!status) return;
  const identity = state.identity;
  const session = getSafeSessionStorage();
  const expected = session?.getItem(OIDC_REGISTRATION_PENDING);
  if (status === 'bound' && expected && !identity) {
    toast('Verification complete. Unlock your Send identity to see the published alias.');
    return;
  }
  history.replaceState(history.state, '', location.pathname + location.search);
  session?.removeItem(OIDC_REGISTRATION_PENDING);
  if (!expected) return;
  if (status !== 'bound') {
    throw new Error(OIDC_REGISTRATION_MESSAGES[status] || 'OpenID Connect verification failed.');
  }
  const base = identity && oidcRegistrationBase(identity);
  const alias = params.get('alias');
  if (!base || !alias || expected !== identity.keyHash) {
    throw new Error('Unlock the Send identity used for OpenID Connect verification.');
  }
  const response = await fetch(`${base}/aliases/resolve?alias=${encodeURIComponent(alias)}`, { redirect: 'error' });
  const binding = response.ok ? await response.json() : null;
  if (binding?.alias_key !== alias || binding.key_hash !== identity.keyHash
    || binding.trust_level !== 'idp_verified' || binding.attestation?.kind !== 'oidc') {
    throw new Error('Could not confirm the verified alias at the Send relay.');
  }
  identity.oidcAlias = alias;
  await saveState();
  setWorkspaceMode('wallet');
  toast(`Verified and published ${alias}`);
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
  rosterUi = initRosterUi({
    state, saveState, toast, $, getRelayApiBase, onRecordsChanged: renderManagedEvents,
    async ensureManifest(identity, relay) {
      const published = await fetchManifest(relay, identity.keyHash);
      if (!published || published.seq < identity.manifest.seq) await publishManifest(identity);
    },
    async openChatWithDid(did, label = '') {
      const identity = state.identity;
      if (!identity) throw new Error('先にアカウントを作成してください');
      const keyHash = await keyHashFromDid(did);
      const relay = identity.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
      const manifest = await fetchManifest(relay, keyHash);
      if (state.identity !== identity) return;
      if (!manifest) throw new Error('申請者の公開鍵を取得できませんでした。接続を確認してもう一度お試しください。');
      await pinContact({
        keyHash,
        did,
        alias: label || `did:${keyHash.slice(0, 8)}`,
        label,
        relays: manifest.relays,
        manifest,
        trustLevel: 'self_asserted',
      });
      openChat(keyHash);
      toast(`${label || '申請者'}との暗号化チャットを開きました`);
    },
    attachProcedureGuide(guide) {
      procedureGuide = guide;
      $('ai-attach-procedure').checked = true;
      $('ai-attach-chat').checked = false;
      $('ai-attach-wallet').checked = false;
      $('ai-cloud-consent').checked = false;
      $('ai-procedure-title').textContent = `申請案内（${guide.title}）`;
      $('ai-procedure-context').classList.remove('hidden');
      openGuide('roster');
      $('ai-input').focus();
    },
  });
  openProcedureTemplatesFromLink();
  $('btn-mode-chat')?.addEventListener('click', openHome);
  $('btn-mode-roster')?.addEventListener('click', openEventOverview);
  $('btn-mode-wallet')?.addEventListener('click', () => setWorkspaceMode('wallet'));
  $('btn-back-guide')?.addEventListener('click', () => {
    if (guideBackMode === 'home') openHome();
    else setWorkspaceMode(guideBackMode);
  });

  $('btn-ask-ai-chat')?.addEventListener('click', () => {
    if ($('ai-attach-chat')) $('ai-attach-chat').checked = true;
    openGuide('chat');
  });
  $('btn-wallet-ask-ai')?.addEventListener('click', () => {
    if ($('ai-attach-wallet')) $('ai-attach-wallet').checked = true;
    openGuide('wallet');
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
  $('wallet-oidc-form')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const button = event.currentTarget.querySelector('button[type=submit]');
    button.disabled = true;
    try {
      await startOidcAliasRegistration();
    } catch (error) {
      toast(error.message, 'err');
    } finally {
      button.disabled = false;
    }
  });
  handleOidcRegistrationResult().catch((error) => toast(error.message, 'err'));
  $('btn-wallet-verify-github')?.addEventListener('click', () => {
    startGitHubAppConnect('wallet_github_alias').catch((err) => toast(err.message, 'err'));
  });

  const resetAiConsent = () => {
    const consent = $('ai-cloud-consent');
    if (consent) consent.checked = false;
  };
  $('ai-provider-select')?.addEventListener('change', (e) => {
    state.aiProviderMode = e.target.value;
    resetAiConsent();
    updateAiTrustUi().catch(() => {});
  });
  $('ai-knowledge-scope')?.addEventListener('change', (e) => {
    state.knowledgeScope = e.target.value;
  });
  $('btn-pack-sync')?.addEventListener('click', () => {
    syncGovbotKnowledgePack().catch((err) => toast(err.message, 'err'));
  });
  $('btn-pack-delete')?.addEventListener('click', () => {
    removeGovbotKnowledgePack().catch((err) => toast(err.message, 'err'));
  });
  updateKnowledgePackUi();
  for (const id of ['ai-attach-chat', 'ai-attach-wallet', 'ai-attach-procedure']) {
    $(id)?.addEventListener('change', () => {
      resetAiConsent();
      updateAiTrustUi().catch(() => {});
    });
  }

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

  for (const chip of /** @type {NodeListOf<HTMLElement>} */ (document.querySelectorAll('.chip-btn'))) {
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

  $('btn-refresh-receipt-evidence')?.addEventListener('click', () => {
    refreshReceiptEvidence().catch((err) => toast(err.message, 'err'));
  });
  $('receipt-verify-profile')?.addEventListener('change', () => {
    refreshReceiptEvidence().catch((err) => toast(err.message, 'err'));
  });
  $('btn-download-receipt-bundle')?.addEventListener('click', () => {
    if (!activeReceiptBundle) return;
    const json = JSON.stringify(activeReceiptBundle, null, 2);
    const shortId = String(activeReceiptBundle.envelope_id || 'receipt').slice(0, 12);
    downloadFile(new Blob([json], { type: 'application/json' }), `sorane-receipt-${shortId}.json`);
    toast('3層証跡バンドル JSON を保存しました');
  });
  $('btn-download-receipt-markdown')?.addEventListener('click', async () => {
    if (!activeReceiptBundle || !activeReceiptReport) return;
    const bundleSha256 = await computeReceiptBundleSha256(activeReceiptBundle);
    const md = renderReceiptEvidenceMarkdown({
      bundle: activeReceiptBundle,
      report: activeReceiptReport,
      bundleSha256,
    });
    const shortId = String(activeReceiptBundle.envelope_id || 'receipt').slice(0, 12);
    downloadFile(new Blob([md], { type: 'text/markdown;charset=utf-8' }), `sorane-receipt-${shortId}.md`);
    toast('Markdown 送達証明書を保存しました');
  });
  $('btn-preview-receipt-markdown')?.addEventListener('click', async () => {
    if (!activeReceiptBundle || !activeReceiptReport) return;
    const bundleSha256 = await computeReceiptBundleSha256(activeReceiptBundle);
    const md = renderReceiptEvidenceMarkdown({
      bundle: activeReceiptBundle,
      report: activeReceiptReport,
      bundleSha256,
    });
    const shortId = String(activeReceiptBundle.envelope_id || 'receipt').slice(0, 12);
    showPreviewResult(await previewMarkdownAttachment(md, `sorane-receipt-${shortId}.md`));
  });
  $('btn-preview-mode-doc')?.addEventListener('click', () => {
    activePreviewHtmlMode = 'doc';
    void renderActivePreviewFrame().catch((err) => {
      toast(err instanceof Error ? err.message : 'フォント適用に失敗しました', 'err');
    });
  });
  $('btn-preview-mode-form')?.addEventListener('click', () => {
    if (!activePreviewResult?.formHtml) return;
    activePreviewHtmlMode = 'form';
    void renderActivePreviewFrame().catch((err) => {
      toast(err instanceof Error ? err.message : 'フォント適用に失敗しました', 'err');
    });
  });
  $('btn-preview-mode-json')?.addEventListener('click', () => {
    const frame = $('preview-sandbox-frame');
    if (frame && activePreviewResult?.structuredJson) {
      frame.srcdoc = buildSandboxedPreviewDocument(`<pre>${escapeHtmlText(activePreviewResult.structuredJson)}</pre>`, {
        title: `${activePreviewResult.filename} (JSON)`,
      });
    }
  });
  $('btn-preview-toggle-bunsen')?.addEventListener('click', () => {
    previewBunsenEnabled = !previewBunsenEnabled;
    void renderActivePreviewFrame().catch((err) => {
      toast(err instanceof Error ? err.message : '文選明朝モードの切替に失敗しました', 'err');
    });
  });
  $('btn-preview-load-font')?.addEventListener('click', () => {
    $('preview-font-file')?.click();
  });
  $('preview-font-file')?.addEventListener('change', async (event) => {
    const file = event.target?.files?.[0];
    if (!file) return;
    try {
      const buf = new Uint8Array(await file.arrayBuffer());
      bunsenFontProvider.setLocalFontBytes(buf, file.name);
      previewBunsenEnabled = true;
      await renderActivePreviewFrame();
      toast(`ローカルフォント「${file.name}」を読み込みました（完全オフライン適用）`);
    } catch (err) {
      toast(err instanceof Error ? err.message : 'フォントファイルの読み込みに失敗しました', 'err');
    } finally {
      event.target.value = '';
    }
  });
  $('btn-preview-save-printable')?.addEventListener('click', async () => {
    if (!activePreviewResult?.printableHtml) return;
    let htmlOut = activePreviewResult.printableHtml;
    if (previewBunsenEnabled) {
      const resolved = await bunsenFontProvider.resolveCssForHtml(htmlOut);
      htmlOut = injectFontCssIntoSandboxedHtml(htmlOut, resolved.css, resolved.usesDataFont);
    }
    const base = String(activePreviewResult.filename || 'document').replace(/\.[^.]+$/, '');
    downloadFile(new Blob([htmlOut], { type: 'text/html;charset=utf-8' }), `${base}-printable.html`);
    toast('印刷用 HTML を保存しました');
  });
  $('btn-preview-save-disarmed')?.addEventListener('click', async () => {
    if (!activePreviewSource?.bytes) return;
    const btn = $('btn-preview-save-disarmed');
    if (btn) btn.disabled = true;
    try {
      const disarmed = await disarmGovXmlAttachment(activePreviewSource.bytes, activePreviewSource.filename);
      downloadFile(new Blob([/** @type {BlobPart} */ (disarmed.bytes)], { type: disarmed.mimeType }), disarmed.filename);
      const extra = disarmed.summary.signatureInvalidated
        ? '（注: 無害化に伴い元の電子署名は無効化されます）'
        : '';
      toast(`${disarmed.summary.label} — ${disarmed.filename} を保存しました${extra}`);
    } catch (error) {
      toast(error instanceof Error ? error.message : String(error), 'err');
    } finally {
      if (btn) btn.disabled = false;
    }
  });
  $('modal-attachment-preview')?.addEventListener('close', () => {
    activePreviewSource = null;
    activePreviewResult = null;
  });

  if (state.identity) handleGitHubOAuthCallbackIfPresent().catch(() => {});
}

await init();

