// SPDX-License-Identifier: MIT OR Apache-2.0
// soraneSend Web App — Simplified Encrypted Intake Forms & Evacuee Ledger

import { ackInboxEnvelopes } from './protocol/delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from './protocol/delivery-envelope.js';
import {
  createPasskeyWithPrf,
  DEFAULT_PUBLIC_RELAY_URL,
  unlockVaultSession,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from './protocol/findability.js';
import {
  getOnlineFormLinkStatus,
  ONLINE_FORM_PAGE,
  publishOnlineForm,
} from './protocol/online-form.js';
import { isCorrectionRequestId } from './protocol/online-form-link.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from './protocol/procedure-template.js';
import {
  checkSupplyRoundDuplicate,
  computeDedupDigests,
  createEvacueePassToken,
  createSignedRosterEvent,
  EVACUEE_PASS_PREFIX,
  filterForSafetyInquiry,
  findDuplicateCandidates,
  formatRosterCsv,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  isRosterAnyFileValue,
  isRosterFileListValue,
  isRosterGroupValue,
  materializeRosterEntries,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  summarizeRoster,
  verifyEvacueePassToken,
} from './protocol/roster.js';
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  createSpotInvitationV2,
  spotFormV2FromRoster,
  spotOrganizerCode,
  spotRowV2ToRosterCreatedEvent,
} from './protocol/spot-intake.js';
import {
  drawQrCode,
  readResponseQrImage,
  startCameraQrScanner,
} from '../spot/qr.js';
import { createAttachmentManager } from './attachments.js';
import {
  buildProcedureMarkdownFromRows,
  createFieldRowElement,
  PRESETS,
} from './create-form.js';
import {
  buildRosterDeltaPayload,
  extractMergeSource,
  mergeVaultRosters,
} from './roster-merge.js';
import {
  downloadBlobFile,
  downloadText,
  ensureManifestPublished,
  entryPrimaryName,
  fetchPublishedManifest,
  formatValueForSummary,
  getKindBadge,
  getRelayApiBase,
  getStatusOptions,
  isApplicationRecord,
  isEvacueeRecord,
  parseLocalVault,
  publishManifest,
  unlockEnvelope,
  validateRelayUrl,
} from './shared-utils.js';
import {
  captureVault,
  commitVault,
  readVault,
  restoreVaultRecords,
  VAULT_CONFLICT,
} from './vault-store.js';

/** @type {(id: string) => any} */
const $ = (id) => document.getElementById(id);
/** @type {(sel: string) => NodeListOf<HTMLElement>} */
const $$ = (sel) => document.querySelectorAll(sel);

const EXPIRY_FORMAT = new Intl.DateTimeFormat('ja-JP', {
  year: 'numeric',
  month: 'numeric',
  day: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
});

const state = {
  identity: null,
  rosters: {},
  procedureTemplates: [],
  backupMeta: {
    lastBackupAt: null,
    lastBackupRosterCount: 0,
    lastBackupEventCount: 0,
  },
  // Preserved transparently when sharing the vault with /lab/
  contacts: {},
  messages: {},
  mdocSessions: {},
  pendingApprovals: [],
};

let vaultSession = null;
let vaultRevision = null;
let vaultWrites = Promise.resolve();
let onboardingBusy = false;
let currentView = 'home';
let currentTab = 'distribute';
let activeRosterId = null;
let selectedPreset = 'shelter';
let selectedPassPrintSize = 'a4';
let backupBannerDismissedSignature = null;
let importedMarkdownSource = null;
let cameraScanner = null;
let toastTimer = null;
let correctionEntryId = null;
const TIME_ONLY_FORMAT = new Intl.DateTimeFormat('ja-JP', {
  hour: '2-digit',
  minute: '2-digit',
});
const TIME_WITH_SEC_FORMAT = new Intl.DateTimeFormat('ja-JP', {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
});
const AUTO_SYNC_INTERVAL_MS = 30_000;
const lastSyncedAtByRoster = new Map();
let syncInFlight = false;
/** @type {{ rosterId: string | null, message: string, at: number } | null} */
let lastSyncError = null;
/** @type {string | null} */
let networkBannerDismissedKey = null;
let hadOfflineSession = false;
/** @type {(() => Promise<void>) | null} */
let networkRetryAction = null;
let scanSessionCount = 0;
let scanAudioCtx = null;

const DEFAULT_SUPPLY_LABEL = '食料・水 1回目';

function normalizeSupplyRoundId(raw) {
  const trimmed = String(raw || '').trim() || DEFAULT_SUPPLY_LABEL;
  return trimmed.startsWith('supply:') ? trimmed : `supply:${trimmed}`;
}

function formatSupplyLabel(kind) {
  const s = String(kind || '').trim();
  return s.startsWith('supply:') ? s.slice('supply:'.length) : s;
}

function setSupplyRoundLabel(label) {
  const input = $('ws-supply-round');
  if (input) input.value = formatSupplyLabel(label);
  renderWorkspace();
}

function playScanFeedbackTone(kind) {
  if (!$('ws-scan-sound')?.checked) return;
  try {
    navigator.vibrate?.(kind === 'ok' ? 40 : [80, 60, 120]);
  } catch { /* ignore */ }
  try {
    const AudioCtx = window.AudioContext || window.webkitAudioContext;
    if (!AudioCtx) return;
    if (!scanAudioCtx) scanAudioCtx = new AudioCtx();
    if (scanAudioCtx.state === 'suspended') scanAudioCtx.resume().catch(() => {});
    const now = scanAudioCtx.currentTime;
    const playBeep = (freq, startOffset, duration, type, peakGain) => {
      const osc = scanAudioCtx.createOscillator();
      const gain = scanAudioCtx.createGain();
      osc.type = type;
      osc.frequency.setValueAtTime(freq, now + startOffset);
      gain.gain.setValueAtTime(peakGain, now + startOffset);
      gain.gain.exponentialRampToValueAtTime(0.001, now + startOffset + duration);
      osc.connect(gain);
      gain.connect(scanAudioCtx.destination);
      osc.start(now + startOffset);
      osc.stop(now + startOffset + duration);
    };
    if (kind === 'ok') {
      playBeep(880, 0, 0.07, 'sine', 0.08);
      playBeep(1175, 0.075, 0.09, 'sine', 0.08);
    } else {
      playBeep(260, 0, 0.08, 'triangle', 0.1);
      playBeep(260, 0.14, 0.11, 'triangle', 0.1);
    }
  } catch { /* ignore */ }
}

function clearScanFeedback() {
  scanSessionCount = 0;
  const box = $('ws-scan-feedback');
  if (box) box.className = 'scan-feedback hidden';
}

function showScanFeedback({ kind, title, detail = '' }) {
  if (kind === 'ok') scanSessionCount += 1;
  const box = $('ws-scan-feedback');
  if (box) {
    $('ws-scan-feedback-title').textContent = title;
    $('ws-scan-feedback-detail').textContent = detail;
    $('ws-scan-feedback-meta').textContent = `${TIME_WITH_SEC_FORMAT.format(new Date())} · 今回の連続読取: ${scanSessionCount} 件`;
    box.className = `scan-feedback is-${kind}`;
  }
  playScanFeedbackTone(kind);
}

function toast(message, kind = '') {
  const el = $('toast');
  if (!el) return;
  el.textContent = String(message || '');
  el.className = `toast${kind ? ` ${kind}` : ''}`;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 4200);
}

const {
  revokeDetailBlobUrls,
  buildAttachmentCard,
} = createAttachmentManager({
  getIdentity: () => state.identity,
  toast,
});

function normalizeBackupMeta(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  return {
    lastBackupAt: typeof src.lastBackupAt === 'number' && Number.isFinite(src.lastBackupAt) ? src.lastBackupAt : null,
    lastBackupRosterCount: typeof src.lastBackupRosterCount === 'number' && Number.isFinite(src.lastBackupRosterCount) ? src.lastBackupRosterCount : 0,
    lastBackupEventCount: typeof src.lastBackupEventCount === 'number' && Number.isFinite(src.lastBackupEventCount) ? src.lastBackupEventCount : 0,
  };
}

function snapshot({ backup = false } = {}) {
  return {
    identity: state.identity,
    contacts: state.contacts,
    rosters: state.rosters,
    procedureTemplates: state.procedureTemplates,
    backupMeta: state.backupMeta,
    ...(!backup ? { mdocSessions: state.mdocSessions } : {}),
    messages: state.messages,
    pendingApprovals: state.pendingApprovals,
  };
}

function applySnapshot(parsed) {
  state.identity = parsed.identity;
  state.rosters = parsed.rosters && typeof parsed.rosters === 'object' ? parsed.rosters : {};
  state.procedureTemplates = Array.isArray(parsed.procedureTemplates) ? parsed.procedureTemplates : [];
  state.backupMeta = normalizeBackupMeta(parsed.backupMeta);
  state.contacts = parsed.contacts && typeof parsed.contacts === 'object' ? parsed.contacts : {};
  state.messages = parsed.messages && typeof parsed.messages === 'object' ? parsed.messages : {};
  state.mdocSessions = parsed.mdocSessions && typeof parsed.mdocSessions === 'object' ? parsed.mdocSessions : {};
  state.pendingApprovals = Array.isArray(parsed.pendingApprovals) ? parsed.pendingApprovals : [];
}

function writeVault(payload, session, expectedVault) {
  const captured = captureVault(payload, session);
  const write = vaultWrites.catch(() => {}).then(async () => {
    const ordinary = expectedVault === undefined;
    if (ordinary && session !== vaultSession) throw new Error(VAULT_CONFLICT);
    const expected = ordinary ? vaultRevision : expectedVault;
    vaultRevision = await commitVault(captured, session, expected);
    vaultSession = session;
  });
  vaultWrites = write;
  return write;
}

function saveState({ reportError = true } = {}) {
  const write = vaultSession
    ? writeVault(snapshot(), vaultSession)
    : Promise.reject(new Error('端末のロックを解除してから操作してください。'));
  if (reportError) write.catch((err) => toast(err.message, 'err'));
  return write;
}

async function copyToClipboard(text, okMessage = 'コピーしました') {
  try {
    await navigator.clipboard.writeText(text);
    toast(okMessage, 'ok');
  } catch {
    toast('コピーに失敗しました。URL を手動で選択してコピーしてください。', 'err');
  }
}

// ============================================================================
// Onboarding & Unlock
// ============================================================================

async function renderOnboarding() {
  stopCamera();
  $('app-shell').classList.add('hidden');
  $('view-onboarding').classList.remove('hidden');

  const { raw } = await readVault();
  const envelope = raw ? parseLocalVault(raw) : null;
  const locked = Boolean(envelope);
  const usesPassphrase = envelope?.kdf === 'pbkdf2-sha256';

  $('form-onboard-create').classList.toggle('hidden', locked);
  $('form-onboard-unlock').classList.toggle('hidden', !locked);
  $('onboard-unlock-passphrase-wrap').classList.toggle('hidden', !usesPassphrase);
  $('onboard-unlock-passphrase').required = usesPassphrase;
  $('onboard-unlock-passphrase').disabled = !usesPassphrase;
  $('btn-onboard-unlock').textContent = usesPassphrase ? 'パスフレーズで開く' : 'パスキーでロックを解除';

  const defaultRelay = location.protocol === 'https:' ? location.origin : DEFAULT_PUBLIC_RELAY_URL;
  if (!$('onboard-relay-url').value) $('onboard-relay-url').value = defaultRelay;
}

async function handleOnboardCreate(event) {
  event.preventDefault();
  if (onboardingBusy) return;
  const errEl = $('onboard-create-error');
  errEl.classList.add('hidden');
  onboardingBusy = true;
  $('btn-onboard-start').disabled = true;

  try {
    if ((await readVault()).raw !== null) {
      throw new Error('この端末には既にデータがあります。ロックを解除してください。');
    }
    const displayName = $('onboard-name').value.trim() || '受付担当';
    const passphrase = $('onboard-passphrase').value;
    if (passphrase && passphrase.length < 12) {
      throw new Error('パスフレーズは 12 文字以上で入力してください（空欄にするとパスキーを使います）。');
    }
    const relayInput = $('onboard-relay-url').value.trim() || DEFAULT_PUBLIC_RELAY_URL;
    validateRelayUrl(relayInput);

    const signing = await generateSigningKeyPair();
    const encryption = await generateEncryptionKeyPair();
    const did = didJwkFromPublicJwk(signing.publicJwk);
    const keyHash = await keyHashFromDid(did);
    const manifest = await createSignedManifest({
      rootPrivateJwk: signing.privateJwk,
      rootPublicJwk: signing.publicJwk,
      encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
      relays: [{ priority: 1, url: getRelayApiBase(relayInput), provider: 'cloudflare' }],
      seq: 1,
    });

    const payload = {
      identity: {
        displayName,
        relayUrl: relayInput,
        signing,
        encryption,
        did,
        keyHash,
        manifest,
        passkeyProtected: !passphrase,
      },
      rosters: {},
      procedureTemplates: [],
      backupMeta: {
        lastBackupAt: null,
        lastBackupRosterCount: 0,
        lastBackupEventCount: 0,
      },
      contacts: {},
      messages: {},
      pendingApprovals: [],
    };

    let session;
    if (passphrase) {
      const env = await wrapVaultWithPassphrase(passphrase, '{}');
      session = await unlockVaultSession(env, passphrase);
    } else {
      const cred = await createPasskeyWithPrf(displayName);
      if (!cred.prfSupported || !cred.prfSecret) {
        $('onboard-advanced').open = true;
        throw new Error('この環境ではパスキー保護に対応していないため、「保護方法・接続先の設定」から 12 文字以上のパスフレーズを入力してください。');
      }
      try {
        const env = await wrapVaultWithPrfSecret(cred.prfSecret, '{}', {
          credentialId: cred.credentialId,
          rpId: location.hostname,
        });
        session = await unlockVaultSession(env, cred.prfSecret);
      } finally {
        cred.prfSecret.fill(0);
      }
    }

    await writeVault(payload, session, null);
    applySnapshot(payload);
    $('onboard-passphrase').value = '';

    try {
      await publishManifest(state.identity);
    } catch {
      toast('端末の準備ができました（オフライン時は QR 受付を利用できます）');
    }

    enterApp();
  } catch (err) {
    errEl.textContent = err.message || '開始できませんでした。';
    errEl.classList.remove('hidden');
  } finally {
    onboardingBusy = false;
    $('btn-onboard-start').disabled = false;
  }
}

async function handleOnboardUnlock(event) {
  event.preventDefault();
  if (onboardingBusy) return;
  const statusEl = $('onboard-unlock-status');
  statusEl.textContent = 'ロックを解除しています...';
  onboardingBusy = true;
  $('btn-onboard-unlock').disabled = true;

  try {
    const { raw, legacy } = await readVault();
    if (!raw) throw new Error('保存データが見つかりません。バックアップから復元してください。');
    const envelope = parseLocalVault(raw);
    if (!envelope) throw new Error('保存データを読み込めません。');
    const pass = $('onboard-unlock-passphrase').value;
    const session = await unlockEnvelope(envelope, pass);
    const parsed = JSON.parse(await session.open());
    if (!parsed?.identity?.did || !parsed.identity.signing?.privateJwk || !parsed.identity.encryption?.privateJwk) {
      throw new Error('復号したデータに鍵情報が含まれていません。');
    }
    if (!legacy) await restoreVaultRecords(parsed, session, raw);
    parsed.identity.passkeyProtected = envelope.kdf === 'webauthn-prf-hkdf-sha256';
    if (legacy) {
      await writeVault(parsed, session, raw);
    } else {
      vaultRevision = raw;
      vaultSession = session;
    }
    applySnapshot(parsed);
    $('onboard-unlock-passphrase').value = '';
    statusEl.textContent = '';
    enterApp();
  } catch (err) {
    statusEl.textContent = err.message || 'ロック解除に失敗しました。';
  } finally {
    onboardingBusy = false;
    $('btn-onboard-unlock').disabled = false;
  }
}

function computeVaultDataStats(rosters = state.rosters) {
  const records = Object.values(rosters || {});
  const rosterCount = records.length;
  const eventCount = records.reduce((sum, rec) => sum + (Array.isArray(rec?.events) ? rec.events.length : 0), 0);
  return { rosterCount, eventCount };
}

function formatBackupFileStamp(date) {
  const pad = (n) => String(n).padStart(2, '0');
  return `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}-${pad(date.getHours())}${pad(date.getMinutes())}`;
}

function getBackupStatusInfo() {
  const { rosterCount, eventCount } = computeVaultDataStats();
  const meta = normalizeBackupMeta(state.backupMeta);
  const signature = `${meta.lastBackupAt ?? 'none'}:${rosterCount}:${eventCount}`;

  if (rosterCount === 0) {
    return {
      needsBackup: false,
      isUpToDate: true,
      level: 'info',
      title: '',
      message: '',
      settingsText: '受付を作成するとバックアップ対象になります',
      signature,
    };
  }

  if (meta.lastBackupAt === null) {
    return {
      needsBackup: true,
      isUpToDate: false,
      level: eventCount > 0 ? 'warn' : 'info',
      title: eventCount > 0
        ? '台帳データがまだバックアップされていません'
        : '受付を作成しました（バックアップをおすすめします）',
      message: eventCount > 0
        ? `現在 ${rosterCount} 件の受付・${eventCount} 件の記録がこの端末のみに保存されています。端末故障やスタッフ交代に備えて暗号化バックアップを保存してください。`
        : '端末の故障や交代スタッフへの引き継ぎに備えて、暗号化バックアップを 1 度保存しておくと安心です。',
      settingsText: '最終バックアップ: 未保存（この端末のみに保存中）',
      signature,
    };
  }

  const formatted = EXPIRY_FORMAT.format(new Date(meta.lastBackupAt));
  const deltaEvents = Math.max(0, eventCount - meta.lastBackupEventCount);
  const deltaRosters = Math.max(0, rosterCount - meta.lastBackupRosterCount);

  if (deltaEvents > 0 || deltaRosters > 0) {
    const changeText = deltaEvents > 0
      ? `${deltaEvents} 件の記録`
      : `${deltaRosters} 件の受付`;
    return {
      needsBackup: true,
      isUpToDate: false,
      level: 'warn',
      title: '前回のバックアップ以降に更新があります',
      message: `最終保存（${formatted}）から ${changeText} が追加・更新されています。交代前や区切りのタイミングで再保存してください。`,
      settingsText: `最終バックアップ: ${formatted}（以降に更新あり）`,
      signature,
    };
  }

  return {
    needsBackup: false,
    isUpToDate: true,
    level: 'info',
    title: '',
    message: '',
    settingsText: `最終バックアップ: ${formatted}（最新の状態）`,
    signature,
  };
}

function renderBackupStatus() {
  const info = getBackupStatusInfo();
  const banner = $('backup-reminder-banner');
  if (banner) {
    const showBanner = Boolean(state.identity)
      && currentView !== 'create'
      && info.needsBackup
      && backupBannerDismissedSignature !== info.signature;
    banner.classList.toggle('hidden', !showBanner);
    banner.className = `backup-banner backup-banner-${info.level}${showBanner ? '' : ' hidden'}`;
    if (showBanner) {
      $('backup-banner-title').textContent = info.title;
      $('backup-banner-text').textContent = info.message;
    }
  }

  const dot = $('top-backup-badge');
  if (dot) dot.classList.toggle('hidden', !state.identity || !info.needsBackup);

  const settingsStatus = $('settings-backup-status');
  if (settingsStatus) {
    settingsStatus.textContent = info.settingsText;
    settingsStatus.className = `backup-status-pill small ${info.isUpToDate ? 'is-ok' : 'is-warn'}`;
  }

  const manageStatus = $('ws-manage-backup-status');
  if (manageStatus) {
    manageStatus.textContent = info.settingsText;
    manageStatus.className = `backup-status-pill small ${info.isUpToDate ? 'is-ok' : 'is-warn'}`;
  }
}

async function importBackupFile(file) {
  const { raw: expectedVault } = await readVault();
  const envelope = JSON.parse(await file.text());
  if (!envelope || envelope.schema !== 'sorane.send.wrapped-vault.v1') {
    throw new Error('soraneSend のバックアップファイルではありません。');
  }
  const pass = envelope.kdf === 'pbkdf2-sha256'
    ? ($('settings-backup-pass')?.value || window.prompt('バックアップのパスフレーズを入力してください') || '')
    : undefined;
  const session = await unlockEnvelope(envelope, pass);
  const parsed = JSON.parse(await session.open());
  if (!parsed?.identity?.did || !parsed.identity.signing?.privateJwk || !parsed.identity.encryption?.privateJwk) {
    throw new Error('バックアップ内の鍵情報が不正です。');
  }
  const stats = computeVaultDataStats(parsed.rosters);
  if (expectedVault !== null && !window.confirm(`バックアップ内の受付（${stats.rosterCount} 件）でこの端末のデータを置き換えます。よろしいですか？`)) {
    return;
  }
  parsed.identity.passkeyProtected = envelope.kdf === 'webauthn-prf-hkdf-sha256';
  parsed.backupMeta = {
    lastBackupAt: parsed.backupMeta?.lastBackupAt || Date.now(),
    lastBackupRosterCount: stats.rosterCount,
    lastBackupEventCount: stats.eventCount,
  };
  delete parsed.mdocSessions;
  await writeVault(parsed, session, expectedVault);
  applySnapshot(parsed);
  backupBannerDismissedSignature = null;
  if ($('settings-backup-pass')) $('settings-backup-pass').value = '';
  $('modal-settings')?.close();
  toast('バックアップから復元しました', 'ok');
  enterApp();
  renderBackupStatus();
}

async function exportBackupFile() {
  const pass = $('settings-backup-pass').value;
  if (!pass) throw new Error('バックアップ用のパスフレーズを入力してください。');
  await vaultWrites.catch(() => {});
  const stats = computeVaultDataStats();
  const savedAt = Date.now();
  const nextMeta = {
    lastBackupAt: savedAt,
    lastBackupRosterCount: stats.rosterCount,
    lastBackupEventCount: stats.eventCount,
  };
  const backupSnapshot = { ...snapshot({ backup: true }), backupMeta: nextMeta };
  const envelope = await wrapVaultWithPassphrase(pass, JSON.stringify(backupSnapshot));
  state.backupMeta = nextMeta;
  backupBannerDismissedSignature = null;
  await saveState({ reportError: false });
  downloadText(
    `sorane-send-backup-${formatBackupFileStamp(new Date(savedAt))}-${state.identity.keyHash.slice(0, 8)}.json`,
    JSON.stringify(envelope, null, 2),
    'application/json',
  );
  $('settings-backup-pass').value = '';
  renderBackupStatus();
  toast('暗号化バックアップを保存しました', 'ok');
}

async function exportActiveRosterDelta() {
  const rec = getActiveRecord();
  if (!rec || !state.identity) return;
  const pass = ($('manage-merge-pass')?.value || $('settings-backup-pass')?.value || '').trim();
  if (!pass) throw new Error('差分ファイルの暗号化パスフレーズを入力してください。');
  await vaultWrites.catch(() => {});
  const payload = buildRosterDeltaPayload(state.identity.did, rec);
  const envelope = await wrapVaultWithPassphrase(pass, JSON.stringify(payload));
  const stamp = formatBackupFileStamp(new Date());
  const shortId = rec.roster.roster_id.replace(/[^a-zA-Z0-9_-]/g, '').slice(-8) || 'roster';
  downloadText(
    `sorane-send-delta-${stamp}-${shortId}.json`,
    JSON.stringify(envelope, null, 2),
    'application/json',
  );
  if ($('manage-merge-pass')) $('manage-merge-pass').value = '';
  toast('この受付の差分ファイル（鍵なし）を保存しました', 'ok');
}

/**
 * @param {File} file
 * @param {{ passInputId?: string, statusElId?: string, targetRosterId?: string }} [options]
 */
async function importMergeFile(file, { passInputId = 'settings-backup-pass', statusElId = 'settings-merge-status', targetRosterId } = {}) {
  if (!state.identity?.did) {
    throw new Error('先にこの端末のロックを解除してください。');
  }
  const envelope = JSON.parse(await file.text());
  if (!envelope || envelope.schema !== 'sorane.send.wrapped-vault.v1') {
    throw new Error('soraneSend の暗号化バックアップまたは差分ファイルではありません。');
  }
  const pass = envelope.kdf === 'pbkdf2-sha256'
    ? (($(passInputId)?.value || $('settings-backup-pass')?.value || window.prompt('統合するファイルのパスフレーズを入力してください') || ''))
    : undefined;
  const session = await unlockEnvelope(envelope, pass);
  const parsed = JSON.parse(await session.open());
  const source = extractMergeSource(parsed);
  if (source.ownerDid !== state.identity.did) {
    throw new Error('別の運営者鍵で作成されたファイルのため統合できません（同じバックアップから運用した端末のファイルのみ統合できます）。');
  }

  const { rosters, summary } = await mergeVaultRosters(state.rosters, source.rosters, {
    allowedSignerDids: [state.identity.did],
    targetRosterId,
  });

  const changed = summary.addedRosters > 0 || summary.mergedRosters > 0 || summary.addedEvents > 0;
  if (changed) {
    state.rosters = rosters;
    await saveState({ reportError: false });
  }
  if ($(passInputId)) $(passInputId).value = '';

  const parts = [];
  if (summary.addedRosters > 0) parts.push(`新規受付 ${summary.addedRosters} 件`);
  if (summary.addedEvents > 0) parts.push(`記録 ${summary.addedEvents} 件を追加`);
  if (summary.duplicateEvents > 0) parts.push(`既存重複 ${summary.duplicateEvents} 件をスキップ`);
  if (summary.rejectedEvents > 0 || summary.rejectedRosters > 0) {
    parts.push(`署名不一致 ${summary.rejectedEvents + summary.rejectedRosters} 件を除外`);
  }
  const summaryText = parts.length > 0
    ? `統合完了: ${parts.join(' / ')}`
    : '統合完了: 新しく追加された記録はありませんでした（最新状態です）';

  const statusEl = $(statusElId);
  if (statusEl) {
    statusEl.textContent = summaryText;
    statusEl.className = `merge-status-note small${summary.rejectedEvents > 0 || summary.rejectedRosters > 0 ? ' is-warn' : ''}`;
  }

  if (currentView === 'workspace') renderWorkspace();
  else renderHome();
  renderBackupStatus();
  renderNetworkStatusBanner();
  toast(summaryText, changed ? 'ok' : '');
}

async function publishPendingOfflineRosters() {
  const pending = sortedRosters().filter((rec) => !rec.onlineForm?.id && rec.procedure?.form);
  if (!pending.length) return;
  const relayApi = getRelayApiBase(state.identity.relayUrl);
  let published = 0;
  let failed = 0;
  for (const rec of pending) {
    try {
      const formDef = { ...rec.procedure.form, relay: relayApi };
      const { signedFormToken, formSha256 } = await createSignedSpotFormV2(formDef, state.identity.signing);
      await ensureManifestPublished(state.identity);
      const id = await publishOnlineForm(relayApi, signedFormToken, state.identity.signing, state.identity.keyHash);
      rec.onlineForm = { id, formSha256, publishedAt: Date.now() };
      rec.organizerCode = await spotOrganizerCode(state.identity.did);
      published += 1;
    } catch {
      failed += 1;
    }
  }
  if (published > 0) {
    await saveState({ reportError: false });
    lastSyncError = null;
  }
  if (failed > 0) {
    lastSyncError = {
      rosterId: currentView === 'workspace' ? activeRosterId : null,
      message: `${failed} 件の受付をオンライン公開できませんでした。接続を確認して再試行してください。`,
      at: Date.now(),
    };
  }
  if (currentView === 'workspace') renderWorkspace();
  else renderHome();
  renderNetworkStatusBanner();
  if (published > 0) toast(`${published} 件の受付をオンライン公開しました`, 'ok');
  else if (failed > 0) toast('オンライン公開に失敗しました', 'err');
}

function renderNetworkStatusBanner() {
  const banner = $('network-status-banner');
  if (!banner) return;
  const retryBtn = $('btn-network-retry');
  const dismissBtn = $('btn-network-dismiss');
  networkRetryAction = null;

  if (!state.identity) {
    banner.classList.add('hidden');
    return;
  }

  const isOffline = typeof navigator !== 'undefined' && navigator.onLine === false;
  if (isOffline) {
    hadOfflineSession = true;
    banner.className = 'network-banner network-banner-offline';
    $('network-banner-title').textContent = 'オフラインモードで動作中です';
    $('network-banner-text').textContent = '代理登録・QR 読取・紙 QR 配給打刻・CSV 出力はそのまま利用できます。通信回復後に自動で同期を再開します。';
    retryBtn.classList.add('hidden');
    dismissBtn.classList.add('hidden');
    return;
  }

  if (lastSyncError) {
    const key = `err:${lastSyncError.at}`;
    if (networkBannerDismissedKey !== key) {
      banner.className = 'network-banner network-banner-error';
      $('network-banner-title').textContent = 'リレーとの同期に失敗しました';
      $('network-banner-text').textContent = lastSyncError.message;
      retryBtn.textContent = '今すぐ再試行';
      retryBtn.classList.remove('hidden');
      dismissBtn.classList.remove('hidden');
      const targetId = lastSyncError.rosterId;
      networkRetryAction = async () => {
        if (targetId && activeRosterId === targetId && currentView === 'workspace') {
          await syncActiveRecord({ quiet: false });
        } else {
          await syncAllRecords();
        }
      };
      return;
    }
  }

  const unpublished = sortedRosters().filter((rec) => !rec.onlineForm?.id && rec.procedure?.form);
  if (unpublished.length > 0 && (hadOfflineSession || (currentView === 'workspace' && !getActiveRecord()?.onlineForm?.id))) {
    const key = `unpub:${unpublished.map((r) => r.roster.roster_id).join(',')}`;
    if (networkBannerDismissedKey !== key) {
      banner.className = 'network-banner network-banner-recovery';
      $('network-banner-title').textContent = hadOfflineSession
        ? `通信が回復しました（未公開の受付 ${unpublished.length} 件）`
        : `オフライン作成の受付（${unpublished.length} 件）をオンライン公開できます`;
      $('network-banner-text').textContent = 'オンライン公開すると回答用短縮 URL と自動同期が有効になります。';
      retryBtn.textContent = 'オンライン公開する';
      retryBtn.classList.remove('hidden');
      dismissBtn.classList.remove('hidden');
      networkRetryAction = publishPendingOfflineRosters;
      return;
    }
  }

  banner.classList.add('hidden');
}

async function handleOnlineRecovery() {
  lastSyncError = null;
  networkBannerDismissedKey = null;
  renderNetworkStatusBanner();
  if (!state.identity) return;
  if (currentView === 'workspace') {
    const rec = getActiveRecord();
    if (rec?.onlineForm?.id) {
      await syncActiveRecord({ quiet: false });
    }
  } else if (currentView === 'home' && sortedRosters().some((r) => r.onlineForm?.id)) {
    await syncAllRecords();
  }
}

// ============================================================================
// Navigation & Views
// ============================================================================

function enterApp() {
  $('view-onboarding').classList.add('hidden');
  $('app-shell').classList.remove('hidden');
  showView('home');
}

function showView(view) {
  stopCamera();
  currentView = view;
  $('view-home').classList.toggle('hidden', view !== 'home');
  $('view-create').classList.toggle('hidden', view !== 'create');
  $('view-workspace').classList.toggle('hidden', view !== 'workspace');

  if (view === 'home') renderHome();
  else if (view === 'create') renderCreateView();
  else if (view === 'workspace') renderWorkspace();
  renderBackupStatus();
  renderNetworkStatusBanner();
}

function setWorkspaceTab(tab, { focus = false } = {}) {
  if (tab !== 'distribute') stopCamera();
  currentTab = tab;
  const tabs = [
    ['distribute', $('tab-distribute'), $('panel-distribute')],
    ['responses', $('tab-responses'), $('panel-responses')],
    ['manage', $('tab-manage'), $('panel-manage')],
  ];
  for (const [key, btn, panel] of tabs) {
    const active = key === tab;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', active ? 'true' : 'false');
    btn.setAttribute('tabindex', active ? '0' : '-1');
    panel.classList.toggle('hidden', !active);
    if (active && focus) btn.focus();
  }
}

// ============================================================================
// Screen A: Home (Intake List)
// ============================================================================

function sortedRosters() {
  return Object.values(state.rosters).sort((a, b) => (b.roster?.created_at || 0) - (a.roster?.created_at || 0));
}

function renderHome() {
  const records = sortedRosters();
  const empty = records.length === 0;
  $('home-empty').classList.toggle('hidden', !empty);
  $('home-list-section').classList.toggle('hidden', empty);
  $('btn-home-sync-all').classList.toggle('hidden', empty);
  $('home-subtitle').textContent = `${state.identity?.displayName || '受付担当'} として利用中 — すべての回答はこの端末だけで復号されます。`;

  const list = $('home-intake-list');
  list.replaceChildren();
  for (const rec of records) {
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const activeCount = entries.filter((e) => e.status !== 'removed').length;
    const pendingCount = entries.filter((e) => e.status === 'pending').length;
    const badge = getKindBadge(rec);
    const hasOnline = Boolean(rec.onlineForm?.id);

    const li = document.createElement('li');
    li.className = 'intake-card';

    const head = document.createElement('div');
    head.className = 'intake-card-head';
    const title = document.createElement('h3');
    title.className = 'intake-card-title';
    title.textContent = rec.roster.title;
    const kindEl = document.createElement('span');
    kindEl.className = badge.cls;
    kindEl.textContent = badge.text;
    head.append(title, kindEl);

    const stats = document.createElement('div');
    stats.className = 'intake-card-stats';
    const s1 = document.createElement('span');
    s1.textContent = `回答 ${activeCount} 件`;
    const s2 = document.createElement('span');
    s2.textContent = pendingCount > 0 ? `未確認 ${pendingCount} 件` : '未確認なし';
    const s3 = document.createElement('span');
    s3.textContent = hasOnline ? 'オンライン＋QR' : 'オフライン QR';
    stats.append(s1, s2, s3);

    const actions = document.createElement('div');
    actions.className = 'btn-row mt-xs';
    const openBtn = document.createElement('button');
    openBtn.type = 'button';
    openBtn.className = 'btn primary small-btn';
    openBtn.textContent = '開く';
    openBtn.addEventListener('click', () => openWorkspace(rec.roster.roster_id, activeCount > 0 ? 'responses' : 'distribute'));
    const shareBtn = document.createElement('button');
    shareBtn.type = 'button';
    shareBtn.className = 'btn small-btn';
    shareBtn.textContent = 'URL・QR';
    shareBtn.addEventListener('click', () => openWorkspace(rec.roster.roster_id, 'distribute'));
    actions.append(openBtn, shareBtn);

    li.append(head, stats, actions);
    list.append(li);
  }
  renderBackupStatus();
}

// ============================================================================
// Screen B: Create New Intake
// ============================================================================

function updateCreateFieldCount() {
  const count = $('create-fields-list')?.children.length || 0;
  $('create-field-count').textContent = String(count);
}

function addCreateFieldRow(initial = {}) {
  const list = $('create-fields-list');
  const row = createFieldRowElement(initial, {
    list,
    onRemoved: updateCreateFieldCount,
    onValidationError: (msg) => toast(msg, 'err'),
  });
  list.append(row);
  updateCreateFieldCount();
}

function applyPreset(presetKey) {
  selectedPreset = PRESETS[presetKey] ? presetKey : 'shelter';
  importedMarkdownSource = null;
  $('create-import-status').textContent = '';
  $('create-import-md').value = '';
  $('create-error').classList.add('hidden');

  for (const btn of $$('[data-select-preset]')) {
    btn.setAttribute('aria-pressed', btn.dataset.selectPreset === selectedPreset ? 'true' : 'false');
  }
  const preset = PRESETS[selectedPreset];
  $('create-title').value = preset.defaultTitle;
  $('create-overview').value = preset.defaultOverview;
  $('create-fields-list').replaceChildren();
  for (const field of preset.fields) addCreateFieldRow(field);
  $('create-fields-details').open = false;
}

function renderCreateView() {
  applyPreset(selectedPreset);
}

function buildProcedureMarkdownFromCreateForm() {
  if (importedMarkdownSource) return importedMarkdownSource;
  return buildProcedureMarkdownFromRows({
    title: $('create-title').value.trim(),
    overview: $('create-overview').value.trim(),
    rows: [...$('create-fields-list').children],
    selectedPreset,
  });
}

async function handleCreateSubmit(event) {
  event.preventDefault();
  const errEl = $('create-error');
  errEl.classList.add('hidden');
  const submitBtn = $('btn-create-submit');
  submitBtn.disabled = true;

  try {
    const source = buildProcedureMarkdownFromCreateForm();
    const template = parseProcedureTemplateMarkdown(source);
    const relayApi = getRelayApiBase(state.identity.relayUrl);
    const compiled = compileProcedureTemplate(template, {
      ownerAnchorDid: state.identity.did,
      relayUrl: relayApi,
    });
    if ($('create-title').value.trim()) {
      compiled.roster.title = $('create-title').value.trim();
      compiled.spotFormV2.title = $('create-title').value.trim();
    }
    if (selectedPreset === 'shelter' && !importedMarkdownSource) {
      compiled.roster.template_kind = 'evacuee';
    }

    const rec = {
      roster: compiled.roster,
      events: [],
      procedure: {
        source,
        template: compiled.template,
        form: compiled.spotFormV2,
      },
    };

    const formDef = { ...rec.procedure.form, relay: relayApi };
    const { signedFormToken, formSha256 } = await createSignedSpotFormV2(formDef, state.identity.signing);
    rec.organizerCode = await spotOrganizerCode(state.identity.did);

    let publishedOnline = false;
    try {
      await ensureManifestPublished(state.identity);
      const id = await publishOnlineForm(relayApi, signedFormToken, state.identity.signing, state.identity.keyHash);
      rec.onlineForm = { id, formSha256, publishedAt: Date.now() };
      publishedOnline = true;
    } catch {
      // Offline / unreachable relay: still save cleanly for offline QR intake
      const invite = await createSpotInvitationV2(formDef, state.identity.signing);
      rec.offlineInvite = invite.invitation;
    }

    state.rosters[rec.roster.roster_id] = rec;
    await saveState({ reportError: false });

    toast(
      publishedOnline
        ? '受付を作成し、回答用 URL と QR を発行しました'
        : 'オフライン受付を作成しました（QR コードで受付できます）',
      'ok',
    );
    openWorkspace(rec.roster.roster_id, 'distribute');
  } catch (err) {
    errEl.textContent = err.message || '受付を作成できませんでした。';
    errEl.classList.remove('hidden');
  } finally {
    submitBtn.disabled = false;
  }
}

// ============================================================================
// Screen C: Workspace (Distribute / Responses / Manage)
// ============================================================================

function getActiveRecord() {
  return activeRosterId ? state.rosters[activeRosterId] || null : null;
}

function openWorkspace(rosterId, initialTab = 'distribute') {
  const rec = state.rosters[rosterId];
  if (!rec) return showView('home');
  activeRosterId = rosterId;
  clearScanFeedback();
  showView('workspace');
  setWorkspaceTab(initialTab);
  updateLastSyncLabel(rec);
  void maybeAutoSyncActiveRecord();
}

async function buildShareTarget(rec) {
  const origin = location.origin.startsWith('http') ? location.origin : DEFAULT_PUBLIC_RELAY_URL;
  if (rec.onlineForm?.id) {
    const url = `${origin}${ONLINE_FORM_PAGE}#${rec.onlineForm.id}`;
    return { mode: 'online', url, caption: 'スマホの標準カメラで読み取って回答できます' };
  }
  const relayApi = getRelayApiBase(state.identity.relayUrl);
  const formDef = rec.procedure?.form
    ? { ...rec.procedure.form, relay: relayApi }
    : spotFormV2FromRoster(rec.roster, relayApi);
  const invite = await createSpotInvitationV2(formDef, state.identity.signing);
  rec.organizerCode = rec.organizerCode || await spotOrganizerCode(state.identity.did);
  const url = `${origin}/spot/#${new URLSearchParams({ invite: invite.invitation, recipient: state.identity.did }).toString()}`;
  return { mode: 'offline', url, qrPayload: invite.invitation, caption: 'オフライン受付用 QR（soraneSpot で読取）' };
}

async function renderWorkspace() {
  const rec = getActiveRecord();
  if (!rec) return showView('home');

  const isEvacuee = isEvacueeRecord(rec);
  const entries = materializeRosterEntries(rec.roster, rec.events || []);
  const visibleEntries = entries.filter((e) => e.status !== 'removed');
  const pendingCount = visibleEntries.filter((e) => e.status === 'pending').length;
  const badge = getKindBadge(rec);

  $('ws-title').textContent = rec.roster.title;
  $('ws-kind-badge').className = badge.cls;
  $('ws-kind-badge').textContent = badge.text;
  $('ws-pub-badge').textContent = rec.onlineForm?.id ? 'オンライン公開中' : 'オフライン運用中';
  $('ws-pub-badge').className = rec.onlineForm?.id ? 'pill pill-ok' : 'pill pill-warn';
  $('ws-meta').textContent = `回答 ${visibleEntries.length} 件 / 項目数 ${rec.roster.fields.length}`;
  $('tab-responses-count').textContent = String(visibleEntries.length);

  // Next Action Banner
  const nextText = $('ws-next-text');
  const nextActions = $('ws-next-actions');
  nextActions.replaceChildren();
  if (visibleEntries.length === 0) {
    nextText.textContent = '次のステップ：QR を印刷して配るか、「回答画面を別タブで試す」から 1 件テスト回答してみましょう。';
    const tryBtn = document.createElement('button');
    tryBtn.type = 'button';
    tryBtn.className = 'btn primary small-btn';
    tryBtn.textContent = 'テスト回答してみる';
    tryBtn.addEventListener('click', () => $('link-ws-try-form').click());
    nextActions.append(tryBtn);
  } else if (pendingCount > 0) {
    nextText.textContent = `未確認の回答が ${pendingCount} 件あります。「2. 回答一覧」から内容を確認できます。`;
    if (currentTab !== 'responses') {
      const goBtn = document.createElement('button');
      goBtn.type = 'button';
      goBtn.className = 'btn primary small-btn';
      goBtn.textContent = '回答一覧を見る';
      goBtn.addEventListener('click', () => setWorkspaceTab('responses'));
      nextActions.append(goBtn);
    }
  } else {
    nextText.textContent = isEvacuee
      ? `現在 ${visibleEntries.length} 名が登録されています。配給打刻や本部向け集計を確認できます。`
      : `現在 ${visibleEntries.length} 件の回答を管理中です。必要に応じて CSV 出力やバックアップを保存してください。`;
  }

  // Shelter-specific visibility
  $('card-shelter-proxy').classList.toggle('hidden', !isEvacuee);
  $('card-shelter-report').classList.toggle('hidden', !isEvacuee);
  $('ws-supply-round-wrap').classList.toggle('hidden', !isEvacuee);
  $('ws-scan-help').textContent = isEvacuee
    ? '圏外の回答 QR（SPOT1:）の取り込みと、紙 QR 避難者証（EVAC1:）の配給スキャンを同じカメラで連続処理できます。'
    : '圏外の回答画面で表示された回答 QR（SPOT1:）を読み取ってそのまま取り込めます。';

  // Render Share Card
  try {
    const share = await buildShareTarget(rec);
    $('ws-share-url').value = share.url;
    $('link-ws-try-form').href = share.url;
    $('ws-qr-caption').textContent = share.caption;
    $('ws-qr-print-title').textContent = rec.roster.title;
    $('ws-qr-print-overview').textContent = rec.procedure?.template?.applicant_guide?.overview || 'スマートフォンから安全に回答・登録できます。';
    $('ws-qr-print-url').textContent = share.url;
    $('ws-qr-print-code').textContent = rec.organizerCode ? `主催者確認コード: ${rec.organizerCode}` : '';
    $('ws-qr-print-org').textContent = `受付窓口: ${state.identity?.displayName || '受付担当'}`;
    $('btn-ws-republish').classList.toggle('hidden', share.mode === 'online');
    drawQrCode($('ws-invite-qr'), share.mode === 'online' ? share.url : share.qrPayload);
    if (rec.organizerCode) {
      $('ws-organizer-code').textContent = rec.organizerCode;
      $('ws-organizer-code-row').classList.remove('hidden');
    } else {
      $('ws-organizer-code-row').classList.add('hidden');
    }
    checkOnlineLinkStatus(rec);
  } catch (err) {
    $('ws-link-status').textContent = err.message || 'QR の生成に失敗しました。';
  }

  renderResponsesPanel(rec, entries, isEvacuee);
  renderBackupStatus();
}

async function checkOnlineLinkStatus(rec) {
  const statusEl = $('ws-link-status');
  const manageEl = $('ws-manage-link-info');
  if (!rec.onlineForm?.id) {
    statusEl.textContent = 'オフライン QR で受付中です。オンライン時は「オンラインリンクを再発行」で短縮 URL を作れます。';
    manageEl.textContent = '現在オフライン受付モードです。';
    return;
  }
  statusEl.textContent = 'リンクの有効状態を確認中...';
  try {
    const res = await getOnlineFormLinkStatus(getRelayApiBase(state.identity.relayUrl), rec.onlineForm.id);
    if (res.status === 'missing') {
      statusEl.textContent = 'このリンクは期限切れです。「オンラインリンクを再発行」から同じ URL で再開できます。';
      manageEl.textContent = '期限切れ（再発行が必要です）';
      $('btn-ws-republish').classList.remove('hidden');
    } else {
      const exp = res.expiresAt ? `有効期限: ${EXPIRY_FORMAT.format(new Date(res.expiresAt))}` : '公開中';
      statusEl.textContent = `オンライン公開中（${exp}）`;
      manageEl.textContent = `オンライン公開中（${exp}）`;
    }
  } catch {
    statusEl.textContent = 'オフラインのため有効期限を確認できませんでした（QR 読取はそのまま使えます）。';
    manageEl.textContent = 'オフラインのため状態確認をスキップしました。';
  }
}

async function republishOnlineLink() {
  const rec = getActiveRecord();
  if (!rec) return;
  try {
    const relayApi = getRelayApiBase(state.identity.relayUrl);
    if (!rec.procedure?.form) throw new Error('この形式の台帳はオフライン QR で運用してください。');
    const formDef = { ...rec.procedure.form, relay: relayApi };
    const { signedFormToken, formSha256 } = await createSignedSpotFormV2(formDef, state.identity.signing);
    await ensureManifestPublished(state.identity);
    const id = await publishOnlineForm(relayApi, signedFormToken, state.identity.signing, state.identity.keyHash);
    rec.onlineForm = { id, formSha256, publishedAt: Date.now() };
    rec.organizerCode = await spotOrganizerCode(state.identity.did);
    await saveState();
    toast('回答リンクを発行・更新しました', 'ok');
    renderWorkspace();
  } catch (err) {
    toast(err.message || 'リンクの発行に失敗しました', 'err');
  }
}

// ============================================================================
// Responses Table, KPIs, Duplicate Merge, Supply Check-in, HQ Report
// ============================================================================

function renderResponsesPanel(rec, entries, isEvacuee) {
  const summary = summarizeRoster(rec.roster, entries);
  const kpiGrid = $('ws-kpi-grid');
  kpiGrid.replaceChildren();

  const nonRemovedTotal = entries.filter((e) => e.status !== 'removed').length;
  const kpis = isEvacuee
    ? [
        ['登録総数', nonRemovedTotal],
        ['入所中', summary.counts_by_status.active || 0],
        ['受付待ち', summary.counts_by_status.pending || 0],
        ['要配慮あり', entries.filter((e) => e.status !== 'removed' && e.general_values.needs_assistance === true).length],
      ]
    : [
        ['回答総数', nonRemovedTotal],
        ['審査待ち / 受付済', summary.counts_by_status.pending || 0],
        ['確認済み', summary.counts_by_status.active || 0],
        ['完了', summary.counts_by_status.checked_out || 0],
      ];

  for (const [label, value] of kpis) {
    const card = document.createElement('div');
    card.className = 'kpi-card';
    const l = document.createElement('div');
    l.className = 'kpi-label';
    l.textContent = label;
    const v = document.createElement('div');
    v.className = 'kpi-value';
    v.textContent = String(value);
    card.append(l, v);
    kpiGrid.append(card);
  }

  // Duplicate detection
  const dups = [];
  const seenPairs = new Set();
  for (const entry of entries) {
    if (entry.status === 'removed' || !entry.dedup_digests?.length) continue;
    for (const hit of findDuplicateCandidates(entries, entry.dedup_digests, entry.entry_id)) {
      const pairKey = [entry.entry_id, hit.entry.entry_id].sort().join('|');
      if (seenPairs.has(pairKey)) continue;
      seenPairs.add(pairKey);
      dups.push({ target: hit.entry, source: entry });
    }
  }
  const dupBanner = $('ws-dup-alert');
  dupBanner.replaceChildren();
  if (dups.length > 0) {
    dupBanner.classList.remove('hidden');
    const title = document.createElement('strong');
    title.textContent = `重複候補が ${dups.length} 組見つかりました`;
    dupBanner.append(title);
    for (const { target, source } of dups.slice(0, 3)) {
      const row = document.createElement('div');
      row.className = 'btn-row';
      const msg = document.createElement('span');
      msg.className = 'small';
      msg.textContent = `「${entryPrimaryName(source)}」と「${entryPrimaryName(target)}」が同一人物の可能性があります`;
      const mergeBtn = document.createElement('button');
      mergeBtn.type = 'button';
      mergeBtn.className = 'btn small-btn';
      mergeBtn.textContent = '1件に統合';
      mergeBtn.addEventListener('click', () => mergeDuplicateEntries(rec, source.entry_id, target.entry_id));
      row.append(msg, mergeBtn);
      dupBanner.append(row);
    }
  } else {
    dupBanner.classList.add('hidden');
  }

  // Filter & render rows
  const statusFilter = $('ws-filter-status').value;
  const searchQuery = $('ws-filter-search').value.trim().toLowerCase();
  const rawRound = ($('ws-supply-round')?.value || DEFAULT_SUPPLY_LABEL).trim();
  const roundId = normalizeSupplyRoundId(rawRound);
  const roundLabel = formatSupplyLabel(roundId);
  const statusOptions = getStatusOptions(rec);
  const reviews = buildReviewIndex(rec, entries);

  const scanSupplyBar = $('ws-scan-supply-bar');
  if (scanSupplyBar) scanSupplyBar.classList.toggle('hidden', !isEvacuee);
  if (isEvacuee) {
    for (const btn of $$('[data-supply-preset]')) {
      btn.setAttribute('aria-pressed', btn.dataset.supplyPreset === roundLabel ? 'true' : 'false');
    }
    const receivedCount = entries.filter((e) => e.status !== 'removed' && hasReceivedSupplyRound(e, roundId)).length;
    const progressText = `受給済: ${receivedCount} / ${nonRemovedTotal} 名`;
    const progressEl = $('ws-supply-progress');
    if (progressEl) progressEl.textContent = progressText;
    const scanLabelEl = $('ws-scan-supply-label');
    if (scanLabelEl) scanLabelEl.textContent = roundLabel;
    const scanProgressEl = $('ws-scan-supply-progress');
    if (scanProgressEl) scanProgressEl.textContent = progressText;
  }

  const filtered = entries.filter((entry) => {
    if (statusFilter === 'all' && entry.status === 'removed') return false;
    if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
    if (searchQuery) {
      const hay = JSON.stringify(entry.general_values).toLowerCase();
      if (!hay.includes(searchQuery) && !entry.entry_id.toLowerCase().includes(searchQuery)) return false;
    }
    return true;
  });

  const printTitleEl = $('ws-list-print-title');
  if (printTitleEl) printTitleEl.textContent = rec.roster.title;
  const printSummaryEl = $('ws-list-print-summary');
  if (printSummaryEl) {
    printSummaryEl.textContent = `出力日時: ${EXPIRY_FORMAT.format(new Date())} / 表示件数: ${filtered.length} 件（全 ${nonRemovedTotal} 件）`;
  }

  const hasRows = filtered.length > 0;
  $('ws-entries-empty').classList.toggle('hidden', hasRows);
  $('ws-table-wrap').classList.toggle('hidden', !hasRows);

  const tbody = $('ws-entries-tbody');
  tbody.replaceChildren();
  for (const entry of filtered) {
    const review = reviews.get(entry.entry_id);
    const isOpenResub = Boolean(
      review?.referenceId
      && review.originalReview?.correctionRequest?.event_id === review.referenceId
      && entry.status !== 'checked_out'
      && entry.status !== 'removed',
    );
    const isAcceptedResub = Boolean(review?.replacesEntryId);

    const tr = document.createElement('tr');
    if (review?.referenceId && entry.status !== 'removed') tr.classList.add('row-resubmission');
    else if (review?.correctionRequest) tr.classList.add('row-correction-open');

    // Col 1: Name, meta & correction/resubmission badges
    const tdName = document.createElement('td');
    tdName.dataset.label = '氏名・主要項目';
    const nameSpan = document.createElement('span');
    nameSpan.className = 'entry-name bunsen-official-text';
    nameSpan.textContent = entryPrimaryName(entry);
    const subSpan = document.createElement('span');
    subSpan.className = 'entry-sub';
    const subParts = [];
    if (entry.general_values.shelter_type) subParts.push(String(entry.general_values.shelter_type));
    if (entry.general_values.zone_or_room) subParts.push(String(entry.general_values.zone_or_room));
    if (entry.household_id || entry.general_values.household_id) subParts.push(`世帯:${entry.household_id || entry.general_values.household_id}`);
    if (entry.trust_level === 'staff_verified') subParts.push('スタッフ代理登録');
    subSpan.textContent = subParts.join(' · ') || `ID: ${entry.entry_id.slice(0, 12)}`;
    tdName.append(nameSpan, subSpan);

    if (review && (review.correctionRequest || review.referenceId || review.replacesEntryId || review.resubmissions.length > 0)) {
      const badges = document.createElement('div');
      badges.className = 'entry-badges';
      if (isOpenResub) {
        const pill = document.createElement('span');
        pill.className = 'pill pill-resub';
        pill.textContent = '再提出';
        badges.append(pill);
        const jump = document.createElement('button');
        jump.type = 'button';
        jump.className = 'inline-link-btn';
        jump.textContent = `元の回答「${entryPrimaryName(review.originalReview.entry)}」を見る`;
        jump.addEventListener('click', () => openEntryDetail(rec, review.originalReview.entry, reviews));
        badges.append(jump);
      } else if (isAcceptedResub) {
        const pill = document.createElement('span');
        pill.className = 'pill pill-ok';
        pill.textContent = '再提出・受理済';
        badges.append(pill);
      } else if (review.referenceId) {
        const pill = document.createElement('span');
        pill.className = 'pill';
        pill.textContent = '再提出リンク経由';
        badges.append(pill);
      }
      if (review.correctionRequest) {
        const pill = document.createElement('span');
        pill.className = 'pill pill-warn';
        pill.textContent = '差戻し中';
        badges.append(pill);
        if (review.resubmissions.length > 0) {
          const resubPill = document.createElement('span');
          resubPill.className = 'pill pill-resub';
          resubPill.textContent = `再提出あり (${review.resubmissions.length}件)`;
          badges.append(resubPill);
          const latestResub = review.resubmissions[review.resubmissions.length - 1];
          const jump = document.createElement('button');
          jump.type = 'button';
          jump.className = 'inline-link-btn';
          jump.textContent = '再提出を見る';
          jump.addEventListener('click', () => openEntryDetail(rec, latestResub.entry, reviews));
          badges.append(jump);
        }
      }
      tdName.append(badges);
    }

    // Col 2: Status selector
    const tdStatus = document.createElement('td');
    tdStatus.dataset.label = 'ステータス';
    const sel = document.createElement('select');
    sel.className = 'status-select';
    sel.setAttribute('aria-label', `${entryPrimaryName(entry)}のステータス`);
    for (const [val, lbl] of statusOptions) {
      const opt = document.createElement('option');
      opt.value = val;
      opt.textContent = lbl;
      sel.append(opt);
    }
    sel.value = entry.status;
    sel.addEventListener('change', () => updateEntryStatus(rec, entry.entry_id, sel.value));
    const statusLabel = statusOptions.find(([v]) => v === entry.status)?.[1] || entry.status;
    const printStatus = document.createElement('span');
    printStatus.className = 'print-only print-status-text';
    printStatus.textContent = statusLabel;
    tdStatus.append(sel, printStatus);

    // Col 3: Extra summary
    const tdExtra = document.createElement('td');
    tdExtra.dataset.label = '内容の要約';
    const summaryBits = [];
    if (isEvacuee) {
      if (entry.general_values.needs_assistance === true) summaryBits.push('⚠ 要配慮あり');
      const consent = entry.general_values.consent_safety_disclosure;
      if (consent === SAFETY_DISCLOSURE_PROTECTED) summaryBits.push('🔒 支援措置（厳格非公開）');
      else if (consent === SAFETY_DISCLOSURE_ALLOW) summaryBits.push('安否公開可');
      if (hasReceivedSupplyRound(entry, roundId)) summaryBits.push(`✓ ${roundLabel}済`);
    } else {
      if (review?.correctionRequest?.body?.reason) {
        summaryBits.push(`差戻し理由: ${String(review.correctionRequest.body.reason).slice(0, 40)}`);
      }
      for (const field of rec.roster.fields.slice(1, 4)) {
        const txt = formatValueForSummary(entry.general_values[field.id]);
        if (txt) summaryBits.push(`${field.label}: ${txt.slice(0, 40)}`);
      }
    }
    tdExtra.textContent = summaryBits.join(' / ') || '—';

    // Col 4: Actions
    const tdActions = document.createElement('td');
    tdActions.dataset.label = '操作';
    const btnRow = document.createElement('div');
    btnRow.className = 'btn-row';

    const detailBtn = document.createElement('button');
    detailBtn.type = 'button';
    detailBtn.className = 'btn small-btn';
    detailBtn.textContent = '詳細';
    detailBtn.addEventListener('click', () => openEntryDetail(rec, entry, reviews));
    btnRow.append(detailBtn);

    if (isEvacuee) {
      const supplyBtn = document.createElement('button');
      supplyBtn.type = 'button';
      supplyBtn.className = 'btn small-btn';
      const alreadyDone = hasReceivedSupplyRound(entry, roundId);
      supplyBtn.textContent = alreadyDone ? '✓ 配給済' : '配給打刻';
      supplyBtn.disabled = alreadyDone;
      supplyBtn.addEventListener('click', () => recordSupplyCheckin(rec, entry, entries, roundId));
      btnRow.append(supplyBtn);

      const passBtn = document.createElement('button');
      passBtn.type = 'button';
      passBtn.className = 'btn small-btn';
      passBtn.textContent = '紙 QR';
      passBtn.addEventListener('click', () => showEvacueePass(rec, entry));
      btnRow.append(passBtn);
    } else if (rec.onlineForm?.id) {
      if (isOpenResub) {
        const acceptBtn = document.createElement('button');
        acceptBtn.type = 'button';
        acceptBtn.className = 'btn primary small-btn';
        acceptBtn.textContent = '再提出を受理';
        acceptBtn.addEventListener('click', () => acceptResubmission(rec, review));
        btnRow.append(acceptBtn);
      } else if (entry.status !== 'removed' && entry.status !== 'checked_out') {
        const corrBtn = document.createElement('button');
        corrBtn.type = 'button';
        corrBtn.className = 'btn small-btn';
        corrBtn.textContent = review?.correctionRequest ? '再提出リンク' : '差戻し';
        corrBtn.addEventListener('click', () => openCorrectionModal(rec, entry, review?.correctionRequest || null));
        btnRow.append(corrBtn);
      }
    }

    tdActions.append(btnRow);
    tr.append(tdName, tdStatus, tdExtra, tdActions);
    tbody.append(tr);
  }

  // Shelter HQ Summary
  if (isEvacuee) {
    const report = generateShelterSituationReport(rec.roster, entries);
    const hqEl = $('ws-hq-summary');
    hqEl.replaceChildren();
    const sections = [
      ['入所・在籍人数', `${report.active_entries} 名（世帯数: ${report.active_households}）`],
      ['避難区分別', Object.entries(report.by_shelter_type || {}).map(([k, v]) => `${k}: ${v}`).join(' / ') || 'なし'],
      ['安否照会区分', Object.entries(report.by_safety_disclosure || {}).map(([k, v]) => `${k}: ${v}`).join(' / ') || 'なし'],
    ];
    for (const [heading, text] of sections) {
      const box = document.createElement('div');
      box.className = 'hq-box';
      const strong = document.createElement('strong');
      strong.textContent = heading;
      const span = document.createElement('span');
      span.textContent = text;
      box.append(strong, span);
      hqEl.append(box);
    }
  }
}

async function updateEntryStatus(rec, entryId, nextStatus) {
  const ev = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId,
    actorSigning: state.identity.signing,
    body: nextStatus === 'removed'
      ? { kind: 'entry.removed', reason: 'operator_removed' }
      : { kind: 'entry.status_changed', status: nextStatus },
  });
  rec.events.push(ev);
  await saveState();
  toast('ステータスを更新しました', 'ok');
  renderWorkspace();
}

async function mergeDuplicateEntries(rec, sourceEntryId, targetEntryId) {
  const ev = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId: sourceEntryId,
    actorSigning: state.identity.signing,
    body: { kind: 'entry.merged', target_entry_id: targetEntryId },
  });
  rec.events.push(ev);
  await saveState();
  toast('重複レコードを 1 件に統合しました', 'ok');
  renderWorkspace();
}

async function recordSupplyCheckin(rec, entry, allEntries, roundId) {
  const normalizedRound = normalizeSupplyRoundId(roundId);
  const roundLabel = formatSupplyLabel(normalizedRound);
  const name = entryPrimaryName(entry);
  const check = checkSupplyRoundDuplicate(entry, allEntries, normalizedRound);
  if (check.duplicate) {
    const reason = check.scope === 'household'
      ? `同一世帯（${check.matchedName || check.matchedEntryId}）が受給済みです`
      : 'すでに受給済みです';
    toast(`二重配給を防止しました: ${reason}`, 'err');
    return { ok: false, duplicate: true, reason, name, roundLabel };
  }
  const ev = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId: entry.entry_id,
    actorSigning: state.identity.signing,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: `chk_${crypto.randomUUID().slice(0, 12)}`,
        kind: normalizedRound,
        recorded_at: Date.now(),
        actor_did: state.identity.did,
      },
    },
  });
  rec.events.push(ev);
  await saveState();
  toast(`「${name}」の ${roundLabel} を記録しました`, 'ok');
  renderWorkspace();
  return { ok: true, duplicate: false, name, roundLabel };
}

function setPassPrintSize(size) {
  const valid = size === 'thermal-80' || size === 'thermal-58' ? size : 'a4';
  selectedPassPrintSize = valid;
  for (const btn of $$('[data-pass-print-size]')) {
    btn.setAttribute('aria-pressed', btn.dataset.passPrintSize === valid ? 'true' : 'false');
  }
  const sheet = document.querySelector('#modal-evac-pass .evac-pass-sheet');
  if (sheet) {
    sheet.classList.remove('pass-size-a4', 'pass-size-thermal-80', 'pass-size-thermal-58');
    sheet.classList.add(`pass-size-${valid}`);
  }
}

function triggerPrint(classes) {
  const classList = Array.isArray(classes) ? classes : [classes];
  for (const cls of classList) document.body.classList.add(cls);
  const cleanup = () => {
    for (const cls of classList) document.body.classList.remove(cls);
  };
  window.addEventListener('afterprint', cleanup, { once: true });
  window.print();
  setTimeout(() => {
    if (!window.matchMedia?.('print')?.matches) cleanup();
  }, 1500);
}

async function showEvacueePass(rec, entry) {
  const receiptCode = entry.entry_id.replace(/^evac-/i, '').slice(0, 8).toUpperCase();
  const { token, payload } = await createEvacueePassToken({
    rosterId: rec.roster.roster_id,
    entryId: entry.entry_id,
    issuerSigning: state.identity.signing,
    receiptCode,
  });
  $('evac-pass-shelter').textContent = rec.roster.title;
  $('evac-pass-code').textContent = `受付番号: ${payload.c || receiptCode}`;
  $('evac-pass-issued').textContent = `発行日時: ${EXPIRY_FORMAT.format(new Date())}`;
  setPassPrintSize(selectedPassPrintSize);
  drawQrCode($('evac-pass-qr'), token);
  $('modal-evac-pass').showModal();
}

function buildReviewIndex(rec, entries) {
  const reviews = new Map(entries.map((entry) => [entry.entry_id, {
    entry,
    history: [],
    correctionRequest: null,
    referenceId: null,
    originalReview: null,
    resubmissions: [],
    replacesEntryId: null,
    replacedByEntryId: null,
  }]));
  const requests = new Map();
  const events = [...(rec.events || [])].sort((a, b) => (a.hlc || 0) - (b.hlc || 0));

  for (const ev of events) {
    const review = reviews.get(ev.entry_id);
    if (!review || ev.roster_id !== rec.roster.roster_id) continue;
    if (ev.body.kind === 'entry.created') {
      if (isCorrectionRequestId(ev.body.correction_request_id)) {
        review.referenceId = ev.body.correction_request_id;
      }
    } else if (ev.body.kind === 'entry.status_changed' || ev.body.kind === 'entry.removed') {
      review.history.push(ev);
      if (ev.body.replaces_entry_id) review.replacesEntryId = ev.body.replaces_entry_id;
      if (ev.body.replaced_by_entry_id) review.replacedByEntryId = ev.body.replaced_by_entry_id;
      if (
        ev.body.kind === 'entry.status_changed'
        && ev.body.correction_requested
        && ev.body.status === 'temporarily_away'
        && ev.actor_did === rec.roster.owner_anchor_did
        && isCorrectionRequestId(ev.event_id)
      ) {
        requests.set(ev.event_id, review);
      }
    }
  }

  for (const review of reviews.values()) {
    const last = review.history.at(-1);
    if (review.entry.status === 'temporarily_away' && last && requests.get(last.event_id) === review) {
      review.correctionRequest = last;
    }
    if (review.referenceId) {
      const original = requests.get(review.referenceId);
      if (original && original !== review) {
        review.originalReview = original;
        original.resubmissions.push(review);
      }
    }
  }
  return reviews;
}

function buildCorrectionUrl(rec, eventId) {
  const origin = location.origin.startsWith('http') ? location.origin : DEFAULT_PUBLIC_RELAY_URL;
  return isCorrectionRequestId(eventId)
    ? `${origin}${ONLINE_FORM_PAGE}#${rec.onlineForm.id}~${eventId}`
    : `${origin}${ONLINE_FORM_PAGE}#${rec.onlineForm.id}`;
}

async function acceptResubmission(rec, resubReview) {
  const original = resubReview?.originalReview;
  if (!original?.correctionRequest || original.correctionRequest.event_id !== resubReview.referenceId) {
    toast('対応する差戻し状態が見つかりません。一覧から確認し直してください。', 'err');
    return;
  }
  const origName = entryPrimaryName(original.entry);
  if (!window.confirm(`この再提出を受理し、元の回答「${origName}」を差し替えますか？`)) return;

  const removeEv = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId: original.entry.entry_id,
    actorSigning: state.identity.signing,
    hlc: Math.max(Date.now(), original.entry.updated_at + 1),
    body: {
      kind: 'entry.removed',
      reason: '再提出を受理して差し替え',
      replaced_by_entry_id: resubReview.entry.entry_id,
    },
  });
  const acceptEv = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId: resubReview.entry.entry_id,
    actorSigning: state.identity.signing,
    hlc: Math.max(Date.now(), resubReview.entry.updated_at + 1),
    body: {
      kind: 'entry.status_changed',
      status: 'checked_out',
      reason: '再提出を受理',
      replaces_entry_id: original.entry.entry_id,
    },
  });
  rec.events.push(removeEv, acceptEv);
  await saveState();
  if ($('modal-entry-detail').open) $('modal-entry-detail').close();
  toast('再提出を受理し、元の回答を差し替えました', 'ok');
  renderWorkspace();
}

function openEntryDetail(rec, entry, reviewsArg = null) {
  revokeDetailBlobUrls();
  const entries = materializeRosterEntries(rec.roster, rec.events || []);
  const reviews = reviewsArg || buildReviewIndex(rec, entries);
  const review = reviews.get(entry.entry_id);

  $('detail-title').textContent = entryPrimaryName(entry);
  $('detail-meta').textContent = `受付 ID: ${entry.entry_id} / 登録日時: ${EXPIRY_FORMAT.format(new Date(entry.created_at))}`;

  // Relation box (correction request <-> resubmission)
  const relBox = $('detail-relation-box');
  relBox.replaceChildren();
  relBox.className = 'relation-box hidden';

  if (review) {
    const isOpenResub = Boolean(
      review.referenceId
      && review.originalReview?.correctionRequest?.event_id === review.referenceId
      && entry.status !== 'checked_out'
      && entry.status !== 'removed',
    );
    if (isOpenResub) {
      relBox.className = 'relation-box is-info';
      const head = document.createElement('div');
      head.className = 'relation-box-head';
      head.textContent = `差戻しに対する再提出（元: ${entryPrimaryName(review.originalReview.entry)}）`;
      relBox.append(head);
      if (review.originalReview.correctionRequest?.body?.reason) {
        const reasonEl = document.createElement('p');
        reasonEl.className = 'relation-box-reason';
        reasonEl.textContent = `差戻し理由: ${review.originalReview.correctionRequest.body.reason}`;
        relBox.append(reasonEl);
      }
      const btnRow = document.createElement('div');
      btnRow.className = 'btn-row';
      const jumpBtn = document.createElement('button');
      jumpBtn.type = 'button';
      jumpBtn.className = 'btn small-btn';
      jumpBtn.textContent = '元の回答を確認';
      jumpBtn.addEventListener('click', () => openEntryDetail(rec, review.originalReview.entry, reviews));
      const acceptBtn = document.createElement('button');
      acceptBtn.type = 'button';
      acceptBtn.className = 'btn primary small-btn';
      acceptBtn.textContent = 'この再提出を受理（差し替え）';
      acceptBtn.addEventListener('click', () => acceptResubmission(rec, review));
      btnRow.append(jumpBtn, acceptBtn);
      relBox.append(btnRow);
    } else if (review.correctionRequest) {
      relBox.className = 'relation-box is-warn';
      const head = document.createElement('div');
      head.className = 'relation-box-head';
      head.textContent = review.resubmissions.length > 0
        ? `差戻し中 · 再提出が ${review.resubmissions.length} 件届いています`
        : '差戻し中（再提出待ち）';
      relBox.append(head);
      if (review.correctionRequest.body?.reason) {
        const reasonEl = document.createElement('p');
        reasonEl.className = 'relation-box-reason';
        reasonEl.textContent = `差戻し理由: ${review.correctionRequest.body.reason}`;
        relBox.append(reasonEl);
      }
      const btnRow = document.createElement('div');
      btnRow.className = 'btn-row';
      if (review.resubmissions.length > 0) {
        const latestResub = review.resubmissions[review.resubmissions.length - 1];
        const jumpBtn = document.createElement('button');
        jumpBtn.type = 'button';
        jumpBtn.className = 'btn primary small-btn';
        jumpBtn.textContent = '届いた再提出を見る';
        jumpBtn.addEventListener('click', () => openEntryDetail(rec, latestResub.entry, reviews));
        btnRow.append(jumpBtn);
      }
      if (rec.onlineForm?.id) {
        const linkBtn = document.createElement('button');
        linkBtn.type = 'button';
        linkBtn.className = 'btn small-btn';
        linkBtn.textContent = '再提出用リンクを表示';
        linkBtn.addEventListener('click', () => {
          $('modal-entry-detail').close();
          openCorrectionModal(rec, entry, review.correctionRequest);
        });
        btnRow.append(linkBtn);
      }
      if (btnRow.children.length > 0) relBox.append(btnRow);
    } else if (review.replacesEntryId) {
      relBox.className = 'relation-box is-info';
      const head = document.createElement('div');
      head.className = 'relation-box-head';
      head.textContent = `再提出を受理済み（差し替え元 ID: ${review.replacesEntryId}）`;
      relBox.append(head);
    } else if (review.referenceId) {
      relBox.className = 'relation-box';
      const head = document.createElement('div');
      head.className = 'relation-box-head';
      head.textContent = '再提出用リンクからの回答（対応する差戻しが終了または不明）';
      relBox.append(head);
    }
  }

  const dl = $('detail-fields');
  dl.replaceChildren();
  for (const field of rec.roster.fields) {
    const val = entry.general_values[field.id];
    const row = document.createElement('div');
    row.className = 'detail-row';
    const dt = document.createElement('dt');
    dt.textContent = field.label;
    const dd = document.createElement('dd');
    dd.className = 'bunsen-official-text';

    if (isRosterFileListValue(val)) {
      const list = document.createElement('div');
      list.className = 'attachment-list';
      for (const fileItem of val) list.append(buildAttachmentCard(fileItem));
      dd.append(list);
    } else if (isRosterAnyFileValue(val)) {
      const list = document.createElement('div');
      list.className = 'attachment-list';
      list.append(buildAttachmentCard(val));
      dd.append(list);
    } else {
      dd.textContent = formatValueForSummary(val) || '（未入力）';
    }
    row.append(dt, dd);
    dl.append(row);
  }

  const checkins = entry.checkins || [];
  $('detail-checkins').textContent = checkins.length
    ? `記録履歴: ${checkins.map((c) => `${formatSupplyLabel(c.kind)} (${EXPIRY_FORMAT.format(new Date(c.recorded_at || c.at))})`).join(' / ')}`
    : '';

  // Review / Status history
  const histWrap = $('detail-history');
  histWrap.replaceChildren();
  if (review && review.history.length > 0) {
    const heading = document.createElement('h3');
    heading.textContent = '審査・更新履歴';
    const ul = document.createElement('ul');
    ul.className = 'detail-history-list';
    const statusMap = new Map(getStatusOptions(rec));
    for (const ev of review.history) {
      const li = document.createElement('li');
      li.className = 'detail-history-item';
      const ts = EXPIRY_FORMAT.format(new Date(ev.hlc));
      const label = ev.body.correction_requested
        ? '差戻し'
        : ev.body.kind === 'entry.removed'
          ? '取り消し・差替'
          : (statusMap.get(ev.body.status) || ev.body.status);
      const parts = [ts, label];
      if (ev.body.reason) parts.push(ev.body.reason);
      if (ev.body.replaces_entry_id) parts.push(`(元: ${ev.body.replaces_entry_id})`);
      if (ev.body.replaced_by_entry_id) parts.push(`(先: ${ev.body.replaced_by_entry_id})`);
      li.textContent = parts.join(' — ');
      ul.append(li);
    }
    histWrap.append(heading, ul);
    histWrap.classList.remove('hidden');
  } else {
    histWrap.classList.add('hidden');
  }

  if (!$('modal-entry-detail').open) $('modal-entry-detail').showModal();
}

// ============================================================================
// Correction Request Modal
// ============================================================================

function openCorrectionModal(rec, entry, existingRequest = null) {
  correctionEntryId = entry.entry_id;
  $('correction-entry-label').textContent = `対象: ${entryPrimaryName(entry)}（${entry.entry_id}）`;
  const reasonInput = $('correction-reason');
  const saveBtn = $('btn-save-correction');
  if (existingRequest) {
    reasonInput.value = existingRequest.body?.reason || '';
    reasonInput.readOnly = true;
    saveBtn.classList.add('hidden');
    $('correction-url').value = buildCorrectionUrl(rec, existingRequest.event_id);
    $('correction-result').classList.remove('hidden');
    $('correction-status').textContent = '発行済みの再提出用 URL です。コピーして申請者へ案内してください。';
  } else {
    reasonInput.value = '';
    reasonInput.readOnly = false;
    saveBtn.classList.remove('hidden');
    saveBtn.disabled = false;
    $('correction-result').classList.add('hidden');
    $('correction-status').textContent = '';
  }
  $('modal-correction').showModal();
}

async function handleCorrectionSubmit(event) {
  event.preventDefault();
  const rec = getActiveRecord();
  if (!rec || !correctionEntryId || !rec.onlineForm?.id) return;
  const reason = $('correction-reason').value.trim();
  if (!reason) return;
  const saveBtn = $('btn-save-correction');
  saveBtn.disabled = true;

  try {
    const ev = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId: correctionEntryId,
      actorSigning: state.identity.signing,
      body: {
        kind: 'entry.status_changed',
        status: 'temporarily_away',
        reason,
        correction_requested: true,
      },
    });
    rec.events.push(ev);
    await saveState();

    $('correction-reason').readOnly = true;
    saveBtn.classList.add('hidden');
    $('correction-url').value = buildCorrectionUrl(rec, ev.event_id);
    $('correction-result').classList.remove('hidden');
    $('correction-status').textContent = '差戻しを記録しました。上の再提出用 URL をコピーして申請者へお送りください。';
    renderWorkspace();
  } catch (err) {
    $('correction-status').textContent = err.message || '差戻しの記録に失敗しました。';
    saveBtn.disabled = false;
  }
}

// ============================================================================
// Online Sync & Offline QR Ingestion & Proxy Registration
// ============================================================================

async function collectForRecord(rec, offlineTokens = [], { offlineOnly = false } = {}) {
  const relayApi = getRelayApiBase(state.identity.relayUrl);
  const formDef = rec.procedure?.form
    ? { ...rec.procedure.form, relay: relayApi }
    : spotFormV2FromRoster(rec.roster, relayApi);
  const { form, formSha256 } = await createSignedSpotFormV2(formDef, state.identity.signing);

  const result = await collectSpotRosterV2(
    { form, formSha256, manifest: state.identity.manifest },
    {
      signing: state.identity.signing,
      encryption: state.identity.encryption.privateJwk,
    },
    offlineTokens,
    { offlineOnly },
  );

  const existingIds = new Set((rec.events || []).map((e) => e.entry_id));
  let added = 0;
  for (const row of result.rows) {
    const entryId = row.envelopeId || row.entryId;
    if (entryId && existingIds.has(entryId)) continue;
    const ev = await spotRowV2ToRosterCreatedEvent(rec.roster, row, state.identity.signing, {
      initialStatus: 'pending',
    });
    rec.events.push(ev);
    existingIds.add(ev.entry_id);
    added += 1;
  }

  if (added > 0) await saveState({ reportError: false });

  if (result.relayEnvelopeIds.length > 0 && !offlineOnly) {
    try {
      const relays = state.identity.manifest?.relays?.length
        ? state.identity.manifest.relays
        : [{ priority: 1, url: relayApi, provider: 'cloudflare' }];
      await ackInboxEnvelopes(
        relays,
        state.identity.signing.privateJwk,
        state.identity.signing.publicJwk,
        result.relayEnvelopeIds,
      );
    } catch {
      // Safe to retry ACK on next sync since entry_ids are deduplicated
    }
  }
  return { added, errors: result.relayErrors };
}

function updateLastSyncLabel(rec = getActiveRecord()) {
  const el = $('ws-last-sync');
  if (!el) return;
  const ts = rec ? lastSyncedAtByRoster.get(rec.roster.roster_id) : null;
  el.textContent = ts ? `最終確認: ${TIME_ONLY_FORMAT.format(new Date(ts))}` : '';
}

async function maybeAutoSyncActiveRecord() {
  if (typeof navigator !== 'undefined' && navigator.onLine === false) return;
  if (currentView !== 'workspace' || syncInFlight) return;
  const rec = getActiveRecord();
  if (!rec || !rec.onlineForm?.id) return;
  const last = lastSyncedAtByRoster.get(rec.roster.roster_id) || 0;
  if (Date.now() - last < AUTO_SYNC_INTERVAL_MS) return;
  await syncActiveRecord({ quiet: true });
}

async function syncActiveRecord({ quiet = false } = {}) {
  const rec = getActiveRecord();
  if (!rec || syncInFlight) return;
  syncInFlight = true;
  try {
    const { added, errors } = await collectForRecord(rec);
    if (errors.length === 0) {
      lastSyncedAtByRoster.set(rec.roster.roster_id, Date.now());
      lastSyncError = null;
    } else {
      lastSyncError = {
        rosterId: rec.roster.roster_id,
        message: 'リレーに接続できませんでした（オフライン時は QR 読取・代理登録をご利用ください）。',
        at: Date.now(),
      };
      networkBannerDismissedKey = null;
    }
    updateLastSyncLabel(rec);
    renderWorkspace();
    renderNetworkStatusBanner();
    if (added > 0) {
      toast(`${added} 件の新しい回答を受信・復号しました`, 'ok');
    } else if (!quiet) {
      if (errors.length > 0) {
        toast('リレーに接続できませんでした（オフライン時は QR 読取をご利用ください）', 'err');
      } else {
        toast('新しい回答はありませんでした');
      }
    }
  } catch (err) {
    lastSyncError = {
      rosterId: rec.roster.roster_id,
      message: err.message || '新着の取得に失敗しました。通信状況を確認して再試行してください。',
      at: Date.now(),
    };
    networkBannerDismissedKey = null;
    renderNetworkStatusBanner();
    if (!quiet) toast(err.message || '新着の取得に失敗しました', 'err');
  } finally {
    syncInFlight = false;
  }
}

async function syncAllRecords() {
  const records = sortedRosters();
  if (!records.length) return;
  let totalAdded = 0;
  let failedCount = 0;
  for (const rec of records) {
    try {
      const { added, errors } = await collectForRecord(rec);
      totalAdded += added;
      if (errors.length > 0) failedCount += 1;
      else lastSyncedAtByRoster.set(rec.roster.roster_id, Date.now());
    } catch {
      failedCount += 1;
    }
  }
  if (failedCount > 0) {
    lastSyncError = {
      rosterId: null,
      message: `${failedCount} 件の受付でリレーに接続できませんでした。接続を確認して再試行してください。`,
      at: Date.now(),
    };
    networkBannerDismissedKey = null;
  } else {
    lastSyncError = null;
  }
  renderHome();
  renderNetworkStatusBanner();
  toast(
    totalAdded > 0
      ? `合計 ${totalAdded} 件の新しい回答を受信しました`
      : failedCount > 0
        ? '一部の受付でリレーに接続できませんでした'
        : '新しい回答はありませんでした',
    totalAdded > 0 ? 'ok' : failedCount > 0 ? 'err' : '',
  );
}

async function ingestOfflineToken(rawToken) {
  const rec = getActiveRecord();
  if (!rec) return;
  const token = String(rawToken || '').trim();
  if (!token) return;

  if (token.startsWith(EVACUEE_PASS_PREFIX)) {
    try {
      const verified = await verifyEvacueePassToken(token, {
        expectedRosterId: rec.roster.roster_id,
        allowedIssuerDids: [state.identity.did],
      });
      const entries = materializeRosterEntries(rec.roster, rec.events || []);
      const target = entries.find((e) => e.entry_id === verified.entryId && e.status !== 'removed');
      if (!target) throw new Error('該当する避難者レコードが見つかりません。');
      const roundId = normalizeSupplyRoundId($('ws-supply-round')?.value);
      const result = await recordSupplyCheckin(rec, target, entries, roundId);
      if (result?.ok) {
        showScanFeedback({
          kind: 'ok',
          title: `✓ ${result.name} — ${result.roundLabel} を記録`,
          detail: '続けて次の紙 QR 避難者証をスキャンできます。',
        });
      } else if (result?.duplicate) {
        showScanFeedback({
          kind: 'warn',
          title: `⚠ 二重配給を防止: ${result.name}`,
          detail: `${result.roundLabel} — ${result.reason}`,
        });
      }
      return;
    } catch (err) {
      showScanFeedback({
        kind: 'err',
        title: '✕ 紙 QR 避難者証を読み取れませんでした',
        detail: err.message || '別の台帳または無効な QR です。',
      });
      throw err;
    }
  }

  const { added } = await collectForRecord(rec, [token], { offlineOnly: true });
  renderWorkspace();
  if (added > 0) {
    toast('オフライン回答 QR を復号して取り込みました', 'ok');
    showScanFeedback({
      kind: 'ok',
      title: '✓ オフライン回答 QR を取り込みました',
      detail: '暗号化データを復号し、回答一覧へ追加しました。',
    });
  } else {
    toast('この回答はすでに取り込み済みか、別の受付用 QR です', 'err');
    showScanFeedback({
      kind: 'warn',
      title: '⚠ 取り込み済み、または別の受付の QR です',
      detail: '重複データは自動的にスキップされました。',
    });
  }
}

function stopCamera() {
  if (cameraScanner) {
    cameraScanner.stop();
    cameraScanner = null;
  }
  $('ws-cam-video')?.classList.add('hidden');
  $('btn-ws-cam-stop')?.classList.add('hidden');
  $('btn-ws-cam-start')?.classList.remove('hidden');
}

async function startCamera() {
  const rec = getActiveRecord();
  if (!rec) return;
  stopCamera();
  try {
    const prefixes = isEvacueeRecord(rec) ? ['SPOT1:', 'sdd1:', EVACUEE_PASS_PREFIX] : ['SPOT1:', 'sdd1:'];
    $('ws-cam-video').classList.remove('hidden');
    $('btn-ws-cam-stop').classList.remove('hidden');
    $('btn-ws-cam-start').classList.add('hidden');
    cameraScanner = await startCameraQrScanner($('ws-cam-video'), {
      acceptPrefixes: prefixes,
      onDetect: (data) => ingestOfflineToken(data).catch((err) => toast(err.message, 'err')),
      onError: (err) => toast(err.message || 'カメラ読取エラー', 'err'),
    });
    toast('カメラを起動しました。QR コードを映してください');
  } catch (err) {
    stopCamera();
    toast(err.message || 'カメラを起動できませんでした', 'err');
  }
}

async function handleShelterProxySubmit(event, { keepHousehold = false } = {}) {
  event.preventDefault();
  const rec = getActiveRecord();
  if (!rec) return;
  const fullName = $('proxy-name').value.trim();
  if (!fullName) {
    toast('氏名を入力してください', 'err');
    return;
  }

  const householdId = $('proxy-hh-id').value.trim();
  const values = {
    full_name: fullName,
    ...(($('proxy-kana').value.trim()) ? { kana: $('proxy-kana').value.trim() } : {}),
    ...(($('proxy-dob').value) ? { birth_date: $('proxy-dob').value } : {}),
    ...(($('proxy-address').value.trim()) ? { pre_disaster_address: $('proxy-address').value.trim() } : {}),
    shelter_type: $('proxy-shelter-type').value,
    ...(($('proxy-zone').value.trim()) ? { zone_or_room: $('proxy-zone').value.trim() } : {}),
    ...(householdId ? { household_id: householdId } : {}),
    ...(($('proxy-hh-size').value) ? { household_size: Number($('proxy-hh-size').value) } : {}),
    consent_safety_disclosure: $('proxy-consent').value,
    needs_assistance: $('proxy-needs-assist').checked,
    ...(($('proxy-notes').value.trim()) ? { assistance_notes: $('proxy-notes').value.trim() } : {}),
  };

  const entryId = `evac-${crypto.randomUUID().slice(0, 12)}`;
  const dedupDigests = await computeDedupDigests(rec.roster.dedup_salt, rec.roster.fields, values);
  const ev = await createSignedRosterEvent({
    rosterId: rec.roster.roster_id,
    entryId,
    actorSigning: state.identity.signing,
    body: {
      kind: 'entry.created',
      status: 'active',
      trust_level: 'staff_verified',
      ...(householdId ? { household_id: householdId } : {}),
      general_values: values,
      dedup_digests: dedupDigests,
    },
  });
  rec.events.push(ev);
  await saveState();

  const savedHousehold = $('proxy-hh-id').value;
  const savedZone = $('proxy-zone').value;
  const savedAddress = $('proxy-address').value;
  $('form-shelter-proxy').reset();
  if (keepHousehold) {
    $('proxy-hh-id').value = savedHousehold || `HH-${Date.now().toString(36).slice(-4).toUpperCase()}`;
    $('proxy-zone').value = savedZone;
    $('proxy-address').value = savedAddress;
  }

  const entries = materializeRosterEntries(rec.roster, rec.events);
  const created = entries.find((e) => e.entry_id === entryId);
  renderWorkspace();
  toast(`「${fullName}」を代理登録しました`, 'ok');
  if (created && !keepHousehold) await showEvacueePass(rec, created);
}

// ============================================================================
// Wire Up Events & Boot
// ============================================================================

function openSettingsModal({ focusBackup = false } = {}) {
  $('settings-display-name').textContent = state.identity?.displayName || '—';
  $('settings-protection').textContent = state.identity?.passkeyProtected ? 'パスキーで保護中' : 'パスフレーズで保護中';
  $('settings-relay-url').textContent = state.identity?.relayUrl || DEFAULT_PUBLIC_RELAY_URL;
  $('settings-keyhash').textContent = state.identity?.keyHash || '—';
  renderBackupStatus();
  $('modal-settings').showModal();
  if (focusBackup) $('settings-backup-pass')?.focus();
}

function bindEvents() {
  // Onboarding
  $('form-onboard-create').addEventListener('submit', handleOnboardCreate);
  $('form-onboard-unlock').addEventListener('submit', handleOnboardUnlock);
  $('input-onboard-import').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      await importBackupFile(file);
    } catch (err) {
      toast(err.message || '復元に失敗しました', 'err');
    }
  });

  // Topbar & Home
  $('btn-brand-home').addEventListener('click', () => showView('home'));
  $('btn-top-new').addEventListener('click', () => {
    selectedPreset = 'shelter';
    showView('create');
  });
  $('btn-top-settings').addEventListener('click', () => openSettingsModal());
  $('btn-backup-banner-open').addEventListener('click', () => openSettingsModal({ focusBackup: true }));
  $('btn-backup-banner-dismiss').addEventListener('click', () => {
    backupBannerDismissedSignature = getBackupStatusInfo().signature;
    renderBackupStatus();
  });
  $('btn-home-sync-all').addEventListener('click', syncAllRecords);

  for (const btn of $$('[data-start-preset]')) {
    btn.addEventListener('click', () => {
      selectedPreset = btn.dataset.startPreset;
      showView('create');
    });
  }

  // Create Screen
  $('btn-create-cancel').addEventListener('click', () => showView('home'));
  $('btn-create-back').addEventListener('click', () => showView('home'));
  for (const btn of $$('[data-select-preset]')) {
    btn.addEventListener('click', () => applyPreset(btn.dataset.selectPreset));
  }
  $('btn-create-add-field').addEventListener('click', () => addCreateFieldRow({ label: '', type: 'text', required: false }));
  $('create-import-md').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    try {
      const text = await file.text();
      const parsed = parseProcedureTemplateMarkdown(text);
      importedMarkdownSource = text;
      $('create-title').value = parsed.title;
      $('create-overview').value = parsed.applicant_guide?.overview || '';
      $('create-import-status').textContent = `読み込み済み: ${parsed.title}（${parsed.intake_fields.length} 項目）`;
    } catch (err) {
      importedMarkdownSource = null;
      $('create-import-status').textContent = `読み込みエラー: ${err.message}`;
    }
  });
  $('form-create-intake').addEventListener('submit', handleCreateSubmit);

  // Workspace Header & Tabs
  $('btn-ws-back').addEventListener('click', () => showView('home'));
  $('btn-ws-refresh').addEventListener('click', () => syncActiveRecord({ quiet: false }));
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) void maybeAutoSyncActiveRecord();
  });
  window.addEventListener('offline', () => {
    hadOfflineSession = true;
    networkBannerDismissedKey = null;
    renderNetworkStatusBanner();
  });
  window.addEventListener('online', () => {
    void handleOnlineRecovery();
  });
  $('btn-network-retry').addEventListener('click', async () => {
    if (!networkRetryAction) return;
    const btn = $('btn-network-retry');
    btn.disabled = true;
    try {
      await networkRetryAction();
    } finally {
      btn.disabled = false;
    }
  });
  $('btn-network-dismiss').addEventListener('click', () => {
    if (lastSyncError) {
      networkBannerDismissedKey = `err:${lastSyncError.at}`;
    } else {
      const unpublished = sortedRosters().filter((rec) => !rec.onlineForm?.id && rec.procedure?.form);
      networkBannerDismissedKey = `unpub:${unpublished.map((r) => r.roster.roster_id).join(',')}`;
    }
    renderNetworkStatusBanner();
  });
  $('tab-distribute').addEventListener('click', () => setWorkspaceTab('distribute'));
  $('tab-responses').addEventListener('click', () => setWorkspaceTab('responses'));
  $('tab-manage').addEventListener('click', () => setWorkspaceTab('manage'));
  const tabOrder = ['distribute', 'responses', 'manage'];
  document.querySelector('.ws-tabs')?.addEventListener('keydown', (e) => {
    const keyEvent = /** @type {KeyboardEvent} */ (e);
    const idx = tabOrder.indexOf(currentTab);
    if (idx < 0) return;
    let nextIdx = -1;
    if (keyEvent.key === 'ArrowRight') nextIdx = (idx + 1) % tabOrder.length;
    else if (keyEvent.key === 'ArrowLeft') nextIdx = (idx + tabOrder.length - 1) % tabOrder.length;
    else if (keyEvent.key === 'Home') nextIdx = 0;
    else if (keyEvent.key === 'End') nextIdx = tabOrder.length - 1;
    if (nextIdx >= 0) {
      keyEvent.preventDefault();
      setWorkspaceTab(tabOrder[nextIdx], { focus: true });
    }
  });

  // Distribute Tab
  $('btn-ws-copy-url').addEventListener('click', () => copyToClipboard($('ws-share-url').value, '回答用 URL をコピーしました'));
  $('btn-ws-republish').addEventListener('click', republishOnlineLink);
  $('btn-ws-print-qr').addEventListener('click', () => triggerPrint(['printing-qr']));
  $('btn-ws-cam-start').addEventListener('click', startCamera);
  $('btn-ws-cam-stop').addEventListener('click', stopCamera);
  $('btn-ws-ingest-text').addEventListener('click', async () => {
    try {
      await ingestOfflineToken($('ws-offline-text').value);
      $('ws-offline-text').value = '';
    } catch (err) {
      toast(err.message || '取り込みに失敗しました', 'err');
    }
  });
  $('input-ws-qr-image').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const rec = getActiveRecord();
      const acceptPrefixes = rec && isEvacueeRecord(rec)
        ? ['SPOT1:', 'sdd1:', EVACUEE_PASS_PREFIX]
        : ['SPOT1:', 'sdd1:'];
      const token = await readResponseQrImage(file, { acceptPrefixes });
      await ingestOfflineToken(token);
    } catch (err) {
      toast(err.message || 'QR 画像を読み取れませんでした', 'err');
      showScanFeedback({
        kind: 'err',
        title: '✕ QR 画像を読み取れませんでした',
        detail: err.message || '',
      });
    }
  });
  $('form-shelter-proxy').addEventListener('submit', (e) => handleShelterProxySubmit(e, { keepHousehold: false }));
  $('btn-proxy-keep-hh').addEventListener('click', (e) => handleShelterProxySubmit(e, { keepHousehold: true }));

  // Responses Tab
  $('ws-filter-search').addEventListener('input', () => renderWorkspace());
  $('ws-filter-status').addEventListener('change', () => renderWorkspace());
  $('ws-supply-round').addEventListener('input', () => renderWorkspace());
  for (const presetBtn of $$('[data-supply-preset]')) {
    presetBtn.addEventListener('click', () => setSupplyRoundLabel(presetBtn.dataset.supplyPreset));
  }
  $('btn-ws-go-supply-scan').addEventListener('click', () => {
    setWorkspaceTab('distribute');
    $('card-qr-scan')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
    $('btn-ws-cam-start')?.focus();
  });
  $('btn-ws-print-list').addEventListener('click', () => {
    renderWorkspace();
    triggerPrint(['printing-list']);
  });
  $('btn-ws-export-csv').addEventListener('click', () => {
    const rec = getActiveRecord();
    if (!rec) return;
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const csv = formatRosterCsv(rec.roster, entries);
    downloadText(`${rec.roster.title}-responses.csv`, '\uFEFF' + csv, 'text/csv;charset=utf-8');
    toast('CSV をダウンロードしました', 'ok');
  });
  $('btn-ws-export-hq').addEventListener('click', () => {
    const rec = getActiveRecord();
    if (!rec) return;
    const report = generateShelterSituationReport(rec.roster, materializeRosterEntries(rec.roster, rec.events || []));
    downloadText(`${rec.roster.title}-hq-report.json`, JSON.stringify(report, null, 2), 'application/json');
    toast('本部向け定時報告 JSON を保存しました', 'ok');
  });
  $('btn-ws-export-safety-csv').addEventListener('click', () => {
    const rec = getActiveRecord();
    if (!rec) return;
    const allowed = filterForSafetyInquiry(materializeRosterEntries(rec.roster, rec.events || []));
    const csv = formatRosterCsv(rec.roster, allowed, { applyMask: true });
    downloadText(`${rec.roster.title}-safety-inquiry.csv`, '\uFEFF' + csv, 'text/csv;charset=utf-8');
    toast(`公開同意済みの ${allowed.length} 名を出力しました`, 'ok');
  });

  // Manage Tab
  $('btn-manage-renew').addEventListener('click', republishOnlineLink);
  $('btn-manage-open-backup').addEventListener('click', () => openSettingsModal({ focusBackup: true }));
  $('btn-manage-export-delta').addEventListener('click', async () => {
    try {
      await exportActiveRosterDelta();
    } catch (err) {
      toast(err.message || '差分ファイルの書き出しに失敗しました', 'err');
    }
  });
  $('input-manage-merge').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      await importMergeFile(file, {
        passInputId: 'manage-merge-pass',
        statusElId: 'manage-merge-status',
        targetRosterId: activeRosterId || undefined,
      });
    } catch (err) {
      toast(err.message || '統合に失敗しました', 'err');
    }
  });
  $('btn-manage-export-md').addEventListener('click', () => {
    const rec = getActiveRecord();
    if (!rec?.procedure?.source) {
      toast('テンプレートファイルのない受付です', 'err');
      return;
    }
    downloadText(`${rec.procedure.template.id}.procedure.md`, rec.procedure.source, 'text/markdown;charset=utf-8');
    toast('テンプレートを保存しました', 'ok');
  });
  $('btn-manage-delete').addEventListener('click', async () => {
    const rec = getActiveRecord();
    if (!rec) return;
    if (!window.confirm(`「${rec.roster.title}」とすべての回答をこの端末から削除しますか？`)) return;
    delete state.rosters[rec.roster.roster_id];
    activeRosterId = null;
    await saveState();
    toast('受付を削除しました');
    showView('home');
  });

  // Modals
  for (const closeBtn of $$('[data-close]')) {
    closeBtn.addEventListener('click', () => $(closeBtn.dataset.close)?.close());
  }
  $('modal-entry-detail').addEventListener('close', revokeDetailBlobUrls);
  for (const sizeBtn of $$('[data-pass-print-size]')) {
    sizeBtn.addEventListener('click', () => setPassPrintSize(sizeBtn.dataset.passPrintSize));
  }
  $('btn-evac-pass-print').addEventListener('click', () => triggerPrint(['printing-pass', `printing-pass-${selectedPassPrintSize}`]));
  $('form-correction').addEventListener('submit', handleCorrectionSubmit);
  $('btn-copy-correction').addEventListener('click', () => copyToClipboard($('correction-url').value, '再提出用 URL をコピーしました'));
  $('btn-settings-export').addEventListener('click', async () => {
    try {
      await exportBackupFile();
    } catch (err) {
      toast(err.message || 'バックアップの保存に失敗しました', 'err');
    }
  });
  $('input-settings-merge').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      await importMergeFile(file, {
        passInputId: 'settings-backup-pass',
        statusElId: 'settings-merge-status',
      });
    } catch (err) {
      toast(err.message || '統合に失敗しました', 'err');
    }
  });
  $('input-settings-import').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      await importBackupFile(file);
    } catch (err) {
      toast(err.message || '復元に失敗しました', 'err');
    }
  });
  $('btn-settings-republish').addEventListener('click', async () => {
    try {
      const published = await fetchPublishedManifest(state.identity);
      const nextSeq = Math.max(Number(published?.seq || 0), Number(state.identity.manifest?.seq || 0)) + 1;
      const relayApi = getRelayApiBase(state.identity.relayUrl);
      state.identity.manifest = await createSignedManifest({
        rootPrivateJwk: state.identity.signing.privateJwk,
        rootPublicJwk: state.identity.signing.publicJwk,
        encryptionKeys: [{
          id: state.identity.encryption.id,
          alg: state.identity.encryption.alg,
          publicKeyJwk: state.identity.encryption.publicJwk,
        }],
        relays: [{ priority: 1, url: relayApi, provider: 'cloudflare' }],
        seq: nextSeq,
      });
      await publishManifest(state.identity);
      await saveState({ reportError: false });
      toast('公開鍵をリレーへ再登録しました', 'ok');
    } catch (err) {
      toast(err.message || '再登録に失敗しました', 'err');
    }
  });
}

async function boot() {
  bindEvents();
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
  await renderOnboarding();
}

boot().catch((err) => toast(err.message || '起動に失敗しました', 'err'));
