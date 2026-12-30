// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared utilities for /app/ and /lab/ web clients.

import { buildChallengeHeaders } from './protocol/delivery-client.js';
import { detectMagicFileType } from './protocol/file-safety.js';
import {
  DEFAULT_PUBLIC_RELAY_URL,
  evaluatePasskeyPrf,
  unlockVaultSession,
} from './protocol/findability.js';
import {
  isRosterAnyFileValue,
  isRosterCredentialAttachmentValue,
  isRosterFileListValue,
  isRosterGroupValue,
} from './protocol/roster.js';

export const DEFAULT_FILE_ACCEPT = ['application/pdf', 'image/jpeg', 'image/png'];

export const MIME_SHORTCUTS = {
  pdf: 'application/pdf',
  jpg: 'image/jpeg',
  jpeg: 'image/jpeg',
  png: 'image/png',
  webp: 'image/webp',
  txt: 'text/plain',
  csv: 'text/csv',
  json: 'application/json',
};

/** @type {Array<[string, string]>} */
export const SHELTER_STATUS_OPTIONS = [
  ['pending', '受付待ち'],
  ['active', '入所中'],
  ['temporarily_away', '一時外出'],
  ['checked_out', '退所'],
  ['removed', '取り消し済み'],
];

/** @type {Array<[string, string]>} */
export const APPLICATION_STATUS_OPTIONS = [
  ['pending', '審査待ち'],
  ['active', '確認済み'],
  ['temporarily_away', '保留・差戻し'],
  ['checked_out', '受理・完了'],
  ['removed', '取り消し済み'],
];

/** @type {Array<[string, string]>} */
export const SURVEY_STATUS_OPTIONS = [
  ['pending', '受付済み'],
  ['active', '確認済み'],
  ['temporarily_away', '保留'],
  ['checked_out', '対応済み'],
  ['removed', '取り消し済み'],
];

export function getRelayApiBase(relayUrl) {
  const base = (relayUrl || DEFAULT_PUBLIC_RELAY_URL).replace(/\/+$/, '');
  return base.endsWith('/api/delivery/v1') ? base : `${base}/api/delivery/v1`;
}

export function validateRelayUrl(raw) {
  let url;
  try {
    url = new URL(raw);
  } catch {
    throw new Error('リレー URL の形式が正しくありません。');
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) {
    throw new Error('リレー URL は https:// で指定してください。');
  }
  if (url.search || url.hash) throw new Error('リレー URL にクエリやフラグメントは含められません。');
  return url;
}

export function parseLocalVault(raw) {
  try {
    const env = JSON.parse(raw);
    return env?.schema === 'sorane.send.wrapped-vault.v1' ? env : null;
  } catch {
    return null;
  }
}

export async function unlockEnvelope(envelope, passphrase) {
  if (envelope.kdf === 'pbkdf2-sha256') {
    if (!passphrase) throw new Error('保護パスフレーズを入力してください。');
    return unlockVaultSession(envelope, passphrase);
  }
  if (envelope.kdf !== 'webauthn-prf-hkdf-sha256') throw new Error('未対応の保護形式です。');
  const res = await evaluatePasskeyPrf(envelope.credentialId);
  try {
    return await unlockVaultSession(envelope, res.prfSecret);
  } finally {
    res.prfSecret.fill(0);
  }
}

export async function publishManifest(identity) {
  if (!identity?.signing?.privateJwk) throw new Error('署名鍵が読み込まれていません。');
  const apiBase = getRelayApiBase(identity.relayUrl);
  const headers = await buildChallengeHeaders(identity.signing.privateJwk, identity.signing.publicJwk, apiBase);
  const res = await fetch(`${apiBase}/manifests/${identity.keyHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(identity.manifest),
  });
  if (!res.ok) throw new Error(`公開鍵の登録に失敗しました（HTTP ${res.status}）`);
}

export async function fetchPublishedManifest(identity) {
  const apiBase = getRelayApiBase(identity.relayUrl);
  const res = await fetch(`${apiBase}/manifests/${identity.keyHash}`);
  if (res.status === 404) return null;
  if (!res.ok) return null;
  try {
    return await res.json();
  } catch {
    return null;
  }
}

export async function ensureManifestPublished(identity) {
  const published = await fetchPublishedManifest(identity);
  if (
    published?.subject_did === identity.did
    && Number(published?.seq) >= Number(identity.manifest?.seq || 1)
  ) {
    return;
  }
  await publishManifest(identity);
}

export function isEvacueeRecord(rec) {
  if (!rec) return false;
  const tplId = rec.procedure?.template?.id || '';
  return rec.roster?.template_kind === 'evacuee'
    || tplId === 'shelter-evacuee-bcp-v1'
    || tplId.startsWith('shelter-evacuee-simple')
    || tplId === 'sample-shelter-registration';
}

export function isApplicationRecord(rec) {
  if (!rec || isEvacueeRecord(rec)) return false;
  const tplId = rec.procedure?.template?.id || '';
  return tplId.startsWith('intake-application')
    || tplId.includes('risai')
    || tplId.includes('onboarding')
    || tplId.includes('screening')
    || Boolean(rec.roster?.fields?.some((f) => f.type === 'file'));
}

export function getStatusOptions(rec) {
  if (isEvacueeRecord(rec)) return SHELTER_STATUS_OPTIONS;
  if (isApplicationRecord(rec)) return APPLICATION_STATUS_OPTIONS;
  return SURVEY_STATUS_OPTIONS;
}

export function getKindBadge(rec) {
  if (isEvacueeRecord(rec)) return { text: '避難所・被災者台帳', cls: 'pill pill-shelter' };
  if (isApplicationRecord(rec)) return { text: '申請・書類提出', cls: 'pill' };
  return { text: '受付・アンケート', cls: 'pill' };
}

export function entryPrimaryName(entry) {
  const vals = entry.general_values || {};
  const first = vals.full_name || vals.name || vals.q_1 || Object.values(vals).find((v) => typeof v === 'string' && v.trim());
  return typeof first === 'string' && first.trim() ? first.trim() : entry.entry_id;
}

export function formatValueForSummary(val) {
  if (val === undefined || val === null || val === '') return '';
  if (typeof val === 'boolean') return val ? 'はい' : 'いいえ';
  if (isRosterFileListValue(val)) return `📎 ${val.length} 件のファイル`;
  if (isRosterAnyFileValue(val)) {
    return isRosterCredentialAttachmentValue(val)
      ? `🪪 ${val.label || 'ウォレット証明書'}`
      : `📎 ${val.name || '添付ファイル'}`;
  }
  if (isRosterGroupValue(val)) return `${val.length} 件`;
  if (Array.isArray(val)) return val.join(', ');
  return String(val);
}

export function downloadBlobFile(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function downloadText(filename, content, mimeType) {
  downloadBlobFile(filename, new Blob([content], { type: mimeType }));
}

export async function sha256Hex(bytes) {
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export function formatFileSize(size) {
  if (!Number.isFinite(size) || size < 0) return '';
  if (size < 1024) return `${size} B`;
  if (size < 1024 * 1024) return `${(size / 1024).toFixed(1)} KB`;
  return `${(size / (1024 * 1024)).toFixed(1)} MB`;
}

export function detectWebpMagic(bytes) {
  if (!bytes || bytes.byteLength < 12) return false;
  return bytes[0] === 0x52 && bytes[1] === 0x49 && bytes[2] === 0x46 && bytes[3] === 0x46
    && bytes[8] === 0x57 && bytes[9] === 0x45 && bytes[10] === 0x42 && bytes[11] === 0x50;
}

export function isDeclaredPreviewableMime(mime) {
  const clean = String(mime || '').split(';')[0].trim().toLowerCase();
  return clean === 'image/png'
    || clean === 'image/jpeg'
    || clean === 'image/gif'
    || clean === 'image/webp'
    || clean === 'application/pdf';
}

export function getSafePreviewKind(bytes, fileVal, safety) {
  if (safety?.risk !== 'safe') return { kind: 'none', mime: 'application/octet-stream' };
  const head = bytes.subarray(0, Math.min(bytes.byteLength, 512));
  const magic = detectMagicFileType(head);
  const declared = String(fileVal.mime_type || '').split(';')[0].trim().toLowerCase();
  if (magic === 'image/png' || magic === 'image/jpeg' || magic === 'image/gif') {
    return { kind: 'image', mime: magic };
  }
  if (declared === 'image/webp' && detectWebpMagic(head)) {
    return { kind: 'image', mime: 'image/webp' };
  }
  if (magic === 'application/pdf' && declared === 'application/pdf') {
    return { kind: 'pdf', mime: 'application/pdf' };
  }
  return { kind: 'none', mime: 'application/octet-stream' };
}

export function parseAcceptList(raw) {
  const tokens = String(raw || '').split(/[、,\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (!tokens.length) return [...DEFAULT_FILE_ACCEPT];
  return [...new Set(tokens.map((t) => MIME_SHORTCUTS[t] || t))];
}

export function yamlQuote(v) {
  return JSON.stringify(String(v ?? '').replace(/[\r\n]+/g, ' ').trim());
}
