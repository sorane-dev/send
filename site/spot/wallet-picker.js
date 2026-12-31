// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared on-demand Wallet picker for /app/guide/ (and future /spot/ flows).
// Reuses `/lab/`'s encrypted `sorane_send_wallet_vault_v1` and non-PII `sorane_send_wallet_index_v1`
// without requiring Passkey / passphrase unlock on initial page load.

import {
  base64UrlDecode,
  base64UrlEncode,
  sha256Hex,
  toArrayBuffer,
} from '/app/protocol/cose-envelope.js';
import { publicJwkFromDidJwk } from '/app/protocol/delivery-envelope.js';
import {
  evaluatePasskeyPrf,
  isWebAuthnSupported,
  unwrapVaultWithPassphrase,
  unwrapVaultWithPrfSecret,
  wrapVaultWithPassphrase,
} from '/app/protocol/findability.js';
import { presentDigitalCredentialBrowser } from '/app/protocol/oid4vp-mdoc.js';

export const STORAGE_WALLET_VAULT = 'sorane_send_wallet_vault_v1';
export const STORAGE_WALLET_INDEX = 'sorane_send_wallet_index_v1';
export const STORAGE_WALLET_CRED_INDEX = 'sorane_send_wallet_cred_index_v1';

export const DEMO_SYNTHETIC_WALLET_PASSPHRASE = 'demo-wallet-pass';

const TE = new TextEncoder();
const TD = new TextDecoder('utf-8', { fatal: true });

const CARD_TITLES = {
  MY_NUMBER_CARD: 'マイナンバーカード',
  DRIVING_LICENCE: '運転免許証',
  PASSPORT: '電子旅券（パスポート）',
};

const CLAIM_LABELS = {
  full_name: '氏名',
  name: '氏名',
  family_name: '姓',
  given_name: '名',
  birth_date: '生年月日',
  date_of_birth: '生年月日',
  pre_disaster_address: '住所',
  resident_address: '住所',
  address: '住所',
  sex: '性別',
  individual_number: '個人番号（12桁）',
  certificate_no: '交付番号',
  issuing_municipality: '発行自治体',
  damage_level: '被害の程度',
  disaster_name: '災害名',
  disaster_date: '被災日',
  holder_name: '世帯主氏名',
  dwelling_address: '被災住家所在地',
  inspection_date: '調査日',
  github_login: 'GitHub アカウント',
  role: '承認ロール',
  admitted_at: '承認日',
  target_repos: '担当リポジトリ',
  alias_key: '公開エイリアス',
  trust_level: '信頼レベル',
  github_user_id: 'GitHub ユーザー ID',
};

const CARD_SUPPORTED_CLAIMS = {
  MY_NUMBER_CARD: ['full_name', 'birth_date', 'pre_disaster_address', 'sex', 'individual_number'],
  DRIVING_LICENCE: ['full_name', 'birth_date', 'pre_disaster_address'],
  PASSPORT: ['full_name', 'birth_date'],
};

export function claimDisplayLabel(key) {
  return CLAIM_LABELS[String(key || '').toLowerCase()] || String(key || '');
}

export function isIndividualNumberKey(key) {
  const k = String(key || '').toLowerCase();
  return k === 'individual_number' || k === 'my_number' || k === 'personal_number';
}

function readJsonLocal(key, fallback) {
  try {
    const raw = localStorage.getItem(key);
    return raw ? JSON.parse(raw) : fallback;
  } catch {
    return fallback;
  }
}

export function hasEncryptedWallet() {
  try {
    return Boolean(localStorage.getItem(STORAGE_WALLET_VAULT));
  } catch {
    return false;
  }
}

export function getWalletEncryptionKind() {
  const env = readJsonLocal(STORAGE_WALLET_VAULT, null);
  if (!env || typeof env !== 'object') return null;
  return env.kdf === 'webauthn-prf-hkdf-sha256' ? 'passkey-prf' : 'passphrase';
}

export function isDigitalCredentialsApiSupported() {
  return typeof navigator !== 'undefined'
    && typeof navigator.credentials?.get === 'function'
    && typeof window !== 'undefined'
    && 'DigitalCredential' in window;
}

/**
 * Returns non-PII hints for identity claim cards without unlocking the encrypted vault.
 * @param {string[]} claimKeys
 */
export function listWalletHintsForClaims(claimKeys = []) {
  const index = readJsonLocal(STORAGE_WALLET_INDEX, []);
  if (!Array.isArray(index)) return [];
  const requested = claimKeys.map((k) => String(k || '').trim()).filter(Boolean);
  const hints = [];
  for (const item of index) {
    if (!item || typeof item !== 'object' || typeof item.kind !== 'string') continue;
    const supported = CARD_SUPPORTED_CLAIMS[item.kind] || [];
    const matched = requested.filter((k) => {
      if (isIndividualNumberKey(k)) return Boolean(item.hasIndividualNumber);
      return supported.includes(k);
    });
    if (requested.length > 0 && matched.length === 0) continue;
    hints.push({
      kind: item.kind,
      title: CARD_TITLES[item.kind] || item.kind,
      matchedKeys: matched,
      matchedLabels: matched.map(claimDisplayLabel),
    });
  }
  return hints;
}

function specMatchesCredMeta(spec, meta) {
  if (!spec || !meta) return false;
  if (!Array.isArray(spec.formats) || !spec.formats.includes(meta.format)) return false;
  const vctMatch = spec.vct ? meta.vct === spec.vct : true;
  const docMatch = spec.doctype ? meta.doctype === spec.doctype : true;
  if (!vctMatch || !docMatch) return false;
  return Boolean((spec.vct && meta.vct === spec.vct) || (spec.doctype && meta.doctype === spec.doctype));
}

/**
 * Returns non-PII hints for VC attachments matching `accept_credentials` without unlocking.
 * @param {Array<any>} acceptCredentials
 */
export function listWalletHintsForCredentials(acceptCredentials = []) {
  if (!Array.isArray(acceptCredentials) || acceptCredentials.length === 0) return [];
  const index = readJsonLocal(STORAGE_WALLET_CRED_INDEX, []);
  if (!Array.isArray(index)) return [];
  const hints = [];
  for (const meta of index) {
    if (!meta || typeof meta !== 'object' || typeof meta.id !== 'string') continue;
    const spec = acceptCredentials.find((s) => specMatchesCredMeta(s, meta));
    if (!spec) continue;
    hints.push({
      id: meta.id,
      title: String(meta.title || spec.label || 'デジタル証明書'),
      issuerName: String(meta.issuer_name || ''),
      format: meta.format,
      vct: meta.vct,
      doctype: meta.doctype,
      expiresAt: meta.expires_at,
      spec,
    });
  }
  return hints;
}

/**
 * Unlocks `sorane_send_wallet_vault_v1` on demand using Passkey PRF or an inline passphrase.
 * @param {{ passphrase?: string }} [options]
 */
export async function unlockWalletVault(options = {}) {
  const envelope = readJsonLocal(STORAGE_WALLET_VAULT, null);
  if (!envelope || typeof envelope !== 'object') {
    throw new Error('ウォレットが見つかりません。先に証明書を追加してください。');
  }
  let plaintext;
  if (envelope.kdf === 'webauthn-prf-hkdf-sha256') {
    if (!isWebAuthnSupported()) {
      throw new Error('このブラウザは Passkey PRF によるウォレット解除に対応していません。');
    }
    const res = await evaluatePasskeyPrf(envelope.credentialId);
    plaintext = await unwrapVaultWithPrfSecret(res.prfSecret, envelope);
  } else {
    const pass = String(options.passphrase ?? '').trim();
    if (!pass) {
      throw new Error('ウォレット解除パスフレーズを入力してください。');
    }
    plaintext = await unwrapVaultWithPassphrase(pass, envelope);
  }
  const parsed = JSON.parse(plaintext);
  return {
    cards: parsed?.cards && typeof parsed.cards === 'object' ? parsed.cards : {},
    issued_credentials: Array.isArray(parsed?.issued_credentials) ? parsed.issued_credentials : [],
  };
}

function readCanonicalCardValue(card, key) {
  if (!card || typeof card !== 'object') return undefined;
  switch (key) {
    case 'full_name':
    case 'name':
      return card.name || [card.familyName, card.givenName].filter(Boolean).join(' ') || undefined;
    case 'family_name':
      return card.familyName || card.name || undefined;
    case 'given_name':
      return card.givenName || undefined;
    case 'birth_date':
    case 'date_of_birth':
      return card.dateOfBirth || card.birthDate || undefined;
    case 'pre_disaster_address':
    case 'resident_address':
    case 'address':
      return card.address || card.residentAddress || undefined;
    case 'sex':
      return card.sex || undefined;
    case 'individual_number':
    case 'my_number':
    case 'personal_number':
      return card.individualNumber || undefined;
    default:
      return undefined;
  }
}

/**
 * Extracts strictly the explicitly selected claims from an unlocked identity card.
 * Rejects individual number extraction unless `allowIndividualNumber: true`.
 */
export function extractDisclosedClaimsFromVault(unlockedVault, cardKind, selectedClaimKeys, options = {}) {
  const card = unlockedVault?.cards?.[cardKind];
  if (!card) throw new Error('選択した本人確認カードがウォレット内に見つかりません。');
  const out = {};
  for (const key of selectedClaimKeys) {
    if (isIndividualNumberKey(key) && !options.allowIndividualNumber) {
      throw new Error('個人番号の引き出しには法定根拠の確認が必要です。');
    }
    const val = readCanonicalCardValue(card, key);
    if (val !== undefined && String(val).trim() !== '') {
      out[key] = String(val).trim();
    }
  }
  return out;
}

/**
 * Builds a validated `RosterCredentialAttachmentValue` from an unlocked issued credential,
 * containing ONLY `spec.required_claims` plus explicitly chosen `selectedOptionalClaims`.
 */
export async function buildCredentialAttachmentFromVault(unlockedVault, credentialId, spec, selectedOptionalClaims = []) {
  const cred = (unlockedVault?.issued_credentials || []).find((c) => c && c.id === credentialId);
  if (!cred) {
    throw new Error('選択した証明書がウォレット内に見つかりません。');
  }
  if (!specMatchesCredMeta(spec, cred)) {
    throw new Error('この証明書はこの添付欄の受付条件に一致しません。');
  }
  const optionalAllowed = new Set(Array.isArray(spec.optional_claims) ? spec.optional_claims : []);
  const claimKeys = [
    ...spec.required_claims,
    ...selectedOptionalClaims.filter((k) => optionalAllowed.has(k)),
  ];
  const disclosedClaims = {};
  for (const key of claimKeys) {
    if (cred.claims && Object.hasOwn(cred.claims, key)) {
      const val = cred.claims[key];
      if (val !== undefined && val !== null && (typeof val !== 'string' || val.trim() !== '')) {
        disclosedClaims[key] = typeof val === 'string' ? val.trim() : val;
      }
    }
  }
  for (const reqKey of spec.required_claims) {
    if (!Object.hasOwn(disclosedClaims, reqKey)) {
      throw new Error(`証明書の必須項目「${claimDisplayLabel(reqKey)}」が不足しています。`);
    }
  }

  const presentedAt = Math.floor(Date.now() / 1000);
  if (cred.format === 'dc+sd-jwt') {
    let token;
    if (typeof cred.sd_jwt === 'string' && cred.sd_jwt.includes('~')) {
      // Real RFC 9901 selective disclosure: include ONLY issuer JWT + disclosures for selected claims
      const parts = cred.sd_jwt.split('~');
      const issuerJwt = parts[0];
      const selectedDisclosures = [];
      const discMap = cred.disclosures && typeof cred.disclosures === 'object' ? cred.disclosures : null;
      if (discMap) {
        for (const key of claimKeys) {
          if (Object.hasOwn(discMap, key) && typeof discMap[key] === 'string') {
            selectedDisclosures.push(discMap[key]);
          }
        }
      } else {
        for (const seg of parts.slice(1)) {
          if (!seg) continue;
          try {
            const parsed = JSON.parse(TD.decode(base64UrlDecode(seg)));
            if (Array.isArray(parsed) && parsed.length === 3 && claimKeys.includes(parsed[1])) {
              selectedDisclosures.push(seg);
            }
          } catch {
            // Skip malformed trailing segment (e.g. kb-jwt)
          }
        }
      }
      token = `${issuerJwt}~${selectedDisclosures.join('~')}${selectedDisclosures.length ? '~' : ''}`;
    } else {
      token = String(
        cred.presentation_token
          || `eyJhbGciOiJFUzI1NiIsInR5cCI6ImRjK3NkLWp3dCJ9.${btoa(unescape(encodeURIComponent(JSON.stringify({ vct: cred.vct, ...disclosedClaims })))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '')}.demo`,
      );
    }
    const sha256 = await sha256Hex(TE.encode(token));
    return {
      kind: 'credential_presentation',
      format: 'dc+sd-jwt',
      label: String(cred.title || spec.label),
      ...(cred.vct ? { vct: cred.vct } : {}),
      ...(cred.doctype ? { doctype: cred.doctype } : {}),
      disclosed_claims: disclosedClaims,
      presentation_token: token,
      presented_at: presentedAt,
      sha256,
    };
  }
  const deviceResponse = String(cred.device_response_b64u || '');
  if (!deviceResponse) {
    throw new Error('mdoc 提示データが不足しています。');
  }
  const sha256 = await sha256Hex(TE.encode(deviceResponse));
  return {
    kind: 'credential_presentation',
    format: 'mso_mdoc',
    label: String(cred.title || spec.label),
    ...(cred.vct ? { vct: cred.vct } : {}),
    ...(cred.doctype ? { doctype: cred.doctype } : {}),
    disclosed_claims: disclosedClaims,
    device_response_b64u: deviceResponse,
    presented_at: presentedAt,
    sha256,
  };
}

async function sha256Base64Url(input) {
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(TE.encode(input)));
  return base64UrlEncode(new Uint8Array(digest));
}

/**
 * Cryptographically verifies an issued SD-JWT VC artifact (`.sorane-vc.json` from `/app/` or `/lab/`):
 * checks ES256 JWS signature against `did:jwk` `iss` and verifies every `_sd` disclosure digest.
 */
export async function parseAndVerifyIssuedCredentialArtifact(raw) {
  if (!raw || typeof raw !== 'object') {
    throw new Error('証明書ファイルの形式が不正です。');
  }
  const format = raw.format || 'dc+sd-jwt';
  if (format !== 'dc+sd-jwt') {
    throw new Error(`未対応の証明書形式です: ${String(format)}`);
  }
  const sdJwt = String(raw.sd_jwt || '').trim();
  if (!sdJwt || !sdJwt.includes('~')) {
    throw new Error('署名付き SD-JWT データ（sd_jwt）が含まれていません。');
  }
  const segments = sdJwt.split('~');
  const issuerJwt = segments[0];
  const jwtParts = issuerJwt.split('.');
  if (jwtParts.length !== 3) {
    throw new Error('SD-JWT の署名構造が不正です。');
  }
  const header = JSON.parse(TD.decode(base64UrlDecode(jwtParts[0])));
  const payload = JSON.parse(TD.decode(base64UrlDecode(jwtParts[1])));
  if (header?.alg !== 'ES256') {
    throw new Error(`未対応の署名アルゴリズムです: ${String(header?.alg)}`);
  }
  if (typeof payload?.iss !== 'string' || !payload.iss.startsWith('did:jwk:')) {
    throw new Error('発行者 DID（iss）が不正です。');
  }
  if (typeof payload?.vct !== 'string' || !payload.vct) {
    throw new Error('証明書種別（vct）が欠落しています。');
  }
  if (raw.vct && raw.vct !== payload.vct) {
    throw new Error('証明書の vct が署名内クレームと一致しません。');
  }
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof payload.exp === 'number' && payload.exp < nowSec) {
    throw new Error('この証明書は有効期限切れです。');
  }

  // Verify ES256 signature against issuer did:jwk public key
  const issuerPubJwk = publicJwkFromDidJwk(payload.iss);
  const cryptoKey = await crypto.subtle.importKey(
    'jwk',
    issuerPubJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['verify'],
  );
  const signingInput = TE.encode(`${jwtParts[0]}.${jwtParts[1]}`);
  const sigBytes = base64UrlDecode(jwtParts[2]);
  const validSig = await crypto.subtle.verify(
    { name: 'ECDSA', hash: 'SHA-256' },
    cryptoKey,
    toArrayBuffer(sigBytes),
    toArrayBuffer(signingInput),
  );
  if (!validSig) {
    throw new Error('証明書の暗号署名が検証できませんでした（改ざんの可能性があります）。');
  }

  // Verify all RFC 9901 disclosures against `_sd` digests
  const sdSet = new Set(Array.isArray(payload._sd) ? payload._sd : []);
  const reserved = new Set([
    'iss', 'sub', 'aud', 'iat', 'exp', 'nbf', 'jti', 'vct', 'vct#integrity', 'cnf', 'status',
    '_sd_alg', '_sd', '...', '__proto__', 'constructor', 'prototype',
  ]);
  /** @type {Record<string, unknown>} */
  const verifiedClaims = {};
  for (const [k, v] of Object.entries(payload)) {
    if (!reserved.has(k)) verifiedClaims[k] = v;
  }
  /** @type {Record<string, string>} */
  const verifiedDisclosures = {};
  for (const seg of segments.slice(1)) {
    if (!seg) continue;
    const digest = await sha256Base64Url(seg);
    if (!sdSet.has(digest)) {
      throw new Error('開示クレームのダイジェストが署名内 _sd と一致しません。');
    }
    const tuple = JSON.parse(TD.decode(base64UrlDecode(seg)));
    if (!Array.isArray(tuple) || tuple.length !== 3 || typeof tuple[1] !== 'string') {
      throw new Error('開示クレームの形式が不正です。');
    }
    const claimName = tuple[1];
    if (reserved.has(claimName)) {
      throw new Error(`予約クレームの上書きは禁止されています: ${claimName}`);
    }
    verifiedClaims[claimName] = tuple[2];
    verifiedDisclosures[claimName] = seg;
  }

  const expiresAt = typeof raw.expires_at === 'string' && raw.expires_at
    ? raw.expires_at
    : typeof payload.exp === 'number'
      ? new Date(payload.exp * 1000).toISOString().slice(0, 10)
      : '';

  return {
    id: String(raw.id || raw.credential_id || `vc_${(await sha256Hex(TE.encode(issuerJwt))).slice(0, 12)}`),
    title: String(raw.title || `デジタル証明書（${payload.vct.split('/').pop() || 'VC'}）`),
    issuer_name: String(raw.issuer_name || payload.iss.slice(0, 32)),
    issuer_did: payload.iss,
    format: 'dc+sd-jwt',
    vct: payload.vct,
    ...(typeof raw.doctype === 'string' && raw.doctype ? { doctype: raw.doctype } : {}),
    expires_at: expiresAt,
    claims: verifiedClaims,
    sd_jwt: sdJwt,
    disclosures: verifiedDisclosures,
  };
}

/**
 * Verifies an issued SD-JWT VC artifact and saves it into the encrypted local Wallet
 * (`sorane_send_wallet_vault_v1`) plus the non-PII credential index (`sorane_send_wallet_cred_index_v1`).
 * @param {unknown} rawArtifact
 * @param {{ passphrase?: string }} [options]
 */
export async function importIssuedCredentialToWallet(rawArtifact, options = {}) {
  const verified = await parseAndVerifyIssuedCredentialArtifact(rawArtifact);
  const pass = String(options.passphrase || '').trim();

  let cards = {};
  let issuedCredentials = [];
  if (hasEncryptedWallet()) {
    const unlocked = await unlockWalletVault({ passphrase: pass || undefined });
    cards = unlocked.cards || {};
    issuedCredentials = Array.isArray(unlocked.issued_credentials) ? [...unlocked.issued_credentials] : [];
  } else if (!pass) {
    throw new Error('新しいウォレットを保護するパスフレーズを指定してください。');
  }

  const idx = issuedCredentials.findIndex((c) => c && c.id === verified.id);
  if (idx >= 0) issuedCredentials[idx] = verified;
  else issuedCredentials.push(verified);

  const plaintext = JSON.stringify({
    v: 1,
    cards,
    issued_credentials: issuedCredentials,
  });
  const effectivePass = pass || DEMO_SYNTHETIC_WALLET_PASSPHRASE;
  const envelope = await wrapVaultWithPassphrase(effectivePass, plaintext);
  const credIndex = issuedCredentials.map((c) => ({
    id: c.id,
    title: c.title,
    issuer_name: c.issuer_name,
    format: c.format,
    vct: c.vct,
    doctype: c.doctype,
    expires_at: c.expires_at,
  }));

  localStorage.setItem(STORAGE_WALLET_VAULT, JSON.stringify(envelope));
  if (!localStorage.getItem(STORAGE_WALLET_INDEX)) {
    localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify([]));
  }
  localStorage.setItem(STORAGE_WALLET_CRED_INDEX, JSON.stringify(credIndex));
  return { credential: verified, credentialCount: credIndex.length };
}

/**
 * Optional W3C Digital Credentials API presentation wrapper for OS wallets.
 */
export async function requestOsWalletPresentation(oid4vpRequest) {
  if (!isDigitalCredentialsApiSupported()) {
    throw new Error('このブラウザは OS ウォレット（Digital Credentials API）に対応していません。');
  }
  return presentDigitalCredentialBrowser(oid4vpRequest);
}

/**
 * Evaluation-only helper for `#demo=` portals: writes a clearly labeled synthetic
 * My Number Card and synthetic Disaster Damage Certificate VC into the local encrypted wallet.
 */
export async function seedDemoSyntheticWallet(passphrase = DEMO_SYNTHETIC_WALLET_PASSPHRASE) {
  const pass = String(passphrase || DEMO_SYNTHETIC_WALLET_PASSPHRASE).trim();
  const cards = {
    MY_NUMBER_CARD: {
      name: '山田 太郎',
      dateOfBirth: '1985-04-01',
      address: '架空モデル市中央1-2-3',
      sex: 'M',
    },
  };
  const issuedCredentials = [
    {
      id: 'demo-risai-cert-001',
      title: '罹災証明書（架空モデル市・評価用）',
      issuer_name: '架空モデル市長（評価用デモ）',
      format: 'dc+sd-jwt',
      vct: 'https://send.sorane.dev/vct/disaster-certificate/v1',
      doctype: 'dev.sorane.disaster-certificate.1',
      expires_at: '2029-09-15',
      claims: {
        certificate_no: 'R8-DEMO-001',
        issuing_municipality: '架空モデル市長',
        damage_level: '準半壊に至らない（一部損壊）',
        disaster_name: '令和8年台風第10号（デモ）',
        disaster_date: '2026-09-15',
        holder_name: '山田 太郎',
        dwelling_address: '架空モデル市中央1-2-3',
      },
    },
    {
      id: 'demo-sorane-contributor-001',
      title: 'Sorane Contributor 証明書（評価用デモ）',
      issuer_name: 'Sorane Project 運営事務局（評価用デモ）',
      format: 'dc+sd-jwt',
      vct: 'https://send.sorane.dev/vct/sorane-contributor/v1',
      doctype: 'dev.sorane.contributor.1',
      expires_at: '2027-12-30',
      claims: {
        github_login: 'sorane-demo-dev',
        role: 'contributor',
        admitted_at: '2026-12-30',
        target_repos: 'send, sorane',
      },
    },
  ];
  const cardIndex = [
    {
      kind: 'MY_NUMBER_CARD',
      hasPortrait: false,
      hasIndividualNumber: false,
      hasPassportEvidence: false,
    },
  ];
  const credIndex = issuedCredentials.map((c) => ({
    id: c.id,
    title: c.title,
    issuer_name: c.issuer_name,
    format: c.format,
    vct: c.vct,
    doctype: c.doctype,
    expires_at: c.expires_at,
  }));

  const plaintext = JSON.stringify({
    v: 1,
    cards,
    issued_credentials: issuedCredentials,
  });
  const envelope = await wrapVaultWithPassphrase(pass, plaintext);
  localStorage.setItem(STORAGE_WALLET_VAULT, JSON.stringify(envelope));
  localStorage.setItem(STORAGE_WALLET_INDEX, JSON.stringify(cardIndex));
  localStorage.setItem(STORAGE_WALLET_CRED_INDEX, JSON.stringify(credIndex));
  return {
    unlocked: { cards, issued_credentials: issuedCredentials },
    cardCount: cardIndex.length,
    credentialCount: credIndex.length,
  };
}
