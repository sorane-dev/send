// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * 3-layer eDelivery receipt evidence bundle builder & offline verifier.
 *
 * Wire-compatible with Rust `send_client::ReceiptEvidenceBundle`
 * (`schema: "sorane.delivery.receipt_bundle.v1"`).
 */

import { type AgilityPolicy } from './crypto-agility.js';
import {
  COMPAT_DEFAULT_PROFILE,
  GOV_PQC_2027_PROFILE,
  toAgilityPolicy,
} from './ds5x1-profile.js';
import {
  type DeliveryReceiptCredential,
  type DeliveryReceiptType,
  type RecipientReceiptSubject,
  type RelayDeliveryReceiptSubject,
  type SubmissionReceiptSubject,
  verifyDeliveryReceiptCredential,
  verifyReceiptTimestampEvidence,
} from './delivery-receipt.js';

export const RECEIPT_BUNDLE_SCHEMA_V1 = 'sorane.delivery.receipt_bundle.v1';

export interface ReceiptEvidenceBundle {
  schema: typeof RECEIPT_BUNDLE_SCHEMA_V1;
  envelope_id: string;
  relay_base: string;
  relay_issuer_did: string;
  sender_did?: string;
  recipient_did?: string;
  doc_sha256?: string;
  profile?: string;
  collected_at: number;
  submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  delivery_receipt?: DeliveryReceiptCredential<RelayDeliveryReceiptSubject>;
  recipient_receipt?: DeliveryReceiptCredential<RecipientReceiptSubject>;
}

export interface ReceiptLayerVerificationResult {
  label: string;
  present: boolean;
  verified: boolean;
  alg?: string | null;
  issuer?: string;
  validFrom?: string;
  receiptLevel?: string | null;
  docSha256?: string | null;
  tsVerified?: boolean;
  tsPinned?: boolean;
  tsGenTime?: string | null;
  error?: string;
}

export interface ReceiptBundleVerificationReport {
  valid: boolean;
  allThreeLayersVerified: boolean;
  profile: string;
  layers: [
    ReceiptLayerVerificationResult,
    ReceiptLayerVerificationResult,
    ReceiptLayerVerificationResult,
  ];
}

export function didJwkAlgLabel(did: unknown): string | null {
  if (typeof did !== 'string' || !did.startsWith('did:jwk:')) return null;
  try {
    const b64 = did.slice('did:jwk:'.length).replace(/-/g, '+').replace(/_/g, '/');
    const jsonText = typeof atob === 'function'
      ? atob(b64)
      : Buffer.from(b64, 'base64').toString('utf8');
    const jwk = JSON.parse(jsonText) as Record<string, unknown>;
    if (jwk.kty === 'EC' && jwk.crv === 'P-256') return 'ES256';
    return typeof jwk.alg === 'string' ? jwk.alg : null;
  } catch {
    return null;
  }
}

export function resolveReceiptVerifyPolicy(profileName?: string): {
  profile: string;
  agilityPolicy: AgilityPolicy;
} {
  const profile = profileName === 'compat-default' ? 'compat-default' : 'gov-pqc-2027';
  const agilityPolicy = toAgilityPolicy(
    profile === 'compat-default' ? COMPAT_DEFAULT_PROFILE : GOV_PQC_2027_PROFILE,
  );
  return { profile, agilityPolicy };
}

export function buildRecipientReceiptSubject(params: {
  recipientDid: string;
  envelopeId: string;
  verifiedAtMs: number;
  senderDid?: string;
  docSha256?: string;
}): Omit<RecipientReceiptSubject, 'sender_did' | 'doc_sha256'> & {
  sender_did?: string;
  doc_sha256?: string;
  status: 'received';
} {
  return {
    id: params.recipientDid,
    envelope_id: params.envelopeId,
    recipient_did: params.recipientDid,
    verified_at: params.verifiedAtMs,
    status: 'received',
    receipt_level: 'principal_confirmed',
    ...(params.senderDid ? { sender_did: params.senderDid } : {}),
    ...(params.docSha256 ? { doc_sha256: params.docSha256 } : {}),
  };
}

export function buildReceiptEvidenceBundle(params: {
  envelopeId: string;
  relayBase: string;
  relayIssuerDid: string;
  senderDid?: string | null;
  recipientDid?: string | null;
  docSha256?: string | null;
  profile?: string;
  collectedAtMs?: number;
  submissionReceipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  deliveryReceipt?: DeliveryReceiptCredential<RelayDeliveryReceiptSubject>;
  recipientReceipt?: DeliveryReceiptCredential<RecipientReceiptSubject>;
}): ReceiptEvidenceBundle {
  return {
    schema: RECEIPT_BUNDLE_SCHEMA_V1,
    envelope_id: params.envelopeId,
    relay_base: params.relayBase,
    relay_issuer_did: params.relayIssuerDid,
    ...(params.senderDid ? { sender_did: params.senderDid } : {}),
    ...(params.recipientDid ? { recipient_did: params.recipientDid } : {}),
    ...(params.docSha256 ? { doc_sha256: params.docSha256 } : {}),
    profile: params.profile || 'gov-pqc-2027',
    collected_at: params.collectedAtMs ?? Date.now(),
    ...(params.submissionReceipt ? { submission_receipt: params.submissionReceipt } : {}),
    ...(params.deliveryReceipt ? { delivery_receipt: params.deliveryReceipt } : {}),
    ...(params.recipientReceipt ? { recipient_receipt: params.recipientReceipt } : {}),
  };
}

export async function verifyReceiptLayer(params: {
  label: string;
  expectedType: DeliveryReceiptType;
  vc?: DeliveryReceiptCredential<object>;
  envelopeId: string;
  expectedIssuerDid?: string;
  expectedDocSha256?: string;
  agilityPolicy: AgilityPolicy;
  expectedTsaDid?: string;
}): Promise<ReceiptLayerVerificationResult> {
  const { label, expectedType, vc, envelopeId, expectedIssuerDid, expectedDocSha256, agilityPolicy, expectedTsaDid } = params;
  if (!vc) {
    return { label, present: false, verified: false, error: '未発行（相手側の受領確認待ち）' };
  }
  const alg = didJwkAlgLabel(vc.issuer);
  const sub = (vc.credentialSubject ?? {}) as Record<string, unknown>;
  const actualType = Array.isArray(vc.type) ? vc.type[1] : null;
  if (actualType !== expectedType) {
    return { label, present: true, verified: false, alg, issuer: vc.issuer, error: `種別不一致 (${String(actualType)})` };
  }
  if (sub.envelope_id !== envelopeId) {
    return { label, present: true, verified: false, alg, issuer: vc.issuer, error: 'envelope_id 不一致' };
  }
  const ver = await verifyDeliveryReceiptCredential(vc, expectedIssuerDid, agilityPolicy, {
    requireMint: true,
  });
  if (!ver.valid) {
    return { label, present: true, verified: false, alg, issuer: vc.issuer, error: ver.reason || '署名検証失敗' };
  }
  if (expectedDocSha256 && typeof sub.doc_sha256 === 'string' && sub.doc_sha256 !== expectedDocSha256) {
    return { label, present: true, verified: false, alg, issuer: vc.issuer, error: 'doc_sha256 不一致' };
  }
  let tsVerified = false;
  let tsPinned = false;
  let tsGenTime: string | null = null;
  const pqcTs = vc.evidence?.pqc_timestamp;
  if (pqcTs) {
    const tsVer = await verifyReceiptTimestampEvidence(
      vc,
      expectedTsaDid ?? pqcTs.tsa_did,
      expectedIssuerDid,
      agilityPolicy,
    );
    if (!tsVer.valid) {
      return {
        label,
        present: true,
        verified: false,
        alg,
        issuer: vc.issuer,
        error: `タイムスタンプ検証失敗 (${tsVer.reason})`,
      };
    }
    tsVerified = true;
    tsPinned = Boolean(expectedTsaDid);
    tsGenTime = pqcTs.gen_time || null;
  }
  return {
    label,
    present: true,
    verified: true,
    alg,
    issuer: vc.issuer,
    validFrom: vc.validFrom,
    receiptLevel: typeof sub.receipt_level === 'string' ? sub.receipt_level : null,
    docSha256: typeof sub.doc_sha256 === 'string' ? sub.doc_sha256 : null,
    tsVerified,
    tsPinned,
    tsGenTime,
  };
}

export async function verifyReceiptEvidenceBundle(
  bundle: ReceiptEvidenceBundle,
  options: {
    profileName?: string;
    pinnedRelayIssuerDid?: string;
    expectedRecipientDid?: string;
    expectedDocSha256?: string;
    expectedTsaDid?: string;
  } = {},
): Promise<ReceiptBundleVerificationReport> {
  const { profile, agilityPolicy } = resolveReceiptVerifyPolicy(options.profileName ?? bundle.profile);
  const relayIssuer = options.pinnedRelayIssuerDid ?? bundle.relay_issuer_did;
  const recipientDid = options.expectedRecipientDid ?? bundle.recipient_did;
  const docSha256 = options.expectedDocSha256 ?? bundle.doc_sha256;

  const layers: [
    ReceiptLayerVerificationResult,
    ReceiptLayerVerificationResult,
    ReceiptLayerVerificationResult,
  ] = [
    await verifyReceiptLayer({
      label: 'L1: 受付証明 (SubmissionReceiptCredential)',
      expectedType: 'SubmissionReceiptCredential',
      vc: bundle.submission_receipt,
      envelopeId: bundle.envelope_id,
      expectedIssuerDid: relayIssuer,
      agilityPolicy,
      expectedTsaDid: options.expectedTsaDid,
    }),
    await verifyReceiptLayer({
      label: 'L2: リレー引渡証明 (RelayDeliveryReceiptCredential)',
      expectedType: 'RelayDeliveryReceiptCredential',
      vc: bundle.delivery_receipt,
      envelopeId: bundle.envelope_id,
      expectedIssuerDid: relayIssuer,
      agilityPolicy,
      expectedTsaDid: options.expectedTsaDid,
    }),
    await verifyReceiptLayer({
      label: 'L3: 受信者受領証明 (RecipientReceiptCredential)',
      expectedType: 'RecipientReceiptCredential',
      vc: bundle.recipient_receipt,
      envelopeId: bundle.envelope_id,
      expectedIssuerDid: recipientDid,
      expectedDocSha256: docSha256,
      agilityPolicy,
      expectedTsaDid: options.expectedTsaDid,
    }),
  ];

  const allThreeLayersVerified = layers.every((r) => r.verified);
  const presentValid = layers.every((r) => !r.present || r.verified);
  const anyPresent = layers.some((r) => r.present);
  return {
    valid: anyPresent && presentValid,
    allThreeLayersVerified,
    profile,
    layers,
  };
}

export const RECEIPT_CERTIFICATE_SCHEMA_V1 = 'sorane.delivery.receipt_certificate.v1';

export interface ReceiptCertificateOptions {
  bundle: ReceiptEvidenceBundle;
  report: ReceiptBundleVerificationReport;
  bundleSha256?: string;
  title?: string;
  organization?: string;
  cryptoPosture?: Record<string, unknown>;
  generatedAtIso?: string;
}

function escapeMdCell(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—';
  return String(value)
    .replace(/[\r\n]+/g, ' ')
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`');
}

function sanitizeHeadingText(value: string): string {
  return value.replace(/[\r\n\x00-\x1f\x7f]+/g, ' ').trim();
}

function yamlQuoted(value: string): string {
  return JSON.stringify(value)
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function shortenDid(did?: string | null): string {
  if (!did) return '—';
  const clean = escapeMdCell(did);
  if (clean.length <= 44) return `\`${clean}\``;
  return `\`${clean.slice(0, 26)}…${clean.slice(-12)}\``;
}

export async function computeBytesSha256Hex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', copy));
  return Array.from(digest, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function computeReceiptBundleSha256(bundle: ReceiptEvidenceBundle): Promise<string> {
  return computeBytesSha256Hex(new TextEncoder().encode(JSON.stringify(bundle)));
}

export function renderReceiptEvidenceMarkdown(options: ReceiptCertificateOptions): string {
  const { bundle, report } = options;
  const title = sanitizeHeadingText(options.title?.trim() || 'soraneSend 送達・受領証明書（3層 PQC 証跡）');
  const generatedAt = options.generatedAtIso || new Date().toISOString();
  const statusBadge = report.allThreeLayersVerified
    ? '3層すべて検証済み（PASS）'
    : report.valid
      ? '一部受領済み（未到達層あり）'
      : '検証失敗（FAIL）';

  const fmLines = [
    '---',
    `title: ${yamlQuoted(title)}`,
    `schema: ${yamlQuoted(RECEIPT_CERTIFICATE_SCHEMA_V1)}`,
    `bundle_schema: ${yamlQuoted(bundle.schema)}`,
    `envelope_id: ${yamlQuoted(bundle.envelope_id)}`,
    `profile: ${yamlQuoted(report.profile)}`,
    `valid: ${report.valid}`,
    `all_three_layers_verified: ${report.allThreeLayersVerified}`,
    ...(options.organization ? [`organization: ${yamlQuoted(options.organization)}`] : []),
    ...(options.bundleSha256 ? [`bundle_sha256: ${yamlQuoted(options.bundleSha256)}`] : []),
    `generated_at: ${yamlQuoted(generatedAt)}`,
    '---',
  ];

  const summaryRows: Array<[string, string]> = [
    ['検証結果', `**${statusBadge}**`],
    ['検証プロファイル', `\`${escapeMdCell(report.profile)}\``],
    ['Envelope ID', `\`${escapeMdCell(bundle.envelope_id)}\``],
    ['文書 SHA-256', bundle.doc_sha256 ? `\`${escapeMdCell(bundle.doc_sha256)}\`` : '—'],
    ['送信者 DID', shortenDid(bundle.sender_did)],
    ['受信者 DID', shortenDid(bundle.recipient_did)],
    ['リレー URL', `\`${escapeMdCell(bundle.relay_base)}\``],
    ['リレー発行者 DID', shortenDid(bundle.relay_issuer_did)],
    ['証跡収集時刻', new Date(bundle.collected_at).toISOString()],
    ...(options.organization ? [['作成組織', escapeMdCell(options.organization)] as [string, string]] : []),
    ...(options.bundleSha256 ? [['証跡バンドル SHA-256', `\`${escapeMdCell(options.bundleSha256)}\``] as [string, string]] : []),
  ];

  const layerRows = report.layers.map((layer) => {
    const state = layer.verified ? 'PASS' : layer.present ? 'FAIL' : '未発行';
    const tsCol = layer.tsVerified
      ? `${layer.tsPinned ? 'TSA検証済' : '時刻署名一致（TSA未ピン留め）'} (${escapeMdCell(layer.tsGenTime || 'OK')})`
      : '—';
    const noteParts: string[] = [];
    if (layer.receiptLevel) noteParts.push(`level=${layer.receiptLevel}`);
    if (layer.docSha256) noteParts.push(`doc=${layer.docSha256.slice(0, 12)}…`);
    if (layer.error) noteParts.push(layer.error);
    return `| ${escapeMdCell(layer.label)} | ${state} | ${escapeMdCell(layer.alg || '—')} | ${shortenDid(layer.issuer)} | ${escapeMdCell(layer.validFrom || '—')} | ${tsCol} | ${escapeMdCell(noteParts.join(' / '))} |`;
  });

  const sections: string[] = [
    fmLines.join('\n'),
    '',
    `# ${title}`,
    '',
    report.allThreeLayersVerified
      ? '> [!NOTE]\n> L1（受付証明）・L2（リレー引渡証明）・L3（受信者受領証明）の3層すべての暗号署名と整合性が検証されました。'
      : report.valid
        ? '> [!WARNING]\n> 存在している受領証跡は検証済みですが、3層すべてが揃っていません。相手側の受領確認後に再取得してください。'
        : '> [!CAUTION]\n> 1つ以上の受領証跡またはタイムスタンプの検証に失敗しました。詳細は下表を確認してください。',
    '',
    '## 1. 送達サマリー',
    '',
    '| 項目 | 値 |',
    '| --- | --- |',
    ...summaryRows.map(([k, v]) => `| ${k} | ${v} |`),
    '',
    '## 2. 3層 PQC 受領証跡の検証結果',
    '',
    '| 証跡レイヤー | 状態 | アルゴリズム | 発行者 DID | 発行時刻 | PQC タイムスタンプ | 備考 |',
    '| --- | --- | --- | --- | --- | --- | --- |',
    ...layerRows,
  ];

  if (options.cryptoPosture && Object.keys(options.cryptoPosture).length > 0) {
    const postureEntries = Object.entries(options.cryptoPosture)
      .filter(([, v]) => v !== undefined && v !== null && typeof v !== 'object')
      .map(([k, v]) => `| \`${escapeMdCell(k)}\` | ${escapeMdCell(v)} |`);
    sections.push(
      '',
      '## 3. 暗号ポスチャ監査スナップショット',
      '',
      ...(postureEntries.length > 0
        ? ['| 項目 | 値 |', '| --- | --- |', ...postureEntries]
        : ['```json', JSON.stringify(options.cryptoPosture, null, 2), '```']),
    );
  }

  const safeProfile = /^[a-z0-9-]+$/i.test(report.profile) ? report.profile : 'gov-pqc-2027';
  const safeDocSha = bundle.doc_sha256 && /^[0-9a-f]{64}$/i.test(bundle.doc_sha256)
    ? bundle.doc_sha256.toLowerCase()
    : undefined;
  const verifyCmdParts = [
    'send-client receipt-verify receipt-bundle.json',
    `--profile ${safeProfile}`,
    ...(safeDocSha ? [`--doc-sha256 ${safeDocSha}`] : []),
    '--require-all-layers',
  ];

  sections.push(
    '',
    `## ${options.cryptoPosture && Object.keys(options.cryptoPosture).length > 0 ? '4' : '3'}. オフライン再検証手順`,
    '',
    '本証明書は `sorane.delivery.receipt_bundle.v1` JSON バンドルから決定的に生成されています。第三者監査時は JSON バンドルの SHA-256 一致を確認のうえ、以下のコマンドでオフライン再検証できます。',
    '',
    '```sh',
    verifyCmdParts.join(' \\\n  '),
    '```',
    '',
    'PDF/A-2b 形式での長期保存用出力（`soraneMark` / `sorane-typeset` 連携）:',
    '',
    '```sh',
    'sorane-typeset --auto-fonts --page-size A4 --pdf-standard pdf-a2b -o receipt-certificate.pdf receipt-certificate.md',
    '```',
    '',
  );

  return sections.join('\n');
}

