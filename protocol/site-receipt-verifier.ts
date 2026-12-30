// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Zero-knowledge offline PQC receipt & delivery certificate verifier for `soraneSites`
 * (`view: send-receipt-verifier`).
 *
 * Accepts either:
 * - A 3-layer `sorane.delivery.receipt_bundle.v1` JSON bundle (from `send-client receipts`
 *   or the `soraneSend` Web UI), or
 * - A standalone W3C Verifiable Credential (`SubmissionReceiptCredential` L1 downloaded
 *   from a `soraneSites` E2EE contact form, `RelayDeliveryReceiptCredential` L2, or
 *   `RecipientReceiptCredential` L3).
 *
 * All cryptographic verification (`ML-DSA-65` / `ML-DSA-87` / `SLH-DSA` / `ES256` +
 * optional PQC timestamp evidence) and optional original-document SHA-256 hashing run
 * 100% locally inside the browser with zero network requests.
 */

import {
  type DeliveryReceiptCredential,
  type RecipientReceiptSubject,
  type RelayDeliveryReceiptSubject,
  type SubmissionReceiptSubject,
} from './delivery-receipt.js';
import {
  buildReceiptEvidenceBundle,
  computeBytesSha256Hex,
  computeReceiptBundleSha256,
  RECEIPT_BUNDLE_SCHEMA_V1,
  type ReceiptBundleVerificationReport,
  type ReceiptEvidenceBundle,
  renderReceiptEvidenceMarkdown,
  verifyReceiptEvidenceBundle,
} from './receipt-bundle.js';

export { computeBytesSha256Hex };

export type ReceiptInputKind = 'receipt_bundle' | 'single_credential';

export interface NormalizedReceiptInput {
  inputKind: ReceiptInputKind;
  bundle: ReceiptEvidenceBundle;
}

export interface DocumentHashCheckResult {
  computedSha256: string;
  expectedSha256?: string;
  matched: boolean | null;
}

export interface OrganizationBindingResult {
  status: 'matched' | 'mismatch' | 'unpinned';
  matchedRole?: 'recipient_did' | 'relay_issuer_did' | 'sender_did';
  expectedDid?: string;
}

export interface SiteReceiptVerificationResult {
  inputKind: ReceiptInputKind;
  bundle: ReceiptEvidenceBundle;
  bundleSha256: string;
  report: ReceiptBundleVerificationReport;
  docHashCheck?: DocumentHashCheckResult;
  orgBinding: OrganizationBindingResult;
  certificateMarkdown: string;
  printableHtml: string;
}

const MAX_RECEIPT_JSON_BYTES = 2 * 1024 * 1024; // 2 MiB safety cap

function isRecord(v: unknown): v is Record<string, unknown> {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function escapeHtml(text: unknown): string {
  return String(text ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Normalize raw parsed JSON (or JSON string) into a `ReceiptEvidenceBundle`.
 * Supports both `sorane.delivery.receipt_bundle.v1` and standalone L1/L2/L3 VCs.
 */
export function normalizeReceiptInput(raw: unknown): NormalizedReceiptInput {
  let parsed: unknown = raw;
  if (typeof raw === 'string') {
    if (raw.length > MAX_RECEIPT_JSON_BYTES) {
      throw new Error('受領証 JSON のサイズが上限 (2 MiB) を超えています。');
    }
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new Error('JSON の構文が正しくありません。');
    }
  }
  if (!isRecord(parsed)) {
    throw new Error('受領証 JSON はオブジェクト形式である必要があります。');
  }

  // Case 1: Full 3-layer ReceiptEvidenceBundle
  if (parsed.schema === RECEIPT_BUNDLE_SCHEMA_V1) {
    if (typeof parsed.envelope_id !== 'string' || !parsed.envelope_id.trim()) {
      throw new Error('envelope_id が欠落しています。');
    }
    if (typeof parsed.relay_issuer_did !== 'string' || !parsed.relay_issuer_did.trim()) {
      throw new Error('relay_issuer_did が欠落しています。');
    }
    const bundle: ReceiptEvidenceBundle = {
      schema: RECEIPT_BUNDLE_SCHEMA_V1,
      envelope_id: parsed.envelope_id.trim(),
      relay_base: typeof parsed.relay_base === 'string' ? parsed.relay_base : '',
      relay_issuer_did: parsed.relay_issuer_did.trim(),
      ...(typeof parsed.sender_did === 'string' && parsed.sender_did ? { sender_did: parsed.sender_did } : {}),
      ...(typeof parsed.recipient_did === 'string' && parsed.recipient_did ? { recipient_did: parsed.recipient_did } : {}),
      ...(typeof parsed.doc_sha256 === 'string' && parsed.doc_sha256 ? { doc_sha256: parsed.doc_sha256 } : {}),
      ...(typeof parsed.profile === 'string' && parsed.profile ? { profile: parsed.profile } : {}),
      collected_at: typeof parsed.collected_at === 'number' && Number.isFinite(parsed.collected_at)
        ? parsed.collected_at
        : Date.now(),
      ...(isRecord(parsed.submission_receipt)
        ? { submission_receipt: parsed.submission_receipt as unknown as DeliveryReceiptCredential<SubmissionReceiptSubject> }
        : {}),
      ...(isRecord(parsed.delivery_receipt)
        ? { delivery_receipt: parsed.delivery_receipt as unknown as DeliveryReceiptCredential<RelayDeliveryReceiptSubject> }
        : {}),
      ...(isRecord(parsed.recipient_receipt)
        ? { recipient_receipt: parsed.recipient_receipt as unknown as DeliveryReceiptCredential<RecipientReceiptSubject> }
        : {}),
    };
    return { inputKind: 'receipt_bundle', bundle };
  }

  // Case 2: Standalone W3C DeliveryReceiptCredential (L1 / L2 / L3)
  const types = Array.isArray(parsed.type) ? parsed.type : [];
  const vcType = typeof types[1] === 'string' ? types[1] : null;
  if (
    types[0] === 'VerifiableCredential'
    && (
      vcType === 'SubmissionReceiptCredential'
      || vcType === 'RelayDeliveryReceiptCredential'
      || vcType === 'RecipientReceiptCredential'
    )
    && typeof parsed.issuer === 'string'
    && isRecord(parsed.credentialSubject)
  ) {
    const sub = parsed.credentialSubject;
    const envelopeId = typeof sub.envelope_id === 'string' ? sub.envelope_id.trim() : '';
    if (!envelopeId) {
      throw new Error('受領証 VC の credentialSubject.envelope_id が欠落しています。');
    }
    const relayIssuerDid = vcType === 'RecipientReceiptCredential' ? '' : parsed.issuer;
    const recipientDid =
      vcType === 'RecipientReceiptCredential'
        ? parsed.issuer
        : (typeof sub.recipient_did === 'string' ? sub.recipient_did : undefined);
    const senderDid = typeof sub.sender_did === 'string' ? sub.sender_did : undefined;
    const docSha256 = typeof sub.doc_sha256 === 'string' ? sub.doc_sha256 : undefined;
    const parsedTime = typeof parsed.validFrom === 'string' ? Date.parse(parsed.validFrom) : NaN;
    const bundle = buildReceiptEvidenceBundle({
      envelopeId,
      relayBase: typeof sub.relay_origin === 'string' ? sub.relay_origin : '',
      relayIssuerDid,
      senderDid,
      recipientDid,
      docSha256,
      collectedAtMs: Number.isFinite(parsedTime) ? parsedTime : Date.now(),
      ...(vcType === 'SubmissionReceiptCredential'
        ? { submissionReceipt: parsed as unknown as DeliveryReceiptCredential<SubmissionReceiptSubject> }
        : {}),
      ...(vcType === 'RelayDeliveryReceiptCredential'
        ? { deliveryReceipt: parsed as unknown as DeliveryReceiptCredential<RelayDeliveryReceiptSubject> }
        : {}),
      ...(vcType === 'RecipientReceiptCredential'
        ? { recipientReceipt: parsed as unknown as DeliveryReceiptCredential<RecipientReceiptSubject> }
        : {}),
    });
    return { inputKind: 'single_credential', bundle };
  }

  throw new Error(
    '対応していない JSON 形式です。sorane.delivery.receipt_bundle.v1 または L1/L2/L3 受領証 VC JSON を指定してください。',
  );
}

export function renderPrintableReceiptCertificateHtml(params: {
  bundle: ReceiptEvidenceBundle;
  bundleSha256: string;
  report: ReceiptBundleVerificationReport;
  docHashCheck?: DocumentHashCheckResult;
  orgBinding: OrganizationBindingResult;
  organization?: string;
  generatedAtIso: string;
}): string {
  const { bundle, bundleSha256, report, docHashCheck, orgBinding, organization, generatedAtIso } = params;
  const statusText = report.allThreeLayersVerified
    ? '3層すべて検証済み（PASS）'
    : report.valid
      ? '検証済み（一部レイヤーのみ）'
      : '検証失敗（FAIL）';
  const badgeClass = report.allThreeLayersVerified
    ? 'badge-pass'
    : report.valid
      ? 'badge-partial'
      : 'badge-fail';

  const layerRows = report.layers
    .map((layer) => {
      const state = layer.verified ? 'PASS' : layer.present ? 'FAIL' : '未発行';
      const ts = layer.tsVerified
        ? `${layer.tsPinned ? 'TSA検証済' : '時刻署名一致（TSA未ピン留め）'} (${layer.tsGenTime || 'OK'})`
        : '—';
      const note = [
        layer.receiptLevel ? `level=${layer.receiptLevel}` : '',
        layer.docSha256 ? `doc=${layer.docSha256.slice(0, 16)}…` : '',
        layer.error || '',
      ]
        .filter(Boolean)
        .join(' / ');
      return `<tr><td>${escapeHtml(layer.label)}</td><td><strong>${escapeHtml(state)}</strong></td><td><code>${escapeHtml(layer.alg || '—')}</code></td><td><code>${escapeHtml(layer.issuer || '—')}</code></td><td>${escapeHtml(layer.validFrom || '—')}</td><td>${escapeHtml(ts)}</td><td>${escapeHtml(note || '—')}</td></tr>`;
    })
    .join('\n');

  const docRow = docHashCheck
    ? `<tr><th>原本文書 SHA-256 照合</th><td><code>${escapeHtml(docHashCheck.computedSha256)}</code> (${docHashCheck.matched === true ? '一致 (PASS)' : docHashCheck.matched === false ? '不一致 (FAIL)' : '受領証に doc_sha256 未記載'})</td></tr>`
    : '';
  const orgRow = orgBinding.status !== 'unpinned'
    ? `<tr><th>サイト組織 DID 照合</th><td>${orgBinding.status === 'matched' ? `一致 (${escapeHtml(orgBinding.matchedRole)})` : '不一致（他組織または別鍵の受領証）'} — <code>${escapeHtml(orgBinding.expectedDid)}</code></td></tr>`
    : '';

  return `<!DOCTYPE html>
<html lang="ja">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>soraneSend 送達・受領証明書 — ${escapeHtml(bundle.envelope_id)}</title>
<style>
  body{font-family:system-ui,-apple-system,"Hiragino Kaku Gothic ProN","Yu Gothic",sans-serif;line-height:1.6;color:#111;max-width:920px;margin:2rem auto;padding:0 1rem}
  h1{font-size:1.4rem;border-bottom:2px solid #111;padding-bottom:.4rem}
  h2{font-size:1.1rem;margin-top:1.5rem}
  .badge{display:inline-block;padding:.25rem .65rem;border-radius:.25rem;font-weight:700;font-size:.9rem}
  .badge-pass{background:#e6f4ea;color:#137333;border:1px solid #137333}
  .badge-partial{background:#fef7e0;color:#b06000;border:1px solid #b06000}
  .badge-fail{background:#fce8e6;color:#c5221f;border:1px solid #c5221f}
  table{width:100%;border-collapse:collapse;margin:.75rem 0;font-size:.9rem}
  th,td{border:1px solid #ccc;padding:.45rem .6rem;text-align:left;vertical-align:top;overflow-wrap:anywhere}
  th{background:#f5f5f7;width:24%}
  code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.85em;word-break:break-all}
  .meta{color:#555;font-size:.85rem}
  @media print{body{margin:0;max-width:none}}
</style>
</head>
<body>
<h1>soraneSend 送達・受領証明書（オフライン PQC 検証結果）</h1>
<p><span class="badge ${badgeClass}">${escapeHtml(statusText)}</span></p>
<p class="meta">生成時刻: ${escapeHtml(generatedAtIso)} / 検証プロファイル: <code>${escapeHtml(report.profile)}</code>${organization ? ` / 検証ポータル: ${escapeHtml(organization)}` : ''}</p>
<h2>1. 送達サマリー</h2>
<table>
<tbody>
<tr><th>Envelope ID</th><td><code>${escapeHtml(bundle.envelope_id)}</code></td></tr>
<tr><th>証跡バンドル SHA-256</th><td><code>${escapeHtml(bundleSha256)}</code></td></tr>
<tr><th>文書 SHA-256</th><td><code>${escapeHtml(bundle.doc_sha256 || '—')}</code></td></tr>
<tr><th>送信者 DID</th><td><code>${escapeHtml(bundle.sender_did || '—')}</code></td></tr>
<tr><th>受信者 DID</th><td><code>${escapeHtml(bundle.recipient_did || '—')}</code></td></tr>
<tr><th>リレー発行者 DID</th><td><code>${escapeHtml(bundle.relay_issuer_did || '—')}</code></td></tr>
<tr><th>リレー URL</th><td><code>${escapeHtml(bundle.relay_base || '—')}</code></td></tr>
${docRow}
${orgRow}
</tbody>
</table>
<h2>2. 3層 PQC 受領証跡の検証結果</h2>
<table>
<thead><tr><th>レイヤー</th><th>状態</th><th>アルゴリズム</th><th>発行者 DID</th><th>発行時刻</th><th>タイムスタンプ</th><th>備考</th></tr></thead>
<tbody>
${layerRows}
</tbody>
</table>
</body>
</html>
`;
}

/**
 * Verify a soraneSend receipt bundle or standalone L1/L2/L3 credential offline,
 * optionally checking original document bytes (`doc_sha256`) and pinned site org DID.
 */
export async function verifySiteReceiptEvidence(
  rawInput: unknown,
  options: {
    profileName?: string;
    pinnedRelayIssuerDid?: string;
    expectedRecipientDid?: string;
    expectedTsaDid?: string;
    pinnedOrgDid?: string;
    originalDocBytes?: Uint8Array;
    organization?: string;
    generatedAtIso?: string;
  } = {},
): Promise<SiteReceiptVerificationResult> {
  const { inputKind, bundle } = normalizeReceiptInput(rawInput);

  let docHashCheck: DocumentHashCheckResult | undefined;
  let expectedDocSha256 = bundle.doc_sha256;
  if (options.originalDocBytes) {
    const computedSha256 = await computeBytesSha256Hex(options.originalDocBytes);
    const l3Sub = bundle.recipient_receipt?.credentialSubject as Record<string, unknown> | undefined;
    const embeddedDocHash =
      bundle.doc_sha256
      ?? (typeof l3Sub?.doc_sha256 === 'string' ? l3Sub.doc_sha256 : undefined);
    docHashCheck = {
      computedSha256,
      ...(embeddedDocHash ? { expectedSha256: embeddedDocHash } : {}),
      matched: embeddedDocHash ? computedSha256 === embeddedDocHash : null,
    };
    expectedDocSha256 = computedSha256;
  }

  const report = await verifyReceiptEvidenceBundle(bundle, {
    profileName: options.profileName,
    ...(options.pinnedRelayIssuerDid ? { pinnedRelayIssuerDid: options.pinnedRelayIssuerDid } : {}),
    ...(options.expectedRecipientDid ? { expectedRecipientDid: options.expectedRecipientDid } : {}),
    ...(options.expectedTsaDid ? { expectedTsaDid: options.expectedTsaDid } : {}),
    ...(expectedDocSha256 ? { expectedDocSha256 } : {}),
  });

  // Also fail overall report if user explicitly supplied original document bytes and bundle.doc_sha256 disagreed.
  if (docHashCheck && docHashCheck.matched === false) {
    report.valid = false;
    report.allThreeLayersVerified = false;
  }

  let orgBinding: OrganizationBindingResult = { status: 'unpinned' };
  const pinnedOrg = options.pinnedOrgDid?.trim();
  if (pinnedOrg) {
    const l1Verified = report.layers[0].verified;
    const l2Verified = report.layers[1].verified;
    const l3Verified = report.layers[2].verified;
    const l1Sub = bundle.submission_receipt?.credentialSubject as Record<string, unknown> | undefined;
    const l2Sub = bundle.delivery_receipt?.credentialSubject as Record<string, unknown> | undefined;
    const l3Sub = bundle.recipient_receipt?.credentialSubject as Record<string, unknown> | undefined;

    if (l3Verified && bundle.recipient_receipt?.issuer === pinnedOrg) {
      orgBinding = { status: 'matched', matchedRole: 'recipient_did', expectedDid: pinnedOrg };
    } else if (
      (l1Verified && bundle.submission_receipt?.issuer === pinnedOrg)
      || (l2Verified && bundle.delivery_receipt?.issuer === pinnedOrg)
    ) {
      orgBinding = { status: 'matched', matchedRole: 'relay_issuer_did', expectedDid: pinnedOrg };
    } else if (l3Verified && l3Sub?.sender_did === pinnedOrg) {
      orgBinding = { status: 'matched', matchedRole: 'sender_did', expectedDid: pinnedOrg };
    } else if (
      (l1Verified && l1Sub?.recipient_did === pinnedOrg)
      || (l2Verified && l2Sub?.recipient_did === pinnedOrg)
    ) {
      orgBinding = { status: 'matched', matchedRole: 'recipient_did', expectedDid: pinnedOrg };
    } else {
      orgBinding = { status: 'mismatch', expectedDid: pinnedOrg };
    }
  }

  const bundleSha256 = await computeReceiptBundleSha256(bundle);
  const generatedAtIso = options.generatedAtIso || new Date().toISOString();
  const certificateMarkdown = renderReceiptEvidenceMarkdown({
    bundle,
    report,
    bundleSha256,
    organization: options.organization,
    generatedAtIso,
  });
  const printableHtml = renderPrintableReceiptCertificateHtml({
    bundle,
    bundleSha256,
    report,
    docHashCheck,
    orgBinding,
    organization: options.organization,
    generatedAtIso,
  });

  return {
    inputKind,
    bundle,
    bundleSha256,
    report,
    ...(docHashCheck ? { docHashCheck } : {}),
    orgBinding,
    certificateMarkdown,
    printableHtml,
  };
}
