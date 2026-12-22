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
