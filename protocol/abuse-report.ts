// SPDX-License-Identifier: MIT OR Apache-2.0
// E2EE Verified Abuse Report (Message Franking) — sorane.delivery.abuse_report.v1
// Allows a recipient to voluntarily disclose cryptographic proof of a specific
// abusive/malicious message without compromising general E2EE confidentiality:
//   1. Reporter-signed report body (prevents anonymous spam/impersonation).
//   2. Relay-signed SubmissionReceiptCredential (proves the relay accepted envelope_id).
//   3. Sender-signed inner COSE_Sign1 (proves non-repudiation: reporter cannot forge sender content).
//   4. Optional decrypted attachment SHA-256 or excerpt bound to the verified COSE_Sign1 payload.

import {
  didJwkFromPublicJwk,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  type DeliveryPublicJwk,
} from './delivery-verify.js';
import {
  signCoseSign1,
  type DeliverySigningPrivateJwk,
} from './delivery-envelope.js';
import {
  verifyDeliveryReceiptCredential,
  type DeliveryReceiptCredential,
  type SubmissionReceiptSubject,
} from './delivery-receipt.js';

export type AbuseReasonCode =
  | 'malware'
  | 'phishing'
  | 'impersonation'
  | 'defamation'
  | 'illegal_content'
  | 'csam'
  | 'harassment'
  | 'spam'
  | 'other';

export const VALID_ABUSE_REASON_CODES: ReadonlySet<string> = new Set<AbuseReasonCode>([
  'malware',
  'phishing',
  'impersonation',
  'defamation',
  'illegal_content',
  'csam',
  'harassment',
  'spam',
  'other',
]);

export interface VerifiedAbuseReportBody {
  schema: 'sorane.delivery.abuse_report.v1';
  report_id: string;
  envelope_id: string;
  reporter_did: string;
  sender_did: string;
  reason_code: AbuseReasonCode;
  description?: string;
  /** Relay-signed SubmissionReceiptCredential proving this relay accepted envelope_id. */
  submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  /** Base64url-encoded inner COSE_Sign1 signed by sender_did (extracted by recipient upon decryption). */
  sender_cose_sign1_b64u?: string;
  /** Optional external AAD used when verifying sender_cose_sign1_b64u (base64url). */
  sender_cose_aad_b64u?: string;
  /** Optional SHA-256 hex of decrypted malicious attachment. */
  attachment_sha256?: string;
  /** Optional short UTF-8 excerpt of the offending content (max 2048 chars). */
  excerpt?: string;
  reported_at_ms: number;
}

export interface SignedAbuseReport {
  body: VerifiedAbuseReportBody;
  /** Base64url-encoded COSE_Sign1 over UTF-8 JSON of `body`, signed by `reporter_did`. */
  reporter_signature_b64u: string;
}

export interface AbuseReportVerificationResult {
  valid: boolean;
  reason?: string;
  reporterDid?: string;
  senderDid?: string;
  receiptVerified: boolean;
  senderSignatureVerified: boolean;
}

const ABUSE_REPORT_AAD = new TextEncoder().encode('sorane.delivery.abuse_report.v1');

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(input: string): Uint8Array {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

export async function createVerifiedAbuseReport(input: {
  envelopeId: string;
  reporterPrivateJwk: DeliverySigningPrivateJwk;
  reporterPublicJwk: DeliveryPublicJwk;
  senderDid: string;
  reasonCode: AbuseReasonCode;
  description?: string;
  submissionReceipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  senderCoseSign1Bytes?: Uint8Array;
  senderCoseAadBytes?: Uint8Array;
  attachmentSha256?: string;
  excerpt?: string;
  reportedAtMs?: number;
}): Promise<SignedAbuseReport> {
  if (!VALID_ABUSE_REASON_CODES.has(input.reasonCode)) {
    throw new Error(`Invalid abuse reason_code: ${input.reasonCode}`);
  }
  const reporterDid = didJwkFromPublicJwk(input.reporterPublicJwk);
  const body: VerifiedAbuseReportBody = {
    schema: 'sorane.delivery.abuse_report.v1',
    report_id: crypto.randomUUID(),
    envelope_id: input.envelopeId.toLowerCase(),
    reporter_did: reporterDid,
    sender_did: input.senderDid,
    reason_code: input.reasonCode,
    ...(input.description ? { description: input.description.slice(0, 2000) } : {}),
    ...(input.submissionReceipt ? { submission_receipt: input.submissionReceipt } : {}),
    ...(input.senderCoseSign1Bytes ? { sender_cose_sign1_b64u: encodeBase64Url(input.senderCoseSign1Bytes) } : {}),
    ...(input.senderCoseAadBytes ? { sender_cose_aad_b64u: encodeBase64Url(input.senderCoseAadBytes) } : {}),
    ...(input.attachmentSha256 ? { attachment_sha256: input.attachmentSha256.toLowerCase() } : {}),
    ...(input.excerpt ? { excerpt: input.excerpt.slice(0, 2048) } : {}),
    reported_at_ms: input.reportedAtMs ?? Date.now(),
  };

  const payloadBytes = new TextEncoder().encode(JSON.stringify(body));
  const sigBytes = await signCoseSign1(payloadBytes, input.reporterPrivateJwk, {
    externalAad: ABUSE_REPORT_AAD,
  });
  return {
    body,
    reporter_signature_b64u: encodeBase64Url(sigBytes),
  };
}

export async function verifyAbuseReport(
  report: SignedAbuseReport,
  options: {
    expectedRelayIssuerDid?: string;
    requireSubmissionReceipt?: boolean;
    requireSenderSignature?: boolean;
  } = {},
): Promise<AbuseReportVerificationResult> {
  const fail = (reason: string): AbuseReportVerificationResult => ({
    valid: false,
    reason,
    receiptVerified: false,
    senderSignatureVerified: false,
  });

  if (!report || typeof report !== 'object' || !report.body || typeof report.reporter_signature_b64u !== 'string') {
    return fail('malformed_report');
  }
  const { body } = report;
  if (body.schema !== 'sorane.delivery.abuse_report.v1') return fail('invalid_schema');
  if (!/^[a-f0-9]{64}$/.test(body.envelope_id)) return fail('invalid_envelope_id');
  if (!VALID_ABUSE_REASON_CODES.has(body.reason_code)) return fail('invalid_reason_code');
  if (typeof body.reporter_did !== 'string' || !body.reporter_did.startsWith('did:jwk:')) {
    return fail('invalid_reporter_did');
  }
  if (typeof body.sender_did !== 'string' || !body.sender_did.startsWith('did:jwk:')) {
    return fail('invalid_sender_did');
  }

  // 1. Verify reporter COSE_Sign1 signature over canonical JSON of body.
  try {
    const reporterPub = publicJwkFromDidJwk(body.reporter_did);
    const sigBytes = decodeBase64Url(report.reporter_signature_b64u);
    const verified = await verifyCoseSign1(sigBytes, reporterPub, ABUSE_REPORT_AAD);
    const signedText = new TextDecoder().decode(verified.payload);
    if (signedText !== JSON.stringify(body)) {
      return fail('reporter_payload_mismatch');
    }
  } catch {
    return fail('invalid_reporter_signature');
  }

  // 2. Verify relay-signed SubmissionReceiptCredential (if present or required).
  let receiptVerified = false;
  if (body.submission_receipt) {
    const recRes = await verifyDeliveryReceiptCredential(
      body.submission_receipt,
      options.expectedRelayIssuerDid,
    );
    if (!recRes.valid || recRes.receiptType !== 'SubmissionReceiptCredential') {
      return {
        valid: false,
        reason: `invalid_submission_receipt:${recRes.reason ?? 'unknown'}`,
        reporterDid: body.reporter_did,
        senderDid: body.sender_did,
        receiptVerified: false,
        senderSignatureVerified: false,
      };
    }
    if (body.submission_receipt.credentialSubject?.envelope_id?.toLowerCase() !== body.envelope_id) {
      return {
        valid: false,
        reason: 'submission_receipt_envelope_mismatch',
        reporterDid: body.reporter_did,
        senderDid: body.sender_did,
        receiptVerified: false,
        senderSignatureVerified: false,
      };
    }
    receiptVerified = true;
  } else if (options.requireSubmissionReceipt) {
    return {
      valid: false,
      reason: 'missing_submission_receipt',
      reporterDid: body.reporter_did,
      senderDid: body.sender_did,
      receiptVerified: false,
      senderSignatureVerified: false,
    };
  }

  // 3. Verify sender's inner COSE_Sign1 (if present or required) — proves non-repudiation.
  let senderSignatureVerified = false;
  if (body.sender_cose_sign1_b64u) {
    try {
      const senderPub = publicJwkFromDidJwk(body.sender_did);
      const coseBytes = decodeBase64Url(body.sender_cose_sign1_b64u);
      const aadBytes = body.sender_cose_aad_b64u
        ? decodeBase64Url(body.sender_cose_aad_b64u)
        : new Uint8Array(0);
      await verifyCoseSign1(coseBytes, senderPub, aadBytes);
      senderSignatureVerified = true;
    } catch {
      return {
        valid: false,
        reason: 'invalid_sender_cose_sign1',
        reporterDid: body.reporter_did,
        senderDid: body.sender_did,
        receiptVerified,
        senderSignatureVerified: false,
      };
    }
  } else if (options.requireSenderSignature) {
    return {
      valid: false,
      reason: 'missing_sender_cose_sign1',
      reporterDid: body.reporter_did,
      senderDid: body.sender_did,
      receiptVerified,
      senderSignatureVerified: false,
    };
  }

  return {
    valid: true,
    reporterDid: body.reporter_did,
    senderDid: body.sender_did,
    receiptVerified,
    senderSignatureVerified,
  };
}
