// SPDX-License-Identifier: MIT OR Apache-2.0
/**
 * Zero-knowledge PQC (`X-Wing` + `ML-DSA-65`) contact form intake client
 * for `soraneSites` (`site.contact.form.transport: "sorane-send"`).
 *
 * Resolves the site's signed `/.well-known/sorane-send.json` descriptor,
 * verifies it against build-time pinned `key_hash` / `did` / `relay` attributes,
 * fetches & verifies the recipient's signed manifest, seals the inquiry (and
 * optional inline attachment) with an ephemeral `ML-DSA-65` sender identity,
 * and submits it directly to the `soraneSend` relay, returning the signed
 * L1 `SubmissionReceiptCredential`.
 */

import { base64UrlEncodeBytes } from './base64url.js';
import {
  deliverEnvelopeToRelays,
  type FetchLike,
} from './delivery-client.js';
import {
  generateSigningKeyPair,
  keyHashFromDid,
  sealDeliveryEnvelope,
  verifySignedManifest,
  type EndpointManifest,
} from './delivery-envelope.js';
import {
  verifyDeliveryReceiptCredential,
  type DeliveryReceiptCredential,
  type SubmissionReceiptSubject,
} from './delivery-receipt.js';
import {
  COMPAT_DEFAULT_PROFILE,
  GOV_PQC_2027_PROFILE,
  toAgilityPolicy,
} from './ds5x1-profile.js';
import {
  resolveOrganizationWellKnown,
  selectDepartmentEndpoint,
} from './findability.js';

export const SITE_CONTACT_SCHEMA_V1 = 'sorane.sites.contact.v1';
export const SITE_CONTACT_LIMITS = {
  name: 200,
  email: 254,
  subject: 200,
  body: 8000,
  maxAttachmentBytes: 512 * 1024,
} as const;

export interface SiteContactAttachmentInput {
  filename: string;
  mimeType?: string;
  bytes: Uint8Array;
}

export interface SiteContactSubmissionInput {
  name?: string;
  email: string;
  subject: string;
  body: string;
  consent: boolean;
  department?: string;
  pageOrigin?: string;
  requestId?: string;
  attachment?: SiteContactAttachmentInput;
}

export interface SiteContactTargetConfig {
  /** Site domain (e.g. `org-b.example.jp`) for `/.well-known/sorane-send.json` resolution. */
  domain: string;
  /** Optional build-time pinned recipient `key_hash` (64 lowercase hex) to prevent MITM / tampering. */
  pinnedKeyHash?: string;
  /** Optional build-time pinned organization/recipient `did:jwk:...`. */
  pinnedDid?: string;
  /** Optional department slug configured in `site.send` descriptor. */
  department?: string;
  /** Optional explicit relay API base URL override (must match descriptor relay unless allowCustomRelay). */
  relayUrl?: string;
  /** Allow loopback HTTP relays during local PoC / unit tests (default: false). */
  allowInsecureLocalhost?: boolean;
}

export interface SiteContactSubmitResult {
  envelopeId: string;
  relayUrl: string;
  recipientKeyHash: string;
  recipientDid: string;
  senderDid: string;
  department?: string;
  submissionReceipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
}

export interface BuiltSiteContactPayload {
  contentType: string;
  payload: Record<string, unknown>;
}

export function buildSiteContactPayload(input: SiteContactSubmissionInput): BuiltSiteContactPayload {
  if (input.consent !== true) {
    throw new Error('Consent is required before encrypting and submitting');
  }
  const name = (input.name ?? '').trim();
  const email = (input.email ?? '').trim();
  const subject = (input.subject ?? '').trim();
  const body = (input.body ?? '').trim();

  if (name.length > SITE_CONTACT_LIMITS.name) throw new Error('Name exceeds maximum length');
  if (!email || email.length > SITE_CONTACT_LIMITS.email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    throw new Error('Valid email address is required');
  }
  if (!subject || subject.length > SITE_CONTACT_LIMITS.subject) {
    throw new Error('Subject is required and must be within length limit');
  }
  if (!body || body.length > SITE_CONTACT_LIMITS.body) {
    throw new Error('Message body is required and must be within length limit');
  }

  const submittedAt = new Date().toISOString();
  const metadata = {
    schema: SITE_CONTACT_SCHEMA_V1,
    ...(name ? { name } : {}),
    email,
    subject,
    body,
    consent: true,
    ...(input.department ? { department: input.department } : {}),
    ...(input.pageOrigin ? { page_origin: input.pageOrigin } : {}),
    ...(input.requestId ? { request_id: input.requestId } : {}),
    submitted_at: submittedAt,
  };

  if (input.attachment) {
    const { filename, bytes } = input.attachment;
    if (!filename || !filename.trim()) {
      throw new Error('Attachment filename is required');
    }
    if (bytes.byteLength > SITE_CONTACT_LIMITS.maxAttachmentBytes) {
      throw new Error(
        `Attachment exceeds maximum size (${Math.floor(SITE_CONTACT_LIMITS.maxAttachmentBytes / 1024)} KiB)`,
      );
    }
    return {
      contentType: 'application/json',
      payload: {
        type: 'file',
        filename: filename.trim(),
        mime_type: input.attachment.mimeType || 'application/octet-stream',
        body: {
          type: 'inline',
          bytes_b64: base64UrlEncodeBytes(bytes),
        },
        contact_inquiry: metadata,
      },
    };
  }

  const summaryLines = [
    `【Web 問い合わせ】${subject}`,
    ...(name ? [`氏名: ${name}`] : []),
    `連絡先: ${email}`,
    ...(input.department ? [`窓口部署: ${input.department}`] : []),
    ...(input.pageOrigin ? [`送信元サイト: ${input.pageOrigin}`] : []),
    `送信時刻: ${submittedAt}`,
    '',
    body,
  ];
  return {
    contentType: 'application/json',
    payload: {
      body: summaryLines.join('\n'),
      contact_inquiry: metadata,
    },
  };
}

function normalizeRelayApiBase(rawUrl: string): string {
  const trimmed = rawUrl.replace(/\/+$/, '');
  return trimmed.endsWith('/api/delivery/v1') ? trimmed : `${trimmed}/api/delivery/v1`;
}

export async function sealAndSubmitSiteContact(
  target: SiteContactTargetConfig,
  submission: SiteContactSubmissionInput,
  options: {
    fetchImpl?: typeof fetch;
    signingAlg?: 'ML-DSA-65' | 'ML-DSA-87' | 'ES256';
  } = {},
): Promise<SiteContactSubmitResult> {
  const fetchFn = options.fetchImpl ?? fetch;
  const built = buildSiteContactPayload({
    ...submission,
    department: submission.department ?? target.department,
  });

  // 1. Resolve and cryptographically verify `/.well-known/sorane-send.json`
  const org = await resolveOrganizationWellKnown(target.domain, {
    fetchImpl: fetchFn,
    allowInsecureLocalhost: target.allowInsecureLocalhost,
  });
  const endpoint = selectDepartmentEndpoint(org, target.department);

  if (target.pinnedKeyHash && endpoint.keyHash !== target.pinnedKeyHash.toLowerCase()) {
    throw new Error('Resolved .well-known key_hash does not match build-time pinned key_hash');
  }
  if (target.pinnedDid && endpoint.did && endpoint.did !== target.pinnedDid) {
    throw new Error('Resolved .well-known DID does not match build-time pinned DID');
  }

  const candidateRelay = target.relayUrl || endpoint.relays[0]?.url;
  if (!candidateRelay) {
    throw new Error('No soraneSend relay URL configured in .well-known/sorane-send.json');
  }
  const relayBase = normalizeRelayApiBase(candidateRelay);

  // 2. Fetch and verify recipient's signed EndpointManifest
  const manifestRes = await fetchFn(`${relayBase}/manifests/${endpoint.keyHash}`, {
    headers: { accept: 'application/json' },
    redirect: 'error',
  });
  if (!manifestRes.ok) {
    throw new Error(`Recipient manifest fetch failed (${manifestRes.status})`);
  }
  const signedManifest = (await manifestRes.json()) as EndpointManifest;
  const verifiedManifest = await verifySignedManifest(signedManifest);
  const recipientDid = verifiedManifest.subject_did;
  if ((await keyHashFromDid(recipientDid)) !== endpoint.keyHash) {
    throw new Error('Recipient manifest subject_did does not match key_hash');
  }
  if (endpoint.did && recipientDid !== endpoint.did) {
    throw new Error('Recipient manifest DID does not match .well-known descriptor DID');
  }

  // 3. Generate ephemeral PQC sender identity (`ML-DSA-65` by default for `gov-pqc-2027`)
  const senderSigning = await generateSigningKeyPair(options.signingAlg ?? 'ML-DSA-65');

  // 4. Seal E2EE envelope (X-Wing + ML-DSA-65 + AES-256-GCM)
  const docId = crypto.randomUUID();
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: senderSigning.privateJwk,
    senderPublicJwk: senderSigning.publicJwk,
    senderDid: senderSigning.did,
    recipientManifest: signedManifest,
    docId,
    contentType: built.contentType,
    payload: built.payload,
  });

  // 5. Deliver to relay and collect L1 SubmissionReceiptCredential
  const effectiveManifest = verifiedManifest.relays?.length
    ? {
      ...verifiedManifest,
      relays: verifiedManifest.relays.map((r) => ({ ...r, url: normalizeRelayApiBase(r.url) })),
    }
    : {
      ...verifiedManifest,
      relays: [{ priority: 1, url: relayBase, provider: 'custom' as const }],
    };
  const delivered = await deliverEnvelopeToRelays(effectiveManifest, sealed, {
    fetchImpl: fetchFn as FetchLike,
  });

  const firstSuccess = delivered.succeeded.find((r) => r.submissionReceipt) ?? delivered.succeeded[0];
  if (!firstSuccess) {
    const firstErr = delivered.failed[0]?.error || 'Delivery to soraneSend relay failed';
    throw new Error(firstErr);
  }
  if (firstSuccess.submissionReceipt) {
    const receipt = firstSuccess.submissionReceipt;
    if (receipt.credentialSubject?.envelope_id !== delivered.envelopeId) {
      throw new Error('Relay returned L1 submission receipt with mismatched envelope_id');
    }
    const verifyPolicy = toAgilityPolicy(
      options.signingAlg === 'ES256' ? COMPAT_DEFAULT_PROFILE : GOV_PQC_2027_PROFILE,
    );
    const verifiedReceipt = await verifyDeliveryReceiptCredential(
      receipt,
      undefined,
      verifyPolicy,
      { requireMint: true },
    );
    if (!verifiedReceipt.valid) {
      throw new Error(
        `Relay returned invalid L1 submission receipt: ${verifiedReceipt.reason || 'signature verification failed'}`,
      );
    }
  }
  return {
    envelopeId: delivered.envelopeId,
    relayUrl: firstSuccess.url,
    recipientKeyHash: endpoint.keyHash,
    recipientDid,
    senderDid: senderSigning.did,
    ...(endpoint.department ? { department: endpoint.department } : {}),
    ...(firstSuccess.submissionReceipt ? { submissionReceipt: firstSuccess.submissionReceipt } : {}),
  };
}
