// SPDX-License-Identifier: MIT OR Apache-2.0
// Web Spot OID4VP / ISO 18013-5 mdoc identity verification, JAR signing,
// fail-closed GJS kanji/whitespace matching, and `from_id_claim` auto-transcription.

import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import { publicJwkFromDidJwk, type P256PublicJwk } from './delivery-verify.js';
import { signOid4vpRequestJwt, verifyOid4vpRequestJwt } from './agent-oid4vp.js';
import {
  buildOid4vpDcApiTranscript,
  buildStrictDcqlQuery,
  extractDeviceResponseCbor,
  extractX5chainFromDeviceResponse,
  generateEphemeralP256JweKey,
  inspectSignedOid4vpRequestJwt,
  isIndividualNumberClaim,
  validateDcqlPolicy,
  validateIacaRoot,
  validateStatutoryBasis,
  verifyMdocDeviceResponseStrict,
  verifyX5chainAndExtractLeafP256Jwk,
  type DcqlClaimSpec,
  type EphemeralP256JweKeyPair,
  type Oid4vpRequestPayload,
  type Oid4vpResponsePayload,
  type StatutoryBasis,
  type VerifiedMdocDocument,
} from './oid4vp-mdoc.js';
import { validateRosterValues, type RosterField, type RosterFieldValue } from './roster.js';
import type { RosterIdentityMatcher } from './roster-identity-match.js';

export interface SpotIdentityClaimMapping {
  id: string;
  doctype: string;
  namespace: string;
  element: string;
  required: boolean;
  field_ids: string[];
}

export interface SpotIdentityVerificationSpec {
  required: boolean;
  accepted_documents: string[];
  require_identity_match: boolean;
  statutory_basis?: { law: string; purpose: string };
  claims: SpotIdentityClaimMapping[];
  oid4vp_request?: Oid4vpRequestPayload;
  expected_origin?: string;
  query_id?: string;
}

export interface SpotOid4vpVerifierState {
  verifier_did: string;
  expected_origin: string;
  client_id: string;
  bound_nonce: string;
  query_id: string;
  doc_type: string;
  ephemeral_jwe_key: EphemeralP256JweKeyPair;
  allowed_claims: DcqlClaimSpec[];
  statutory_basis?: StatutoryBasis;
  expires_at: number;
  trusted_iaca_roots_b64: string[];
  trusted_iaca_root_sha256s: string[];
}

export type SpotIdentityMatchDecision = 'exact' | 'hitl_review_required' | 'mismatch';

export interface SpotIdentityVerificationResult {
  decision: SpotIdentityMatchDecision;
  mergedGeneralValues: Record<string, RosterFieldValue>;
  trustLevel: 'vc_attested' | 'self_asserted';
  vcAttestedFields: string[];
  autoTranscribedFields: string[];
  matchedFields: string[];
  hitlFields: Array<{ fieldId: string; submitted: string; verified: string }>;
  mismatchedFields: Array<{ fieldId: string; submitted: string; verified: string }>;
  verifiedClaims: Record<string, Record<string, unknown>>;
  deviceResponseDigest: string;
  docType: string;
  iacaRootSha256s: string[];
}

const TE = new TextEncoder();
const TD = new TextDecoder('utf-8', { fatal: false });
const DEFAULT_FORM_OID4VP_TTL_SEC = 30 * 86400;

const GJS_VARIANT_MAP: Record<string, string> = {
  髙: '高',
  﨑: '崎',
  邊: '辺',
  邉: '辺',
  齊: '斉',
  齋: '斉',
  澤: '沢',
  廣: '広',
  櫻: '桜',
  濱: '浜',
  濵: '浜',
  𠮷: '吉',
  國: '国',
  嶋: '島',
  栁: '柳',
  德: '徳',
  惠: '恵',
  榮: '栄',
  眞: '真',
  實: '実',
};

function decodeBase64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, '');
  if (!clean || !/^[A-Za-z0-9+/=]+$/.test(clean)) {
    throw new Error('Malformed PEM certificate base64 payload');
  }
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function randomSaltHex(bytes = 16): string {
  const buf = crypto.getRandomValues(new Uint8Array(bytes));
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Derives a `SpotIdentityVerificationSpec` from a parsed `.procedure.md` template.
 * Kept separate from default single-QR compilation so offline QR forms stay compact.
 */
export function buildSpotIdentityVerificationSpec(template: {
  identity_verification?: {
    required: boolean;
    accepted_documents: string[];
    require_identity_match: boolean;
    statutory_basis?: { law: string; purpose: string };
    claims: Array<{ id: string; doctype: string; namespace: string; element: string; required?: boolean }>;
  };
  intake_fields: Array<{ id: string; from_id_claim?: string }>;
}): SpotIdentityVerificationSpec | undefined {
  const idVer = template.identity_verification;
  if (!idVer) return undefined;
  return {
    required: Boolean(idVer.required),
    accepted_documents: [...idVer.accepted_documents],
    require_identity_match: Boolean(idVer.require_identity_match),
    ...(idVer.statutory_basis ? { statutory_basis: { ...idVer.statutory_basis } } : {}),
    claims: idVer.claims.map((c) => ({
      id: c.id,
      doctype: c.doctype,
      namespace: c.namespace,
      element: c.element,
      required: Boolean(c.required),
      field_ids: template.intake_fields.filter((f) => f.from_id_claim === c.id).map((f) => f.id),
    })),
  };
}

/**
 * Parses an IACA root certificate provided as raw DER bytes or PEM text,
 * and validates its X.509 structure and validity window via `validateIacaRoot`.
 */
export function parseIacaCertificateInput(input: Uint8Array | string, nowSec?: number): Uint8Array {
  let der: Uint8Array;
  if (typeof input === 'string') {
    const match = input.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
    if (!match) {
      throw new Error('PEM certificate block (BEGIN/END CERTIFICATE) not found');
    }
    der = decodeBase64ToBytes(match[1]);
  } else {
    if (!(input instanceof Uint8Array) || input.byteLength === 0) {
      throw new Error('IACA certificate input must be non-empty DER bytes or PEM text');
    }
    const maybeText = TD.decode(input);
    const match = maybeText.match(/-----BEGIN CERTIFICATE-----([\s\S]+?)-----END CERTIFICATE-----/);
    der = match ? decodeBase64ToBytes(match[1]) : input;
  }
  validateIacaRoot(der, nowSec);
  return der;
}

/**
 * Creates a signed OpenID4VP Request Object (JAR) and persistent verifier state
 * for a Spot v2 form requiring identity verification via the W3C Digital Credentials API.
 */
export async function createSpotOid4vpConfig(params: {
  signing: { publicJwk: P256PublicJwk; privateJwk: P256PublicJwk & { d: string } };
  verifierDid: string;
  expectedOrigin: string;
  formId: string;
  rosterId: string;
  identityVerification: SpotIdentityVerificationSpec;
  trustedIacaRootsDer: Uint8Array[];
  expiresAtSec?: number;
  nowSec?: number;
}): Promise<{
  oid4vpRequest: Oid4vpRequestPayload;
  verifierState: SpotOid4vpVerifierState;
  expectedOrigin: string;
  queryId: string;
}> {
  if (params.signing.publicJwk.kty !== 'EC') {
    throw new Error('Web の署名付き本人確認要求には P-256 のアカウントが必要です。');
  }
  if (!params.expectedOrigin || !/^https?:\/\/[^/]+$/i.test(params.expectedOrigin)) {
    throw new Error('expectedOrigin must be a valid HTTP(S) origin without trailing slash');
  }
  if (!Array.isArray(params.trustedIacaRootsDer) || params.trustedIacaRootsDer.length === 0) {
    throw new Error('At least one trusted IACA root certificate is required');
  }
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const rootsB64: string[] = [];
  const rootSha256s: string[] = [];
  for (const root of params.trustedIacaRootsDer) {
    validateIacaRoot(root, nowSec);
    rootsB64.push(base64UrlEncode(root));
    rootSha256s.push(await sha256Hex(root));
  }

  const specClaims = params.identityVerification.claims;
  if (!Array.isArray(specClaims) || specClaims.length === 0) {
    throw new Error('identityVerification defines no DCQL claims');
  }
  const primaryDoctype = specClaims[0].doctype;
  const allowedClaims: DcqlClaimSpec[] = specClaims
    .filter((c) => c.doctype === primaryDoctype)
    .map((c) => ({ namespace: c.namespace, claim_name: c.element }));
  if (allowedClaims.length === 0) {
    throw new Error('No DCQL claims available for primary doctype');
  }

  let statutoryBasis: StatutoryBasis | undefined;
  if (params.identityVerification.statutory_basis) {
    statutoryBasis = {
      law_name: params.identityVerification.statutory_basis.law,
      provision: params.identityVerification.statutory_basis.law,
      purpose: params.identityVerification.statutory_basis.purpose,
      authorized_verifier_id: params.verifierDid,
    };
    validateStatutoryBasis(statutoryBasis);
  } else if (allowedClaims.some((c) => isIndividualNumberClaim(c.claim_name))) {
    throw new Error('statutory_basis is required when requesting an Individual Number (My Number) claim');
  }

  const queryId = params.formId.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'spot_id';
  const dcqlQueryJson = buildStrictDcqlQuery(queryId, primaryDoctype, allowedClaims, statutoryBasis);
  const saltHex = randomSaltHex(16);
  const boundNonce = await sha256Hex(
    TE.encode(`sorane-spot-oid4vp:${params.verifierDid}:${params.rosterId}:${params.formId}:${saltHex}`),
  );
  const clientId = `decentralized_identifier:${params.verifierDid}`;
  const ephemeralKey = await generateEphemeralP256JweKey(`jwe-${queryId}-${saltHex.slice(0, 8)}`);
  const ephemeralPublicJwk = { ...ephemeralKey.publicJwk, use: 'enc', alg: 'ECDH-ES' };
  const expiresAtSec = params.expiresAtSec ?? nowSec + DEFAULT_FORM_OID4VP_TTL_SEC;

  const signedRequestJwt = await signOid4vpRequestJwt({
    signerPrivateJwk: params.signing.privateJwk,
    signerPublicJwk: params.signing.publicJwk,
    clientId,
    nonce: boundNonce,
    dcqlQueryJson,
    ephemeralPublicJwk,
    expectedOrigin: params.expectedOrigin,
    statutoryBasis,
    iatSec: nowSec,
    expSec: expiresAtSec,
  });

  const oid4vpRequest: Oid4vpRequestPayload = {
    protocol: 'openid4vp-v1-signed',
    client_id: clientId,
    nonce: boundNonce,
    dcql_query_json: dcqlQueryJson,
    signed_request_jwt: signedRequestJwt,
    ephemeral_public_jwk_json: JSON.stringify(ephemeralPublicJwk),
    ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
  };

  const verifierState: SpotOid4vpVerifierState = {
    verifier_did: params.verifierDid,
    expected_origin: params.expectedOrigin,
    client_id: clientId,
    bound_nonce: boundNonce,
    query_id: queryId,
    doc_type: primaryDoctype,
    ephemeral_jwe_key: ephemeralKey,
    allowed_claims: allowedClaims,
    ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
    expires_at: expiresAtSec,
    trusted_iaca_roots_b64: rootsB64,
    trusted_iaca_root_sha256s: rootSha256s,
  };

  return { oid4vpRequest, verifierState, expectedOrigin: params.expectedOrigin, queryId };
}

/**
 * Verifies the organizer-signed OID4VP Request Object embedded inside a Spot v2 form
 * before invoking `navigator.credentials.get({ digital })`.
 */
export async function verifySpotOid4vpRequest(
  form: { receiverDid: string; identityVerification?: SpotIdentityVerificationSpec },
  currentOrigin: string,
): Promise<Oid4vpRequestPayload> {
  const req = form.identityVerification?.oid4vp_request;
  if (!req || req.protocol !== 'openid4vp-v1-signed' || !req.signed_request_jwt || !req.nonce || !req.client_id) {
    throw new Error('Missing signed OID4VP request in Spot form');
  }
  const expectedClientId = `decentralized_identifier:${form.receiverDid}`;
  if (req.client_id !== expectedClientId) {
    throw new Error('OID4VP request client_id does not match form receiver DID');
  }
  const signer = publicJwkFromDidJwk(form.receiverDid);
  if (signer.kty !== 'EC') {
    throw new Error('Unsupported Spot OID4VP signer key type');
  }
  const verified = await verifyOid4vpRequestJwt(req.signed_request_jwt, {
    expectedClientId: req.client_id,
    expectedNonce: req.nonce,
    expectedSignerPublicJwk: signer,
  });
  const { payload } = inspectSignedOid4vpRequestJwt(req.signed_request_jwt);
  if (verified.dcqlQueryJson !== JSON.stringify(JSON.parse(req.dcql_query_json))
    || !Array.isArray(payload.expected_origins) || !payload.expected_origins.includes(currentOrigin)
    || payload.response_mode !== 'dc_api.jwt' || payload.response_type !== 'vp_token') {
    throw new Error('Signed OID4VP request does not match displayed query or browser origin');
  }
  validateDcqlPolicy(verified.dcqlQueryJson, true, req.statutory_basis);
  return req;
}

function normalizeForHitlComparison(value: string): string {
  let out = value
    .trim()
    .replace(/[\s\u3000]+/g, '')
    .normalize('NFKC')
    .replace(/[\u{E0100}-\u{E01EF}\u{FE00}-\u{FE0F}]/gu, '')
    .replace(/[ー‐‑‒–—―−－]/g, '-');
  let folded = '';
  for (const ch of out) {
    folded += GJS_VARIANT_MAP[ch] ?? ch;
  }
  return folded;
}

/**
 * Compares applicant-submitted text against a verified mdoc claim.
 * - Whitespace-only differences count as `exact`.
 * - NFKC / IVS / common GJS kanji variants / hyphen differences fail closed to `hitl_review_required`.
 * - All other differences return `mismatch`.
 */
export function compareIdentityClaimValue(submitted: string, verified: string): SpotIdentityMatchDecision {
  const sCompact = submitted.trim().replace(/[\s\u3000]+/g, '');
  const vCompact = verified.trim().replace(/[\s\u3000]+/g, '');
  if (sCompact === vCompact) return 'exact';
  if (normalizeForHitlComparison(submitted) === normalizeForHitlComparison(verified)) {
    return 'hitl_review_required';
  }
  return 'mismatch';
}

function asNonEmptyString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

/**
 * Decrypts, verifies, replay-checks, auto-transcribes, and matches a Spot v2
 * OID4VP mdoc presentation against the applicant's submitted general values.
 */
export async function verifySpotResponseIdentity(params: {
  form: {
    fields: Array<RosterField & { from_id_claim?: string }>;
    identityVerification?: SpotIdentityVerificationSpec;
  };
  generalValues: Record<string, RosterFieldValue>;
  oid4vpPresentation: Oid4vpResponsePayload | undefined;
  verifierState: SpotOid4vpVerifierState;
  consumedVpDigests?: readonly string[];
  nowEpochSec?: number;
  matcher?: RosterIdentityMatcher;
}): Promise<SpotIdentityVerificationResult> {
  const presentation = params.oid4vpPresentation;
  if (!presentation || presentation.protocol !== 'openid4vp-v1-signed' || typeof presentation.credential_json !== 'string') {
    throw new Error('Missing or unsupported OID4VP identity presentation');
  }
  const nowSec = params.nowEpochSec ?? Math.floor(Date.now() / 1000);
  if (nowSec > params.verifierState.expires_at) {
    throw new Error('Spot OID4VP verifier configuration expired');
  }

  const parsedRoot = JSON.parse(presentation.credential_json) as {
    protocol?: string;
    data?: { response?: unknown };
  };
  if (parsedRoot.protocol !== 'openid4vp-v1-signed' || typeof parsedRoot.data?.response !== 'string') {
    throw new Error('Spot OID4VP presentation requires JWE-encrypted openid4vp-v1-signed response');
  }

  const cbor = await extractDeviceResponseCbor(
    presentation.credential_json,
    params.verifierState.ephemeral_jwe_key.privateJwk,
    params.verifierState.query_id,
    true,
  );
  const deviceResponseDigest = await sha256Hex(cbor);
  if (params.consumedVpDigests?.includes(deviceResponseDigest)) {
    throw new Error('OID4VP presentation replay detected');
  }

  if (
    !Array.isArray(params.verifierState.trusted_iaca_roots_b64)
    || params.verifierState.trusted_iaca_roots_b64.length === 0
    || params.verifierState.trusted_iaca_roots_b64.length !== params.verifierState.trusted_iaca_root_sha256s.length
  ) {
    throw new Error('Spot OID4VP verifier state missing trusted IACA roots');
  }
  const roots: Uint8Array[] = [];
  for (let i = 0; i < params.verifierState.trusted_iaca_roots_b64.length; i++) {
    const der = base64UrlDecode(params.verifierState.trusted_iaca_roots_b64[i]);
    if (await sha256Hex(der) !== params.verifierState.trusted_iaca_root_sha256s[i]) {
      throw new Error('Trusted IACA root pin mismatch');
    }
    roots.push(der);
  }

  const chains = extractX5chainFromDeviceResponse(cbor);
  if (chains.length === 0 || chains[0].length === 0) {
    throw new Error('No mdoc x5chain present in DeviceResponse');
  }
  const leafJwk = await verifyX5chainAndExtractLeafP256Jwk(chains[0], roots, nowSec, 'mdoc-document');
  const transcript = await buildOid4vpDcApiTranscript(
    params.verifierState.expected_origin,
    params.verifierState.bound_nonce,
    params.verifierState.ephemeral_jwe_key.publicJwk,
  );
  const docs: VerifiedMdocDocument[] = await verifyMdocDeviceResponseStrict(cbor, transcript, leafJwk, {
    nowRfc3339: new Date(nowSec * 1000).toISOString(),
    allowedClaims: params.verifierState.allowed_claims,
  });
  if (docs.length !== 1 || docs[0].doc_type !== params.verifierState.doc_type) {
    throw new Error('Unexpected mdoc document count or docType');
  }
  const doc = docs[0];

  const claimMappings = params.form.identityVerification?.claims ?? [];
  const claimValueById = new Map<string, string>();
  for (const mapping of claimMappings) {
    const nsObj = doc.claims[mapping.namespace];
    const rawVal = nsObj && Object.hasOwn(nsObj, mapping.element) ? nsObj[mapping.element] : undefined;
    const strVal = asNonEmptyString(rawVal);
    if (!strVal) {
      if (mapping.required) {
        throw new Error(`Missing required verified mdoc claim: ${mapping.namespace}:${mapping.element}`);
      }
      continue;
    }
    claimValueById.set(mapping.id, strVal);
  }

  const mergedGeneralValues: Record<string, RosterFieldValue> = { ...params.generalValues };
  const autoTranscribedFields: string[] = [];
  const matchedFields: string[] = [];
  const vcAttestedFields: string[] = [];
  const hitlFields: Array<{ fieldId: string; submitted: string; verified: string }> = [];
  const mismatchedFields: Array<{ fieldId: string; submitted: string; verified: string }> = [];

  for (const field of params.form.fields) {
    if (!field.from_id_claim) continue;
    const verifiedVal = claimValueById.get(field.from_id_claim);
    if (!verifiedVal) continue;
    const existing = mergedGeneralValues[field.id];
    const existingStr = typeof existing === 'string' ? existing.trim() : existing !== undefined ? String(existing).trim() : '';
    if (!existingStr) {
      mergedGeneralValues[field.id] = verifiedVal;
      autoTranscribedFields.push(field.id);
      vcAttestedFields.push(field.id);
    } else {
      const cmp = compareIdentityClaimValue(existingStr, verifiedVal);
      if (cmp === 'exact') {
        matchedFields.push(field.id);
        vcAttestedFields.push(field.id);
      } else if (cmp === 'hitl_review_required') {
        hitlFields.push({ fieldId: field.id, submitted: existingStr, verified: verifiedVal });
      } else {
        mismatchedFields.push({ fieldId: field.id, submitted: existingStr, verified: verifiedVal });
      }
    }
  }

  let decision: SpotIdentityMatchDecision = 'exact';
  if (mismatchedFields.length > 0) {
    decision = 'mismatch';
  } else if (hitlFields.length > 0) {
    decision = 'hitl_review_required';
  }

  if (decision !== 'mismatch') {
    const generalFields = params.form.fields.filter((f) => f.sensitivity === 'general');
    validateRosterValues(generalFields, mergedGeneralValues);
  }

  const trustLevel: 'vc_attested' | 'self_asserted' = decision === 'exact' && vcAttestedFields.length > 0
    ? 'vc_attested'
    : 'self_asserted';

  return {
    decision,
    mergedGeneralValues,
    trustLevel,
    vcAttestedFields: [...new Set(vcAttestedFields)],
    autoTranscribedFields,
    matchedFields,
    hitlFields,
    mismatchedFields,
    verifiedClaims: doc.claims,
    deviceResponseDigest,
    docType: doc.doc_type,
    iacaRootSha256s: [...params.verifierState.trusted_iaca_root_sha256s],
  };
}
