// SPDX-License-Identifier: MIT OR Apache-2.0
// Profile E × Profile D Agent OID4VP extensions built cleanly on top of protocol/oid4vp-mdoc.ts:
// - Delegated AI agent DCQL policy enforcement (allowed_oid4vp_claims, allow_statutory_individual_number)
// - Signed OpenID4VP Request Object (JAR) ES256 signing & RFC 7638 JWK thumbprint
// - One-time session verification returning immutable consumed state
// - LLM PII vault redaction (Individual Number never enters LLM context)
// - Holder-side incoming oid4vp.request triage & mobile wallet escalation

import { base64UrlDecode, base64UrlEncode, toArrayBuffer } from './cose-envelope.js';
import { canonicalPublicP256Jwk, publicJwkFromDidJwk, type P256PublicJwk } from './delivery-verify.js';
import {
  SIGNING_ALG_ML_DSA_65,
  canonicalPublicMlDsaJwk,
  signMlDsa65,
  verifyMlDsa65,
  type MlDsaPrivateJwk,
  type MlDsaPublicJwk,
} from './ml-dsa.js';
import type { DelegationConstraints } from './agent-delegation.js';
import {
  buildOid4vpSessionTranscript,
  isIndividualNumberClaim,
  jwkThumbprintSha256,
  validateDcqlPolicy,
  validateStatutoryBasis,
  verifyMdocDeviceResponseStrict,
  type DcqlClaimSpec,
  type Oid4vpVerifierSession,
  type StatutoryBasis,
  type VerifiedMdocDocument,
} from './oid4vp-mdoc.js';

export interface IsolatedPiiRecord {
  vault_ref: string;
  namespace: string;
  claim_name: string;
  doc_type: string;
  value: unknown;
  isolated_at: number;
}

export interface RedactedMdocResult {
  redacted_documents: Array<{
    doc_type: string;
    claims: Record<string, Record<string, unknown>>;
    valid_from?: string | null;
    valid_until?: string | null;
    redacted_claim_count: number;
  }>;
  isolated_pii: IsolatedPiiRecord[];
}

export interface Oid4vpHolderTriageResult {
  policy_valid: boolean;
  rejection_reason?: string;
  protocol: string;
  client_id: string;
  is_signed_request: boolean;
  requested_claims: DcqlClaimSpec[];
  requests_individual_number: boolean;
  has_statutory_basis: boolean;
  escalation_required: true;
  action_hint: 'escalate_to_mobile_digital_credentials_api' | 'reject_policy_violation';
}

const TE = new TextEncoder();

function randomHex(byteLen: number): string {
  const bytes = new Uint8Array(byteLen);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function matchesAllowedClaimPattern(claim: DcqlClaimSpec, patterns: readonly string[]): boolean {
  const full = `${claim.namespace}:${claim.claim_name}`;
  for (const raw of patterns) {
    const p = raw.trim();
    if (!p) continue;
    if (p === full) return true;
    if (p.endsWith(':*') && full.startsWith(p.slice(0, -1))) return true;
  }
  return false;
}

/**
 * Validates a DCQL query against base OID4VP/My Number policy AND delegated AI agent constraints.
 */
export function validateAgentOid4vpDcqlPolicy(
  dcqlJson: string,
  options: {
    isSignedRequest: boolean;
    statutoryBasis?: StatutoryBasis;
    enforceAgentConstraints?: DelegationConstraints;
  },
): DcqlClaimSpec[] {
  const claims = validateDcqlPolicy(dcqlJson, options.isSignedRequest, options.statutoryBasis);
  for (const spec of claims) {
    if (spec.namespace === '*' || spec.claim_name === '*') {
      throw new Error('wildcard claims are forbidden in dcql_query');
    }
    if (
      isIndividualNumberClaim(spec.claim_name)
      && options.enforceAgentConstraints
      && options.enforceAgentConstraints.allow_statutory_individual_number !== true
    ) {
      throw new Error('statutory_guard_blocked: agent delegation does not permit individual_number requests');
    }
    if (
      options.enforceAgentConstraints?.allowed_oid4vp_claims
      && options.enforceAgentConstraints.allowed_oid4vp_claims.length > 0
      && !matchesAllowedClaimPattern(spec, options.enforceAgentConstraints.allowed_oid4vp_claims)
    ) {
      throw new Error(`claim_not_permitted_by_delegation: ${spec.namespace}:${spec.claim_name}`);
    }
  }
  return claims;
}

/**
 * Computes RFC 7638 SHA-256 JWK thumbprint (base64url) for an EC P-256 public JWK.
 */
export async function computeP256JwkThumbprint(jwk: JsonWebKey): Promise<string> {
  return jwkThumbprintSha256(jwk);
}

/**
 * Signs an OpenID4VP Request Object JWT (JAR: `typ = oauth-authz-req+jwt`) with ES256.
 */
export async function signOid4vpRequestJwt(params: {
  signerPrivateJwk: (P256PublicJwk & { d: string }) | MlDsaPrivateJwk;
  signerPublicJwk: P256PublicJwk | MlDsaPublicJwk;
  clientId: string;
  nonce: string;
  dcqlQueryJson: string;
  ephemeralPublicJwk: JsonWebKey;
  expectedOrigin?: string;
  statutoryBasis?: StatutoryBasis;
  iatSec?: number;
  expSec: number;
}): Promise<string> {
  const dcqlVal = JSON.parse(params.dcqlQueryJson);
  const isMlDsa = params.signerPrivateJwk.kty === 'AKP' && params.signerPrivateJwk.alg === SIGNING_ALG_ML_DSA_65;
  const header = {
    alg: isMlDsa ? SIGNING_ALG_ML_DSA_65 : 'ES256',
    typ: 'oauth-authz-req+jwt',
    jwk: isMlDsa
      ? canonicalPublicMlDsaJwk(params.signerPublicJwk as MlDsaPublicJwk)
      : canonicalPublicP256Jwk(params.signerPublicJwk as P256PublicJwk),
  };
  const claims: Record<string, unknown> = {
    iss: params.clientId,
    client_id: params.clientId,
    nonce: params.nonce,
    response_type: 'vp_token',
    response_mode: 'dc_api.jwt',
    ...(params.expectedOrigin ? { expected_origins: [params.expectedOrigin] } : {}),
    dcql_query: dcqlVal,
    client_metadata: {
      jwks: { keys: [params.ephemeralPublicJwk] },
      ...(params.expectedOrigin ? { encrypted_response_enc_values_supported: ['A256GCM', 'A128GCM'] } : {}),
    },
    iat: params.iatSec ?? Math.floor(Date.now() / 1000),
    exp: params.expSec,
  };
  if (params.statutoryBasis) {
    validateStatutoryBasis(params.statutoryBasis);
    claims.statutory_basis = params.statutoryBasis;
  }
  const hB64 = base64UrlEncode(TE.encode(JSON.stringify(header)));
  const pB64 = base64UrlEncode(TE.encode(JSON.stringify(claims)));
  const signingInput = `${hB64}.${pB64}`;
  let sig: Uint8Array;
  if (isMlDsa) {
    sig = await signMlDsa65(TE.encode(signingInput), params.signerPrivateJwk as MlDsaPrivateJwk);
  } else {
    const p256Priv = params.signerPrivateJwk as P256PublicJwk & { d: string };
    const key = await crypto.subtle.importKey(
      'jwk',
      { kty: 'EC', crv: 'P-256', x: p256Priv.x, y: p256Priv.y, d: p256Priv.d },
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['sign'],
    );
    sig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(TE.encode(signingInput))),
    );
  }
  return `${signingInput}.${base64UrlEncode(sig)}`;
}

/**
 * Verifies an ISO/IEC 18013-5 DeviceResponse against an Oid4vpVerifierSession
 * (1-time consumption, expiry, actual_sender_did == expected_holder_did, SessionTranscript
 * binding jwkThumbprint when JWE-encrypted or null when unencrypted, validityInfo, and strict allowed_claims).
 */
export async function verifyAndConsumeAgentOid4vpSession(params: {
  session: Oid4vpVerifierSession;
  actualSenderDid: string;
  deviceResponseCbor: Uint8Array;
  issuerPublicJwk: P256PublicJwk;
  isJweEncrypted?: boolean;
  nowSec?: number;
  nowRfc3339?: string;
}): Promise<{ session: Oid4vpVerifierSession; documents: VerifiedMdocDocument[] }> {
  if (params.session.consumed) {
    throw new Error('oid4vp_session_replay: verifier session already consumed');
  }
  const updatedSession: Oid4vpVerifierSession = { ...params.session, consumed: true };
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  if (nowSec > params.session.expires_at) {
    throw new Error('oid4vp_session_expired');
  }
  if (params.actualSenderDid !== params.session.expected_holder_did) {
    throw new Error(
      `oid4vp_holder_did_mismatch: expected ${params.session.expected_holder_did}, got ${params.actualSenderDid}`,
    );
  }
  const jwkThumbprint = params.isJweEncrypted === false
    ? null
    : await jwkThumbprintSha256(params.session.ephemeral_jwe_key.publicJwk);
  const transcript = await buildOid4vpSessionTranscript(
    params.session.client_id,
    params.session.bound_nonce,
    jwkThumbprint,
    params.session.expected_origin,
  );
  const documents = await verifyMdocDeviceResponseStrict(
    params.deviceResponseCbor,
    transcript,
    params.issuerPublicJwk,
    {
      nowRfc3339: params.nowRfc3339 ?? new Date(nowSec * 1000).toISOString(),
      allowedClaims: params.session.allowed_claims,
    },
  );
  return { session: updatedSession, documents };
}

/**
 * Isolates statutory Individual Number (My Number) claims so raw numbers NEVER enter LLM context.
 */
export function redactSensitiveMdocClaimsForLlm(
  documents: VerifiedMdocDocument[],
  nowSec = Math.floor(Date.now() / 1000),
): RedactedMdocResult {
  const isolatedPii: IsolatedPiiRecord[] = [];
  const redactedDocuments = documents.map((doc) => {
    const safeClaims: Record<string, Record<string, unknown>> = {};
    let redactedCount = 0;
    for (const [ns, nsClaims] of Object.entries(doc.claims)) {
      const safeNs: Record<string, unknown> = {};
      for (const [claimName, val] of Object.entries(nsClaims)) {
        if (isIndividualNumberClaim(claimName)) {
          const vaultRef = `pii_${randomHex(12)}`;
          isolatedPii.push({
            vault_ref: vaultRef,
            namespace: ns,
            claim_name: claimName,
            doc_type: doc.doc_type,
            value: val,
            isolated_at: nowSec,
          });
          safeNs[claimName] = {
            redacted: true,
            reason: 'statutory_pii_isolated_from_llm',
            vault_ref: vaultRef,
          };
          redactedCount++;
        } else {
          safeNs[claimName] = val;
        }
      }
      safeClaims[ns] = safeNs;
    }
    return {
      doc_type: doc.doc_type,
      claims: safeClaims,
      ...(doc.valid_from ? { valid_from: doc.valid_from } : {}),
      ...(doc.valid_until ? { valid_until: doc.valid_until } : {}),
      redacted_claim_count: redactedCount,
    };
  });
  return { redacted_documents: redactedDocuments, isolated_pii: isolatedPii };
}

/**
 * Holder-side AI Agent pre-flight triage for incoming `oid4vp.request` envelopes.
 * Rejects unsigned or unauthorized Individual Number requests automatically and prepares
 * a safe escalation summary for the human Principal's Android/iOS Digital Credentials API wallet.
 */
export function triageIncomingOid4vpRequest(payload: unknown): Oid4vpHolderTriageResult | null {
  if (!payload || typeof payload !== 'object') return null;
  const obj = payload as Record<string, unknown>;
  const reqObj =
    obj.kind === 'oid4vp.request' && obj.body && typeof obj.body === 'object'
      ? (obj.body as Record<string, unknown>)
      : obj.kind === 'oid4vp.request'
        ? obj
        : null;
  if (!reqObj) return null;

  const protocol = String(reqObj.protocol ?? 'openid4vp-v1-unsigned');
  const clientId = String(reqObj.client_id ?? reqObj.clientId ?? '');
  const dcqlJson = String(reqObj.dcql_query_json ?? reqObj.dcqlQueryJson ?? '');
  const signedJwt = (reqObj.signed_request_jwt ?? reqObj.signedRequestJwt) as string | undefined;
  const rawBasis = (reqObj.statutory_basis ?? reqObj.statutoryBasis) as Record<string, unknown> | undefined;
  const statutoryBasis: StatutoryBasis | undefined = rawBasis
    ? {
        law_name: String(rawBasis.law_name ?? rawBasis.lawName ?? ''),
        provision: String(rawBasis.provision ?? ''),
        purpose: String(rawBasis.purpose ?? ''),
        authorized_verifier_id: String(rawBasis.authorized_verifier_id ?? rawBasis.authorizedVerifierId ?? ''),
      }
    : undefined;
  const isSigned = protocol === 'openid4vp-v1-signed' && typeof signedJwt === 'string' && signedJwt.trim().length > 0;

  let requestsMyNum = false;
  try {
    const parsed = JSON.parse(dcqlJson) as { credentials?: Array<{ claims?: Array<{ path?: unknown[] }> }> };
    for (const c of parsed?.credentials ?? []) {
      for (const cl of c?.claims ?? []) {
        if (Array.isArray(cl.path) && typeof cl.path[1] === 'string' && isIndividualNumberClaim(cl.path[1])) {
          requestsMyNum = true;
        }
      }
    }
  } catch {
    // handled by validateAgentOid4vpDcqlPolicy below
  }

  try {
    const claims = validateAgentOid4vpDcqlPolicy(dcqlJson, {
      isSignedRequest: isSigned,
      statutoryBasis,
    });
    return {
      policy_valid: true,
      protocol,
      client_id: clientId,
      is_signed_request: isSigned,
      requested_claims: claims,
      requests_individual_number: claims.some((c) => isIndividualNumberClaim(c.claim_name)),
      has_statutory_basis: Boolean(statutoryBasis),
      escalation_required: true,
      action_hint: 'escalate_to_mobile_digital_credentials_api',
    };
  } catch (err) {
    return {
      policy_valid: false,
      rejection_reason: err instanceof Error ? err.message : String(err),
      protocol,
      client_id: clientId,
      is_signed_request: isSigned,
      requested_claims: [],
      requests_individual_number: requestsMyNum,
      has_statutory_basis: Boolean(statutoryBasis),
      escalation_required: true,
      action_hint: 'reject_policy_violation',
    };
  }
}

export interface VerifiedOid4vpRequestJwt {
  clientId: string;
  nonce: string;
  dcqlQueryJson: string;
  statutoryBasis?: StatutoryBasis;
  signerPublicJwk: P256PublicJwk | MlDsaPublicJwk;
  iat: number;
  exp: number;
}

/**
 * Cryptographically verifies a signed OpenID4VP Request Object JWT (JAR, RFC 9101):
 * checks `alg === 'ES256'`, `typ === 'oauth-authz-req+jwt'`, `iss === client_id`,
 * expiration (`exp > nowSec`), optional expected clientId/nonce/signerPublicJwk, and ES256 signature.
 */
export async function verifyOid4vpRequestJwt(
  signedRequestJwt: string,
  options: {
    expectedClientId?: string;
    expectedNonce?: string;
    expectedSignerPublicJwk?: P256PublicJwk | MlDsaPublicJwk;
    nowSec?: number;
  } = {},
): Promise<VerifiedOid4vpRequestJwt> {
  const parts = signedRequestJwt.trim().split('.');
  if (parts.length !== 3) {
    throw new Error('invalid_jar_jwt: malformed JWT structure');
  }
  const [hB64, pB64, sB64] = parts;
  const header = JSON.parse(new TextDecoder().decode(base64UrlDecode(hB64))) as Record<string, unknown>;
  if (header.alg !== 'ES256' && header.alg !== SIGNING_ALG_ML_DSA_65) {
    throw new Error(`invalid_jar_jwt: unsupported alg ${String(header.alg)}`);
  }
  const isMlDsa = header.alg === SIGNING_ALG_ML_DSA_65;
  if (header.typ !== 'oauth-authz-req+jwt') {
    throw new Error(`invalid_jar_jwt: invalid typ ${String(header.typ)}`);
  }
  const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(pB64))) as Record<string, unknown>;
  const clientId = typeof claims.client_id === 'string' ? claims.client_id : '';
  const iss = typeof claims.iss === 'string' ? claims.iss : '';
  const nonce = typeof claims.nonce === 'string' ? claims.nonce : '';
  const exp = typeof claims.exp === 'number' ? claims.exp : 0;
  const iat = typeof claims.iat === 'number' ? claims.iat : 0;
  if (!clientId || !iss || iss !== clientId) {
    throw new Error('invalid_jar_jwt: iss and client_id must be non-empty and match');
  }
  if (options.expectedClientId && clientId !== options.expectedClientId) {
    throw new Error('invalid_jar_jwt: client_id mismatch');
  }
  if (!nonce || (options.expectedNonce && nonce !== options.expectedNonce)) {
    throw new Error('invalid_jar_jwt: nonce missing or mismatch');
  }
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  if (!Number.isFinite(exp) || exp <= nowSec) {
    throw new Error('invalid_jar_jwt: request object expired');
  }
  if (iat > nowSec + 60) {
    throw new Error('invalid_jar_jwt: iat is in the future');
  }
  if (!claims.dcql_query || typeof claims.dcql_query !== 'object') {
    throw new Error('invalid_jar_jwt: missing dcql_query');
  }

  const didFromClientId = clientId.startsWith('did:jwk:')
    ? clientId
    : clientId.startsWith('decentralized_identifier:did:jwk:')
      ? clientId.slice('decentralized_identifier:'.length)
      : null;

  const canonicalizeJarKey = (raw: unknown): P256PublicJwk | MlDsaPublicJwk =>
    isMlDsa
      ? canonicalPublicMlDsaJwk(raw as { kty?: unknown; alg?: unknown; pub?: unknown })
      : canonicalPublicP256Jwk(raw as Record<string, unknown>);
  const sameJarKey = (a: P256PublicJwk | MlDsaPublicJwk, b: P256PublicJwk | MlDsaPublicJwk): boolean => {
    if (a.kty !== b.kty) return false;
    if (a.kty === 'AKP' && b.kty === 'AKP') return a.alg === b.alg && a.pub === b.pub;
    if (a.kty === 'EC' && b.kty === 'EC') return a.x === b.x && a.y === b.y;
    return false;
  };

  let verifyJwk: P256PublicJwk | MlDsaPublicJwk;
  if (didFromClientId) {
    const didJwk = canonicalizeJarKey(publicJwkFromDidJwk(didFromClientId));
    if (options.expectedSignerPublicJwk) {
      const expJwk = canonicalizeJarKey(options.expectedSignerPublicJwk);
      if (!sameJarKey(expJwk, didJwk)) {
        throw new Error('invalid_jar_jwt: client_id did:jwk does not match expected signer');
      }
    }
    if (header.jwk && typeof header.jwk === 'object') {
      const hdrJwk = canonicalizeJarKey(header.jwk);
      if (!sameJarKey(hdrJwk, didJwk)) {
        throw new Error('invalid_jar_jwt: header jwk does not match client_id did:jwk');
      }
    }
    verifyJwk = didJwk;
  } else if (options.expectedSignerPublicJwk) {
    verifyJwk = canonicalizeJarKey(options.expectedSignerPublicJwk);
    if (header.jwk && typeof header.jwk === 'object') {
      const hdrJwk = canonicalizeJarKey(header.jwk);
      if (!sameJarKey(hdrJwk, verifyJwk)) {
        throw new Error('invalid_jar_jwt: header jwk does not match expected signer');
      }
    }
  } else {
    throw new Error('invalid_jar_jwt: missing trusted verification public key (did:jwk client_id or expectedSignerPublicJwk required)');
  }

  const sigBytes = base64UrlDecode(sB64);
  let valid: boolean;
  if (isMlDsa) {
    valid = await verifyMlDsa65(TE.encode(`${hB64}.${pB64}`), sigBytes, verifyJwk as MlDsaPublicJwk);
  } else {
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      verifyJwk as P256PublicJwk,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false,
      ['verify'],
    );
    valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: 'SHA-256' },
      cryptoKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(TE.encode(`${hB64}.${pB64}`)),
    );
  }
  if (!valid) {
    throw new Error(`invalid_jar_jwt: ${String(header.alg)} signature verification failed`);
  }

  const rawBasis = claims.statutory_basis as Record<string, unknown> | undefined;
  const statutoryBasis: StatutoryBasis | undefined = rawBasis
    ? {
        law_name: String(rawBasis.law_name ?? ''),
        provision: String(rawBasis.provision ?? ''),
        purpose: String(rawBasis.purpose ?? ''),
        authorized_verifier_id: String(rawBasis.authorized_verifier_id ?? ''),
      }
    : undefined;

  return {
    clientId,
    nonce,
    dcqlQueryJson: JSON.stringify(claims.dcql_query),
    statutoryBasis,
    signerPublicJwk: verifyJwk,
    iat,
    exp,
  };
}

/**
 * Cryptographically verified holder-side triage for incoming `oid4vp.request` envelopes.
 * Verifies the ES256 JAR signature, expiry, client_id, nonce, and DCQL policy before allowing
 * `is_signed_request = true` (required for statutory Individual Number requests).
 */
export async function triageIncomingOid4vpRequestStrict(
  payload: unknown,
  options: {
    expectedSignerPublicJwk?: P256PublicJwk;
    nowSec?: number;
  } = {},
): Promise<Oid4vpHolderTriageResult | null> {
  const base = triageIncomingOid4vpRequest(payload);
  if (!base || !base.policy_valid) return base;
  const obj = payload as Record<string, unknown>;
  const reqObj =
    obj.body && typeof obj.body === 'object' ? (obj.body as Record<string, unknown>) : obj;
  const signedJwt = (reqObj.signed_request_jwt ?? reqObj.signedRequestJwt) as string | undefined;
  if (base.is_signed_request) {
    try {
      const verified = await verifyOid4vpRequestJwt(signedJwt ?? '', {
        expectedClientId: base.client_id || undefined,
        expectedNonce: typeof reqObj.nonce === 'string' ? reqObj.nonce : undefined,
        expectedSignerPublicJwk: options.expectedSignerPublicJwk,
        nowSec: options.nowSec,
      });
      const claims = validateAgentOid4vpDcqlPolicy(verified.dcqlQueryJson, {
        isSignedRequest: true,
        statutoryBasis: verified.statutoryBasis,
      });
      return {
        ...base,
        client_id: verified.clientId,
        requested_claims: claims,
        has_statutory_basis: Boolean(verified.statutoryBasis),
      };
    } catch (err) {
      return {
        ...base,
        policy_valid: false,
        is_signed_request: false,
        rejection_reason: err instanceof Error ? err.message : String(err),
        requested_claims: [],
        action_hint: 'reject_policy_violation',
      };
    }
  }
  return base;
}
