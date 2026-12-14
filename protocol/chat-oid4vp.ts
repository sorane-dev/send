// SPDX-License-Identifier: MIT OR Apache-2.0
// The Send chat profile accepts one mdoc, with an operator-selected trust anchor.
import { signOid4vpRequestJwt, verifyOid4vpRequestJwt } from './agent-oid4vp.js';
import { base64UrlDecode, base64UrlEncode, sha256Hex } from './cose-envelope.js';
import { publicJwkFromDidJwk, type P256PublicJwk } from './delivery-verify.js';
import {
  createOid4vpVerifierSession, inspectSignedOid4vpRequestJwt, validateDcqlPolicy, validateIacaRoot,
  verifyAndConsumeOid4vpSessionWithIacaRoots, type Oid4vpRequestPayload, type Oid4vpVerifierSession,
} from './oid4vp-mdoc.js';

export interface ChatMdocSession {
  verifier: Oid4vpVerifierSession;
  docType: string;
  root: string;
  rootSha256: string;
}

function chatQuery(json: string) {
  // No statutory path in this profile, even when a JAR is present.
  const claims = validateDcqlPolicy(json, false);
  const { credentials } = JSON.parse(json);
  const [credential] = credentials;
  const docType = credential.meta?.doctype_value;
  if (credentials.length !== 1 || credential.id !== 'mdl' || credential.format !== 'mso_mdoc'
    || typeof docType !== 'string' || !docType.trim()
    || credential.claims.some((c: { path: string[] }) => c.path.length !== 2)) {
    throw new Error('Unsupported chat mdoc query');
  }
  return { claims, docType };
}

export async function createChatMdocRequest(params: {
  signing: { publicJwk: P256PublicJwk; privateJwk: P256PublicJwk & { d: string } };
  verifierDid: string; holderDid: string; origin: string; dcql: string; iacaRoot: Uint8Array;
}) {
  const { claims, docType } = chatQuery(params.dcql);
  if (params.signing.publicJwk.kty !== 'EC') throw new Error('Web の署名付き要求には P-256 のアカウントが必要です。');
  validateIacaRoot(params.iacaRoot);
  const verifier = await createOid4vpVerifierSession({
    sessionId: crypto.randomUUID(), verifierDid: params.verifierDid, expectedHolderDid: params.holderDid,
    expectedOrigin: params.origin, clientId: `decentralized_identifier:${params.verifierDid}`,
    saltHex: crypto.randomUUID().replaceAll('-', ''), allowedClaims: claims,
    expiresAtSec: Math.floor(Date.now() / 1000) + 600,
  });
  verifier.handover = 'dc_api';
  const key = { ...verifier.ephemeral_jwe_key.publicJwk, use: 'enc', alg: 'ECDH-ES' };
  const jwt = await signOid4vpRequestJwt({
    signerPrivateJwk: params.signing.privateJwk, signerPublicJwk: params.signing.publicJwk,
    clientId: verifier.client_id, nonce: verifier.bound_nonce, dcqlQueryJson: params.dcql,
    ephemeralPublicJwk: key, expectedOrigin: params.origin, expSec: verifier.expires_at,
  });
  const request: Oid4vpRequestPayload = {
    protocol: 'openid4vp-v1-signed', client_id: verifier.client_id, nonce: verifier.bound_nonce,
    dcql_query_json: params.dcql, signed_request_jwt: jwt, ephemeral_public_jwk_json: JSON.stringify(key),
  };
  const session: ChatMdocSession = {
    verifier, docType, root: base64UrlEncode(params.iacaRoot), rootSha256: await sha256Hex(params.iacaRoot),
  };
  return { session, request };
}

// Match the signed object to the authenticated sender and to what the holder sees.
export async function checkChatMdocRequest(req: Oid4vpRequestPayload, senderDid: string, origin: string) {
  if (req.protocol !== 'openid4vp-v1-signed' || !req.signed_request_jwt || !req.nonce || !req.client_id) {
    throw new Error('Missing signed mdoc request');
  }
  const signer = publicJwkFromDidJwk(senderDid);
  if (signer.kty !== 'EC') throw new Error('Unsupported chat signer');
  const verified = await verifyOid4vpRequestJwt(req.signed_request_jwt, {
    expectedClientId: req.client_id, expectedNonce: req.nonce, expectedSignerPublicJwk: signer,
  });
  const { payload } = inspectSignedOid4vpRequestJwt(req.signed_request_jwt);
  if (verified.dcqlQueryJson !== JSON.stringify(JSON.parse(req.dcql_query_json))
    || !Array.isArray(payload.expected_origins) || !payload.expected_origins.includes(origin)
    || payload.response_mode !== 'dc_api.jwt' || payload.response_type !== 'vp_token') {
    throw new Error('Signed request does not match the displayed query or browser origin');
  }
  chatQuery(verified.dcqlQueryJson);
}

export async function consumeChatMdocResponse(
  session: ChatMdocSession, senderDid: string, credentialJson: string,
) {
  const { verifier } = session;
  if (verifier.handover !== 'dc_api' || senderDid !== verifier.expected_holder_did
    || JSON.parse(credentialJson).protocol !== 'openid4vp-v1-signed') {
    throw new Error('Unexpected chat mdoc response');
  }
  const root = base64UrlDecode(session.root);
  if (await sha256Hex(root) !== session.rootSha256) throw new Error('Unexpected IACA root');
  const docs = await verifyAndConsumeOid4vpSessionWithIacaRoots(verifier, {
    actualSenderDid: senderDid, credentialJson, trustedIacaRootsDer: [root],
  });
  if (docs.length !== 1 || docs[0].doc_type !== session.docType) throw new Error('Unexpected mdoc document type');
  const doc = docs[0];
  const fields = verifier.allowed_claims.map(({ namespace, claim_name }) => {
    const values = doc.claims[namespace];
    if (!values || !Object.hasOwn(values, claim_name)) throw new Error('Missing requested mdoc field');
    const value = values[claim_name];
    if (!['string', 'boolean', 'number'].includes(typeof value)) throw new Error('Unsupported mdoc field type');
    return { namespace, name: claim_name, value: String(value) };
  });
  return { fields, docType: session.docType, rootSha256: session.rootSha256 };
}
