// SPDX-License-Identifier: MIT OR Apache-2.0
// SD-JWT VC (`dc+sd-jwt`) issuance adapter for RosterCore, symmetric with `protocol/mdoc-issuer.ts`.
// Implements RFC 9901 selective disclosure + Key-Binding JWT (`kb+jwt`) compatible with `worker/vc-verifier.ts`.

import { base64UrlEncode, toArrayBuffer } from './cose-envelope.js';
import {
  sealDeliveryEnvelope,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import type { CredentialIssuerAdapter, IssueForRosterEntryParams } from './mdoc-issuer.js';
import type { CredentialTemplate, IssuedCredentialRef, Roster, RosterEntry } from './roster.js';

export const SD_JWT_VC_CONTENT_TYPE = 'application/vnd.sorane.sd-jwt-vc-v1+json';

export interface SdJwtSigner {
  readonly issuerDid: string;
  readonly kid: string;
  signEs256(signingInputUtf8: Uint8Array): Promise<Uint8Array>; // raw 64-byte R||S
}

export interface IssuedSdJwtResult {
  credentialId: string;
  templateId: string;
  format: 'dc+sd-jwt';
  vct: string;
  claims: Record<string, unknown>;
  sdJwtCompact: string; // `<issuer_jwt>~<disc1>~<disc2>~`
  disclosures: Record<string, string>; // claimName -> base64url disclosure
  issuedAt: number; // unix ms
  expiresAt: number; // unix ms
  statusListUrl?: string;
  statusListIndex?: number;
  credentialRef: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'>;
}

const textEncoder = new TextEncoder();

function randomId(prefix: string): string {
  return `${prefix}_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;
}

async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', toArrayBuffer(textEncoder.encode(input)));
  return base64UrlEncode(new Uint8Array(digest));
}

function canonicalHolderP256Jwk(jwk: JsonWebKey): { kty: 'EC'; crv: 'P-256'; x: string; y: string } {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('SD-JWT holder key must be a P-256 EC public JWK');
  }
  return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
}

/** Creates a local WebCrypto ES256 SdJwtSigner (symmetric with createLocalWebCryptoMdocSigner). */
export function createLocalWebCryptoSdJwtSigner(
  issuerDid: string,
  privateJwk: JsonWebKey,
  kid = `${issuerDid}#root`,
): SdJwtSigner {
  let cachedKey: Promise<CryptoKey> | null = null;
  const getKey = () => {
    if (!cachedKey) {
      cachedKey = crypto.subtle.importKey(
        'jwk',
        privateJwk,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['sign'],
      );
    }
    return cachedKey;
  };
  return {
    issuerDid,
    kid,
    async signEs256(signingInputUtf8: Uint8Array): Promise<Uint8Array> {
      const key = await getKey();
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        toArrayBuffer(signingInputUtf8),
      );
      return new Uint8Array(sig);
    },
  };
}

function findSdJwtTemplate(roster: Roster, templateId: string): CredentialTemplate {
  const tpl = roster.credential_templates.find((t) => t.template_id === templateId);
  if (!tpl) throw new Error(`Unknown credential template: ${templateId}`);
  if (!tpl.formats.includes('dc+sd-jwt') || !tpl.sd_jwt) {
    throw new Error(`Template ${templateId} is not configured for dc+sd-jwt`);
  }
  return tpl;
}

/** Issues an RFC 9901 SD-JWT VC (`dc+sd-jwt`) with selective disclosure and holder P-256 `cnf.jwk` binding. */
export async function issueSdJwtFromRosterEntry(
  signer: SdJwtSigner,
  params: IssueForRosterEntryParams & { alwaysDisclosedClaims?: readonly string[] },
): Promise<IssuedSdJwtResult> {
  const template = findSdJwtTemplate(params.roster, params.templateId);
  const spec = template.sd_jwt!;
  if (params.entry.status === 'removed' || template.auto_revoke_on_statuses.includes(params.entry.status)) {
    throw new Error(`Cannot issue credential for roster entry in status: ${params.entry.status}`);
  }

  const nowMs = params.nowMs ?? Date.now();
  const iat = Math.floor(nowMs / 1000);
  const exp = iat + spec.validity_days * 86_400;

  const claims = new Map<string, unknown>();
  const disclosures = new Map<string, string>();
  const alwaysDisclosed = new Set(params.alwaysDisclosedClaims ?? []);
  const publicClaims = new Map<string, unknown>();
  const reserved = new Set([
    'iss', 'sub', 'aud', 'iat', 'exp', 'nbf', 'jti', 'vct', 'vct#integrity', 'cnf', 'status',
    'roster_id', 'entry_id', '_sd_alg', '_sd', '...', '__proto__', 'constructor', 'prototype',
  ]);
  const sdDigests: string[] = [];

  for (const [claimName, fieldId] of Object.entries(spec.claim_map)) {
    if (!Object.hasOwn(params.entry.general_values, fieldId)) continue;
    const value = params.entry.general_values[fieldId];
    if (reserved.has(claimName)) throw new Error(`Reserved SD-JWT claim: ${claimName}`);
    claims.set(claimName, value);
    if (alwaysDisclosed.has(claimName)) {
      publicClaims.set(claimName, value);
      continue;
    }
    const salt = base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
    const disclosure = base64UrlEncode(textEncoder.encode(JSON.stringify([salt, claimName, value])));
    disclosures.set(claimName, disclosure);
    sdDigests.push(await sha256Base64Url(disclosure));
  }

  const header = {
    alg: 'ES256',
    typ: 'dc+sd-jwt',
    kid: signer.kid,
  };
  const payload: Record<string, unknown> = {
    ...Object.fromEntries(publicClaims),
    iss: signer.issuerDid,
    vct: spec.vct,
    iat,
    exp,
    _sd_alg: 'sha-256',
    _sd: sdDigests,
    roster_id: params.roster.roster_id,
    entry_id: params.entry.entry_id,
    cnf: { jwk: canonicalHolderP256Jwk(params.holderPublicJwk) },
  };
  if (template.status_list_url && params.statusListIndex !== undefined) {
    if (!Number.isSafeInteger(params.statusListIndex) || params.statusListIndex < 0) {
      throw new Error('Invalid statusListIndex');
    }
    payload.status = {
      status_list: {
        idx: params.statusListIndex,
        uri: template.status_list_url,
      },
    };
  }

  const headerPart = base64UrlEncode(textEncoder.encode(JSON.stringify(header)));
  const payloadPart = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const signingInput = `${headerPart}.${payloadPart}`;
  const sigBytes = await signer.signEs256(textEncoder.encode(signingInput));
  const issuerJwt = `${signingInput}.${base64UrlEncode(sigBytes)}`;

  const discList = [...disclosures.values()];
  const sdJwtCompact = `${issuerJwt}~${discList.join('~')}${discList.length ? '~' : ''}`;

  const credentialId = params.credentialId ?? randomId('sdjwt');
  const issuedAt = iat * 1000;
  const expiresAt = exp * 1000;
  const credentialRef: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'> = {
    credential_id: credentialId,
    template_id: template.template_id,
    format: 'dc+sd-jwt',
    issued_at: issuedAt,
    expires_at: expiresAt,
    ...(template.status_list_url && params.statusListIndex !== undefined
      ? { status_list_url: template.status_list_url, status_list_index: params.statusListIndex }
      : {}),
  };

  return {
    credentialId,
    templateId: template.template_id,
    format: 'dc+sd-jwt',
    vct: spec.vct,
    claims: Object.fromEntries(claims),
    sdJwtCompact,
    disclosures: Object.fromEntries(disclosures),
    issuedAt,
    expiresAt,
    statusListUrl: template.status_list_url,
    statusListIndex: params.statusListIndex,
    credentialRef,
  };
}

export function createSdJwtIssuerAdapter(signer: SdJwtSigner): CredentialIssuerAdapter<IssuedSdJwtResult> {
  return {
    format: 'dc+sd-jwt',
    issueForRosterEntry: (params) => issueSdJwtFromRosterEntry(signer, params),
  };
}

/**
 * Creates a holder-bound selective disclosure SD-JWT presentation (`<jwt>~<selected_disclosures>~<kb+jwt>`)
 * verifiable by `worker/vc-verifier.ts::verifySdJwtCredential`.
 */
export async function createSdJwtPresentation(params: {
  issued: IssuedSdJwtResult;
  discloseClaims: readonly string[];
  holderPrivateJwk: JsonWebKey;
  aud: string;
  nonce: string;
  iat?: number;
}): Promise<string> {
  const issuerJwt = params.issued.sdJwtCompact.split('~')[0];
  const selected = params.discloseClaims
    .filter((name) => Object.hasOwn(params.issued.disclosures, name))
    .map((name) => params.issued.disclosures[name]);
  const sdJwtWithoutKb = `${issuerJwt}~${selected.join('~')}${selected.length ? '~' : ''}`;
  const sdHash = await sha256Base64Url(sdJwtWithoutKb);

  const kbHeader = base64UrlEncode(textEncoder.encode(JSON.stringify({ alg: 'ES256', typ: 'kb+jwt' })));
  const kbPayload = base64UrlEncode(textEncoder.encode(JSON.stringify({
    aud: params.aud,
    nonce: params.nonce,
    iat: params.iat ?? Math.floor(Date.now() / 1000),
    sd_hash: sdHash,
  })));
  const kbInput = `${kbHeader}.${kbPayload}`;
  const key = await crypto.subtle.importKey(
    'jwk',
    params.holderPrivateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(textEncoder.encode(kbInput))),
  );
  return `${sdJwtWithoutKb}${kbInput}.${base64UrlEncode(sig)}`;
}

/** Wraps an issued SD-JWT VC into an E2EE Send envelope addressed to the roster entry's reply manifest. */
export async function sealSdJwtCredentialForRosterEntry(params: {
  senderSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  recipientManifest: EndpointManifest;
  rosterId: string;
  entryId: string;
  issued: IssuedSdJwtResult;
}): Promise<string> {
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: params.senderSigning.privateJwk,
    senderPublicJwk: params.senderSigning.publicJwk,
    recipientManifest: params.recipientManifest,
    docId: `${params.rosterId}:${params.entryId}:sdjwt`,
    contentType: SD_JWT_VC_CONTENT_TYPE,
    payload: {
      roster_id: params.rosterId,
      entry_id: params.entryId,
      credential_id: params.issued.credentialId,
      format: 'dc+sd-jwt',
      vct: params.issued.vct,
      sd_jwt: params.issued.sdJwtCompact,
    },
  });
  return sealed.envelope;
}
