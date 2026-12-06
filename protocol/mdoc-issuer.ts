// SPDX-License-Identifier: MIT OR Apache-2.0
// M3: Roster-driven ISO 18013-5 mdoc issuance (with MdocSigner abstraction and
// SD-JWT extensible CredentialIssuerAdapter), OID4VCI 1.0 Pre-Authorized Offer,
// RFC 9901 Token Status List CWT minting/verification, and check-in verification loop.

import { base64UrlDecode, base64UrlEncode, toArrayBuffer } from './cose-envelope.js';
import {
  sealDeliveryEnvelope,
  type DeliverySigningPrivateJwk,
  type DeliverySigningPublicJwk,
  type EndpointManifest,
} from './delivery-envelope.js';
import {
  CborTag,
  encodeMdocCbor,
  verifyIssuedMdoc,
  verifyMdocStatusCwt,
  type VerifiedMdocDocument,
} from './oid4vp-mdoc.js';
import {
  createSignedRosterEvent,
  listCredentialsRequiringRevocation,
  type CredentialTemplate,
  type IssuedCredentialRef,
  type Roster,
  type RosterEntry,
  type SignedRosterEvent,
} from './roster.js';

export const OID4VCI_OFFER_CONTENT_TYPE = 'application/vnd.sorane.oid4vci-offer-v1+json';
export const STATUS_LIST_CONTENT_TYPE = 'application/statuslist+cwt';
const COSE_HEADER_ALG = 1;
const COSE_HEADER_CONTENT_TYPE = 16;
const COSE_HEADER_X5CHAIN = 33;
const COSE_ALG_ES256 = -7;
const STATUS_LIST_CBOR_CTY = 279;

/** Pluggable Document Signer interface (local WebCrypto key initially; external KMS/HSM/Issuer server later). */
export interface MdocSigner {
  readonly x5chainDer: readonly Uint8Array[];
  signEs256(sigStructure: Uint8Array): Promise<Uint8Array>;
}

/** Format-agnostic issuance adapter interface (mso_mdoc implemented first; dc+sd-jwt extensible). */
export interface CredentialIssuerAdapter<TIssued = IssuedMdocResult> {
  readonly format: 'mso_mdoc' | 'dc+sd-jwt';
  issueForRosterEntry(params: IssueForRosterEntryParams): Promise<TIssued>;
}

export interface IssueForRosterEntryParams {
  roster: Roster;
  entry: RosterEntry;
  templateId: string;
  holderPublicJwk: JsonWebKey;
  statusListIndex?: number;
  nowMs?: number;
  credentialId?: string;
}

export interface IssuedMdocResult {
  credentialId: string;
  templateId: string;
  format: 'mso_mdoc';
  docType: string;
  namespace: string;
  claims: Record<string, unknown>;
  issuerSignedCbor: Uint8Array;
  issuerSignedBase64Url: string;
  issuedAt: number; // unix ms
  expiresAt: number; // unix ms
  statusListUrl?: string;
  statusListIndex?: number;
  credentialRef: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'>;
}

export interface Oid4vciPreAuthorizedOffer {
  credential_issuer: string;
  credential_configuration_ids: string[];
  grants: {
    'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
      'pre-authorized_code': string;
      tx_code?: {
        input_mode: 'numeric' | 'text';
        length?: number;
        description?: string;
      };
    };
  };
}

function randomId(prefix: string): string {
  return `${prefix}_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(12)))}`;
}

function p256JwkToCoseKey(jwk: JsonWebKey): Map<number, unknown> {
  if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
    throw new Error('Holder device key must be a P-256 EC public JWK');
  }
  const x = base64UrlDecode(jwk.x);
  const y = base64UrlDecode(jwk.y);
  if (x.length !== 32 || y.length !== 32) {
    throw new Error('Invalid P-256 coordinate lengths');
  }
  return new Map<number, unknown>([
    [1, 2], // kty: EC2
    [-1, 1], // crv: P-256
    [-2, x],
    [-3, y],
  ]);
}

async function signCoseSign1WithSigner(
  signer: MdocSigner,
  protectedMap: Map<number, unknown>,
  unprotectedMap: Map<number, unknown>,
  payload: Uint8Array,
): Promise<CborTag> {
  const protBytes = encodeMdocCbor(protectedMap);
  const sigStructure = encodeMdocCbor(['Signature1', protBytes, new Uint8Array(0), payload]);
  const sig = await signer.signEs256(sigStructure);
  if (sig.length !== 64) {
    throw new Error(`MdocSigner returned invalid ES256 signature length: ${sig.length}`);
  }
  return new CborTag(18, [protBytes, unprotectedMap, payload, sig]);
}

/** Creates a local WebCrypto ES256 MdocSigner (for evaluation, CLI, and offline field issuance). */
export function createLocalWebCryptoMdocSigner(
  privateJwk: JsonWebKey,
  x5chainDer: readonly Uint8Array[],
): MdocSigner {
  if (!x5chainDer.length) {
    throw new Error('MdocSigner requires at least one X.509 Document Signer certificate in x5chainDer');
  }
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
    x5chainDer: [...x5chainDer],
    async signEs256(sigStructure: Uint8Array): Promise<Uint8Array> {
      const key = await getKey();
      const sig = await crypto.subtle.sign(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        toArrayBuffer(sigStructure),
      );
      return new Uint8Array(sig);
    },
  };
}

function findTemplate(roster: Roster, templateId: string): CredentialTemplate {
  const tpl = roster.credential_templates.find((t) => t.template_id === templateId);
  if (!tpl) throw new Error(`Unknown credential template: ${templateId}`);
  return tpl;
}

export function extractMdocClaimsFromRosterEntry(
  roster: Roster,
  entry: RosterEntry,
  templateId: string,
): { template: CredentialTemplate; docType: string; namespace: string; claims: Record<string, unknown> } {
  const template = findTemplate(roster, templateId);
  if (!template.formats.includes('mso_mdoc') || !template.mdoc) {
    throw new Error(`Template ${templateId} is not configured for mso_mdoc`);
  }
  if (entry.status === 'removed' || template.auto_revoke_on_statuses.includes(entry.status)) {
    throw new Error(`Cannot issue credential for roster entry in status: ${entry.status}`);
  }
  const claims: Record<string, unknown> = {
    roster_id: roster.roster_id,
    entry_id: entry.entry_id,
  };
  for (const [elementId, fieldId] of Object.entries(template.mdoc.claim_map)) {
    if (Object.hasOwn(entry.general_values, fieldId)) {
      claims[elementId] = entry.general_values[fieldId];
    }
  }
  return {
    template,
    docType: template.mdoc.doctype,
    namespace: template.mdoc.namespace,
    claims,
  };
}

/** Issues an ISO 18013-5 mdoc IssuerSigned credential bound to the holder's P-256 device key. */
export async function issueMdocFromRosterEntry(
  signer: MdocSigner,
  params: IssueForRosterEntryParams,
): Promise<IssuedMdocResult> {
  const { template, docType, namespace, claims } = extractMdocClaimsFromRosterEntry(
    params.roster,
    params.entry,
    params.templateId,
  );
  const mdocSpec = template.mdoc!;
  const nowMs = params.nowMs ?? Date.now();
  const validFromDate = new Date(Math.floor(nowMs / 1000) * 1000);
  const validUntilDate = new Date(validFromDate.getTime() + mdocSpec.validity_days * 86_400_000);
  const validFrom = validFromDate.toISOString().replace(/\.\d{3}Z$/, 'Z');
  const validUntil = validUntilDate.toISOString().replace(/\.\d{3}Z$/, 'Z');

  const taggedItems: CborTag[] = [];
  const nsDigests = new Map<number, Uint8Array>();
  let digestId = 0;

  for (const [elementIdentifier, elementValue] of Object.entries(claims)) {
    const itemMap = new Map<string, unknown>([
      ['digestID', digestId],
      ['random', crypto.getRandomValues(new Uint8Array(16))],
      ['elementIdentifier', elementIdentifier],
      ['elementValue', elementValue],
    ]);
    const itemTagged = new CborTag(24, encodeMdocCbor(itemMap));
    const itemDigest = new Uint8Array(
      await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor(itemTagged))),
    );
    taggedItems.push(itemTagged);
    nsDigests.set(digestId, itemDigest);
    digestId++;
  }

  const msoMap = new Map<string, unknown>([
    ['version', '1.0'],
    ['digestAlgorithm', 'SHA-256'],
    ['valueDigests', new Map<string, unknown>([[namespace, nsDigests]])],
    ['deviceKeyInfo', new Map<string, unknown>([['deviceKey', p256JwkToCoseKey(params.holderPublicJwk)]])],
    ['docType', docType],
    [
      'validityInfo',
      new Map<string, unknown>([
        ['signed', new CborTag(0, validFrom)],
        ['validFrom', new CborTag(0, validFrom)],
        ['validUntil', new CborTag(0, validUntil)],
      ]),
    ],
  ]);

  if (template.status_list_url && params.statusListIndex !== undefined) {
    if (!Number.isSafeInteger(params.statusListIndex) || params.statusListIndex < 0) {
      throw new Error('Invalid statusListIndex');
    }
    msoMap.set(
      'status',
      new Map<string, unknown>([
        [
          'status_list',
          new Map<string, unknown>([
            ['idx', params.statusListIndex],
            ['uri', template.status_list_url],
          ]),
        ],
      ]),
    );
  }

  const msoTaggedBytes = encodeMdocCbor(new CborTag(24, encodeMdocCbor(msoMap)));
  const x5Value = signer.x5chainDer.length === 1 ? signer.x5chainDer[0] : [...signer.x5chainDer];
  const issuerAuth = await signCoseSign1WithSigner(
    signer,
    new Map<number, unknown>([[COSE_HEADER_ALG, COSE_ALG_ES256]]),
    new Map<number, unknown>([[COSE_HEADER_X5CHAIN, x5Value]]),
    msoTaggedBytes,
  );

  const issuerSigned = new Map<string, unknown>([
    ['nameSpaces', new Map<string, unknown>([[namespace, taggedItems]])],
    ['issuerAuth', issuerAuth],
  ]);
  const issuerSignedCbor = encodeMdocCbor(issuerSigned);
  const credentialId = params.credentialId ?? randomId('mdoc');
  const issuedAt = validFromDate.getTime();
  const expiresAt = validUntilDate.getTime();

  const credentialRef: Omit<IssuedCredentialRef, 'status' | 'revoked_at' | 'revocation_reason'> = {
    credential_id: credentialId,
    template_id: template.template_id,
    format: 'mso_mdoc',
    issued_at: issuedAt,
    expires_at: expiresAt,
    ...(template.status_list_url && params.statusListIndex !== undefined
      ? { status_list_url: template.status_list_url, status_list_index: params.statusListIndex }
      : {}),
  };

  return {
    credentialId,
    templateId: template.template_id,
    format: 'mso_mdoc',
    docType,
    namespace,
    claims,
    issuerSignedCbor,
    issuerSignedBase64Url: base64UrlEncode(issuerSignedCbor),
    issuedAt,
    expiresAt,
    statusListUrl: template.status_list_url,
    statusListIndex: params.statusListIndex,
    credentialRef,
  };
}

export function createMdocIssuerAdapter(signer: MdocSigner): CredentialIssuerAdapter<IssuedMdocResult> {
  return {
    format: 'mso_mdoc',
    issueForRosterEntry: (params) => issueMdocFromRosterEntry(signer, params),
  };
}

/** Creates an OpenID4VCI 1.0 Pre-Authorized Code Credential Offer and deep-link URI. */
export function createOid4vciPreAuthorizedOffer(params: {
  credentialIssuerUrl: string;
  configurationId: string;
  preAuthorizedCode?: string;
  requireTxCode?: boolean;
  txCodeDescription?: string;
}): { offer: Oid4vciPreAuthorizedOffer; uri: string; preAuthorizedCode: string } {
  const preAuthorizedCode = params.preAuthorizedCode ?? base64UrlEncode(crypto.getRandomValues(new Uint8Array(24)));
  const offer: Oid4vciPreAuthorizedOffer = {
    credential_issuer: params.credentialIssuerUrl,
    credential_configuration_ids: [params.configurationId],
    grants: {
      'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
        'pre-authorized_code': preAuthorizedCode,
        ...(params.requireTxCode
          ? {
              tx_code: {
                input_mode: 'numeric',
                length: 6,
                description: params.txCodeDescription ?? '受付で案内された 6 桁の確認コードを入力してください',
              },
            }
          : {}),
      },
    },
  };
  const uri = `openid-credential-offer://?credential_offer=${encodeURIComponent(JSON.stringify(offer))}`;
  return { offer, uri, preAuthorizedCode };
}

/** Wraps an OID4VCI Credential Offer (or offline mdoc) into an E2EE Send envelope addressed to the roster entry's reply manifest. */
export async function sealCredentialOfferForRosterEntry(params: {
  senderSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  recipientManifest: EndpointManifest;
  rosterId: string;
  entryId: string;
  offer: Oid4vciPreAuthorizedOffer;
  offerUri: string;
  credentialId?: string;
}): Promise<string> {
  const sealed = await sealDeliveryEnvelope({
    senderPrivateJwk: params.senderSigning.privateJwk,
    senderPublicJwk: params.senderSigning.publicJwk,
    recipientManifest: params.recipientManifest,
    docId: `${params.rosterId}:${params.entryId}:offer`,
    contentType: OID4VCI_OFFER_CONTENT_TYPE,
    payload: {
      roster_id: params.rosterId,
      entry_id: params.entryId,
      credential_id: params.credentialId,
      credential_offer: params.offer,
      credential_offer_uri: params.offerUri,
    },
  });
  return sealed.envelope;
}

async function zlibCompress(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(bytes)]).stream().pipeThrough(new CompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

async function zlibDecompress(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([toArrayBuffer(bytes)]).stream().pipeThrough(new DecompressionStream('deflate'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

/**
 * Builds and signs an RFC 9901 / OIDF HAIP Token Status List CWT (`application/statuslist+cwt`)
 * reflecting both explicitly revoked credentials and entries that entered `auto_revoke_on_statuses`.
 */
export async function buildRosterStatusListCwt(params: {
  signer: MdocSigner;
  roster: Roster;
  entries: readonly RosterEntry[];
  statusListUrl: string;
  minCapacity?: number;
  nowSec?: number;
  ttlSec?: number;
}): Promise<{ cwt: Uint8Array; revokedIndices: number[]; capacity: number }> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlSec = params.ttlSec ?? 3600;

  const autoDue = new Set(
    listCredentialsRequiringRevocation(params.roster, params.entries)
      .map((item) => item.credential.credential_id),
  );

  const revokedIndices = new Set<number>();
  let maxIndex = Math.max(0, (params.minCapacity ?? 64) - 1);

  for (const entry of params.entries) {
    for (const cred of entry.issued_credentials) {
      if (cred.status_list_url !== params.statusListUrl || cred.status_list_index === undefined) continue;
      if (cred.status_list_index > maxIndex) maxIndex = cred.status_list_index;
      if (cred.status === 'revoked' || autoDue.has(cred.credential_id)) {
        revokedIndices.add(cred.status_list_index);
      }
    }
  }

  const byteLen = Math.max(8, Math.ceil((maxIndex + 1) / 8));
  const bitstring = new Uint8Array(byteLen);
  for (const idx of revokedIndices) {
    const bytePos = Math.floor(idx / 8);
    const bitShift = idx % 8;
    bitstring[bytePos] |= 1 << bitShift;
  }

  const compressed = await zlibCompress(bitstring);
  const claims = new Map<number, unknown>([
    [2, params.statusListUrl], // sub
    [4, nowSec + ttlSec], // exp
    [6, nowSec], // iat
    [
      65533,
      new Map<string, unknown>([
        ['bits', 1],
        ['lst', compressed],
      ]),
    ],
  ]);

  const x5Value = params.signer.x5chainDer.length === 1
    ? params.signer.x5chainDer[0]
    : [...params.signer.x5chainDer];
  const cwtTag = await signCoseSign1WithSigner(
    params.signer,
    new Map<number, unknown>([
      [COSE_HEADER_ALG, COSE_ALG_ES256],
      [COSE_HEADER_CONTENT_TYPE, STATUS_LIST_CBOR_CTY],
      [COSE_HEADER_X5CHAIN, x5Value],
    ]),
    new Map<number, unknown>(),
    encodeMdocCbor(claims),
  );

  return {
    cwt: encodeMdocCbor(cwtTag),
    revokedIndices: [...revokedIndices].sort((a, b) => a - b),
    capacity: byteLen * 8,
  };
}

/** Verifies a Token Status List CWT against the IACA root and returns whether `statusIndex` is active (0) or revoked (1). */
export async function checkStatusListCwt(params: {
  cwt: Uint8Array;
  expectedStatusListUrl: string;
  statusIndex: number;
  iacaRootDer: Uint8Array;
  nowSec?: number;
}): Promise<{ valid: boolean; statusValue: number }> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const claims = await verifyMdocStatusCwt(params.cwt, STATUS_LIST_CONTENT_TYPE, params.iacaRootDer, nowSec);
  if (claims.get(2) !== params.expectedStatusListUrl) {
    throw new Error('Status list CWT subject URI mismatch');
  }
  const exp = claims.get(4);
  const iat = claims.get(6);
  if (typeof exp !== 'number' || exp <= nowSec || typeof iat !== 'number' || iat > nowSec + 30) {
    throw new Error('Status list CWT timestamp invalid or expired');
  }
  const sl = claims.get(65533);
  if (!(sl instanceof Map)) throw new Error('Missing status_list claim');
  const bits = sl.get('bits');
  const compressed = sl.get('lst');
  if (bits !== 1 || !(compressed instanceof Uint8Array)) {
    throw new Error('Unsupported status_list format');
  }
  const bitstring = await zlibDecompress(compressed);
  const bytePos = Math.floor(params.statusIndex / 8);
  const bitShift = params.statusIndex % 8;
  if (bytePos >= bitstring.length) {
    throw new Error('Status list index out of range');
  }
  const statusValue = (bitstring[bytePos] >> bitShift) & 1;
  return { valid: statusValue === 0, statusValue };
}

/**
 * Closed-loop field check-in verifier: verifies an issued mdoc against IACA roots and optional
 * Token Status List CWT, matches it to a RosterEntry, and emits a signed `entry.checkin` RosterEvent.
 */
export async function verifyMdocAndCreateCheckinEvent(params: {
  roster: Roster;
  entries: readonly RosterEntry[];
  templateId: string;
  issuerSignedCbor: Uint8Array;
  iacaRootsDer: Uint8Array[];
  statusListCwt?: Uint8Array;
  actorSigning: { privateJwk: DeliverySigningPrivateJwk; publicJwk: DeliverySigningPublicJwk };
  checkinKind?: string;
  note?: string;
  nowSec?: number;
}): Promise<{ verifiedDoc: VerifiedMdocDocument; entry: RosterEntry; checkinEvent: SignedRosterEvent }> {
  const nowSec = params.nowSec ?? Math.floor(Date.now() / 1000);
  const template = findTemplate(params.roster, params.templateId);
  if (!template.mdoc) throw new Error(`Template ${params.templateId} has no mdoc spec`);

  const verifiedDoc = await verifyIssuedMdoc(
    params.issuerSignedCbor,
    template.mdoc.doctype,
    params.iacaRootsDer,
    nowSec,
  );

  // Check revocation via Token Status List CWT when present
  const statusMap = verifiedDoc.status instanceof Map ? verifiedDoc.status.get('status_list') : undefined;
  if (statusMap instanceof Map) {
    const uri = statusMap.get('uri');
    const idx = statusMap.get('idx');
    if (typeof uri === 'string' && typeof idx === 'number') {
      if (!params.statusListCwt) {
        throw new Error('mdoc carries a status_list reference but no statusListCwt was provided');
      }
      const statusCheck = await checkStatusListCwt({
        cwt: params.statusListCwt,
        expectedStatusListUrl: uri,
        statusIndex: idx,
        iacaRootDer: params.iacaRootsDer[0],
        nowSec,
      });
      if (!statusCheck.valid) {
        throw new Error('Presented mdoc credential has been revoked');
      }
    }
  }

  const nsClaims = verifiedDoc.claims[template.mdoc.namespace] ?? {};
  const entryId = nsClaims.entry_id;
  if (typeof entryId !== 'string' || !entryId) {
    throw new Error('Verified mdoc does not carry a roster entry_id claim');
  }
  const entry = params.entries.find((e) => e.entry_id === entryId && e.status !== 'removed');
  if (!entry) {
    throw new Error(`No active roster entry found for entry_id: ${entryId}`);
  }

  const matchedCred = entry.issued_credentials.find(
    (c) => c.template_id === template.template_id && c.status === 'active',
  );
  const checkinEvent = await createSignedRosterEvent({
    rosterId: params.roster.roster_id,
    entryId: entry.entry_id,
    actorSigning: params.actorSigning,
    hlc: nowSec * 1000,
    body: {
      kind: 'entry.checkin',
      checkin: {
        checkin_id: randomId('chk'),
        kind: params.checkinKind ?? 'mdoc_checkin',
        recorded_at: nowSec * 1000,
        actor_did: params.actorSigning.publicJwk ? (await import('./delivery-envelope.js')).didJwkFromPublicJwk(params.actorSigning.publicJwk) : '',
        ...(params.note ? { note: params.note } : {}),
        ...(matchedCred ? { verified_credential_id: matchedCred.credential_id } : {}),
      },
    },
  });

  return { verifiedDoc, entry, checkinEvent };
}
