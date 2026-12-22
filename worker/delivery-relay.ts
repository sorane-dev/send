// SPDX-License-Identifier: MIT OR Apache-2.0
// Portable, zero-knowledge Distributed Document Delivery v2 relay core.
// Uses only Web Standard APIs (Request/Response/crypto.subtle) so it runs identically
// on Cloudflare Workers, Firebase Cloud Functions, or Government Cloud containers.

import { COMPAT_DEFAULT_PROFILE, GOV_PQC_2027_PROFILE, toAgilityPolicy } from '../protocol/ds5x1-profile.js';
import { ONLINE_FORM_API, ONLINE_FORM_TOKEN_MAX_BYTES, onlineFormDigest, parseOnlineFormId } from '../protocol/online-form-link.js';
import { ONLINE_FORM_TTL_MS, type OnlineFormStore } from './online-forms.js';
import {
  CryptoAlgorithmTelemetry,
  DEFAULT_AGILITY_POLICY,
  DEFAULT_EXTERNAL_STANDARD_DEPENDENCIES,
  canMintState,
  effectiveAlgorithmState,
  parseAgilityPolicy,
  type AgilityPolicy,
} from '../protocol/crypto-agility.js';
import { generateSigningKeyPair, hasOnlyPqcRecipientWraps } from '../protocol/delivery-envelope.js';
import {
  base64UrlDecodeBytes,
  canonicalPublicP256Jwk,
  didJwkFromPublicJwk,
  keyHashFromDid,
  publicJwkFromDidJwk,
  sha256HexBytes,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
  type EndpointManifest,
  type KeySuccessionCert,
  type P256PublicJwk,
} from '../protocol/delivery-verify.js';
import {
  computeEffectiveScopes,
  verifyAgentDelegationCredential,
  type AgentDelegationCredential,
  type DelegationScope,
} from '../protocol/agent-delegation.js';
import {
  corporateAliasKey,
  normalizeJapaneseCorporateNumber,
  parseCorporateAliasKey,
  type TrustLevel,
} from '../protocol/alias-normalization.js';
import {
  createMemoryCryptoAuditCollector,
  extractAlgFromDidJwk,
  type CryptoAuditCollector,
  type CryptoAuditEvent,
} from './crypto-audit.js';
import {
  fetchGitAccountProfile,
  type FetchLike,
  type GitProviderKind,
} from './git-provider.js';
import {
  verifyOidcIdToken,
  type OidcJwks,
  type OidcProviderKind,
  type VerifiedOidcIdentity,
} from './oidc-provider.js';
import {
  beginOidcRegistration,
  exchangeOidcRegistrationCode,
  oidcRegistrationChallengeScope,
  oidcRegistrationConfigFromEnv,
  oidcRegistrationResult,
  readOidcRegistration,
  OIDC_REGISTRATION_PATH,
  OIDC_REGISTRATION_TTL_MS,
  type OidcRegistrationConfig,
} from './oidc-registration.js';
import {
  accountSignalTakesPrecedence, parseSsfReceiverConfig, receiveSsfPush, SSF_PUSH_PATH,
  type OidcAccountSignal, type OidcAccountSignalStore, type SsfReceiverConfig,
} from './shared-signals.js';
import {
  evaluateOrganizationAlias, organizationAliasEvaluation,
  type OidcAliasAuthzenConfig, type OrganizationAliasDecision,
} from './oidc-alias-authzen.js';
import {
  extractTenantDomainsAndIssuers,
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  verifyAliasVcAttestation,
  verifyTenantBearerJwt,
  type TenantJwtReplayCache,
  type TrustedIssuerJwksMap,
} from './vc-verifier.js';
export type { TenantJwtReplayCache } from './vc-verifier.js';
import { isAllowedNotificationEndpoint } from './https-endpoint.js';
export { isSafeHttpsEndpointUrl } from './https-endpoint.js';
import { configureCustomStorage, maintainCustomUpload, SHARED_FILE_BYTES, STORAGE_ID, storageProfileSummary,
  type CustomStorage, type CustomUpload, type StorageRecordStore } from './custom-storage.js';
import { BodyTooLargeError, readBody, readJsonObject } from './request-body.js';
import {
  createMemoryDeliveryThreadStore,
  handleDeliveryThreadRoutes,
  type DeliveryThreadMessage,
  type DeliveryThreadMessageKind,
  type DeliveryThreadRecord,
  type DeliveryThreadStatus,
  type DeliveryThreadStore,
} from './delivery-threads.js';
import {
  buildStatementOfReasons,
  DEFAULT_ACCESS_LOG_TTL_MS,
  extractClientNetworkInfo,
  sealAccessNetworkInfo,
  sealAccessNetworkInfoWithPublicJwk,
  verifyAdminAuditChain,
  type AccessAuditEventType,
  type ComplianceTargetKind,
  type DeliveryComplianceStore,
  type SuspensionRecord,
} from './compliance.js';
import {
  verifyAbuseReport,
  type SignedAbuseReport,
} from '../protocol/abuse-report.js';
import {
  presignS3Url,
  s3PresignConfigFromEnv,
  signS3Request,
  type S3PresignConfig,
} from './s3-presign.js';
import {
  issueDeliveryReceiptCredential,
  verifyDeliveryReceiptCredential,
  type DeliveryReceiptCredential,
  type ReceiptSigningPrivateJwk,
  type RecipientReceiptSubject,
  type RelayDeliveryReceiptSubject,
  type SubmissionReceiptSubject,
} from '../protocol/delivery-receipt.js';
import {
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  canonicalPublicMlDsaJwk,
  type MlDsaPrivateJwk,
  type MlDsaPublicJwk,
} from '../protocol/ml-dsa.js';
import {
  dispatchZeroKnowledgeNotifications,
  NotificationStreamHub,
  type NotificationChannel,
  type NotificationSubscriptionRecord,
  type VapidConfig,
} from './notification-dispatcher.js';
import {
  githubAppOAuthConfigFromEnv,
  handleGitHubAppOAuthRequest,
  type GitHubAppOAuthConfig,
} from './github-oauth.js';

export {
  parseTrustedIssuerJwksEnv,
  parseTrustedIssuersEnv,
  createMemoryDeliveryThreadStore,
  s3PresignConfigFromEnv,
  NotificationStreamHub,
  type DeliveryThreadMessage,
  type DeliveryThreadMessageKind,
  type DeliveryThreadRecord,
  type DeliveryThreadStatus,
  type DeliveryThreadStore,
  type S3PresignConfig,
  type NotificationChannel,
  type NotificationSubscriptionRecord,
  type VapidConfig,
};

export interface DeliveryEnvelopeInput {
  envelope_id: string;
  envelope: string;
}

export interface DeliveryStoredEnvelope extends DeliveryEnvelopeInput {
  recipient_bucket: string;
  received_at: number;
}

export interface AccountBindingRecord {
  subject: string;
  provider: GitProviderKind | OidcProviderKind;
  host: string;
  username: string;
  display_name: string;
  org_domain?: string;
  did: string;
  key_hash: string;
  updated_at: number;
}

export interface AliasAttestation {
  kind: 'git_oauth' | 'oidc' | 'vc' | 'self_asserted';
  provider?: string;
  issuer?: string;
  subject?: string;
  format?: 'sd-jwt' | 'mdoc' | 'domain-linkage' | 'corp-registry' | 'jwt_vc';
  verified_at: number;
  verification_version?: 2;
  credential_digest?: string;
}

export interface AliasBindingRecord {
  alias_key: string;
  did: string;
  key_hash: string;
  trust_level: TrustLevel;
  display_name: string;
  org_domain?: string;
  tenant_id?: string;
  attestation: AliasAttestation;
  /** Verified issuer-local subject for account lifecycle processing. Kept out of public resolution. */
  oidc_subject?: string;
  updated_at: number;
}

export function canReplaceAlias(
  current: AliasBindingRecord | null | undefined,
  next: AliasBindingRecord,
  previous?: AliasBindingRecord,
): boolean {
  if (previous) {
    return current?.alias_key === next.alias_key && JSON.stringify(current) === JSON.stringify(previous);
  }
  if (!current) return true;
  if (current.did !== next.did) return false;
  if (current.trust_level !== 'self_asserted' && next.trust_level === 'self_asserted') return false;
  return !next.alias_key.startsWith('person:blind:') || current.tenant_id === next.tenant_id;
}

export interface DeliveryInboxCursor { receivedAt: number; envelopeId: string }
export const DELIVERY_INBOX_PAGE_SIZE = 8;

export interface DeliveryRelayStore {
  oidcAccountSignals?: OidcAccountSignalStore;
  putManifest(keyHash: string, manifest: EndpointManifest): Promise<'stored' | 'stale_seq'>;
  getManifest(keyHash: string): Promise<EndpointManifest | null>;
  bindAccount(record: AccountBindingRecord): Promise<void>;
  getAccountBinding(subject: string): Promise<AccountBindingRecord | null>;
  bindAlias(record: AliasBindingRecord, previous?: AliasBindingRecord): Promise<boolean>;
  getAliasBinding(aliasKey: string): Promise<AliasBindingRecord | null>;
  deleteAliasBinding(aliasKey: string, ownerDid: string): Promise<boolean>;
  putChallenge(nonce: string, recipientBucket: string, expiresAt: number): Promise<void>;
  consumeChallenge(nonce: string, recipientBucket: string, now: number): Promise<boolean>;
  putEnvelopes(
    recipientBucket: string,
    items: DeliveryEnvelopeInput[],
    now: number,
    verifiedSender?: boolean,
  ): Promise<{ accepted: string[]; duplicates: string[]; quotaExceeded?: boolean }>;
  listInbox(recipientBucket: string, since: number, cursor?: DeliveryInboxCursor): Promise<DeliveryStoredEnvelope[]>;
  hasEnvelope(recipientBucket: string, envelopeId: string): Promise<boolean>;
  getEnvelope?(recipientBucket: string, envelopeId: string): Promise<DeliveryStoredEnvelope | null>;
  ackEnvelopes(recipientBucket: string, envelopeIds: string[]): Promise<string[]>;
  pruneExpiredEnvelopes?(recipientBucket: string, cutoffMs: number): Promise<number>;
  deleteManifest?(keyHash: string): Promise<boolean>;
  forceDeleteAlias?(aliasKey: string): Promise<boolean>;
}

export interface BlobPutLimits {
  /** Most bytes one owner may hold, counting this blob. */
  maxOwnerBytes: number;
  /** Optional recipient buckets authorized by the uploader to delete this blob upon ack. */
  recipients?: string[];
  /** Optional expiration timestamp (epoch ms) after which the blob may be pruned. */
  expiresAt?: number;
  /** Nominal ciphertext part size for a multipart reservation with a fixed layout. */
  multipartPartBytes?: number;
  storageId?: string;
}

/**
 * - `stored`: new blob, owned by `owner`.
 * - `duplicate`: the blob already exists and `owner` owns it (same bytes, since ids are content hashes): nothing changes.
 * - `conflict`: the blob already exists under another owner.
 * - `quota`: storing it would take `owner` past `maxOwnerBytes`.
 * - `full`: the store's own ceiling (when it has one) is reached.
 * Implementations decide ownership with an exclusive create, and count quota with the new blob already reserved, so
 * concurrent uploads cannot both become owner or together pass the quota (they may both be refused instead).
 */
export type BlobPutOutcome = 'stored' | 'duplicate' | 'conflict' | 'quota' | 'full';

export interface DeliveryBlobMeta {
  owner: string;
  recipients: string[];
  sizeBytes: number;
  expiresAt?: number;
  /** Nominal ciphertext part size for a multipart reservation with a fixed layout. */
  multipartPartBytes?: number;
  storageId?: string;
}

export interface DeliveryBlobStore {
  put(blobId: string, bytes: Uint8Array, owner: string, limits: BlobPutLimits): Promise<BlobPutOutcome>;
  get(blobId: string): Promise<Uint8Array | null>;
  open?(blobId: string): Promise<ReadableStream<Uint8Array> | null>;
  /** Reserve quota and exclusive ownership for a direct S3 presigned upload without buffering bytes in the worker. */
  reserveBlob?(blobId: string, owner: string, sizeBytes: number, limits: BlobPutLimits): Promise<BlobPutOutcome>;
  /** Return ownership and recipient metadata for presigned download authorization. */
  getBlobMeta?(blobId: string): Promise<DeliveryBlobMeta | null>;
  /** Bucket of the key that uploaded the blob; null if missing or uploaded before owners were recorded. */
  ownerOf(blobId: string): Promise<string | null>;
  /** True if `bucket` (uploader or uploader-authorized recipient) may delete `blobId`. */
  canDelete?(blobId: string, bucket: string): Promise<boolean>;
  /** Reference-counted ACK for CC blobs: removes `bucket` from recipients and deletes only when empty or owner. */
  ackRecipient?(blobId: string, bucket: string): Promise<'deleted' | 'retained' | 'forbidden' | 'not_found'>;
  delete(blobId: string): Promise<boolean>;
  pruneExpired?(nowMs: number): Promise<number>;
}

const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const MAX_BATCH_ITEMS = 50;
export const MAX_COSE_BINARY_BYTES = 512 * 1024;
const MAX_ENVELOPE_CHARS = 700 * 1024;
const MAX_BLOB_BYTES = 25 * 1024 * 1024;
export const MAX_PRESIGN_BLOB_BYTES = 5 * 1024 ** 3;
const DEFAULT_MULTIPART_BLOB_BYTES = 5 * 1024 ** 4;
const MAX_MULTIPART_PARTS = 10_000;
const MAX_MULTIPART_BLOB_BYTES = MAX_MULTIPART_PARTS * MAX_PRESIGN_BLOB_BYTES;
const MAX_PRESIGN_PARTS_PER_REQUEST = 8;
// Per uploading key. Keys are free to mint, so this bounds one sender, not the store; the in-memory store has its own ceiling.
export const MAX_BLOB_BYTES_PER_KEY = 200 * 1024 * 1024;
export const MAX_SUBSCRIPTIONS_PER_BUCKET = 8;
const CHALLENGE_TTL_MS = 5 * 60 * 1000;
export const STREAM_AUTH_TTL_MS = CHALLENGE_TTL_MS;
export const DEFAULT_DELIVERY_TTL_MS = 30 * 24 * 60 * 60 * 1000;

const CORS_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET, POST, PUT, PATCH, DELETE, OPTIONS',
  'access-control-allow-headers':
    'content-type, authorization, x-delivery-did, x-delivery-nonce, x-delivery-sig, x-delivery-recipient-bucket, x-delivery-recipients, x-delivery-oid4vp, x-delivery-sender-alias, x-delivery-pow',
  'cache-control': 'no-store',
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
    },
  });
}

function randomNonceHex(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function timingSafeEqualStr(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function oidcSources(
  provider: OidcProviderKind,
  token: string,
  options: DeliveryRelayOptions,
): { acceptedIssuers?: string[]; jwks?: OidcJwks } | null {
  if (provider === 'google') return { jwks: options.oidcJwks };
  let issuer: unknown;
  try {
    issuer = JSON.parse(new TextDecoder().decode(base64UrlDecodeBytes(token.split('.')[1]))).iss;
  } catch {
    return null;
  }
  if (typeof issuer !== 'string' || !options.oidcIssuers?.[provider]?.includes(issuer)) return null;
  const keys = options.trustedIssuerJwks && Object.hasOwn(options.trustedIssuerJwks, issuer)
    ? options.trustedIssuerJwks[issuer] : undefined;
  if (!keys) return null;
  return { acceptedIssuers: [issuer], jwks: { keys: Array.isArray(keys) ? keys : [keys] } };
}

function auditProfileName(policy?: AgilityPolicy | string): string {
  if (policy === undefined) return 'compat-default';
  if (typeof policy !== 'string') return 'custom';
  const name = policy.trim().toLowerCase();
  if (name === 'default' || name === 'compat-default') return 'compat-default';
  if (name === 'cnsa2') return 'cnsa-2.0';
  return ['cnsa-2.0', 'gov-pqc-2027', 'es256-verify-only', 'sha2-kill-switch', 'sha2-verify-only',
    'aes-kill-switch'].includes(name) ? name : 'custom';
}

function parseRelayAgilityPolicy(policy: AgilityPolicy | string): AgilityPolicy {
  if (typeof policy === 'string') {
    const name = policy.trim().toLowerCase();
    if (name === GOV_PQC_2027_PROFILE.profile) return toAgilityPolicy(GOV_PQC_2027_PROFILE);
    if (name === COMPAT_DEFAULT_PROFILE.profile) return toAgilityPolicy(COMPAT_DEFAULT_PROFILE);
  }
  return parseAgilityPolicy(policy);
}

export function normalizeAliasKeyInput(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 256) return null;
  if (/^(?:gbizid|google|digital-auth|oidc):sub:/.test(trimmed)) {
    return /^[a-z-]+:sub:[A-Za-z0-9_-]+:[A-Za-z0-9_-]+$/.test(trimmed) ? trimmed : null;
  }
  if (trimmed.startsWith('local:')) {
    const name = trimmed.slice(6).trim().toLowerCase();
    return /^[a-z0-9._:-]{1,128}$/.test(name) ? 'local:' + name : null;
  }
  if (trimmed.startsWith('web:')) {
    const domain = trimmed.slice(4).trim().toLowerCase();
    return domain.includes('.') && /^[a-z0-9.-]+$/.test(domain) ? 'web:' + domain : null;
  }
  if (trimmed.startsWith('matrix:')) {
    const mxid = trimmed.slice(7).trim().toLowerCase();
    return /^@[a-z0-9._=-]+:[a-z0-9.:-]*\.[a-z0-9.:-]*$/.test(mxid) ? 'matrix:' + mxid : null;
  }
  if (trimmed.startsWith('github:')) {
    const login = trimmed.slice('github:'.length).trim().toLowerCase();
    return /^[a-z0-9._-]{1,64}$/.test(login) ? `github:${login}` : null;
  }
  if (trimmed.startsWith('gitlab:')) {
    const rest = trimmed.slice('gitlab:'.length).trim();
    const colon = rest.indexOf(':');
    if (colon <= 0) return null;
    const host = rest.slice(0, colon).trim().toLowerCase();
    const user = rest.slice(colon + 1).trim().toLowerCase();
    if (!/^[a-z0-9.-]{1,120}$/.test(host) || !/^[a-z0-9._-]{1,64}$/.test(user)) return null;
    return `gitlab:${host}:${user}`;
  }
  if (trimmed.startsWith('google:email:')) {
    const email = trimmed.slice('google:email:'.length).trim().toLowerCase();
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? `google:email:${email}` : null;
  }
  if (trimmed.startsWith('google:hd:')) {
    const domain = trimmed.slice('google:hd:'.length).trim().toLowerCase();
    return domain.includes('.') && /^[a-z0-9.-]{1,120}$/.test(domain) ? `google:hd:${domain}` : null;
  }
  if (trimmed.startsWith('corp:jp:')) {
    const parsed = parseCorporateAliasKey(trimmed);
    return parsed ? corporateAliasKey(parsed.corporateNumber, parsed.department) : null;
  }
  if (trimmed.startsWith('person:blind:')) {
    const hex = trimmed.slice('person:blind:'.length).trim().toLowerCase();
    return HEX_SHA256_RE.test(hex) ? `person:blind:${hex}` : null;
  }
  if (trimmed.startsWith('note:')) {
    const name = trimmed.slice('note:'.length);
    return name.length >= 1 && name.length <= 200 && !/\s/.test(name) ? trimmed : null;
  }
  return null;
}

function isOrganizationOidcAlias(alias: string): boolean {
  return alias.startsWith('corp:jp:') || alias.startsWith('google:hd:');
}

function gbizRoleError(identity: VerifiedOidcIdentity, alias: string): string | undefined {
  if (identity.provider !== 'gbizid') return;
  if (identity.accountType === 'entry') return 'gbizid_entry_not_allowed';
  if (identity.accountType === 'member' && !parseCorporateAliasKey(alias)?.department) {
    return 'gbizid_member_requires_department';
  }
  if (!identity.accountType && (identity.corporateNumber || alias.startsWith('corp:jp:'))) {
    return 'gbizid_account_type_required';
  }
}

async function organizationOidcAliasDecision(
  alias: string,
  identity: VerifiedOidcIdentity,
  options: DeliveryRelayOptions,
): Promise<OrganizationAliasDecision> {
  if (gbizRoleError(identity, alias)) return 'deny';
  let organizationAlias = isOrganizationOidcAlias(alias) ? alias : null;
  if (!organizationAlias && identity.provider === 'gbizid' && identity.corporateNumber) {
    organizationAlias = normalizeAliasKeyInput(`corp:jp:${identity.corporateNumber}`);
    if (!organizationAlias) return 'deny';
  }
  if (!organizationAlias) return 'allow';
  const issuer = identity.provider === 'google' && identity.issuer === 'accounts.google.com'
    ? 'https://accounts.google.com' : identity.issuer;
  const request = organizationAliasEvaluation(issuer, identity.sub, organizationAlias);
  const authzen = options.oidcAliasAuthzen;
  if (authzen === null) return 'unavailable';
  if (authzen?.aliases.has(request.resource.id)) {
    return evaluateOrganizationAlias(authzen, request, options.fetchImpl);
  }
  const { id, properties } = request.subject;
  if (options.oidcOrganizationAliasOwners?.get(request.resource.id)?.get(properties.issuer)?.has(id)) {
    return 'allow';
  }
  const parsedCorp = parseCorporateAliasKey(organizationAlias);
  if (parsedCorp?.department) {
    const parentAlias = `corp:jp:${parsedCorp.corporateNumber}`;
    if (options.oidcOrganizationAliasOwners?.get(parentAlias)?.get(properties.issuer)?.has(id)) {
      return 'allow';
    }
  }
  return 'deny';
}

function oidcAliasForIdentity(identity: VerifiedOidcIdentity, requested: string | null): string | null {
  if (requested?.startsWith('google:hd:')) {
    return identity.provider === 'google' && requested === `google:hd:${identity.orgDomain}` ? requested : null;
  }
  if (requested?.startsWith('corp:jp:')) {
    if (identity.provider === 'google' || !identity.corporateNumber) return null;
    try {
      const idCorp = normalizeJapaneseCorporateNumber(identity.corporateNumber);
      const parsedReq = parseCorporateAliasKey(requested);
      if (!parsedReq || parsedReq.corporateNumber !== idCorp) return null;
      return corporateAliasKey(parsedReq.corporateNumber, parsedReq.department);
    } catch {
      return null;
    }
  }
  const derived = normalizeAliasKeyInput(identity.provider === 'google' && identity.email
    ? `google:email:${identity.email}` : identity.subject);
  return requested && requested !== derived ? null : derived;
}

function parseOidcOrganizationAliasOwners(raw: unknown): DeliveryRelayOptions['oidcOrganizationAliasOwners'] {
  if (typeof raw !== 'string' || !raw.trim()) return undefined;
  try {
    const entries = JSON.parse(raw) as Record<string, Record<string, string[]>>;
    const owners = new Map<string, Map<string, Set<string>>>();
    for (const [alias, byIssuer] of Object.entries(entries)) {
      const canonical = normalizeAliasKeyInput(alias);
      if (!canonical || canonical !== alias || !isOrganizationOidcAlias(alias)) {
        return undefined;
      }
      const issuers = new Map<string, Set<string>>();
      for (const [issuer, subjects] of Object.entries(byIssuer)) {
        if (new URL(issuer).protocol !== 'https:' || !Array.isArray(subjects)
          || subjects.some((subject) => typeof subject !== 'string' || !subject)) {
          return undefined;
        }
        issuers.set(issuer, new Set(subjects));
      }
      owners.set(alias, issuers);
    }
    return owners;
  } catch {
    return undefined;
  }
}

function parseOidcAliasAuthzen(raw: unknown, token: unknown): DeliveryRelayOptions['oidcAliasAuthzen'] {
  if (raw === undefined) return undefined;
  if (typeof raw !== 'string' || typeof token !== 'string' || !/^[A-Za-z0-9._~+/-]+=*$/.test(token)) return null;
  try {
    const { endpoint, issuer, aliases } = JSON.parse(raw);
    if (typeof endpoint !== 'string' || typeof issuer !== 'string' || !Array.isArray(aliases) || aliases.length === 0
      || aliases.some((alias) => typeof alias !== 'string' || !isOrganizationOidcAlias(alias) || normalizeAliasKeyInput(alias) !== alias)) return null;
    for (const rawUrl of [endpoint, issuer]) {
      const url = new URL(rawUrl);
      if (url.protocol !== 'https:' || url.username || url.password || url.search || url.hash) return null;
    }
    return { endpoint, issuer, aliases: new Set<string>(aliases), token };
  } catch {
    return null;
  }
}

export function createMemoryDeliveryRelayStore(): DeliveryRelayStore {
  const manifests = new Map<string, EndpointManifest>();
  const accounts = new Map<string, AccountBindingRecord>();
  const aliases = new Map<string, AliasBindingRecord>();
  const oidcAccountSignals = new Map<string, OidcAccountSignal>();
  const challenges = new Map<string, { bucket: string; expiresAt: number }>();
  const inboxes = new Map<string, Map<string, DeliveryStoredEnvelope>>();
  const unverifiedEnvelopes = new Map<string, Set<string>>();

  return {
    oidcAccountSignals: {
      async getOidcAccountSignal(issuer, subject) {
        return oidcAccountSignals.get(JSON.stringify([issuer, subject]));
      },
      async recordOidcAccountSignal(issuer, subject, next) {
        const key = JSON.stringify([issuer, subject]);
        if (accountSignalTakesPrecedence(next, oidcAccountSignals.get(key))) oidcAccountSignals.set(key, next);
      },
    },
    async putManifest(keyHash, manifest) {
      const existing = manifests.get(keyHash);
      if (existing && manifest.seq <= existing.seq) {
        return 'stale_seq';
      }
      manifests.set(keyHash, manifest);
      return 'stored';
    },
    async getManifest(keyHash) {
      return manifests.get(keyHash) ?? null;
    },
    async bindAccount(record) {
      accounts.set(record.subject, record);
    },
    async getAccountBinding(subject) {
      return accounts.get(subject) ?? null;
    },
    async bindAlias(record, previous) {
      if (!canReplaceAlias(aliases.get(record.alias_key), record, previous)) return false;
      aliases.set(record.alias_key, record);
      return true;
    },
    async getAliasBinding(aliasKey) {
      return aliases.get(aliasKey) ?? null;
    },
    async deleteAliasBinding(aliasKey, ownerDid) {
      return aliases.get(aliasKey)?.did === ownerDid && aliases.delete(aliasKey);
    },
    async putChallenge(nonce, recipientBucket, expiresAt) {
      challenges.set(nonce, { bucket: recipientBucket, expiresAt });
    },
    async consumeChallenge(nonce, recipientBucket, now) {
      const entry = challenges.get(nonce);
      if (!entry || entry.bucket !== recipientBucket || entry.expiresAt <= now) return false;
      return challenges.delete(nonce);
    },
    async putEnvelopes(recipientBucket, items, now, verifiedSender = false) {
      let bucket = inboxes.get(recipientBucket);
      if (!bucket) {
        bucket = new Map();
        inboxes.set(recipientBucket, bucket);
      }
      let unverified = unverifiedEnvelopes.get(recipientBucket);
      if (!unverified) {
        unverified = new Set();
        unverifiedEnvelopes.set(recipientBucket, unverified);
      }
      const pending = new Map<string, DeliveryEnvelopeInput>();
      const duplicates: string[] = [];
      for (const item of items) {
        if (bucket.has(item.envelope_id) || pending.has(item.envelope_id)) {
          duplicates.push(item.envelope_id);
          continue;
        }
        pending.set(item.envelope_id, item);
      }
      if (bucket.size + pending.size > 256) {
        return { accepted: [], duplicates, quotaExceeded: true };
      }
      if (!verifiedSender && pending.size > 0 && unverified.size + pending.size > 64) {
        return { accepted: [], duplicates, quotaExceeded: true };
      }
      const accepted: string[] = [];
      for (const item of pending.values()) {
        bucket.set(item.envelope_id, {
          ...item,
          recipient_bucket: recipientBucket,
          received_at: now,
        });
        if (!verifiedSender) unverified.add(item.envelope_id);
        accepted.push(item.envelope_id);
      }
      return { accepted, duplicates };
    },
    async listInbox(recipientBucket, since, cursor) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return [];
      return Array.from(bucket.values())
        .filter(({ received_at, envelope_id }) => received_at >= since
          && (!cursor || received_at > cursor.receivedAt
            || (received_at === cursor.receivedAt && envelope_id > cursor.envelopeId)))
        .sort((a, b) => a.received_at - b.received_at || a.envelope_id.localeCompare(b.envelope_id))
        .slice(0, DELIVERY_INBOX_PAGE_SIZE + 1);
    },
    async hasEnvelope(recipientBucket, envelopeId) {
      return !!inboxes.get(recipientBucket)?.has(envelopeId);
    },
    async getEnvelope(recipientBucket, envelopeId) {
      const env = inboxes.get(recipientBucket)?.get(envelopeId);
      return env ? { ...env } : null;
    },
    async ackEnvelopes(recipientBucket, envelopeIds) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return [];
      const unverified = unverifiedEnvelopes.get(recipientBucket);
      const removed: string[] = [];
      for (const id of envelopeIds) {
        if (bucket.delete(id)) {
          unverified?.delete(id);
          removed.push(id);
        }
      }
      return removed;
    },
    async pruneExpiredEnvelopes(recipientBucket, cutoffMs) {
      const bucket = inboxes.get(recipientBucket);
      if (!bucket) return 0;
      const unverified = unverifiedEnvelopes.get(recipientBucket);
      let removed = 0;
      for (const [id, item] of bucket.entries()) {
        if (item.received_at <= cutoffMs) {
          bucket.delete(id);
          unverified?.delete(id);
          removed++;
        }
      }
      return removed;
    },
    async deleteManifest(keyHash) {
      return manifests.delete(keyHash);
    },
    async forceDeleteAlias(aliasKey) {
      return aliases.delete(aliasKey);
    },
  };
}

const MAX_CHALLENGE_DID_CHARS = 8192;
const MAX_CHALLENGE_NONCE_CHARS = 256;
const MAX_CHALLENGE_SIG_CHARS = 32768;
const MAX_AUTH_SESSIONS_PER_STORE = 10_000;

export interface AuthSessionRecord {
  did: string;
  bucket: string;
  expiresAt: number;
  delegated?: boolean;
  actorDid?: string;
  actorBucket?: string;
  signingKeyId?: string;
  delegationDigest?: string;
  scopes?: Set<DelegationScope>;
}

export interface AuthSessionStore {
  put(token: string, record: AuthSessionRecord, nowMs: number): Promise<void>;
  get(token: string, nowMs: number): Promise<AuthSessionRecord | null>;
  delete(token: string): Promise<void>;
}

type VerifiedKeyChallenge =
  | {
      ok: true;
      did: string;
      bucket: string;
      expiresAt?: number;
      delegated: false;
    }
  | {
      ok: true;
      did: string;
      bucket: string;
      expiresAt?: number;
      delegated: true;
      actorDid: string;
      actorBucket: string;
      signingKeyId: string;
      delegationDigest: string;
      scopes: ReadonlySet<DelegationScope>;
    }
  | { ok: false; response: Response };

function requireRootAuth(auth: Extract<VerifiedKeyChallenge, { ok: true }>): Response | null {
  if (auth.delegated) {
    return jsonResponse({ error: 'delegation_forbidden_for_root_operation' }, 403);
  }
  return null;
}

function requireDelegatedScope(
  auth: Extract<VerifiedKeyChallenge, { ok: true }>,
  ...allowedScopes: DelegationScope[]
): Response | null {
  if (!auth.delegated) return null;
  if (allowedScopes.some((s) => auth.scopes.has(s))) return null;
  return jsonResponse(
    { error: 'insufficient_delegation_scope', required_scope: allowedScopes[0] },
    403,
  );
}

const storeAuthSessions = new WeakMap<DeliveryRelayStore, Map<string, AuthSessionRecord>>();

function getAuthSessionMap(store: DeliveryRelayStore): Map<string, AuthSessionRecord> {
  let map = storeAuthSessions.get(store);
  if (!map) {
    map = new Map();
    storeAuthSessions.set(store, map);
  }
  return map;
}

function createFallbackSessionStore(store: DeliveryRelayStore): AuthSessionStore {
  return {
    async put(token, record, nowMs) {
      const sessions = getAuthSessionMap(store);
      for (const [k, v] of sessions.entries()) {
        if (v.expiresAt <= nowMs) sessions.delete(k);
      }
      if (sessions.size >= MAX_AUTH_SESSIONS_PER_STORE) {
        const oldestKey = sessions.keys().next().value;
        if (oldestKey) sessions.delete(oldestKey);
      }
      sessions.set(token, record);
    },
    async get(token, nowMs) {
      const sessions = getAuthSessionMap(store);
      const sess = sessions.get(token);
      if (!sess || sess.expiresAt <= nowMs) {
        if (sess) sessions.delete(token);
        return null;
      }
      return sess;
    },
    async delete(token) {
      getAuthSessionMap(store).delete(token);
    },
  };
}

export async function verifyChallengeCredentials(
  did: string,
  nonce: string,
  sigB64: string,
  store: DeliveryRelayStore,
  nowMs: number,
): Promise<{ ok: true; did: string; bucket: string; delegated: false } | { ok: false; response: Response }> {
  if (did.length > MAX_CHALLENGE_DID_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_did' }, 400) };
  }
  if (nonce.length > MAX_CHALLENGE_NONCE_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_nonce' }, 401) };
  }
  if (sigB64.length > MAX_CHALLENGE_SIG_CHARS) {
    return { ok: false, response: jsonResponse({ error: 'invalid_challenge_signature' }, 401) };
  }

  let bucket: string;
  let pubJwk;
  try {
    pubJwk = publicJwkFromDidJwk(did);
    bucket = await keyHashFromDid(did);
  } catch {
    return { ok: false, response: jsonResponse({ error: 'invalid_did' }, 400) };
  }

  try {
    const verified = await verifyCoseSign1(base64UrlDecodeBytes(sigB64), pubJwk);
    const signedText = new TextDecoder().decode(verified.payload);
    if (signedText !== `${nonce}:${bucket}`) {
      return { ok: false, response: jsonResponse({ error: 'challenge_payload_mismatch' }, 401) };
    }
  } catch {
    return { ok: false, response: jsonResponse({ error: 'invalid_challenge_signature' }, 401) };
  }

  const validNonce = await store.consumeChallenge(nonce, bucket, nowMs);
  if (!validNonce) {
    return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_nonce' }, 401) };
  }

  return { ok: true, did, bucket, delegated: false };
}

function matchesDelegatedActor(publicJwk: EndpointManifest['encryption_keys'][number]['publicKeyJwk'], actorDid: string): boolean {
  try {
    return didJwkFromPublicJwk(publicJwk as P256PublicJwk) === actorDid;
  } catch {
    return false;
  }
}

export async function verifyKeyChallenge(
  request: Request,
  store: DeliveryRelayStore,
  nowMs: number,
  sessionStore?: AuthSessionStore,
): Promise<VerifiedKeyChallenge> {
  const authHeader = request.headers.get('authorization') ?? '';
  const reqUrl = new URL(request.url);
  const queryToken = reqUrl.pathname === '/api/delivery/v1/inbox/stream'
    ? (reqUrl.searchParams.get('access_token') ?? '')
    : '';
  const bearerToken = authHeader.startsWith('Bearer sdd_sess_')
    ? authHeader.slice(7).trim()
    : queryToken.startsWith('sdd_sess_')
      ? queryToken.trim()
      : '';
  if (bearerToken) {
    const activeSessions = sessionStore ?? createFallbackSessionStore(store);
    const sess = await activeSessions.get(bearerToken, nowMs);
    if (!sess || sess.expiresAt <= nowMs) {
      if (sess) await activeSessions.delete(bearerToken);
      return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_session' }, 401) };
    }
    if (sess.delegated) {
      if (!sess.actorDid || !sess.actorBucket || !sess.signingKeyId || !sess.delegationDigest
        || !(sess.scopes instanceof Set) || !sess.scopes.size) {
        return { ok: false, response: jsonResponse({ error: 'invalid_or_expired_session' }, 401) };
      }
      // Live revocation & scope-narrowing check against the principal's latest EndpointManifest.
      const manifest = await store.getManifest(sess.bucket);
      const nowSec = Math.floor(nowMs / 1000);
      const subkey = manifest?.signing_keys?.find((sk) => sk.id === sess.signingKeyId);
      if (
        !manifest
        || manifest.expires_at <= nowSec
        || !subkey
        || !matchesDelegatedActor(subkey.publicKeyJwk, sess.actorDid)
        || (subkey.actor_did && subkey.actor_did !== sess.actorDid)
        || (subkey.expires_at !== undefined && subkey.expires_at <= nowSec)
      ) {
        await activeSessions.delete(bearerToken);
        return { ok: false, response: jsonResponse({ error: 'delegation_revoked' }, 401) };
      }
      const liveScopes: ReadonlySet<DelegationScope> = subkey.scopes !== undefined
        ? new Set(computeEffectiveScopes(subkey.scopes, Array.from(sess.scopes)))
        : sess.scopes;
      if (!liveScopes.size) {
        return { ok: false, response: jsonResponse({ error: 'delegation_revoked' }, 401) };
      }
      return {
        ok: true,
        did: sess.did,
        bucket: sess.bucket,
        expiresAt: sess.expiresAt,
        delegated: true,
        actorDid: sess.actorDid,
        actorBucket: sess.actorBucket,
        signingKeyId: sess.signingKeyId,
        delegationDigest: sess.delegationDigest,
        scopes: liveScopes,
      };
    }
    return { ok: true, did: sess.did, bucket: sess.bucket, expiresAt: sess.expiresAt, delegated: false };
  }

  const did = request.headers.get('x-delivery-did') ?? '';
  const nonce = request.headers.get('x-delivery-nonce') ?? '';
  const sigB64 = request.headers.get('x-delivery-sig') ?? '';
  if (!did || !nonce || !sigB64) {
    return { ok: false, response: jsonResponse({ error: 'missing_challenge_headers' }, 401) };
  }
  return verifyChallengeCredentials(did, nonce, sigB64, store, nowMs);
}

const defaultStore = createMemoryDeliveryRelayStore();

export function createMemoryBlobStore(maxTotalBytes = 256 * 1024 * 1024): DeliveryBlobStore {
  const blobs = new Map<
    string,
    { bytes: Uint8Array; sizeBytes: number; owner: string; recipients: Set<string>; expiresAt?: number; multipartPartBytes?: number; storageId?: string }
  >();
  const ownerBytes = new Map<string, number>();
  let totalBytes = 0;
  const deleteEntry = (blobId: string): boolean => {
    const entry = blobs.get(blobId);
    if (!entry) return false;
    blobs.delete(blobId);
    totalBytes -= entry.sizeBytes;
    const left = (ownerBytes.get(entry.owner) ?? 0) - entry.sizeBytes;
    if (left > 0) ownerBytes.set(entry.owner, left);
    else ownerBytes.delete(entry.owner);
    return true;
  };
  const reserveOrPut = (
    blobId: string,
    bytes: Uint8Array,
    sizeBytes: number,
    owner: string,
    limits: BlobPutLimits,
  ): BlobPutOutcome => {
    const existing = blobs.get(blobId);
    if (existing) {
      if (existing.owner !== owner || existing.sizeBytes !== sizeBytes) return 'conflict';
      if (limits.recipients) {
        for (const r of limits.recipients) existing.recipients.add(r);
      }
      if (bytes.byteLength > 0 && existing.bytes.byteLength === 0) {
        existing.bytes = bytes;
      }
      return 'duplicate';
    }
    const used = ownerBytes.get(owner) ?? 0;
    if (used + sizeBytes > limits.maxOwnerBytes) return 'quota';
    if (totalBytes + sizeBytes > maxTotalBytes) return 'full';
    blobs.set(blobId, {
      bytes,
      sizeBytes,
      owner,
      recipients: new Set(limits.recipients ?? []),
      expiresAt: limits.expiresAt,
      multipartPartBytes: limits.multipartPartBytes,
      storageId: limits.storageId,
    });
    ownerBytes.set(owner, used + sizeBytes);
    totalBytes += sizeBytes;
    return 'stored';
  };
  return {
    // No await inside: the check and the write happen in one turn, so concurrent uploads cannot interleave.
    async put(blobId, bytes, owner, limits) {
      return reserveOrPut(blobId, bytes, bytes.byteLength, owner, limits);
    },
    async reserveBlob(blobId, owner, sizeBytes, limits) {
      return reserveOrPut(blobId, new Uint8Array(0), sizeBytes, owner, limits);
    },
    async getBlobMeta(blobId) {
      const entry = blobs.get(blobId);
      if (!entry) return null;
      return {
        owner: entry.owner,
        recipients: Array.from(entry.recipients),
        sizeBytes: entry.sizeBytes,
        expiresAt: entry.expiresAt,
        multipartPartBytes: entry.multipartPartBytes,
        storageId: entry.storageId,
      };
    },
    async get(blobId) {
      const entry = blobs.get(blobId);
      if (!entry || entry.bytes.byteLength === 0) return null;
      return entry.bytes;
    },
    async ownerOf(blobId) {
      return blobs.get(blobId)?.owner ?? null;
    },
    async canDelete(blobId, bucket) {
      const entry = blobs.get(blobId);
      if (!entry) return false;
      return entry.owner === bucket || entry.recipients.has(bucket);
    },
    async ackRecipient(blobId, bucket) {
      const entry = blobs.get(blobId);
      if (!entry) return 'not_found';
      if (entry.owner === bucket) {
        deleteEntry(blobId);
        return 'deleted';
      }
      if (!entry.recipients.has(bucket)) {
        return 'forbidden';
      }
      entry.recipients.delete(bucket);
      if (entry.recipients.size === 0) {
        deleteEntry(blobId);
        return 'deleted';
      }
      return 'retained';
    },
    async delete(blobId) {
      return deleteEntry(blobId);
    },
    async pruneExpired(nowMs) {
      let removed = 0;
      for (const [id, entry] of blobs.entries()) {
        if (typeof entry.expiresAt === 'number' && entry.expiresAt <= nowMs) {
          if (deleteEntry(id)) removed++;
        }
      }
      return removed;
    },
  };
}

export interface DeliveryNotificationStore {
  putSubscription(record: NotificationSubscriptionRecord): Promise<void>;
  listSubscriptions(recipientBucket: string): Promise<NotificationSubscriptionRecord[]>;
  deleteSubscription(recipientBucket: string, subscriptionId: string): Promise<boolean>;
}

export interface DeliveryReceiptRecord {
  envelope_id: string;
  recipient_bucket: string;
  sender_bucket?: string;
  submission_receipt?: DeliveryReceiptCredential<SubmissionReceiptSubject>;
  delivery_receipt?: DeliveryReceiptCredential<RelayDeliveryReceiptSubject>;
  recipient_receipt?: DeliveryReceiptCredential<RecipientReceiptSubject>;
  updated_at: number;
}

export interface DeliveryReceiptStore {
  upsertReceipt(
    envelopeId: string,
    patch: Partial<Omit<DeliveryReceiptRecord, 'envelope_id'>> & { recipient_bucket: string; updated_at: number },
  ): Promise<DeliveryReceiptRecord>;
  getReceipts(envelopeId: string, recipientBucket?: string, callerBucket?: string): Promise<DeliveryReceiptRecord | null>;
}

export function createMemoryNotificationStore(): DeliveryNotificationStore {
  const subs = new Map<string, Map<string, NotificationSubscriptionRecord>>();
  return {
    async putSubscription(record) {
      let bucketMap = subs.get(record.recipient_bucket);
      if (!bucketMap) {
        bucketMap = new Map();
        subs.set(record.recipient_bucket, bucketMap);
      }
      bucketMap.set(record.subscription_id, record);
    },
    async listSubscriptions(recipientBucket) {
      const bucketMap = subs.get(recipientBucket);
      return bucketMap ? Array.from(bucketMap.values()) : [];
    },
    async deleteSubscription(recipientBucket, subscriptionId) {
      const bucketMap = subs.get(recipientBucket);
      if (!bucketMap) return false;
      return bucketMap.delete(subscriptionId);
    },
  };
}

export function selectReceipt(
  records: readonly DeliveryReceiptRecord[],
  recipientBucket?: string,
  callerBucket?: string,
): DeliveryReceiptRecord | null {
  const eligible = records.filter((record) =>
    (!recipientBucket || record.recipient_bucket === recipientBucket)
      && (!callerBucket || record.recipient_bucket === callerBucket || record.sender_bucket === callerBucket));
  return eligible.find((record) => record.recipient_bucket === callerBucket)
    ?? (eligible.length === 1 ? eligible[0] : null);
}

export function createMemoryReceiptStore(): DeliveryReceiptStore {
  const receipts = new Map<string, DeliveryReceiptRecord>();
  return {
    async upsertReceipt(envelopeId, patch) {
      const key = `${envelopeId}:${patch.recipient_bucket}`;
      const existing = receipts.get(key);
      if (existing && (existing.recipient_bucket !== patch.recipient_bucket
        || (patch.submission_receipt && existing.submission_receipt)
        || (patch.delivery_receipt && existing.delivery_receipt))) return existing;
      const merged: DeliveryReceiptRecord = {
        envelope_id: envelopeId,
        recipient_bucket: patch.recipient_bucket,
        sender_bucket: patch.sender_bucket ?? existing?.sender_bucket,
        submission_receipt: patch.submission_receipt ?? existing?.submission_receipt,
        delivery_receipt: patch.delivery_receipt ?? existing?.delivery_receipt,
        recipient_receipt: patch.recipient_receipt ?? existing?.recipient_receipt,
        updated_at: patch.updated_at,
      };
      receipts.set(key, merged);
      return merged;
    },
    async getReceipts(envelopeId, recipientBucket, callerBucket) {
      if (recipientBucket) {
        const record = receipts.get(`${envelopeId}:${recipientBucket}`);
        return record ? selectReceipt([record], recipientBucket, callerBucket) : null;
      }
      return selectReceipt(Array.from(receipts.values()).filter((record) => record.envelope_id === envelopeId),
        undefined, callerBucket);
    },
  };
}

export interface RelaySigningKeyPair {
  did: string;
  publicJwk: P256PublicJwk | MlDsaPublicJwk;
  privateJwk: ReceiptSigningPrivateJwk | MlDsaPrivateJwk;
}

const defaultBlobStore = createMemoryBlobStore();
const defaultThreadStore = createMemoryDeliveryThreadStore();
const defaultNotificationStore = createMemoryNotificationStore();
const defaultReceiptStore = createMemoryReceiptStore();
const defaultStreamHub = new NotificationStreamHub();
export type RelaySigningAlg = 'ES256' | 'ML-DSA-65' | 'ML-DSA-87';
const ephemeralRelayKeys = new Map<RelaySigningAlg, Promise<RelaySigningKeyPair>>();

export async function generateRelaySigningKey(alg: RelaySigningAlg = 'ES256'): Promise<RelaySigningKeyPair> {
  if (alg !== 'ES256') {
    const pair = await generateSigningKeyPair(alg);
    return parseRelaySigningKeyEnv(JSON.stringify(pair.privateJwk))!;
  }
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify'],
  ) as CryptoKeyPair;
  const { x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey;
  const publicJwk: P256PublicJwk = { kty: 'EC', crv: 'P-256', x: String(x), y: String(y) };
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey) as ReceiptSigningPrivateJwk;
  return { did: didJwkFromPublicJwk(publicJwk), publicJwk, privateJwk };
}

async function resolveRelaySigningKey(options: DeliveryRelayOptions): Promise<RelaySigningKeyPair | null> {
  const policy = options.agilityPolicy === undefined ? DEFAULT_AGILITY_POLICY : parseRelayAgilityPolicy(options.agilityPolicy);
  const allowed = (alg: string) => canMintState(effectiveAlgorithmState(policy, alg));
  const candidate = (['ES256', 'ML-DSA-65', 'ML-DSA-87'] as const).find(allowed);
  if (!candidate) return null;
  let key = options.relaySigningKey ?? await options.getRelaySigningKey?.(candidate);
  if (!key && options.getRelaySigningKey) return null;
  if (!key) {
    if (!ephemeralRelayKeys.has(candidate)) ephemeralRelayKeys.set(candidate, generateRelaySigningKey(candidate));
    key = await ephemeralRelayKeys.get(candidate)!;
  }
  // Never silently replace a persisted issuer during a policy change.
  const alg = extractAlgFromDidJwk(key.did);
  return alg && allowed(alg) && didJwkFromPublicJwk(key.publicJwk) === key.did ? key : null;
}

export interface DeliveryRelayOptions {
  fetchImpl?: FetchLike;
  nowMs?: () => number;
  blobStore?: DeliveryBlobStore;
  onlineForms?: OnlineFormStore;
  customStorage?: CustomStorage;
  /** Per-key blob byte cap (defaults to MAX_BLOB_BYTES_PER_KEY). */
  maxBlobBytesPerKey?: number;
  /** Maximum ciphertext size for a direct relay PUT. */
  maxDirectBlobBytes?: number;
  /** Maximum ciphertext size for a multipart upload. */
  maxMultipartBlobBytes?: number;
  /** S3-compatible endpoint config for worker-bypassing presigned upload/download URLs. */
  s3Presign?: S3PresignConfig;
  /** Maximum object size allowed for presigned uploads (defaults to MAX_PRESIGN_BLOB_BYTES). */
  maxPresignBlobBytes?: number;
  /** Presigned URL TTL in seconds (defaults to 300). */
  presignTtlSec?: number;
  threadStore?: DeliveryThreadStore;
  notificationStore?: DeliveryNotificationStore;
  receiptStore?: DeliveryReceiptStore;
  sessionStore?: AuthSessionStore;
  tenantJwtReplayCache?: TenantJwtReplayCache;
  streamHub?: NotificationStreamHub;
  vapid?: VapidConfig;
  relaySigningKey?: RelaySigningKeyPair;
  getRelaySigningKey?: (algorithm: RelaySigningAlg) => Promise<RelaySigningKeyPair>;
  notificationHosts?: ReadonlySet<string>;
  /** Optional Durable Object WebSocket Hibernation upgrade handler for /inbox/stream. */
  onWebSocketUpgrade?: (
    request: Request,
    auth: { did: string; bucket: string; expiresAt: number } | null,
  ) => Promise<Response | null>;
  /** Optional ephemeral binary COSE forwarder (e.g. DO WebSocket broadcast) for WebRTC signaling. */
  onEphemeralCose?: (recipientBucket: string, coseBytes: Uint8Array) => Promise<number>;
  /** Optional allowlist of trusted Git OAuth hosts (defaults strictly to github.com / gitlab.com). */
  allowedGitHosts?: readonly string[];
  /** Optional stateless GitHub App OAuth PKCE exchange & refresh config. */
  githubAppOAuth?: GitHubAppOAuthConfig;
  oidcJwks?: OidcJwks;
  oidcRegistration?: OidcRegistrationConfig;
  ssfReceiver?: SsfReceiverConfig;
  oidcOrganizationAliasOwners?: ReadonlyMap<string, ReadonlyMap<string, ReadonlySet<string>>>;
  /** A null configuration denotes a malformed or incomplete PDP configuration. */
  oidcAliasAuthzen?: OidcAliasAuthzenConfig | null;
  oidcIssuers?: Partial<Record<Exclude<OidcProviderKind, 'google'>, string[]>>;
  oidcAudience?: string;
  trustedIssuerJwks?: TrustedIssuerJwksMap;
  trustedIssuers?: string[];
  issuerFetch?: typeof fetch;
  /** The `aud` an SD-JWT key-binding JWT must name; defaults to the request's origin. */
  vcAudience?: string | string[];
  tenantAuthTokens?: Record<string, string>;
  blindAliasReadToken?: string;
  verifyVcAttestation?: (input: {
    aliasKey: string;
    did: string;
    attestation: Record<string, unknown>;
  }) => Promise<{ verifiedName?: string; orgDomain?: string; credentialDigest?: string } | null>;
  /** Optional OID4VP verifier for endpoints gated by `submission_policy.require_oid4vp`. */
  verifyOid4vp?: (input: {
    proofHeader: string;
    recipientBucket: string;
    recipientManifest: EndpointManifest;
    senderDid?: string;
    acceptedVcTypes?: string[];
    nowMs: number;
  }) => Promise<{ ok: true } | { ok: false; reason: string }>;
  /** Legal compliance store for takedown, suspension, legal hold, encrypted access audit, and abuse reports. */
  complianceStore?: DeliveryComplianceStore;
  /** Bearer token protecting `/internal/admin/*` endpoints. */
  adminAuthToken?: string;
  /** Symmetric secret used to AES-256-GCM seal client IP + TCP port in access audit logs. */
  accessLogEncKey?: string;
  /** Write-only P-256, X-Wing, or ML-KEM-1024 public JWK for asymmetric sealing of access audit logs (decryption key stays offline/KMS). */
  accessLogPublicJwk?: JsonWebKey | Record<string, unknown>;
  /** Retention window for encrypted access audit logs (defaults to 90 days). */
  accessLogTtlMs?: number;
  /** EU DSA Art. 22 trusted flagger key_hash allowlist for priority abuse report handling. */
  trustedFlaggerBuckets?: ReadonlySet<string>;
  /** US DMCA §512(i) repeat-infringer auto-suspension strike threshold (defaults to 3). */
  repeatInfringerThreshold?: number;
  /** Whether reverse-proxy headers (`CF-Connecting-IP`, `X-Forwarded-For`, `X-Forwarded-Port`, `Forwarded`) are trusted. */
  trustProxy?: boolean;
  /** Direct socket peer IP/port supplied by container adapters. */
  peerIp?: string;
  peerPort?: number;
  /** Public URL explaining legal takedown appeals and contact procedures. */
  appealUrl?: string;
  /** When false, unauthenticated public submissions are rejected (closed-organization mode). */
  allowPublicSubmit?: boolean;
  /** Optional allowlist of recipient buckets permitted on this relay (closed-organization mode). */
  allowedRecipientBuckets?: ReadonlySet<string>;
  /** Optional stricter maximum envelope TTL (e.g. for My Number / high-sensitivity profiles). */
  maxEnvelopeTtlMs?: number;
  /** Optional external cryptographic agility policy (named profile, JSON string, or AgilityPolicy object). */
  agilityPolicy?: AgilityPolicy | string;
  auditProfile?: string;
  /** Optional algorithm usage telemetry collector for RFC 7696 migration observability. */
  cryptoTelemetry?: CryptoAlgorithmTelemetry;
  /** Optional zero-knowledge live cryptography audit collector (DS-5x1 CA-GOV-04, CA-INV-04). */
  auditCollector?: CryptoAuditCollector;
  readCryptoAudit?: () => Promise<CryptoAuditEvent[]>;
  /** Optional streaming callback invoked for every recorded crypto audit event. */
  onAuditEvent?: (event: CryptoAuditEvent) => void;
}

export function parseRelaySigningKeyEnv(raw?: string): RelaySigningKeyPair | undefined {
  if (!raw || !raw.trim()) return undefined;
  const trimmed = raw.trim();
  const decoded = trimmed.startsWith('{')
    ? trimmed
    : new TextDecoder().decode(base64UrlDecodeBytes(trimmed));
  const rawParsed = JSON.parse(decoded) as Record<string, unknown>;
  const parsed = (rawParsed.privateJwk && typeof rawParsed.privateJwk === 'object'
    ? rawParsed.privateJwk
    : rawParsed) as Record<string, unknown>;
  if (
    parsed.kty === 'AKP'
    && (parsed.alg === SIGNING_ALG_ML_DSA_65 || parsed.alg === SIGNING_ALG_ML_DSA_87)
    && typeof parsed.pub === 'string'
    && typeof parsed.priv === 'string'
  ) {
    const publicJwk = canonicalPublicMlDsaJwk(parsed);
    const seedBytes = base64UrlDecodeBytes(parsed.priv);
    if (seedBytes.length !== 32) {
      throw new Error(`RELAY_SIGNING_KEY_JWK ${publicJwk.alg} priv must be a 32-byte FIPS 204 seed`);
    }
    const privateJwk: MlDsaPrivateJwk = { ...publicJwk, priv: parsed.priv };
    return { did: didJwkFromPublicJwk(publicJwk), publicJwk, privateJwk };
  }
  if (
    parsed.kty !== 'EC'
    || parsed.crv !== 'P-256'
    || typeof parsed.x !== 'string'
    || typeof parsed.y !== 'string'
    || typeof parsed.d !== 'string'
  ) {
    throw new Error('RELAY_SIGNING_KEY_JWK must be a P-256 private JWK or an ML-DSA-65/ML-DSA-87 AKP private JWK');
  }
  const publicJwk: P256PublicJwk = { kty: 'EC', crv: 'P-256', x: parsed.x, y: parsed.y };
  const privateJwk: ReceiptSigningPrivateJwk = { ...publicJwk, d: parsed.d };
  return { did: didJwkFromPublicJwk(publicJwk), publicJwk, privateJwk };
}

export function parseTenantAuthTokensEnv(raw?: string): Record<string, string> | undefined {
  if (!raw || !raw.trim()) return undefined;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return undefined;
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (typeof v === 'string' && v.trim()) out[k] = v.trim();
    }
    return Object.keys(out).length > 0 ? out : undefined;
  } catch {
    return undefined;
  }
}

function accessAuditPublicKeyFromEnv(raw: unknown): JsonWebKey | Record<string, unknown> | undefined {
  if (raw === undefined) return undefined;
  try {
    if (typeof raw !== 'string') throw new Error();
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== 'object' || 'd' in parsed || 'priv' in parsed) throw new Error();
    if (parsed.kty === 'AKP' && (parsed.alg === 'X-Wing' || parsed.alg === 'ML-KEM-1024') && typeof parsed.pub === 'string' && parsed.pub.length > 0) {
      return { kty: 'AKP', alg: parsed.alg, pub: parsed.pub };
    }
    const key = canonicalPublicP256Jwk(parsed);
    if (![key.x, key.y].every((value) => /^[A-Za-z0-9_-]{43}$/.test(value))) throw new Error();
    return key;
  } catch {
    throw new Error('DELIVERY_AUDIT_PUBLIC_KEY_JWK must contain only a P-256, X-Wing, or ML-KEM-1024 public key');
  }
}

function positiveIntegerEnv(value: unknown): number | undefined {
  if (typeof value !== 'string' || !/^[0-9]+$/.test(value.trim())) return undefined;
  const bytes = Number(value);
  return Number.isSafeInteger(bytes) && bytes > 0 ? bytes : undefined;
}

function parseOidcIssuers(raw: unknown): DeliveryRelayOptions['oidcIssuers'] {
  if (typeof raw !== 'string' || !raw.trim()) return undefined;
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const result: NonNullable<DeliveryRelayOptions['oidcIssuers']> = {};
  for (const provider of ['oidc', 'gbizid', 'digital-auth'] as const) {
    const values = parsed[provider];
    if (Array.isArray(values)) result[provider] = values.filter((value): value is string => typeof value === 'string');
  }
  return result;
}

export function deliveryRelayOptionsFromEnv(
  env: Record<string, unknown>,
  extra: Pick<
    DeliveryRelayOptions,
    | 'blobStore'
    | 'onlineForms'
    | 'threadStore'
    | 'notificationStore'
    | 'receiptStore'
    | 'sessionStore'
    | 'tenantJwtReplayCache'
    | 'relaySigningKey'
    | 'getRelaySigningKey'
    | 'onWebSocketUpgrade'
    | 'onEphemeralCose'
    | 's3Presign'
    | 'trustedIssuerJwks'
    | 'trustedIssuers'
    | 'tenantAuthTokens'
    | 'blindAliasReadToken'
    | 'oidcAudience'
    | 'complianceStore'
  > & { storageRecords?: StorageRecordStore } = {},
): DeliveryRelayOptions {
  const jwksRaw = typeof env.VC_TRUSTED_ISSUER_JWKS === 'string' ? env.VC_TRUSTED_ISSUER_JWKS : undefined;
  const issuersRaw = typeof env.TRUSTED_VC_ISSUERS === 'string' ? env.TRUSTED_VC_ISSUERS : undefined;
  const tenantRaw = typeof env.DELIVERY_TENANT_AUTH_TOKENS === 'string' ? env.DELIVERY_TENANT_AUTH_TOKENS : undefined;
  const blindRaw = typeof env.DELIVERY_BLIND_READ_TOKEN === 'string' && env.DELIVERY_BLIND_READ_TOKEN.trim()
    ? env.DELIVERY_BLIND_READ_TOKEN.trim()
    : undefined;
  const adminTokenRaw = typeof env.ADMIN_AUTH_TOKEN === 'string' && env.ADMIN_AUTH_TOKEN.trim()
    ? env.ADMIN_AUTH_TOKEN.trim()
    : undefined;
  const accessLogEncKeyRaw = typeof env.ACCESS_LOG_ENC_KEY === 'string' && env.ACCESS_LOG_ENC_KEY.trim()
    ? env.ACCESS_LOG_ENC_KEY.trim()
    : undefined;
  const accessLogPublicJwk = accessAuditPublicKeyFromEnv(env.DELIVERY_AUDIT_PUBLIC_KEY_JWK);
  const accessLogTtlDays = positiveIntegerEnv(env.ACCESS_LOG_TTL_DAYS);
  const appealUrlRaw = typeof env.LEGAL_APPEAL_URL === 'string' && env.LEGAL_APPEAL_URL.trim()
    ? env.LEGAL_APPEAL_URL.trim()
    : undefined;
  const allowedBucketsRaw = typeof env.ALLOWED_RECIPIENT_BUCKETS === 'string' && env.ALLOWED_RECIPIENT_BUCKETS.trim()
    ? new Set(env.ALLOWED_RECIPIENT_BUCKETS.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean))
    : undefined;
  const audienceValue = env.OIDC_AUDIENCE ?? env.GOOGLE_OAUTH_CLIENT_ID;
  const oidcAudienceRaw = typeof audienceValue === 'string' ? audienceValue.trim() || undefined : undefined;
  const relaySigningKey = extra.relaySigningKey ?? parseRelaySigningKeyEnv(
    typeof env.RELAY_SIGNING_KEY_JWK === 'string' ? env.RELAY_SIGNING_KEY_JWK : undefined,
  );
  const agilityPolicyRaw = typeof env.DELIVERY_AGILITY_POLICY === 'string' && env.DELIVERY_AGILITY_POLICY.trim()
    ? env.DELIVERY_AGILITY_POLICY.trim()
    : undefined;
  const s3Presign = extra.s3Presign ?? s3PresignConfigFromEnv(env);
  return {
    ...(agilityPolicyRaw ? { auditProfile: auditProfileName(agilityPolicyRaw), agilityPolicy: parseRelayAgilityPolicy(agilityPolicyRaw) } : {}),
    ...(extra.blobStore ? { blobStore: extra.blobStore } : {}),
    ...(extra.threadStore ? { threadStore: extra.threadStore } : {}),
    ...(extra.notificationStore ? { notificationStore: extra.notificationStore } : {}),
    ...(extra.receiptStore ? { receiptStore: extra.receiptStore } : {}),
    ...(extra.sessionStore ? { sessionStore: extra.sessionStore } : {}),
    ...(extra.tenantJwtReplayCache ? { tenantJwtReplayCache: extra.tenantJwtReplayCache } : {}),
    ...(extra.complianceStore ? { complianceStore: extra.complianceStore } : {}),
    ...(adminTokenRaw ? { adminAuthToken: adminTokenRaw } : {}),
    ...(accessLogEncKeyRaw ? { accessLogEncKey: accessLogEncKeyRaw } : {}),
    ...(accessLogPublicJwk ? { accessLogPublicJwk } : {}),
    ...(accessLogTtlDays ? { accessLogTtlMs: accessLogTtlDays * 24 * 60 * 60 * 1000 } : {}),
    ...(env.TRUST_PROXY === 'true' ? { trustProxy: true } : {}),
    ...(appealUrlRaw ? { appealUrl: appealUrlRaw } : {}),
    ...(env.RELAY_ALLOW_PUBLIC_SUBMIT === 'false' ? { allowPublicSubmit: false } : {}),
    ...(allowedBucketsRaw ? { allowedRecipientBuckets: allowedBucketsRaw } : {}),
    ...(positiveIntegerEnv(env.MAX_ENVELOPE_TTL_MS) ? { maxEnvelopeTtlMs: positiveIntegerEnv(env.MAX_ENVELOPE_TTL_MS) } : {}),
    ...(relaySigningKey ? { relaySigningKey } : {}),
    ...(extra.getRelaySigningKey ? { getRelaySigningKey: extra.getRelaySigningKey } : {}),
    notificationHosts: new Set(
      typeof env.DELIVERY_NOTIFICATION_HOSTS === 'string'
        ? env.DELIVERY_NOTIFICATION_HOSTS.split(',').map((host) => host.trim().toLowerCase()).filter(Boolean)
        : [],
    ),
    ...(typeof env.DELIVERY_GIT_HOSTS === 'string' && env.DELIVERY_GIT_HOSTS.trim()
      ? {
          allowedGitHosts: env.DELIVERY_GIT_HOSTS
            .split(',')
            .map((host) => host.trim().toLowerCase())
            .filter(Boolean),
        }
      : {}),
    ...(extra.onWebSocketUpgrade ? { onWebSocketUpgrade: extra.onWebSocketUpgrade } : {}),
    ...(extra.onEphemeralCose ? { onEphemeralCose: extra.onEphemeralCose } : {}),
    ...(s3Presign ? { s3Presign } : {}),
    onlineForms: extra.onlineForms,
    customStorage: configureCustomStorage(env, extra.storageRecords),
    maxBlobBytesPerKey: positiveIntegerEnv(env.BLOB_MAX_BYTES_PER_KEY),
    maxDirectBlobBytes: positiveIntegerEnv(env.BLOB_MAX_DIRECT_BYTES),
    maxPresignBlobBytes: positiveIntegerEnv(env.BLOB_MAX_PRESIGN_BYTES),
    maxMultipartBlobBytes: positiveIntegerEnv(env.BLOB_MAX_MULTIPART_BYTES),
    ...(extra.oidcAudience ?? oidcAudienceRaw ? { oidcAudience: extra.oidcAudience ?? oidcAudienceRaw } : {}),
    oidcIssuers: parseOidcIssuers(env.OIDC_TRUSTED_ISSUERS),
    oidcRegistration: oidcRegistrationConfigFromEnv(env),
    ssfReceiver: parseSsfReceiverConfig(env.DELIVERY_SSF_RECEIVER),
    oidcOrganizationAliasOwners: parseOidcOrganizationAliasOwners(env.DELIVERY_OIDC_ORGANIZATION_ALIAS_OWNERS),
    oidcAliasAuthzen: parseOidcAliasAuthzen(env.DELIVERY_OIDC_ALIAS_AUTHZEN, env.DELIVERY_OIDC_ALIAS_AUTHZEN_TOKEN),
    trustedIssuerJwks: extra.trustedIssuerJwks ?? parseTrustedIssuerJwksEnv(jwksRaw),
    trustedIssuers: extra.trustedIssuers ?? parseTrustedIssuersEnv(issuersRaw),
    tenantAuthTokens: extra.tenantAuthTokens ?? parseTenantAuthTokensEnv(tenantRaw),
    blindAliasReadToken: extra.blindAliasReadToken ?? blindRaw,
    ...(githubAppOAuthConfigFromEnv(env) ? { githubAppOAuth: githubAppOAuthConfigFromEnv(env) } : {}),
  };
}

export function isRestrictedIntake(manifest: EndpointManifest | null): boolean {
  const policy = manifest?.submission_policy;
  return !!policy && (policy.require_oid4vp === true || policy.min_trust_level !== undefined
    || (policy.pow_difficulty ?? 0) !== 0);
}

const intakeChallengeBucket = (purpose: 'oidc' | 'pow', bucket: string) =>
  sha256HexBytes(new TextEncoder().encode(`sorane.delivery.${purpose}.v1:${bucket}`));

const trustRank: Record<TrustLevel, number> = { self_asserted: 1, idp_verified: 2, vc_attested: 3 };

async function senderTrust(request: Request, store: DeliveryRelayStore, did?: string): Promise<number> {
  if (!did) return 0;
  const alias = normalizeAliasKeyInput(request.headers.get('x-delivery-sender-alias') ?? '');
  const binding = alias ? await store.getAliasBinding(alias) : null;
  if (binding?.attestation.kind === 'oidc' && binding.attestation.issuer && binding.oidc_subject
    && (await store.oidcAccountSignals?.getOidcAccountSignal(binding.attestation.issuer, binding.oidc_subject))?.disabled) return 1;
  return binding?.did === did && binding.attestation?.verification_version === 2
    ? (trustRank[binding.trust_level] ?? 1) : 1;
}

export async function dispatchDeliveryRelay(
  request: Request,
  store: DeliveryRelayStore = defaultStore,
  options: DeliveryRelayOptions = {},
): Promise<Response | null> {
  const url = new URL(request.url);
  const isAdminRoute =
    url.pathname.startsWith('/internal/admin/')
    || url.pathname === '/api/delivery/v1/admin/crypto-posture';
  if (!url.pathname.startsWith('/api/delivery/v1/') && !isAdminRoute) {
    return null;
  }

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const blobStore = options.blobStore ?? defaultBlobStore;
  const sessionStore = options.sessionStore ?? createFallbackSessionStore(store);
  const complianceStore = options.complianceStore;
  const activeAgilityPolicy = options.agilityPolicy !== undefined
    ? parseRelayAgilityPolicy(options.agilityPolicy)
    : undefined;
  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  if (url.pathname === SSF_PUSH_PATH && request.method === 'POST') {
    if (!options.ssfReceiver || !store.oidcAccountSignals) return jsonResponse({ error: 'not_found' }, 404);
    return receiveSsfPush(request, options.ssfReceiver, store.oidcAccountSignals, nowSec);
  }

  const oidcAccountDisabled = async (issuer: string, subject: string): Promise<boolean> => {
    const signal = await store.oidcAccountSignals?.getOidcAccountSignal(issuer, subject);
    return signal?.disabled === true;
  };

  const activeProfileName = options.auditProfile ?? auditProfileName(options.agilityPolicy);
  class ManifestPolicyDenied extends Error {}
  async function verifyRegistration(manifest: EndpointManifest, at: number) {
    await verifySignedManifest(manifest, at, activeAgilityPolicy);
    const alg = extractAlgFromDidJwk(manifest.subject_did);
    if (activeAgilityPolicy && !manifest.successor
        && (!alg || !canMintState(effectiveAlgorithmState(activeAgilityPolicy, alg)))) {
      throw new ManifestPolicyDenied(`Signing algorithm ${alg} is denied for new manifest registration by active agility policy`);
    }
  }

  const auditCollector = options.auditCollector ?? createMemoryCryptoAuditCollector();
  const emitCryptoAudit = (ev: Omit<CryptoAuditEvent, 'ts' | 'profile'> & { ts?: number; profile?: string }) => {
    const full: CryptoAuditEvent = {
      ts: ev.ts ?? nowMs,
      profile: ev.profile ?? activeProfileName,
      event: ev.event,
      outcome: ev.outcome,
      ...(ev.alg ? { alg: ev.alg } : {}),
      ...(ev.error_code ? { error_code: ev.error_code } : {}),
      ...(ev.bucket_prefix ? { bucket_prefix: ev.bucket_prefix.slice(0, 12) } : {}),
    };
    auditCollector.record(full);
    options.onAuditEvent?.(full);
  };

  const constantTimeStringEq = (a: string, b: string): boolean => {
    const ab = new TextEncoder().encode(a);
    const bb = new TextEncoder().encode(b);
    if (ab.length !== bb.length) return false;
    let diff = 0;
    for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
    return diff === 0;
  };

  const VALID_COMPLIANCE_KINDS = new Set<ComplianceTargetKind>([
    'key_hash', 'alias_key', 'envelope_id', 'blob_id', 'account_subject',
  ]);

  const checkSuspended = async (
    targetKind: ComplianceTargetKind,
    targetId: string,
  ): Promise<Response | null> => {
    if (!complianceStore) return null;
    const susp: SuspensionRecord | null = await complianceStore.getSuspension(targetKind, targetId, nowMs);
    if (!susp) return null;
    const statement = buildStatementOfReasons(susp, options.appealUrl);
    if (susp.takedown || susp.dispute_hold) {
      return jsonResponse(
        {
          error: 'unavailable_for_legal_reasons',
          reason_code: susp.reason_code,
          ...(statement.appeal_url ? { appeal_url: statement.appeal_url } : {}),
          statement_of_reasons: statement,
        },
        451,
      );
    }
    return jsonResponse(
      {
        error: 'target_suspended',
        reason_code: susp.reason_code,
        ...(statement.appeal_url ? { appeal_url: statement.appeal_url } : {}),
        statement_of_reasons: statement,
      },
      403,
    );
  };

  if (url.pathname.startsWith(ONLINE_FORM_API) && ['GET', 'PUT'].includes(request.method)) {
    const forms = options.onlineForms;
    const target = parseOnlineFormId(url.pathname.slice(ONLINE_FORM_API.length));
    if (!target) return jsonResponse({ error: 'not_found' }, 404);
    if (!forms) return jsonResponse({ error: 'online_forms_not_configured' }, 501);

    const denied = await checkSuspended('key_hash', target.owner);
    if (denied) return denied;
    if (request.method === 'GET') {
      const published = await forms.get(target.owner, target.digest, nowMs);
      if (!published) return jsonResponse({ error: 'not_found' }, 404);
      return jsonResponse({ did: published.did, token: published.token, expires_at: published.expiresAt });
    }

    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const rootErr = requireRootAuth(auth);
    if (rootErr) return rootErr;
    if (auth.bucket !== target.owner) return jsonResponse({ error: 'wrong_form_owner' }, 403);
    let token: string;
    let expiresAt: number;
    try {
      const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: false });
      token = decoder.decode(await readBody(request, ONLINE_FORM_TOKEN_MAX_BYTES));
      if (await onlineFormDigest(token) !== target.digest) return jsonResponse({ error: 'form_digest_mismatch' }, 400);
      const prefix = 'sorane-spot:';
      if (!token.startsWith(prefix) || !/^[A-Za-z0-9_-]+$/.test(token.slice(prefix.length))) {
        return jsonResponse({ error: 'invalid_signed_form' }, 400);
      }
      const signed = await verifyCoseSign1(base64UrlDecodeBytes(token.slice(prefix.length)),
        publicJwkFromDidJwk(auth.did), undefined, activeAgilityPolicy);
      const form = JSON.parse(decoder.decode(signed.payload));
      const manifest = await store.getManifest(target.owner);
      if (signed.kid !== `${auth.did}#root` || form?.schema !== 'sorane.spot.form.v2' || form.receiverDid !== auth.did
        || !form.procedure || manifest?.subject_did !== auth.did || manifest.relays.length !== 1
        || manifest.relays[0]?.url !== form.relay || !['cloudflare', 'custom'].includes(manifest.relays[0].provider)) {
        return jsonResponse({ error: 'invalid_form_recipient' }, 400);
      }
      const expires = form.expiresAt;
      if (expires !== undefined && (!Number.isSafeInteger(expires) || expires <= nowSec)) {
        return jsonResponse({ error: 'expired_form' }, 400);
      }
      expiresAt = Math.min(nowMs + ONLINE_FORM_TTL_MS, (expires ?? Infinity) * 1000);
      if (expiresAt <= nowMs) return jsonResponse({ error: 'expired_form' }, 400);
    } catch (error) {
      return error instanceof BodyTooLargeError
        ? jsonResponse({ error: 'payload_too_large' }, 413)
        : jsonResponse({ error: 'invalid_signed_form' }, 400);
    }
    const stored = await forms.put(target.owner, target.digest, { did: auth.did, token, expiresAt }, nowMs);
    return stored
      ? new Response(null, { status: 204, headers: CORS_HEADERS })
      : jsonResponse({ error: 'form_quota_exceeded' }, 429);
  }

  const recordAccessAudit = async (
    eventType: AccessAuditEventType,
    targetId: string,
    actorBucket?: string,
  ): Promise<void> => {
    if (!complianceStore) return;
    const netInfo = extractClientNetworkInfo(request, {
      trustProxy: options.trustProxy,
      peerIp: options.peerIp,
      peerPort: options.peerPort,
    });
    const sealed = options.accessLogPublicJwk
      ? await sealAccessNetworkInfoWithPublicJwk(netInfo, options.accessLogPublicJwk)
      : await sealAccessNetworkInfo(netInfo, options.accessLogEncKey);
    const ttlMs = options.accessLogTtlMs ?? DEFAULT_ACCESS_LOG_TTL_MS;
    await complianceStore.appendAccessAudit({
      event_id: crypto.randomUUID(),
      event_type: eventType,
      target_id: targetId,
      ...(actorBucket ? { actor_bucket: actorBucket } : {}),
      occurred_at_ms: nowMs,
      sealed_network_info: sealed,
      expires_at: nowMs + ttlMs,
    });
  };

  if (isAdminRoute) {
    if (!options.adminAuthToken) {
      return jsonResponse({ error: 'admin_compliance_not_configured' }, 503);
    }
    const authHeader = request.headers.get('authorization') ?? '';
    const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    if (!provided || !constantTimeStringEq(provided, options.adminAuthToken)) {
      return jsonResponse({ error: 'unauthorized' }, 401);
    }

    if (
      (url.pathname === '/internal/admin/crypto-posture' || url.pathname === '/api/delivery/v1/admin/crypto-posture')
      && request.method === 'GET'
    ) {
      const snapshot = options.readCryptoAudit ? createMemoryCryptoAuditCollector() : auditCollector;
      if (options.readCryptoAudit) {
        try {
          for (const ev of await options.readCryptoAudit()) snapshot.record(ev);
        } catch {
          return jsonResponse({ error: 'crypto_audit_unavailable' }, 503);
        }
      }
      if (url.searchParams.get('format') === 'jsonl') {
        return new Response(snapshot.toJsonl(), {
          status: 200,
          headers: { 'content-type': 'application/x-ndjson; charset=utf-8', ...CORS_HEADERS },
        });
      }
      return jsonResponse(
        {
          ok: true,
          profile: activeProfileName,
          summary: snapshot.summarize(),
          events: snapshot.listEvents(),
        },
        200,
      );
    }

    if (url.pathname === '/internal/admin/crypto-readiness' && request.method === 'GET') {
      const policy = activeAgilityPolicy ?? DEFAULT_AGILITY_POLICY;
      const telemetry = options.cryptoTelemetry
        ? options.cryptoTelemetry.snapshot(policy)
        : new CryptoAlgorithmTelemetry().snapshot(policy);
      return jsonResponse(
        {
          ok: true,
          active_policy: policy,
          telemetry,
          quantum_vulnerable_observations: telemetry.quantum_vulnerable_observations,
          external_standard_dependencies: DEFAULT_EXTERNAL_STANDARD_DEPENDENCIES,
        },
        200,
      );
    }

    if (!complianceStore) {
      return jsonResponse({ error: 'admin_compliance_not_configured' }, 503);
    }
    const adminActor = (request.headers.get('x-admin-actor') ?? 'admin').trim().slice(0, 128) || 'admin';

    if (url.pathname === '/internal/admin/takedown' && request.method === 'POST') {
      const body = await readJsonObject(request, 64 * 1024).catch(() => null);
      const targetKind = body?.target_kind as ComplianceTargetKind;
      const targetId = typeof body?.target_id === 'string' ? body.target_id.trim() : '';
      const reasonCode = typeof body?.reason_code === 'string' && body.reason_code.trim()
        ? body.reason_code.trim()
        : 'legal_takedown';
      const disputeHold = Boolean(body?.dispute_hold);
      if (!VALID_COMPLIANCE_KINDS.has(targetKind) || !targetId) {
        return jsonResponse({ error: 'invalid_takedown_request' }, 400);
      }
      let deleted = false;
      const holds = await complianceStore.getActiveLegalHolds(targetKind, targetId, nowMs);
      const recipient = typeof body?.recipient_bucket === 'string' && HEX_SHA256_RE.test(body.recipient_bucket)
        ? body.recipient_bucket : undefined;
      const recipientHolds = targetKind === 'envelope_id' && recipient
        ? await complianceStore.getActiveLegalHolds('key_hash', recipient, nowMs) : [];
      // A hold permits hiding access but keeps the evidence intact.
      if (!disputeHold && holds.length === 0 && recipientHolds.length === 0) {
        if (targetKind === 'alias_key' && store.forceDeleteAlias) {
          deleted = await store.forceDeleteAlias(targetId);
        } else if (targetKind === 'key_hash' && store.deleteManifest) {
          deleted = await store.deleteManifest(targetId);
        } else if (targetKind === 'blob_id') {
          deleted = await blobStore.delete(targetId);
        } else if (targetKind === 'envelope_id' && recipient) {
          const removed = await store.ackEnvelopes(recipient, [targetId]);
          deleted = removed.length > 0;
        }
      }
      const redressOptions = Array.isArray(body?.redress_options)
        ? body.redress_options.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
        : undefined;
      const restoreAfterMs = disputeHold
        ? (typeof body?.restore_after_ms === 'number' && Number.isFinite(body.restore_after_ms)
            ? body.restore_after_ms
            : (typeof body?.waiting_period_ms === 'number' && Number.isFinite(body.waiting_period_ms) && body.waiting_period_ms > 0
                ? nowMs + body.waiting_period_ms
                : undefined))
        : undefined;
      await complianceStore.putSuspension({
        target_kind: targetKind,
        target_id: targetId,
        reason_code: reasonCode,
        legal_basis: typeof body?.legal_basis === 'string' ? body.legal_basis : undefined,
        case_ref: typeof body?.case_ref === 'string' ? body.case_ref : undefined,
        appeal_url: typeof body?.appeal_url === 'string' ? body.appeal_url : options.appealUrl,
        takedown: true,
        dispute_hold: disputeHold,
        ...(restoreAfterMs !== undefined ? { restore_after_ms: restoreAfterMs } : {}),
        automated_decision: Boolean(body?.automated_decision),
        ...(redressOptions ? { redress_options: redressOptions } : {}),
        created_at: nowMs,
      });

      // US DMCA §512(i) Repeat Infringer tracking & auto-suspension
      let strikeCount: number | undefined;
      let autoSuspendedInfringer = false;
      const infringerKeyHash = typeof body?.infringer_key_hash === 'string' && HEX_SHA256_RE.test(body.infringer_key_hash)
        ? body.infringer_key_hash
        : (body?.record_strike && targetKind === 'key_hash' ? targetId : undefined);
      if (body?.record_strike && infringerKeyHash && complianceStore.recordInfringementStrike) {
        const threshold = options.repeatInfringerThreshold ?? 3;
        strikeCount = await complianceStore.recordInfringementStrike(
          infringerKeyHash,
          typeof body?.case_ref === 'string' ? body.case_ref : reasonCode,
          nowMs,
        );
        if (strikeCount >= threshold) {
          await complianceStore.putSuspension({
            target_kind: 'key_hash',
            target_id: infringerKeyHash,
            reason_code: 'repeat_infringer_policy',
            legal_basis: '17 U.S.C. § 512(i)',
            case_ref: typeof body?.case_ref === 'string' ? body.case_ref : undefined,
            appeal_url: options.appealUrl,
            takedown: false,
            automated_decision: true,
            created_at: nowMs,
          });
          autoSuspendedInfringer = true;
        }
      }

      const audit = await complianceStore.appendAdminAudit({
        action: disputeHold ? 'dispute_hold' : 'takedown',
        actor: adminActor,
        target_kind: targetKind,
        target_id: targetId,
        case_ref: typeof body?.case_ref === 'string' ? body.case_ref : undefined,
        detail: {
          reason_code: reasonCode,
          deleted,
          dispute_hold: disputeHold,
          ...(restoreAfterMs !== undefined ? { restore_after_ms: restoreAfterMs } : {}),
          ...(strikeCount !== undefined ? { strike_count: strikeCount, auto_suspended_infringer: autoSuspendedInfringer } : {}),
        },
        occurred_at_ms: nowMs,
      });
      return jsonResponse(
        {
          ok: true,
          deleted,
          dispute_hold: disputeHold,
          ...(restoreAfterMs !== undefined ? { restore_after_ms: restoreAfterMs } : {}),
          ...(strikeCount !== undefined ? { strike_count: strikeCount, auto_suspended_infringer: autoSuspendedInfringer } : {}),
          audit_seq: audit.seq,
          entry_hash: audit.entry_hash,
        },
        200,
      );
    }

    if (url.pathname === '/internal/admin/dispute-restore' && request.method === 'POST') {
      const body = await readJsonObject(request, 32 * 1024).catch(() => null);
      const targetKind = body?.target_kind as ComplianceTargetKind;
      const targetId = typeof body?.target_id === 'string' ? body.target_id.trim() : '';
      const caseRef = typeof body?.case_ref === 'string' && body.case_ref.trim() ? body.case_ref.trim() : '';
      if (!VALID_COMPLIANCE_KINDS.has(targetKind) || !targetId || !caseRef) {
        return jsonResponse({ error: 'invalid_dispute_restore_request' }, 400);
      }
      const existing = await complianceStore.getSuspension(targetKind, targetId, nowMs);
      if (!existing || !existing.dispute_hold) {
        return jsonResponse({ error: 'not_under_dispute_hold' }, 409);
      }
      if (typeof existing.restore_after_ms === 'number' && nowMs < existing.restore_after_ms) {
        return jsonResponse(
          { error: 'dispute_hold_waiting_period_active', restore_after_ms: existing.restore_after_ms },
          409,
        );
      }
      const restored = await complianceStore.deleteSuspension(targetKind, targetId);
      const audit = await complianceStore.appendAdminAudit({
        action: 'dispute_restore',
        actor: adminActor,
        target_kind: targetKind,
        target_id: targetId,
        case_ref: caseRef,
        detail: { restored, previous_reason_code: existing.reason_code },
        occurred_at_ms: nowMs,
      });
      return jsonResponse({ ok: true, restored, audit_seq: audit.seq }, 200);
    }

    if (url.pathname === '/internal/admin/transparency-stats' && request.method === 'GET') {
      const suspensions = complianceStore.listSuspensions
        ? await complianceStore.listSuspensions(nowMs, 1000)
        : [];
      const reports = await complianceStore.listAbuseReports(1000);
      const byReason: Record<string, number> = {};
      const byAction: Record<string, number> = { takedown: 0, dispute_hold: 0, suspension: 0 };
      const byTargetKind: Record<string, number> = {};
      for (const s of suspensions) {
        byReason[s.reason_code] = (byReason[s.reason_code] ?? 0) + 1;
        byTargetKind[s.target_kind] = (byTargetKind[s.target_kind] ?? 0) + 1;
        const act = s.dispute_hold ? 'dispute_hold' : s.takedown ? 'takedown' : 'suspension';
        byAction[act] = (byAction[act] ?? 0) + 1;
      }
      const reportsByReason: Record<string, number> = {};
      let trustedFlaggerReports = 0;
      for (const r of reports) {
        reportsByReason[r.reason_code] = (reportsByReason[r.reason_code] ?? 0) + 1;
        if (r.flagger_tier === 'trusted_flagger') trustedFlaggerReports += 1;
      }
      return jsonResponse(
        {
          ok: true,
          generated_at_ms: nowMs,
          active_enforcement_count: suspensions.length,
          enforcement_by_action: byAction,
          enforcement_by_reason: byReason,
          enforcement_by_target_kind: byTargetKind,
          abuse_report_count: reports.length,
          abuse_reports_by_reason: reportsByReason,
          trusted_flagger_report_count: trustedFlaggerReports,
        },
        200,
      );
    }

    if (url.pathname === '/internal/admin/suspend' && request.method === 'POST') {
      const body = await readJsonObject(request, 64 * 1024).catch(() => null);
      const targetKind = body?.target_kind as ComplianceTargetKind;
      const targetId = typeof body?.target_id === 'string' ? body.target_id.trim() : '';
      const reasonCode = typeof body?.reason_code === 'string' && body.reason_code.trim()
        ? body.reason_code.trim()
        : 'policy_suspension';
      if (!VALID_COMPLIANCE_KINDS.has(targetKind) || !targetId) {
        return jsonResponse({ error: 'invalid_suspend_request' }, 400);
      }
      const expiresAt = typeof body?.ttl_seconds === 'number' && body.ttl_seconds > 0
        ? nowMs + Math.round(body.ttl_seconds * 1000)
        : undefined;
      await complianceStore.putSuspension({
        target_kind: targetKind,
        target_id: targetId,
        reason_code: reasonCode,
        case_ref: typeof body?.case_ref === 'string' ? body.case_ref : undefined,
        appeal_url: typeof body?.appeal_url === 'string' ? body.appeal_url : options.appealUrl,
        takedown: Boolean(body?.takedown),
        created_at: nowMs,
        ...(expiresAt !== undefined ? { expires_at: expiresAt } : {}),
      });
      const audit = await complianceStore.appendAdminAudit({
        action: 'suspend',
        actor: adminActor,
        target_kind: targetKind,
        target_id: targetId,
        case_ref: typeof body?.case_ref === 'string' ? body.case_ref : undefined,
        detail: { reason_code: reasonCode, takedown: Boolean(body?.takedown) },
        occurred_at_ms: nowMs,
      });
      return jsonResponse({ ok: true, audit_seq: audit.seq }, 200);
    }

    if (url.pathname === '/internal/admin/suspend' && request.method === 'DELETE') {
      const body = await readJsonObject(request, 16 * 1024).catch(() => null);
      const targetKind = body?.target_kind as ComplianceTargetKind;
      const targetId = typeof body?.target_id === 'string' ? body.target_id.trim() : '';
      if (!VALID_COMPLIANCE_KINDS.has(targetKind) || !targetId) {
        return jsonResponse({ error: 'invalid_suspend_request' }, 400);
      }
      const removed = await complianceStore.deleteSuspension(targetKind, targetId);
      const audit = await complianceStore.appendAdminAudit({
        action: 'unsuspend',
        actor: adminActor,
        target_kind: targetKind,
        target_id: targetId,
        detail: { removed },
        occurred_at_ms: nowMs,
      });
      return jsonResponse({ ok: true, removed, audit_seq: audit.seq }, 200);
    }

    if (url.pathname === '/internal/admin/legal-hold' && request.method === 'POST') {
      const body = await readJsonObject(request, 64 * 1024).catch(() => null);
      const targetKind = body?.target_kind as ComplianceTargetKind;
      const targetId = typeof body?.target_id === 'string' ? body.target_id.trim() : '';
      const caseRef = typeof body?.case_ref === 'string' && body.case_ref.trim() ? body.case_ref.trim() : '';
      const holdDays = typeof body?.hold_days === 'number' && body.hold_days > 0 && body.hold_days <= 365
        ? body.hold_days
        : 90;
      if (!VALID_COMPLIANCE_KINDS.has(targetKind) || !targetId || !caseRef) {
        return jsonResponse({ error: 'invalid_legal_hold_request' }, 400);
      }
      const holdId = crypto.randomUUID();
      const expiresAt = nowMs + Math.round(holdDays * 24 * 60 * 60 * 1000);
      await complianceStore.putLegalHold({
        hold_id: holdId,
        target_kind: targetKind,
        target_id: targetId,
        case_ref: caseRef,
        created_at: nowMs,
        expires_at: expiresAt,
      });
      const audit = await complianceStore.appendAdminAudit({
        action: 'legal_hold_create',
        actor: adminActor,
        target_kind: targetKind,
        target_id: targetId,
        case_ref: caseRef,
        detail: { hold_id: holdId, expires_at: expiresAt },
        occurred_at_ms: nowMs,
      });
      return jsonResponse({ ok: true, hold_id: holdId, expires_at: expiresAt, audit_seq: audit.seq }, 200);
    }

    if (url.pathname === '/internal/admin/legal-hold' && request.method === 'DELETE') {
      const body = await readJsonObject(request, 16 * 1024).catch(() => null);
      const holdId = typeof body?.hold_id === 'string' ? body.hold_id.trim() : '';
      if (!holdId) return jsonResponse({ error: 'invalid_hold_id' }, 400);
      const removed = await complianceStore.deleteLegalHold(holdId);
      const audit = await complianceStore.appendAdminAudit({
        action: 'legal_hold_release',
        actor: adminActor,
        detail: { hold_id: holdId, removed },
        occurred_at_ms: nowMs,
      });
      return jsonResponse({ ok: true, removed, audit_seq: audit.seq }, 200);
    }

    if (url.pathname === '/internal/admin/disclosure-export' && request.method === 'POST') {
      const body = await readJsonObject(request, 32 * 1024).catch(() => null);
      const caseRef = typeof body?.case_ref === 'string' && body.case_ref.trim() ? body.case_ref.trim() : '';
      if (!caseRef) return jsonResponse({ error: 'case_ref_required' }, 400);
      const targetId = typeof body?.target_id === 'string' && body.target_id.trim() ? body.target_id.trim() : undefined;
      const actorBucket = typeof body?.actor_bucket === 'string' && body.actor_bucket.trim() ? body.actor_bucket.trim() : undefined;
      const accessRecords = await complianceStore.queryAccessAudit({
        target_id: targetId,
        actor_bucket: actorBucket,
        from_ms: typeof body?.from_ms === 'number' ? body.from_ms : undefined,
        to_ms: typeof body?.to_ms === 'number' ? body.to_ms : undefined,
        limit: typeof body?.limit === 'number' ? body.limit : 200,
      });
      const preservedEnvelopes = targetId
        ? await complianceStore.listPreservedEvidence('envelope_id', targetId)
        : [];
      const preservedBlobs = targetId
        ? await complianceStore.listPreservedEvidence('blob_id', targetId)
        : [];
      const recipient = typeof body?.recipient_bucket === 'string' && HEX_SHA256_RE.test(body.recipient_bucket)
        ? body.recipient_bucket : undefined;
      let heldInboxEnvelope: DeliveryStoredEnvelope | null = null;
      if (recipient && targetId && HEX_SHA256_RE.test(targetId) && store.getEnvelope) {
        const [envelopeHolds, bucketHolds] = await Promise.all([
          complianceStore.getActiveLegalHolds('envelope_id', targetId, nowMs),
          complianceStore.getActiveLegalHolds('key_hash', recipient, nowMs),
        ]);
        if (envelopeHolds.length + bucketHolds.length > 0) {
          heldInboxEnvelope = await store.getEnvelope(recipient, targetId) ?? null;
        }
      }
      const audit = await complianceStore.appendAdminAudit({
        action: 'disclosure_export',
        actor: adminActor,
        target_id: targetId ?? actorBucket,
        case_ref: caseRef,
        detail: {
          access_record_count: accessRecords.length,
          preserved_envelope_count: preservedEnvelopes.length,
          preserved_blob_count: preservedBlobs.length,
          held_inbox_envelope: heldInboxEnvelope !== null,
        },
        occurred_at_ms: nowMs,
      });
      return jsonResponse(
        {
          ok: true,
          case_ref: caseRef,
          exported_at_ms: nowMs,
          access_audit_records: accessRecords,
          preserved_envelopes: preservedEnvelopes,
          preserved_blobs: preservedBlobs,
          ...(heldInboxEnvelope ? { held_inbox_envelope: heldInboxEnvelope } : {}),
          audit_seq: audit.seq,
        },
        200,
      );
    }

    if (url.pathname === '/internal/admin/audit-log' && request.method === 'GET') {
      const entries = await complianceStore.listAdminAudit(500);
      const chainValid = await verifyAdminAuditChain(entries);
      return jsonResponse({ ok: true, chain_valid: chainValid, entries }, 200);
    }

    if (url.pathname === '/internal/admin/abuse-reports' && request.method === 'GET') {
      const reports = await complianceStore.listAbuseReports(200);
      return jsonResponse({ ok: true, reports }, 200);
    }

    return jsonResponse({ error: 'not_found' }, 404);
  }

  const githubOAuthResponse = await handleGitHubAppOAuthRequest(
    request,
    url.pathname,
    options.githubAppOAuth,
    CORS_HEADERS,
    options.fetchImpl as typeof fetch | undefined,
  );
  if (githubOAuthResponse) {
    return githubOAuthResponse;
  }

  if (url.pathname.startsWith(`${OIDC_REGISTRATION_PATH}/`)) {
    const config = options.oidcRegistration;
    if (!config || url.origin !== new URL(config.redirectUri).origin) {
      return jsonResponse({ error: 'oidc_registration_not_available' }, 404);
    }
    if (url.pathname === `${OIDC_REGISTRATION_PATH}/config` && request.method === 'GET') {
      return jsonResponse({ provider: config.provider }, 200);
    }
    if (url.pathname === `${OIDC_REGISTRATION_PATH}/start` && request.method === 'POST') {
      if (request.headers.get('origin') !== url.origin) {
        return jsonResponse({ error: 'oidc_registration_origin_mismatch' }, 403);
      }
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const rootErr = requireRootAuth(auth);
      if (rootErr) return rootErr;
      const body = await readJsonObject(request, 4096).catch(() => null);
      if (!body || (body.alias_key !== undefined && typeof body.alias_key !== 'string')) {
        return jsonResponse({ error: 'invalid_oidc_registration_request' }, 400);
      }
      const requested = typeof body.alias_key === 'string' ? body.alias_key.trim() : '';
      const alias = requested ? normalizeAliasKeyInput(requested) : null;
      if ((requested && !alias) || alias?.startsWith('person:blind:')) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      const suspended = await checkSuspended('key_hash', auth.bucket);
      if (suspended) return suspended;
      const manifest = await store.getManifest(auth.bucket);
      if (!manifest || manifest.subject_did !== auth.did) {
        return jsonResponse({ error: 'published_manifest_required' }, 409);
      }
      try {
        await verifyRegistration(manifest, nowSec);
      } catch {
        return jsonResponse({ error: 'invalid_manifest' }, 400);
      }
      const manifestDigest = await sha256HexBytes(new TextEncoder().encode(manifest.proof));
      let started: Awaited<ReturnType<typeof beginOidcRegistration>>;
      try {
        started = await beginOidcRegistration(config, { alias, keyHash: auth.bucket, manifestDigest }, nowMs, options.fetchImpl);
      } catch {
        return jsonResponse({ error: 'oidc_discovery_failed' }, 502);
      }
      const scope = await oidcRegistrationChallengeScope(started.state);
      await store.putChallenge(started.state, scope, nowMs + OIDC_REGISTRATION_TTL_MS);
      return Response.json({ authorization_url: started.authorizationUrl }, {
        headers: { 'set-cookie': started.cookie, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' },
      });
    }
    if (url.pathname === `${OIDC_REGISTRATION_PATH}/callback` && request.method === 'GET') {
      const state = url.searchParams.get('state') ?? '';
      const transaction = url.searchParams.getAll('state').length === 1
        ? await readOidcRegistration(config, request, state, nowMs) : null;
      if (!transaction || !await store.consumeChallenge(state, await oidcRegistrationChallengeScope(state), nowMs)) {
        return jsonResponse({ error: 'invalid_or_expired_oidc_registration' }, 401);
      }
      let identity: VerifiedOidcIdentity | null;
      try {
        identity = await exchangeOidcRegistrationCode(config, transaction, url.searchParams, nowSec, options.fetchImpl);
      } catch {
        return oidcRegistrationResult(state, 'verification_failed');
      }
      if (!identity) return oidcRegistrationResult(state, 'canceled');
      const alias = oidcAliasForIdentity(identity, transaction.alias);
      if (!alias) return oidcRegistrationResult(state, 'alias_mismatch');
      if (await oidcAccountDisabled(identity.issuer, identity.sub)
        || await checkSuspended('alias_key', alias) || await checkSuspended('key_hash', transaction.keyHash)) {
        return oidcRegistrationResult(state, 'suspended');
      }
      const decision = await organizationOidcAliasDecision(alias, identity, options);
      if (decision !== 'allow') {
        return oidcRegistrationResult(state, decision === 'deny'
          ? 'organization_authorization_required' : 'organization_authorization_unavailable');
      }
      const manifest = await store.getManifest(transaction.keyHash);
      if (!manifest || await sha256HexBytes(new TextEncoder().encode(manifest.proof)) !== transaction.manifestDigest) {
        return oidcRegistrationResult(state, 'manifest_changed');
      }
      try {
        await verifyRegistration(manifest, Math.floor((options.nowMs?.() ?? Date.now()) / 1000));
      } catch {
        return oidcRegistrationResult(state, 'manifest_changed');
      }
      const bound = await store.bindAlias({
        alias_key: alias,
        did: manifest.subject_did,
        key_hash: transaction.keyHash,
        trust_level: 'idp_verified',
        display_name: identity.displayName,
        org_domain: identity.orgDomain,
        oidc_subject: identity.sub,
        attestation: {
          kind: 'oidc', verification_version: 2, provider: identity.provider,
          issuer: identity.issuer, subject: identity.subject, verified_at: nowMs,
        },
        updated_at: nowMs,
      });
      if (!bound) return oidcRegistrationResult(state, 'alias_already_bound');
      await recordAccessAudit('alias_bind', alias, transaction.keyHash);
      return oidcRegistrationResult(state, 'bound', alias);
    }
    return jsonResponse({ error: 'not_found' }, 404);
  }

  const verifyOidcBinding = async (
    provider: OidcProviderKind, idToken: string, body: Record<string, unknown>, keyHash: string,
  ) => {
    const sources = oidcSources(provider, idToken, options);
    if (!options.oidcAudience || !sources) {
      return jsonResponse({ error: 'oidc_provider_not_configured' }, 400);
    }
    if (body.expected_audience !== undefined && body.expected_audience !== options.oidcAudience) {
      return jsonResponse({ error: 'oidc_audience_mismatch' }, 403);
    }
    const nonce = body.expected_nonce;
    if (!idToken || typeof nonce !== 'string' || !/^[a-f0-9]{32}$/.test(nonce)) {
      return jsonResponse({ error: 'invalid_oidc_bind_request' }, 400);
    }
    try {
      const identity = await verifyOidcIdToken(idToken, {
        provider, expectedAudience: options.oidcAudience, expectedNonce: nonce,
        ...sources, fetchImpl: options.fetchImpl, nowSec,
      });
      if (!await store.consumeChallenge(nonce, await intakeChallengeBucket('oidc', keyHash), nowMs)) {
        return jsonResponse({ error: 'invalid_or_expired_oidc_nonce' }, 401);
      }
      return identity;
    } catch {
      return jsonResponse({ error: 'oidc_auth_failed' }, 401);
    }
  };

  const customStorage = options.customStorage;
  const fetchS3 = (input: string, init: RequestInit) => (options.fetchImpl ?? fetch)(input, {
    ...init,
    signal: init.signal ?? AbortSignal.timeout(120_000),
    redirect: 'error',
  });
  const resolveS3 = async (meta: DeliveryBlobMeta | null | undefined) => meta?.storageId
    ? (await customStorage?.resolve(meta.owner, meta.storageId, false))?.config
    : options.s3Presign;

  const deleteS3BlobIfConfigured = async (blobId: string, meta?: DeliveryBlobMeta | null): Promise<boolean> => {
    try {
      const config = await resolveS3(meta);
      if (!config) return !meta?.storageId;
      const signed = await signS3Request(config, { method: 'DELETE', key: `blobs/${blobId}`, nowMs });
      return (await fetchS3(signed.url, { method: 'DELETE', headers: signed.headers })).ok;
    } catch {
      return false;
    }
  };

  const deleteCustomBlob = async (blobId: string, actor: string, recipientAck: boolean) => {
    if (!customStorage) return null;
    const current = await customStorage.upload(blobId);
    if (!current) return null;
    if (current.owner !== actor && (!recipientAck || !current.recipients.includes(actor))) return 'forbidden' as const;
    if (complianceStore && (await complianceStore.getActiveLegalHolds('blob_id', blobId, nowMs)).length > 0) {
      return 'held' as const;
    }
    const updated = await customStorage.changeUpload(blobId, (upload) => {
      if (upload.owner !== actor && (!recipientAck || !upload.recipients.includes(actor))) return null;
      if (upload.state === 'deleting' || upload.state === 'released') return upload;
      if (upload.state !== 'complete') return null;
      const acked = [...new Set([...upload.acked, actor])];
      return { ...upload, acked, state: upload.owner === actor || upload.recipients.every((id) => acked.includes(id))
        ? 'deleting' : 'complete' };
    });
    if (!updated) return 'forbidden' as const;
    if (updated.state === 'complete') return 'retained' as const;
    if (updated.state === 'released') {
      await blobStore.delete(blobId);
      return 'deleted' as const;
    }
    const next = await maintainCustomUpload(customStorage, blobId, (id) => blobStore.delete(id),
      options.fetchImpl ?? fetch, nowMs);
    if (next !== null) return 'retry' as const;
    return 'deleted' as const;
  };

  const enforceIntakePolicy = async (
    targetBucket: string,
    callerDid?: string,
    callerBucket?: string,
    envelopes?: DeliveryEnvelopeInput[],
  ): Promise<Response | null> => {
    const targetManifest = await store.getManifest(targetBucket);
    const policy = targetManifest?.submission_policy;
    if (!policy) return null;
    if (policy.require_pqc_encryption && envelopes?.some(({ envelope }) =>
      !envelope.startsWith('sdd1:') || !hasOnlyPqcRecipientWraps(base64UrlDecodeBytes(envelope.slice(5))))) {
      const headers = { ...CORS_HEADERS, 'cache-control': 'no-store', vary: 'Accept' };
      const wantsProblem = request.headers.get('accept')?.split(',').some((range) =>
        range.split(';')[0].trim().toLowerCase() === 'application/problem+json'
          && !range.split(';').some((parameter) => /^q=0(?:\.0*)?$/.test(parameter.trim())),
      );
      if (wantsProblem) return Response.json({
        type: 'about:blank', title: 'Forbidden', status: 403, error: 'pqc_encryption_required',
        detail: 'The signed recipient policy requires PQC encryption (X-Wing or ML-KEM-1024) for every key wrap.',
      }, { status: 403, headers: { ...headers, 'content-type': 'application/problem+json' } });
      return Response.json({ error: 'pqc_encryption_required' }, { status: 403, headers });
    }
    if (policy.min_trust_level !== undefined) {
      const minimum = trustRank[policy.min_trust_level];
      if (!minimum || await senderTrust(request, store, callerDid) < minimum) {
        return jsonResponse({ error: 'insufficient_sender_trust' }, 403);
      }
    }
    const difficulty = policy.pow_difficulty ?? 0;
    if (difficulty !== 0) {
      const proof = /^([a-f0-9]{32}):([a-f0-9]{1,64})$/.exec(request.headers.get('x-delivery-pow') ?? '');
      if (!proof || !Number.isInteger(difficulty) || difficulty < 1 || difficulty > 256) {
        return jsonResponse({ error: 'proof_of_work_required' }, 403);
      }
      const digest = await sha256HexBytes(new TextEncoder().encode(
        `sorane.delivery.pow.v1:${targetBucket}:${request.method}:${url.pathname}:${proof[1]}:${proof[2]}`,
      ));
      const zeros = Math.floor(difficulty / 4);
      const remainder = difficulty % 4;
      if (!digest.startsWith('0'.repeat(zeros)) || (remainder !== 0 && parseInt(digest[zeros], 16) >= 2 ** (4 - remainder))
        || !await store.consumeChallenge(proof[1], await intakeChallengeBucket('pow', targetBucket), nowMs)) {
        return jsonResponse({ error: 'invalid_proof_of_work' }, 403);
      }
    }
    if (!policy.require_oid4vp) return null;
    const oid4vpHeader = (request.headers.get('x-delivery-oid4vp') ?? '').trim();
    if (!oid4vpHeader) {
      return jsonResponse({ error: 'oid4vp_required' }, 403);
    }
    if (options.verifyOid4vp) {
      const vpRes = await options.verifyOid4vp({
        proofHeader: oid4vpHeader,
        recipientBucket: targetBucket,
        recipientManifest: targetManifest,
        senderDid: callerDid,
        acceptedVcTypes: policy.accepted_vc_types,
        nowMs,
      });
      if (!vpRes.ok) {
        return jsonResponse({ error: 'oid4vp_verification_failed', detail: vpRes.reason }, 401);
      }
      return null;
    }
    if (!callerDid || !callerBucket) {
      return jsonResponse({ error: 'oid4vp_required', detail: 'sender_key_challenge_required' }, 403);
    }
    let parsedProof: Record<string, unknown> | null = null;
    try {
      const p = JSON.parse(oid4vpHeader) as unknown;
      if (p && typeof p === 'object' && !Array.isArray(p)) parsedProof = p as Record<string, unknown>;
    } catch {
      parsedProof = null;
    }
    if (!parsedProof) {
      return jsonResponse({ error: 'oid4vp_verification_failed', detail: 'invalid_oid4vp_header' }, 401);
    }
    let vcResult;
    try {
      vcResult = await verifyAliasVcAttestation({
        aliasKey: `oid4vp:${targetBucket}`,
        did: callerDid,
        attestation: parsedProof,
        trustedIssuerJwks: options.trustedIssuerJwks,
        trustedIssuers: options.trustedIssuers,
        issuerFetch: options.issuerFetch,
        keyBindingAudience: options.vcAudience ?? [url.origin, targetManifest.subject_did],
        acceptedVcTypes: policy.accepted_vc_types,
        nowSec,
      });
    } catch (err) {
      return jsonResponse(
        { error: 'oid4vp_verification_failed', detail: err instanceof Error ? err.message : String(err) },
        401,
      );
    }
    if (!vcResult.keyBindingNonce || !(await store.consumeChallenge(vcResult.keyBindingNonce, callerBucket, nowMs))) {
      return jsonResponse({ error: 'oid4vp_verification_failed', detail: 'invalid_or_expired_nonce' }, 401);
    }
    return null;
  };

  if (url.pathname === '/api/delivery/v1/storage/buckets' &&
      ['GET', 'POST', 'PATCH', 'DELETE'].includes(request.method)) {
    if (!customStorage) return jsonResponse({ error: 'custom_storage_not_configured' }, 501);
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const rootErr = requireRootAuth(auth);
    if (rootErr) return rootErr;
    if (request.method === 'GET') {
      const set = await customStorage.profiles(auth.bucket);
      return jsonResponse({ buckets: set.profiles.map(storageProfileSummary), default_id: set.defaultId ?? null }, 200);
    }
    const body = await readJsonObject(request, 8192).catch((error) => {
      if (error instanceof BodyTooLargeError) return 'too_large' as const;
      throw error;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);
    if (request.method === 'POST') {
      const profile = await customStorage.register(auth.bucket, body);
      return profile
        ? jsonResponse({ bucket: storageProfileSummary(profile) }, 201)
        : jsonResponse({ error: 'invalid_storage_profile_or_limit' }, 400);
    }
    const id = body.storage_id;
    if (request.method === 'PATCH' && id === null) {
      await customStorage.setDefault(auth.bucket, null);
      return jsonResponse({ ok: true }, 200);
    }
    if (typeof id !== 'string' || !STORAGE_ID.test(id)) return jsonResponse({ error: 'invalid_storage_id' }, 400);
    const ok = request.method === 'PATCH'
      ? await customStorage.setDefault(auth.bucket, id)
      : await customStorage.disable(auth.bucket, id);
    return ok ? jsonResponse({ ok: true }, 200) : jsonResponse({ error: 'storage_not_found' }, 404);
  }

  if (url.pathname === '/api/delivery/v1/blobs/presign-upload' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'blob:upload');
    if (scopeErr) return scopeErr;
    if (!options.s3Presign) {
      return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    }
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const blobId = typeof body.blob_id === 'string' ? body.blob_id.trim().toLowerCase() : '';
    if (!HEX_SHA256_RE.test(blobId)) {
      return jsonResponse({ error: 'invalid_blob_id' }, 400);
    }
    const sizeBytes = typeof body.size_bytes === 'number' ? body.size_bytes : NaN;
    const maxPresign = Math.min(options.maxPresignBlobBytes ?? MAX_PRESIGN_BLOB_BYTES,
      customStorage ? SHARED_FILE_BYTES + 16 : MAX_PRESIGN_BLOB_BYTES);
    if (!Number.isInteger(sizeBytes) || sizeBytes <= 0) {
      return jsonResponse({ error: 'invalid_size_bytes' }, 400);
    }
    if (sizeBytes > maxPresign) {
      return jsonResponse({ error: 'payload_too_large' }, 413);
    }
    const sha256Base64 = typeof body.sha256_base64 === 'string' ? body.sha256_base64.trim() : '';
    if (sha256Base64 && !/^[A-Za-z0-9+/]{43}=$/.test(sha256Base64)) {
      return jsonResponse({ error: 'invalid_sha256_base64' }, 400);
    }

    const recipients = Array.isArray(body.recipients)
      ? body.recipients
          .filter((r): r is string => typeof r === 'string')
          .map((s) => s.trim().toLowerCase())
          .filter((s) => HEX_SHA256_RE.test(s))
          .slice(0, 16)
      : [];

    for (const targetBucket of new Set(recipients)) {
      const gateError = await enforceIntakePolicy(targetBucket, auth.did, auth.bucket);
      if (gateError) return gateError;
    }

    await blobStore.pruneExpired?.(nowMs);
    if (!blobStore.reserveBlob) {
      return jsonResponse({ error: 'blob_store_does_not_support_reservation' }, 501);
    }
    const outcome = await blobStore.reserveBlob(blobId, auth.bucket, sizeBytes, {
      maxOwnerBytes: options.maxBlobBytesPerKey ?? MAX_BLOB_BYTES_PER_KEY,
      ...(recipients.length > 0 ? { recipients } : {}),
      expiresAt: nowMs + DEFAULT_DELIVERY_TTL_MS,
    });
    if (outcome === 'conflict') return jsonResponse({ error: 'blob_owned_by_another_key' }, 409);
    if (outcome === 'quota') return jsonResponse({ error: 'blob_quota_exceeded' }, 507);
    if (outcome === 'full') return jsonResponse({ error: 'blob_store_full' }, 507);

    const signedHeaders: Record<string, string> = {
      'content-length': String(sizeBytes),
      ...(sha256Base64 ? { 'x-amz-checksum-sha256': sha256Base64 } : {}),
    };
    const presigned = await presignS3Url(options.s3Presign, {
      method: 'PUT',
      key: `blobs/${blobId}`,
      expiresInSec: options.presignTtlSec ?? 300,
      signedHeaders,
      nowMs,
    });
    return jsonResponse(
      {
        ok: true,
        blob_id: blobId,
        status: outcome,
        method: 'PUT',
        upload_url: presigned.url,
        required_headers: presigned.signedHeaders,
        expires_at: presigned.expiresAt,
      },
      200,
    );
  }

  if (url.pathname === '/api/delivery/v1/blobs/multipart/initiate' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'blob:upload');
    if (scopeErr) return scopeErr;
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const blobId = typeof body.blob_id === 'string' ? body.blob_id.trim().toLowerCase() : '';
    if (!HEX_SHA256_RE.test(blobId)) return jsonResponse({ error: 'invalid_blob_id' }, 400);
    const totalSize = typeof body.total_size_bytes === 'number' ? body.total_size_bytes : NaN;
    if (!Number.isSafeInteger(totalSize) || totalSize <= 0) return jsonResponse({ error: 'invalid_size_bytes' }, 400);
    if (totalSize > Math.min(options.maxMultipartBlobBytes ?? DEFAULT_MULTIPART_BLOB_BYTES, MAX_MULTIPART_BLOB_BYTES)) {
      return jsonResponse({ error: 'payload_too_large' }, 413);
    }

    const partBytes = body.part_size_bytes;
    if (partBytes !== undefined && (typeof partBytes !== 'number' || !Number.isSafeInteger(partBytes) ||
        partBytes < 1 || partBytes > MAX_PRESIGN_BLOB_BYTES ||
        Math.ceil(totalSize / partBytes) > MAX_MULTIPART_PARTS)) {
      return jsonResponse({ error: 'invalid_size_bytes' }, 400);
    }

    const requestedId = body.storage_id;
    if (requestedId !== undefined && (typeof requestedId !== 'string' || !STORAGE_ID.test(requestedId))) {
      return jsonResponse({ error: 'invalid_storage_id' }, 400);
    }
    const storageId = requestedId ?? (await customStorage?.profiles(auth.bucket))?.defaultId;
    const target = storageId && customStorage ? await customStorage.resolve(auth.bucket, storageId, true) : null;
    if (storageId && !target) return jsonResponse({ error: 'storage_not_found' }, 404);
    const config = target?.config ?? options.s3Presign;
    if (customStorage) {
      // Fixed layout makes the plaintext ceiling independent of the sender's claims about AEAD overhead.
      if (typeof partBytes !== 'number' || partBytes <= 16) return jsonResponse({ error: 'invalid_size_bytes' }, 400);
      const count = Math.ceil(totalSize / partBytes);
      const plainSize = totalSize - 16 * count;
      if (plainSize < 0 || Math.max(1, Math.ceil(plainSize / (partBytes - 16))) !== count) {
        return jsonResponse({ error: 'invalid_size_bytes' }, 400);
      }
      if (plainSize > (target?.profile.maxFileBytes ?? SHARED_FILE_BYTES)) {
        return jsonResponse({ error: 'payload_too_large' }, 413);
      }
    }

    if (!config) return jsonResponse({ error: 's3_presign_not_configured' }, 501);

    const recipients = Array.isArray(body.recipients)
      ? body.recipients
          .filter((r): r is string => typeof r === 'string')
          .map((s) => s.trim().toLowerCase())
          .filter((s) => HEX_SHA256_RE.test(s))
          .slice(0, 16)
      : [];

    for (const targetBucket of new Set(recipients)) {
      const gateError = await enforceIntakePolicy(targetBucket, auth.did, auth.bucket);
      if (gateError) return gateError;
    }

    await blobStore.pruneExpired?.(nowMs);
    if (!blobStore.reserveBlob) {
      return jsonResponse({ error: 'blob_store_does_not_support_reservation' }, 501);
    }
    const outcome = await blobStore.reserveBlob(blobId, auth.bucket, totalSize, {
      maxOwnerBytes: options.maxBlobBytesPerKey ?? (target ? 20_000_000_000 : MAX_BLOB_BYTES_PER_KEY),
      ...(target ? { storageId: target.profile.id } : {}),
      ...(recipients.length > 0 ? { recipients } : {}),
      expiresAt: nowMs + DEFAULT_DELIVERY_TTL_MS,
      ...(typeof partBytes === 'number' ? { multipartPartBytes: partBytes } : {}),
    });
    if (outcome === 'conflict') return jsonResponse({ error: 'blob_owned_by_another_key' }, 409);
    if (outcome === 'quota') return jsonResponse({ error: 'blob_quota_exceeded' }, 507);
    if (outcome === 'full') return jsonResponse({ error: 'blob_store_full' }, 507);

    // A second initiation would create another storage upload against the same reservation.
    if (outcome === 'duplicate') return jsonResponse({ error: 'multipart_blob_already_reserved' }, 409);

    const expiresAt = nowMs + DEFAULT_DELIVERY_TTL_MS;
    if (target && customStorage) {
      const created = await customStorage.start(blobId, {
        blobId, owner: auth.bucket, storageId: target.profile.id, uploadId: '',
        expiresAt: nowMs + CHALLENGE_TTL_MS,
        sizeBytes: totalSize, partBytes: Number(partBytes), state: 'starting', hashes: {}, recipients, acked: [],
      });
      if (!created) {
        await blobStore.delete(blobId);
        return jsonResponse({ error: 'multipart_blob_already_reserved' }, 409);
      }
    }
    try {
      const signed = await signS3Request(config, {
        method: 'POST',
        key: `blobs/${blobId}`,
        queryParams: { uploads: '' },
        ...(target ? { headers: { 'x-amz-meta-sorane-blob-id': blobId } } : {}),
        nowMs,
      });
      const s3Res = await fetchS3(signed.url, { method: 'POST', headers: signed.headers });
      if (s3Res.ok) {
        const match = (await s3Res.text()).match(/<UploadId>([^<]+)<\/UploadId>/);
        if (match) {
          let grant: string | undefined;
          if (target && customStorage) {
            const upload = await customStorage.changeUpload(blobId, (current) => current.state === 'starting'
              ? { ...current, uploadId: match[1], expiresAt, state: 'uploading' } : null);
            if (!upload) throw new Error('Missing multipart reservation');
            grant = await customStorage.grant(url.origin, blobId, upload, Math.min(expiresAt, nowMs + CHALLENGE_TTL_MS));
          }
          return jsonResponse({
            ok: true, blob_id: blobId, upload_id: match[1], status: outcome,
            max_presign_parts: MAX_PRESIGN_PARTS_PER_REQUEST,
            ...(grant ? { part_grant: grant } : {}),
          }, 200);
        }
      }
      if (!target) await blobStore.delete(blobId);
      else if (s3Res.status >= 400 && s3Res.status < 500) {
        await customStorage?.changeUpload(blobId, (upload) => ({ ...upload, expiresAt: nowMs }));
      }
      return jsonResponse({
        error: s3Res.ok ? 's3_multipart_missing_upload_id' : 's3_multipart_initiate_failed',
        status: s3Res.status,
      }, 502);
    } catch {
      if (!target) await blobStore.delete(blobId);
      return jsonResponse({ error: 's3_multipart_initiate_failed' }, 502);
    }
  }

  if (url.pathname === '/api/delivery/v1/blobs/multipart/presign-part' && request.method === 'POST') {
    const body = await readJsonObject(request, 16 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const blobId = typeof body.blob_id === 'string' ? body.blob_id.trim().toLowerCase() : '';
    const uploadId = typeof body.upload_id === 'string' ? body.upload_id.trim() : '';
    if (!HEX_SHA256_RE.test(blobId)) return jsonResponse({ error: 'invalid_blob_id' }, 400);
    if (!uploadId) return jsonResponse({ error: 'invalid_upload_id' }, 400);
    const batch = body.parts !== undefined;
    const parts = batch ? body.parts : [body];
    if (!Array.isArray(parts) || parts.length < 1 || parts.length > MAX_PRESIGN_PARTS_PER_REQUEST) {
      return jsonResponse({ error: 'invalid_multipart_parts' }, 400);
    }

    const inputs: { number: number; size: number; sha256: string }[] = [];
    const seen = new Set<number>();
    for (const entry of parts) {
      if (!entry || typeof entry !== 'object') return jsonResponse({ error: 'invalid_multipart_parts' }, 400);
      const number = entry.part_number;
      const size = entry.part_size_bytes;
      const sha256 = typeof entry.sha256_base64 === 'string' ? entry.sha256_base64.trim() : '';
      if (!Number.isSafeInteger(number) || number < 1 || number > MAX_MULTIPART_PARTS || seen.has(number)) {
        return jsonResponse({ error: 'invalid_part_number' }, 400);
      }
      if (!Number.isSafeInteger(size) || size < 1 || size > MAX_PRESIGN_BLOB_BYTES) {
        return jsonResponse({ error: 'invalid_size_bytes' }, 400);
      }
      if (sha256 && !/^[A-Za-z0-9+/]{43}=$/.test(sha256)) {
        return jsonResponse({ error: 'invalid_sha256_base64' }, 400);
      }
      seen.add(number);
      inputs.push({ number, size, sha256 });
    }

    const meta = await blobStore.getBlobMeta?.(blobId);
    const grant = body.part_grant;
    const upload = meta?.storageId ? await customStorage?.upload(blobId) : null;
    let actor: string;
    if (typeof grant === 'string') {
      if (!customStorage || !upload || upload.uploadId !== uploadId ||
          !await customStorage.checkGrant(grant, url.origin, blobId, upload, nowMs)) {
        return jsonResponse({ error: 'invalid_part_grant' }, 401);
      }
      actor = upload.owner;
    } else {
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const scopeErr = requireDelegatedScope(auth, 'blob:upload');
      if (scopeErr) return scopeErr;
      actor = auth.bucket;
    }
    const owner = meta?.owner ?? await blobStore.ownerOf(blobId);
    if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
    if (owner !== actor) return jsonResponse({ error: 'forbidden' }, 403);
    if (meta && inputs.reduce((sum, part) => sum + part.size, 0) > meta.sizeBytes) {
      return jsonResponse({ error: 'invalid_size_bytes' }, 400);
    }

    if (meta?.multipartPartBytes) {
      const stride = meta.multipartPartBytes;
      if (inputs.some((part) => part.size !== Math.min(stride, meta.sizeBytes - (part.number - 1) * stride))) {
        return jsonResponse({ error: 'invalid_size_bytes' }, 400);
      }
    }

    const s3Config = await resolveS3(meta);
    if (!s3Config) return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    if (meta?.storageId) {
      if (!customStorage || !upload || upload.uploadId !== uploadId ||
          upload.expiresAt <= nowMs || inputs.some((part) => !part.sha256)) {
        return jsonResponse({ error: 'invalid_multipart_reservation' }, 409);
      }
      const updated = await customStorage.changeUpload(blobId, (current) => {
        if (current.state !== 'uploading' || inputs.some((part) =>
          current.hashes[part.number] !== undefined && current.hashes[part.number] !== part.sha256)) return null;
        return { ...current, hashes: { ...current.hashes,
          ...Object.fromEntries(inputs.map((part) => [part.number, part.sha256])),
        } };
      });
      if (!updated) return jsonResponse({ error: 'multipart_part_conflict' }, 409);
    }
    const signedParts = await Promise.all(inputs.map(async (part) => {
      const presigned = await presignS3Url(s3Config, {
        method: 'PUT',
        key: `blobs/${blobId}`,
        queryParams: { partNumber: String(part.number), uploadId },
        expiresInSec: options.presignTtlSec ?? 300,
        signedHeaders: {
          'content-length': String(part.size),
          ...(part.sha256 ? { 'x-amz-checksum-sha256': part.sha256 } : {}),
        },
        nowMs,
      });
      return {
        ok: true,
        blob_id: blobId,
        part_number: part.number,
        method: 'PUT',
        upload_url: presigned.url,
        required_headers: presigned.signedHeaders,
        expires_at: presigned.expiresAt,
      };
    }));
    const renewed = typeof grant !== 'string' && upload && customStorage
      ? await customStorage.grant(url.origin, blobId, upload, Math.min(upload.expiresAt, nowMs + CHALLENGE_TTL_MS))
      : undefined;
    return jsonResponse({
      ...(batch ? { ok: true, parts: signedParts } : signedParts[0]),
      ...(renewed ? { part_grant: renewed } : {}),
    }, 200);
  }

  if (url.pathname === '/api/delivery/v1/blobs/multipart/complete' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'blob:upload');
    if (scopeErr) return scopeErr;
    const body = await readJsonObject(request, 2 * 1024 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const blobId = typeof body.blob_id === 'string' ? body.blob_id.trim().toLowerCase() : '';
    const uploadId = typeof body.upload_id === 'string' ? body.upload_id.trim() : '';
    const parts = Array.isArray(body.parts) ? body.parts : [];
    if (!HEX_SHA256_RE.test(blobId)) return jsonResponse({ error: 'invalid_blob_id' }, 400);
    if (!uploadId || parts.length === 0) return jsonResponse({ error: 'invalid_multipart_complete' }, 400);

    const meta = await blobStore.getBlobMeta?.(blobId);
    const owner = meta?.owner ?? await blobStore.ownerOf(blobId);
    if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
    if (owner !== auth.bucket) return jsonResponse({ error: 'forbidden' }, 403);

    const escapeXml = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    if (parts.length > MAX_MULTIPART_PARTS ||
        (meta?.multipartPartBytes && parts.length !== Math.ceil(meta.sizeBytes / meta.multipartPartBytes)) ||
        parts.some((part, index) =>
      !part || part.part_number !== index + 1 || typeof part.etag !== 'string' ||
      !part.etag || part.etag.length > 128
    )) return jsonResponse({ error: 'invalid_multipart_parts' }, 400);
    const partsXml = parts.map((part) =>
      `<Part><PartNumber>${part.part_number}</PartNumber><ETag>${escapeXml(part.etag)}</ETag></Part>`
    ).join('');

    const config = await resolveS3(meta);
    if (!config) return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    const xmlBody = `<CompleteMultipartUpload>${partsXml}</CompleteMultipartUpload>`;
    const commitTag = await sha256HexBytes(new TextEncoder().encode(xmlBody));
    const custom = meta?.storageId && customStorage ? customStorage : null;

    const markComplete = async () => {
      const result = await custom?.changeUpload(blobId, (upload) => {
        if (upload.commitTag !== commitTag) return null;
        if (upload.state === 'complete') return upload;
        return upload.state === 'completing' ? { ...upload, state: 'complete' } : null;
      });
      return !custom || result?.state === 'complete';
    };
    const storedByS3 = async () => {
      const head = await signS3Request(config, { method: 'HEAD', key: `blobs/${blobId}`, nowMs });
      const result = await fetchS3(head.url, { method: 'HEAD', headers: head.headers }).catch(() => null);
      return result?.ok && result.headers.get('x-amz-meta-sorane-blob-id') === blobId &&
        result.headers.get('content-length') === String(meta?.sizeBytes);
    };
    if (custom) {
      const prior = await custom.upload(blobId);
      if (prior?.uploadId !== uploadId || prior.expiresAt <= nowMs) {
        return jsonResponse({ error: 'invalid_multipart_reservation' }, 409);
      }
      if (prior.state === 'complete' && prior.commitTag === commitTag) {
        return jsonResponse({ ok: true, blob_id: blobId }, 200);
      }
      if (prior.state === 'completing' && prior.commitTag === commitTag) {
        if (await storedByS3() && await markComplete()) return jsonResponse({ ok: true, blob_id: blobId }, 200);
        return jsonResponse({ error: 's3_multipart_complete_pending' }, 502);
      }
      const started = await custom.changeUpload(blobId, (upload) =>
        upload.state === 'uploading' && upload.uploadId === uploadId && upload.expiresAt > nowMs &&
        parts.every((part) => upload.hashes[part.part_number] !== undefined)
          ? { ...upload, state: 'completing', commitTag } : null);
      if (!started) return jsonResponse({ error: 'invalid_multipart_reservation' }, 409);
    }

    const signed = await signS3Request(config, {
      method: 'POST',
      key: `blobs/${blobId}`,
      queryParams: { uploadId },
      headers: { 'content-type': 'application/xml' },
      body: xmlBody,
      nowMs,
    });
    const s3Res = await fetchS3(signed.url, { method: 'POST', headers: signed.headers, body: xmlBody }).catch(() => null);
    // S3 may send 200 before it knows whether multipart completion succeeds.
    const result = s3Res?.ok ? await s3Res.text().catch(() => '') : '';
    if (!s3Res?.ok || !/<(?:[\w.-]+:)?CompleteMultipartUploadResult[\s/>]/.test(result) ||
        /<(?:[\w.-]+:)?Error[\s/>]/.test(result)) {
      if (custom) {
        if (await storedByS3() && await markComplete()) return jsonResponse({ ok: true, blob_id: blobId }, 200);
        if (s3Res && (s3Res.status >= 400 && s3Res.status < 500 || /<(?:[\w.-]+:)?Error[\s/>]/.test(result))) {
          await custom.changeUpload(blobId, (upload) =>
            upload.state === 'completing' ? { ...upload, state: 'uploading' } : null);
        }
      }
      return jsonResponse({ error: 's3_multipart_complete_failed', status: s3Res?.status }, 502);
    }
    if (!await markComplete()) return jsonResponse({ error: 'invalid_multipart_reservation' }, 409);
    return jsonResponse({ ok: true, blob_id: blobId }, 200);
  }

  if (url.pathname === '/api/delivery/v1/blobs/multipart/abort' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'blob:upload');
    if (scopeErr) return scopeErr;
    const body = await readJsonObject(request, 16 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const blobId = typeof body.blob_id === 'string' ? body.blob_id.trim().toLowerCase() : '';
    const uploadId = typeof body.upload_id === 'string' ? body.upload_id.trim() : '';
    if (!HEX_SHA256_RE.test(blobId)) return jsonResponse({ error: 'invalid_blob_id' }, 400);
    if (!uploadId) return jsonResponse({ error: 'invalid_upload_id' }, 400);

    const meta = await blobStore.getBlobMeta?.(blobId);
    const owner = meta?.owner ?? await blobStore.ownerOf(blobId);
    if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
    if (owner !== auth.bucket) return jsonResponse({ error: 'forbidden' }, 403);

    const config = await resolveS3(meta);
    if (!config) return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    if (meta?.storageId && customStorage) {
      const started = await customStorage.changeUpload(blobId, (upload) =>
        upload.uploadId === uploadId && (upload.state === 'uploading' || upload.state === 'aborting')
          ? { ...upload, state: 'aborting' } : null);
      if (!started) return jsonResponse({ error: 'invalid_multipart_reservation' }, 409);
      const next = await maintainCustomUpload(customStorage, blobId, (id) => blobStore.delete(id),
        options.fetchImpl ?? fetch, nowMs);
      return next !== null ? jsonResponse({ error: 's3_multipart_abort_failed' }, 502)
        : jsonResponse({ ok: true, blob_id: blobId, aborted: true }, 200);
    }
    const signed = await signS3Request(config, {
      method: 'DELETE',
      key: `blobs/${blobId}`,
      queryParams: { uploadId },
      nowMs,
    });
    const aborted = await fetchS3(signed.url, { method: 'DELETE', headers: signed.headers }).catch(() => null);
    if (!aborted?.ok) {
      return jsonResponse({ error: 's3_multipart_abort_failed' }, 502);
    }
    await blobStore.delete(blobId);
    return jsonResponse({ ok: true, blob_id: blobId, aborted: true }, 200);
  }

  const presignDownloadMatch = url.pathname.match(/^\/api\/delivery\/v1\/blobs\/([a-f0-9]{64})\/presign-download$/);
  if (presignDownloadMatch && request.method === 'GET') {
    const blobId = presignDownloadMatch[1];
    const suspResp = await checkSuspended('blob_id', blobId);
    if (suspResp) return suspResp;
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'blob:download');
    if (scopeErr) return scopeErr;
    const meta = await blobStore.getBlobMeta?.(blobId);
    if (!meta?.storageId && !options.s3Presign) {
      return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    }
    const config = await resolveS3(meta);
    if (!config) return jsonResponse({ error: 's3_presign_not_configured' }, 501);
    if (!meta) {
      const owner = await blobStore.ownerOf(blobId);
      if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
      const allowed = blobStore.canDelete ? await blobStore.canDelete(blobId, auth.bucket) : owner === auth.bucket;
      if (!allowed) return jsonResponse({ error: 'forbidden' }, 403);
    } else if (meta.owner !== auth.bucket && !meta.recipients.includes(auth.bucket)) {
      return jsonResponse({ error: 'forbidden' }, 403);
    }

    if (meta?.storageId) {
      const upload = await customStorage?.upload(blobId);
      if (upload?.state !== 'complete' || upload.expiresAt <= nowMs) {
        return jsonResponse({ error: 'blob_not_found' }, 404);
      }
    }
    const presigned = await presignS3Url(config, {
      method: 'GET',
      key: `blobs/${blobId}`,
      expiresInSec: options.presignTtlSec ?? 300,
      nowMs,
    });
    return jsonResponse(
      {
        ok: true,
        blob_id: blobId,
        method: 'GET',
        download_url: presigned.url,
        expires_at: presigned.expiresAt,
      },
      200,
    );
  }

  const blobMatch = url.pathname.match(/^\/api\/delivery\/v1\/blobs\/([a-f0-9]{64})$/);
  if (blobMatch) {
    const blobId = blobMatch[1];
    if (request.method === 'PUT') {
      // Uploads are signed like every other relay write, so each blob has an owner (plus optional authorized recipients).
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const scopeErr = requireDelegatedScope(auth, 'blob:upload');
      if (scopeErr) return scopeErr;
      const rawBuf = await readBody(request, Math.min(
        options.maxDirectBlobBytes ?? MAX_BLOB_BYTES, customStorage ? SHARED_FILE_BYTES + 16 : MAX_BLOB_BYTES,
      )).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (rawBuf === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (rawBuf.byteLength === 0) return jsonResponse({ error: 'empty_blob' }, 400);
      const bytes = new Uint8Array(rawBuf);
      const actualHash = await sha256HexBytes(bytes);
      if (actualHash !== blobId) {
        return jsonResponse({ error: 'blob_hash_mismatch' }, 400);
      }
      await blobStore.pruneExpired?.(nowMs);
      const rawRecipients = request.headers.get('x-delivery-recipients') ?? '';
      const recipients = rawRecipients
        .split(',')
        .map((s) => s.trim().toLowerCase())
        .filter((s) => HEX_SHA256_RE.test(s))
        .slice(0, 16);
      for (const targetBucket of new Set(recipients)) {
        const gateError = await enforceIntakePolicy(targetBucket, auth.did, auth.bucket);
        if (gateError) return gateError;
      }
      const outcome = await blobStore.put(blobId, bytes, auth.bucket, {
        maxOwnerBytes: options.maxBlobBytesPerKey ?? MAX_BLOB_BYTES_PER_KEY,
        ...(recipients.length > 0 ? { recipients } : {}),
        expiresAt: nowMs + DEFAULT_DELIVERY_TTL_MS,
      });
      if (outcome === 'conflict') return jsonResponse({ error: 'blob_owned_by_another_key' }, 409);
      if (outcome === 'quota') return jsonResponse({ error: 'blob_quota_exceeded' }, 507);
      if (outcome === 'full') return jsonResponse({ error: 'blob_store_full' }, 507);
      emitCryptoAudit({
        event: 'blob_put',
        outcome: 'allowed',
        alg: extractAlgFromDidJwk(auth.did),
        bucket_prefix: auth.bucket,
      });
      return jsonResponse({ ok: true, blob_id: blobId, status: outcome }, outcome === 'stored' ? 201 : 200);
    }
    if (request.method === 'GET') {
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const scopeErr = requireDelegatedScope(auth, 'blob:download');
      if (scopeErr) return scopeErr;
      const meta = blobStore.getBlobMeta ? await blobStore.getBlobMeta(blobId) : null;
      const owner = meta ? meta.owner : await blobStore.ownerOf(blobId);
      if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
      const allowed = meta
        ? meta.owner === auth.bucket || meta.recipients.includes(auth.bucket)
        : blobStore.canDelete
          ? await blobStore.canDelete(blobId, auth.bucket)
          : owner === auth.bucket;
      if (!allowed) return jsonResponse({ error: 'forbidden' }, 403);
      const body = blobStore.open
        ? await blobStore.open(blobId)
        : await blobStore.get(blobId).then((bytes) => bytes && new Uint8Array(bytes).buffer);
      if (!body) return jsonResponse({ error: 'blob_not_found' }, 404);
      return new Response(body, {
        status: 200,
        headers: {
          'content-type': 'application/octet-stream',
          'etag': `"${blobId}"`,
          ...CORS_HEADERS,
        },
      });
    }
    if (request.method === 'DELETE') {
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const scopeErr = requireDelegatedScope(auth, 'blob:upload', 'inbox:ack');
      if (scopeErr) return scopeErr;
      const custom = await deleteCustomBlob(blobId, auth.bucket, false);
      if (custom === 'forbidden') return jsonResponse({ error: 'forbidden' }, 403);
      if (custom === 'retry') return jsonResponse({ error: 's3_blob_delete_failed' }, 502);
      if (custom === 'held') return jsonResponse({ error: 'erasure_deferred_legal_hold' }, 423);
      if (custom) return jsonResponse({ ok: true, deleted: custom === 'deleted' }, 200);
      const owner = await blobStore.ownerOf(blobId);
      if (owner === null) return jsonResponse({ error: 'blob_not_found' }, 404);
      const allowed = blobStore.canDelete
        ? await blobStore.canDelete(blobId, auth.bucket)
        : owner === auth.bucket;
      if (!allowed) return jsonResponse({ error: 'forbidden' }, 403);
      if (complianceStore && (await complianceStore.getActiveLegalHolds('blob_id', blobId, nowMs)).length > 0) {
        return jsonResponse({ error: 'erasure_deferred_legal_hold' }, 423);
      }
      const deleted = await blobStore.delete(blobId);
      if (deleted) {
        await deleteS3BlobIfConfigured(blobId);
      }
      emitCryptoAudit({
        event: 'blob_delete',
        outcome: 'allowed',
        alg: extractAlgFromDidJwk(auth.did),
        bucket_prefix: auth.bucket,
      });
      return jsonResponse({ ok: true, deleted }, 200);
    }
  }

  if (url.pathname === '/api/delivery/v1/receipt-issuer' && request.method === 'GET') {
    const relayKey = await resolveRelaySigningKey(options);
    if (!relayKey) return jsonResponse({ error: 'relay_signing_key_policy_denied' }, 503);
    return jsonResponse({ issuer: relayKey.did });
  }

  if (url.pathname === '/api/delivery/v1/challenge' && request.method === 'GET') {
    const bucket = (url.searchParams.get('recipient_bucket') ?? '').toLowerCase();
    if (!HEX_SHA256_RE.test(bucket)) {
      return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
    }
    const purpose = url.searchParams.get('purpose');
    if (purpose !== null && purpose !== 'oidc' && purpose !== 'pow') {
      return jsonResponse({ error: 'invalid_challenge_purpose' }, 400);
    }
    const nonce = randomNonceHex();
    const scope = purpose ? await intakeChallengeBucket(purpose, bucket) : bucket;
    await store.putChallenge(nonce, scope, nowMs + CHALLENGE_TTL_MS);
    return jsonResponse({ nonce, recipient_bucket: bucket, expires_in_ms: CHALLENGE_TTL_MS }, 200);
  }

  if (url.pathname === '/api/delivery/v1/auth/session' && request.method === 'POST') {
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);
    const did = typeof body.did === 'string' ? body.did : '';
    const nonce = typeof body.nonce === 'string' ? body.nonce : '';
    const sig = typeof body.sig === 'string' ? body.sig : '';
    if (!did || !nonce || !sig) {
      return jsonResponse({ error: 'invalid_session_request' }, 400);
    }

    // Profile E: Delegated AI agent scoped session exchange
    if (body.actor_did !== undefined || body.signing_key_id !== undefined || body.delegation_vc !== undefined) {
      const actorDid = typeof body.actor_did === 'string' ? body.actor_did : '';
      const signingKeyId = typeof body.signing_key_id === 'string' ? body.signing_key_id : '';
      const delegationVc = body.delegation_vc as AgentDelegationCredential | undefined;
      if (!actorDid || !signingKeyId || !delegationVc || typeof delegationVc !== 'object') {
        return jsonResponse({ error: 'invalid_session_request' }, 400);
      }
      if (did.length > MAX_CHALLENGE_DID_CHARS || actorDid.length > MAX_CHALLENGE_DID_CHARS) {
        return jsonResponse({ error: 'invalid_did' }, 400);
      }
      if (nonce.length > MAX_CHALLENGE_NONCE_CHARS) {
        return jsonResponse({ error: 'invalid_or_expired_nonce' }, 401);
      }
      if (sig.length > MAX_CHALLENGE_SIG_CHARS) {
        return jsonResponse({ error: 'invalid_challenge_signature' }, 401);
      }

      let principalBucket: string;
      let actorBucket: string;
      let actorPubJwk;
      try {
        publicJwkFromDidJwk(did);
        principalBucket = await keyHashFromDid(did);
        actorPubJwk = publicJwkFromDidJwk(actorDid);
        actorBucket = await keyHashFromDid(actorDid);
      } catch {
        return jsonResponse({ error: 'invalid_did' }, 400);
      }

      const manifest = await store.getManifest(principalBucket);
      if (!manifest) {
        return jsonResponse({ error: 'delegation_revoked', detail: 'principal_manifest_not_found' }, 401);
      }
      const subkey = manifest.signing_keys?.find((sk) => sk.id === signingKeyId);
      if (!subkey || (subkey.expires_at !== undefined && subkey.expires_at <= nowSec)) {
        return jsonResponse({ error: 'delegation_revoked', detail: 'signing_subkey_missing_or_expired' }, 401);
      }
      if (subkey.actor_did && subkey.actor_did !== actorDid) {
        return jsonResponse({ error: 'invalid_delegation', detail: 'actor_did_mismatch_manifest' }, 401);
      }
      // Verify subkey's publicKeyJwk matches actorDid
      try {
        const subkeyDid = didJwkFromPublicJwk(subkey.publicKeyJwk as P256PublicJwk);
        if (subkeyDid !== actorDid) {
          return jsonResponse({ error: 'invalid_delegation', detail: 'subkey_jwk_mismatch_actor_did' }, 401);
        }
      } catch {
        return jsonResponse({ error: 'invalid_delegation', detail: 'invalid_subkey_jwk' }, 401);
      }

      const vcCheck = await verifyAgentDelegationCredential(delegationVc, {
        nowMs,
        expectedPrincipalDid: did,
        expectedActorDid: actorDid,
        expectedSigningKeyId: signingKeyId,
      });
      if (!vcCheck.valid) {
        return jsonResponse({ error: 'invalid_delegation', detail: vcCheck.reason }, 401);
      }
      if (
        delegationVc.credentialSubject.min_manifest_seq !== undefined
        && manifest.seq < delegationVc.credentialSubject.min_manifest_seq
      ) {
        return jsonResponse({ error: 'delegation_revoked', detail: 'manifest_seq_below_min' }, 401);
      }

      // Verify challenge signature by actor_did over `${nonce}:${principalBucket}:${actorBucket}`
      try {
        const verified = await verifyCoseSign1(base64UrlDecodeBytes(sig), actorPubJwk);
        const signedText = new TextDecoder().decode(verified.payload);
        if (signedText !== `${nonce}:${principalBucket}:${actorBucket}`) {
          return jsonResponse({ error: 'challenge_payload_mismatch' }, 401);
        }
      } catch {
        return jsonResponse({ error: 'invalid_challenge_signature' }, 401);
      }

      const validNonce = await store.consumeChallenge(nonce, principalBucket, nowMs);
      if (!validNonce) {
        return jsonResponse({ error: 'invalid_or_expired_nonce' }, 401);
      }

      const effectiveScopes = computeEffectiveScopes(subkey.scopes, vcCheck.scopes);
      if (effectiveScopes.length === 0) {
        return jsonResponse({ error: 'insufficient_delegation_scope' }, 403);
      }

      const token = `sdd_sess_${randomNonceHex()}${randomNonceHex()}`;
      const sessionTtlMs = Math.min(CHALLENGE_TTL_MS, Math.max(1_000, vcCheck.validUntilMs - nowMs));
      await sessionStore.put(token, {
        did,
        bucket: principalBucket,
        expiresAt: nowMs + sessionTtlMs,
        delegated: true,
        actorDid,
        actorBucket,
        signingKeyId,
        delegationDigest: vcCheck.digest,
        scopes: new Set(effectiveScopes),
      }, nowMs);
      return jsonResponse({
        ok: true,
        token,
        did,
        recipient_bucket: principalBucket,
        delegated: true,
        actor_did: actorDid,
        actor_bucket: actorBucket,
        signing_key_id: signingKeyId,
        delegation_digest: vcCheck.digest,
        scopes: effectiveScopes,
        expires_in_ms: sessionTtlMs,
      }, 200);
    }

    const auth = await verifyChallengeCredentials(did, nonce, sig, store, nowMs);
    if (!auth.ok) return auth.response;

    const token = `sdd_sess_${randomNonceHex()}${randomNonceHex()}`;
    await sessionStore.put(token, {
      did: auth.did,
      bucket: auth.bucket,
      expiresAt: nowMs + CHALLENGE_TTL_MS,
    }, nowMs);
    return jsonResponse({
      ok: true,
      token,
      did: auth.did,
      recipient_bucket: auth.bucket,
      expires_in_ms: CHALLENGE_TTL_MS,
    }, 200);
  }

  const manifestMatch = url.pathname.match(/^\/api\/delivery\/v1\/manifests\/([a-f0-9]{64})$/);
  if (manifestMatch) {
    const keyHash = manifestMatch[1];
    const suspResp = await checkSuspended('key_hash', keyHash);
    if (suspResp) return suspResp;
    if (request.method === 'GET') {
      const manifest = await store.getManifest(keyHash);
      if (!manifest) return jsonResponse({ error: 'manifest_not_found' }, 404);
      return jsonResponse(manifest, 200);
    }
    if (request.method === 'PUT') {
      const body = await readJsonObject(request, 64 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

      const manifest = body as unknown as EndpointManifest;
      try {
        await verifyRegistration(manifest, nowSec);
        const computedHash = await keyHashFromDid(manifest.subject_did);
        if (computedHash !== keyHash) {
          emitCryptoAudit({
            event: 'manifest_put',
            outcome: 'denied',
            alg: extractAlgFromDidJwk(manifest.subject_did),
            error_code: 'key_hash_mismatch',
            bucket_prefix: keyHash,
          });
          return jsonResponse({ error: 'key_hash_mismatch' }, 400);
        }
      } catch (err) {
        emitCryptoAudit({
          event: 'manifest_put',
          outcome: 'denied',
          alg: extractAlgFromDidJwk(manifest?.subject_did),
          error_code: err instanceof ManifestPolicyDenied ? 'manifest_policy_denied' : 'invalid_manifest',
          bucket_prefix: keyHash,
        });
        return jsonResponse(
          { error: 'invalid_manifest', ...(err instanceof ManifestPolicyDenied ? { reason: 'manifest_policy_denied' } : {}), detail: err instanceof Error ? err.message : String(err) },
          400,
        );
      }

      if (options.cryptoTelemetry) {
        const rootJwk = publicJwkFromDidJwk(manifest.subject_did) as { kty?: string; crv?: string; alg?: string };
        const rootAlg = rootJwk.kty === 'AKP' && typeof rootJwk.alg === 'string'
          ? rootJwk.alg
          : rootJwk.kty === 'EC' && rootJwk.crv === 'P-256'
            ? 'ES256'
            : 'unknown';
        options.cryptoTelemetry.record('signing', rootAlg);
        for (const ek of manifest.encryption_keys ?? []) {
          if (ek.status !== 'retiring') options.cryptoTelemetry.record('kem', ek.alg);
        }
        for (const a of manifest.crypto_capabilities?.aead ?? ['AES-256-GCM']) {
          options.cryptoTelemetry.record('aead', a);
        }
        for (const k of manifest.crypto_capabilities?.kdf ?? ['hkdf-sha256']) {
          options.cryptoTelemetry.record('kdf', k);
        }
        for (const h of manifest.crypto_capabilities?.hash ?? ['sha-256']) {
          options.cryptoTelemetry.record('hash', h);
        }
      }

      const outcome = await store.putManifest(keyHash, manifest);
      if (outcome === 'stale_seq') {
        emitCryptoAudit({
          event: 'manifest_put',
          outcome: 'denied',
          alg: extractAlgFromDidJwk(manifest.subject_did),
          error_code: 'stale_manifest_seq',
          bucket_prefix: keyHash,
        });
        return jsonResponse({ error: 'stale_manifest_seq' }, 409);
      }
      await recordAccessAudit('manifest_put', keyHash, keyHash);
      emitCryptoAudit({
        event: 'manifest_put',
        outcome: 'allowed',
        alg: extractAlgFromDidJwk(manifest.subject_did),
        bucket_prefix: keyHash,
      });
      return jsonResponse({ ok: true, key_hash: keyHash, seq: manifest.seq }, 200);
    }
  }

  const succeedMatch = url.pathname.match(/^\/api\/delivery\/v1\/manifests\/([a-f0-9]{64})\/succeed$/);
  if (succeedMatch && request.method === 'POST') {
    const oldKeyHash = succeedMatch[1];
    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const cert = body.cert as KeySuccessionCert | undefined;
    const newManifest = body.new_manifest as EndpointManifest | undefined;
    const oldManifest = body.old_manifest as EndpointManifest | undefined;
    if (!cert || !newManifest) {
      return jsonResponse({ error: 'invalid_succession_request' }, 400);
    }

    let newKeyHash: string;
    try {
      await verifyKeySuccessionCert(cert, undefined, undefined, activeAgilityPolicy);
      const computedOldHash = await keyHashFromDid(cert.old_did);
      if (computedOldHash !== oldKeyHash) {
        return jsonResponse({ error: 'key_hash_mismatch' }, 400);
      }
      await verifySignedManifest(newManifest, nowSec, activeAgilityPolicy);
      if (newManifest.subject_did !== cert.new_did) {
        return jsonResponse({ error: 'new_manifest_did_mismatch' }, 400);
      }
      newKeyHash = await keyHashFromDid(newManifest.subject_did);
      if (oldManifest !== undefined) {
        await verifySignedManifest(oldManifest, nowSec, activeAgilityPolicy);
        if (oldManifest.subject_did !== cert.old_did) {
          return jsonResponse({ error: 'old_manifest_did_mismatch' }, 400);
        }
        if (
          oldManifest.successor
          && (
            oldManifest.successor.old_did !== cert.old_did
            || oldManifest.successor.new_did !== cert.new_did
            || oldManifest.successor.issued_at !== cert.issued_at
            || oldManifest.successor.old_sig !== cert.old_sig
            || oldManifest.successor.new_sig !== cert.new_sig
          )
        ) {
          return jsonResponse({ error: 'old_manifest_successor_mismatch' }, 400);
        }
      }
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_succession', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }

    if (oldManifest !== undefined) {
      const oldOutcome = await store.putManifest(oldKeyHash, oldManifest);
      if (oldOutcome === 'stale_seq') {
        return jsonResponse({ error: 'stale_manifest_seq' }, 409);
      }
    }
    const newOutcome = await store.putManifest(newKeyHash, newManifest);
    if (newOutcome === 'stale_seq') {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }

    const migratedAliases: string[] = [];
    if (Array.isArray(body.alias_keys)) {
      if (body.alias_keys.length > 64) {
        return jsonResponse({ error: 'too_many_alias_keys' }, 400);
      }
      const seenAliases = new Set<string>();
      for (const rawKey of body.alias_keys) {
        if (typeof rawKey !== 'string' || !rawKey.trim()) continue;
        const normalizedKey = normalizeAliasKeyInput(rawKey);
        if (!normalizedKey || seenAliases.has(normalizedKey)) continue;
        seenAliases.add(normalizedKey);
        const existing = await store.getAliasBinding(normalizedKey);
        if (existing && existing.key_hash === oldKeyHash) {
          if (await store.bindAlias({
            ...existing,
            key_hash: newKeyHash,
            did: cert.new_did,
            updated_at: nowMs,
          }, existing)) migratedAliases.push(normalizedKey);
        }
      }
    }

    emitCryptoAudit({
      event: 'manifest_succeed',
      outcome: 'allowed',
      alg: extractAlgFromDidJwk(cert.new_did),
      bucket_prefix: oldKeyHash,
    });
    return jsonResponse({
      ok: true,
      old_key_hash: oldKeyHash,
      new_key_hash: newKeyHash,
      new_seq: newManifest.seq,
      migrated_aliases: migratedAliases,
    }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts/bind' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    if (auth.delegated) {
      return jsonResponse({ error: 'delegated_agent_root_op_forbidden' }, 403);
    }

    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const provider = body.provider === 'github' || body.provider === 'gitlab' ? body.provider : null;
    const host = typeof body.host === 'string' ? body.host : undefined;
    const accessToken = typeof body.access_token === 'string' ? body.access_token : '';
    const manifest = body.manifest as EndpointManifest | undefined;
    if (!provider || !accessToken || !manifest) {
      return jsonResponse({ error: 'invalid_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifyRegistration(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
    if (auth.did !== manifest.subject_did) {
      return jsonResponse({ error: 'manifest_owner_mismatch' }, 403);
    }

    let profile;
    try {
      profile = await fetchGitAccountProfile(provider, accessToken, host, options.fetchImpl, options.allowedGitHosts);
    } catch (err) {
      return jsonResponse(
        { error: 'provider_auth_failed', detail: err instanceof Error ? err.message : String(err) },
        401,
      );
    }

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    await store.putManifest(keyHash, manifest);
    const record: AccountBindingRecord = {
      subject: profile.subject,
      provider: profile.provider,
      host: profile.host,
      username: profile.username,
      display_name: profile.displayName,
      did: manifest.subject_did,
      key_hash: keyHash,
      updated_at: nowMs,
    };
    const aliasKey = normalizeAliasKeyInput(profile.subject);
    if (aliasKey) {
      const bound = await store.bindAlias({
        alias_key: aliasKey,
        did: manifest.subject_did,
        key_hash: keyHash,
        trust_level: 'idp_verified',
        display_name: profile.displayName,
        attestation: {
          kind: 'git_oauth',
          verification_version: 2,
          provider: profile.provider,
          subject: profile.subject,
          verified_at: nowMs,
        },
        updated_at: nowMs,
      });
      if (!bound) return jsonResponse({ error: 'alias_already_bound' }, 409);
    }
    await store.bindAccount(record);
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts/bind-oidc' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    if (auth.delegated) {
      return jsonResponse({ error: 'delegated_agent_root_op_forbidden' }, 403);
    }

    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const provider = (
      body.provider === 'google'
      || body.provider === 'gbizid'
      || body.provider === 'digital-auth'
      || body.provider === 'oidc'
    ) ? body.provider : null;
    const idToken = typeof body.id_token === 'string' ? body.id_token : '';
    const manifest = body.manifest as EndpointManifest | undefined;
    if (!provider || !idToken || !manifest) {
      return jsonResponse({ error: 'invalid_oidc_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifyRegistration(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
    if (auth.did !== manifest.subject_did) {
      return jsonResponse({ error: 'manifest_owner_mismatch' }, 403);
    }

    const verified = await verifyOidcBinding(provider, idToken, body, keyHash);
    if (verified instanceof Response) return verified;
    let identity = verified;
    if (identity.provider === 'gbizid' && identity.corporateNumber) {
      if (body.alias_key !== undefined && typeof body.alias_key !== 'string') {
        return jsonResponse({ error: 'invalid_corporate_alias' }, 400);
      }
      const requested = normalizeAliasKeyInput(body.alias_key ?? `corp:jp:${identity.corporateNumber}`);
      const subject = requested?.startsWith('corp:jp:') && oidcAliasForIdentity(identity, requested);
      if (!subject) return jsonResponse({ error: 'invalid_corporate_alias' }, 403);
      identity = { ...identity, subject };
    }
    if (await oidcAccountDisabled(identity.issuer, identity.sub)) {
      return jsonResponse({ error: 'oidc_account_disabled' }, 403);
    }
    const roleError = gbizRoleError(identity, identity.subject);
    if (roleError) {
      emitCryptoAudit({ event: 'oidc_bind', outcome: 'denied', error_code: roleError,
        alg: extractAlgFromDidJwk(manifest.subject_did), bucket_prefix: keyHash });
      return jsonResponse({ error: 'organization_alias_authorization_required' }, 403);
    }
    const decision = await organizationOidcAliasDecision(identity.subject, identity, options);
    if (decision === 'unavailable') return jsonResponse({ error: 'organization_alias_authorization_unavailable' }, 503);
    if (decision === 'deny') return jsonResponse({ error: 'organization_alias_authorization_required' }, 403);

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    await store.putManifest(keyHash, manifest);
    const record: AccountBindingRecord = {
      subject: identity.subject,
      provider: identity.provider,
      host: identity.orgDomain ?? identity.issuer,
      username: identity.username,
      display_name: identity.displayName,
      org_domain: identity.orgDomain,
      did: manifest.subject_did,
      key_hash: keyHash,
      updated_at: nowMs,
    };
    const oidcAliasKey = normalizeAliasKeyInput(
      identity.provider === 'google' && identity.email
        ? `google:email:${identity.email}`
        : identity.subject,
    );
    if (oidcAliasKey) {
      const bound = await store.bindAlias({
        alias_key: oidcAliasKey,
        did: manifest.subject_did,
        key_hash: keyHash,
        trust_level: 'idp_verified',
        display_name: identity.displayName,
        org_domain: identity.orgDomain,
        oidc_subject: identity.sub,
        attestation: {
          kind: 'oidc',
          verification_version: 2,
          provider: identity.provider,
          issuer: identity.issuer,
          subject: identity.subject,
          verified_at: nowMs,
        },
        updated_at: nowMs,
      });
      if (!bound) return jsonResponse({ error: 'alias_already_bound' }, 409);
    }
    await store.bindAccount(record);
    emitCryptoAudit({ event: 'oidc_bind', outcome: 'allowed',
      alg: extractAlgFromDidJwk(manifest.subject_did), bucket_prefix: keyHash });
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/accounts' && request.method === 'GET') {
    const subject = url.searchParams.get('subject') ?? '';
    if (!subject) return jsonResponse({ error: 'missing_subject' }, 400);
    const binding = await store.getAccountBinding(subject);
    if (!binding) return jsonResponse({ error: 'account_not_found' }, 404);
    const aliasKey = normalizeAliasKeyInput(subject);
    const alias = aliasKey ? await store.getAliasBinding(aliasKey) : null;
    if (alias?.attestation?.verification_version !== 2 || alias.attestation.subject !== subject) {
      return jsonResponse({ error: 'account_reverification_required' }, 403);
    }
    if (alias.attestation.kind === 'oidc' && alias.attestation.issuer && alias.oidc_subject
      && await oidcAccountDisabled(alias.attestation.issuer, alias.oidc_subject)) {
      return jsonResponse({ error: 'account_not_found' }, 404);
    }
    const manifest = await store.getManifest(alias.key_hash);
    return jsonResponse({ binding: { ...binding, did: alias.did, key_hash: alias.key_hash }, manifest }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/bind' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    if (auth.delegated) {
      return jsonResponse({ error: 'delegated_agent_root_op_forbidden' }, 403);
    }

    const body = await readJsonObject(request, 64 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const manifest = body.manifest as EndpointManifest | undefined;
    if (!manifest) {
      return jsonResponse({ error: 'invalid_alias_bind_request' }, 400);
    }

    let keyHash: string;
    try {
      await verifyRegistration(manifest, nowSec);
      keyHash = await keyHashFromDid(manifest.subject_did);
    } catch (err) {
      return jsonResponse(
        { error: 'invalid_manifest', detail: err instanceof Error ? err.message : String(err) },
        400,
      );
    }
    if (auth.did !== manifest.subject_did) {
      return jsonResponse({ error: 'manifest_owner_mismatch' }, 403);
    }

    const rawAlias = typeof body.alias_key === 'string' ? body.alias_key : '';
    const requestedAliasKey = rawAlias ? normalizeAliasKeyInput(rawAlias) : null;
    if (rawAlias && !requestedAliasKey) {
      return jsonResponse({ error: 'invalid_alias_key' }, 400);
    }

    const tenantId = typeof body.tenant_id === 'string' && body.tenant_id.trim()
      ? body.tenant_id.trim()
      : undefined;
    const requestedDisplayName = typeof body.display_name === 'string' ? body.display_name.trim() : '';
    const requestedOrgDomain = typeof body.org_domain === 'string' && body.org_domain.trim()
      ? body.org_domain.trim().toLowerCase()
      : undefined;

    let aliasKey = requestedAliasKey;
    let trustLevel: TrustLevel;
    let displayName = requestedDisplayName;
    let orgDomain = requestedOrgDomain;
    let attestation: AliasAttestation;
    let oidcSubject: string | undefined;

    const provider = typeof body.provider === 'string' ? body.provider : '';
    if (provider === 'github' || provider === 'gitlab') {
      const accessToken = typeof body.access_token === 'string' ? body.access_token : '';
      const host = typeof body.host === 'string' ? body.host : undefined;
      if (!accessToken) {
        return jsonResponse({ error: 'invalid_alias_bind_request' }, 400);
      }
      let profile;
      try {
        profile = await fetchGitAccountProfile(provider, accessToken, host, options.fetchImpl, options.allowedGitHosts);
      } catch (err) {
        return jsonResponse(
          { error: 'provider_auth_failed', detail: err instanceof Error ? err.message : String(err) },
          401,
        );
      }
      const derivedKey = normalizeAliasKeyInput(profile.subject);
      if (!derivedKey || (aliasKey && aliasKey !== derivedKey)) {
        return jsonResponse({ error: 'alias_key_mismatch' }, 403);
      }
      aliasKey = derivedKey;
      trustLevel = 'idp_verified';
      displayName = profile.displayName;
      orgDomain = undefined;
      attestation = {
        kind: 'git_oauth',
        verification_version: 2,
        provider: profile.provider,
        subject: profile.subject,
        verified_at: nowMs,
      };
    } else if (provider === 'google' || provider === 'gbizid' || provider === 'digital-auth' || provider === 'oidc') {
      const idToken = typeof body.id_token === 'string' ? body.id_token : '';
      const verified = await verifyOidcBinding(provider, idToken, body, keyHash);
      if (verified instanceof Response) return verified;
      const identity = verified;
      aliasKey = oidcAliasForIdentity(identity, aliasKey);
      if (!aliasKey) return jsonResponse({ error: 'alias_key_mismatch' }, 403);
      const roleError = gbizRoleError(identity, aliasKey);
      if (roleError) {
        emitCryptoAudit({
          event: 'oidc_bind',
          outcome: 'denied',
          error_code: roleError,
          alg: extractAlgFromDidJwk(manifest.subject_did),
          bucket_prefix: keyHash,
        });
        return jsonResponse({ error: roleError }, 403);
      }
      if (await oidcAccountDisabled(identity.issuer, identity.sub)) return jsonResponse({ error: 'oidc_account_disabled' }, 403);
      const decision = await organizationOidcAliasDecision(aliasKey, identity, options);
      if (decision === 'unavailable') return jsonResponse({ error: 'organization_alias_authorization_unavailable' }, 503);
      if (decision === 'deny') return jsonResponse({ error: 'organization_alias_authorization_required' }, 403);
      oidcSubject = identity.sub;
      trustLevel = 'idp_verified';
      displayName = identity.displayName;
      orgDomain = identity.orgDomain;
      attestation = {
        kind: 'oidc',
        verification_version: 2,
        provider: identity.provider,
        issuer: identity.issuer,
        subject: identity.subject,
        verified_at: nowMs,
      };
      emitCryptoAudit({
        event: 'oidc_bind',
        outcome: 'allowed',
        alg: extractAlgFromDidJwk(manifest.subject_did),
        bucket_prefix: keyHash,
      });
    } else if (body.trust_level === 'vc_attested') {
      if (!aliasKey) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      const rawAttestation = (body.attestation && typeof body.attestation === 'object')
        ? (body.attestation as Record<string, unknown>)
        : null;
      const format = rawAttestation?.format;
      if (
        !rawAttestation
        || (format !== 'sd-jwt' && format !== 'mdoc' && format !== 'domain-linkage' && format !== 'corp-registry' && format !== 'jwt_vc')
      ) {
        return jsonResponse({ error: 'invalid_vc_attestation' }, 400);
      }
      let credentialDigest = typeof rawAttestation.credential_digest === 'string'
        ? rawAttestation.credential_digest.toLowerCase()
        : undefined;
      if (options.verifyVcAttestation) {
        let vcResult;
        try {
          vcResult = await options.verifyVcAttestation({
            aliasKey,
            did: manifest.subject_did,
            attestation: rawAttestation,
          });
        } catch (err) {
          return jsonResponse(
            { error: 'vc_verification_failed', detail: err instanceof Error ? err.message : String(err) },
            401,
          );
        }
        if (!vcResult) {
          return jsonResponse({ error: 'vc_verification_failed' }, 401);
        }
        displayName = vcResult.verifiedName ?? '';
        orgDomain = vcResult.orgDomain;
        credentialDigest = vcResult.credentialDigest ?? credentialDigest;
      } else {
        let vcResult;
        try {
          vcResult = await verifyAliasVcAttestation({
            aliasKey,
            did: manifest.subject_did,
            attestation: rawAttestation,
            trustedIssuerJwks: options.trustedIssuerJwks,
            trustedIssuers: options.trustedIssuers,
            issuerFetch: options.issuerFetch,
            keyBindingAudience: options.vcAudience ?? url.origin,
            nowSec,
          });
        } catch (err) {
          return jsonResponse(
            { error: 'vc_verification_failed', detail: err instanceof Error ? err.message : String(err) },
            401,
          );
        }
        // The key-binding nonce must be a challenge this relay issued to the holder's bucket
        // (GET /challenge), used once: a recorded presentation cannot be replayed.
        if (vcResult.keyBindingNonce && !(await store.consumeChallenge(vcResult.keyBindingNonce, keyHash, nowMs))) {
          return jsonResponse({ error: 'vc_verification_failed', detail: 'invalid_or_expired_nonce' }, 401);
        }
        displayName = vcResult.verifiedName ?? '';
        orgDomain = vcResult.orgDomain;
        credentialDigest = vcResult.credentialDigest;
      }
      // A credential attests the holder's own alias; it does not take an alias another DID holds.
      const heldBinding = await store.getAliasBinding(aliasKey);
      if (heldBinding && heldBinding.did !== manifest.subject_did) {
        return jsonResponse({ error: 'alias_already_bound' }, 409);
      }
      trustLevel = 'vc_attested';
      attestation = {
        kind: 'vc',
        verification_version: 2,
        format,
        credential_digest: credentialDigest,
        verified_at: nowMs,
      };
    } else {
      if (!aliasKey) {
        return jsonResponse({ error: 'invalid_alias_key' }, 400);
      }
      if (aliasKey.startsWith('corp:jp:')) {
        return jsonResponse({ error: 'corp_requires_attestation' }, 403);
      }
      const selfAssertable = aliasKey.startsWith('local:')
        || aliasKey.startsWith('note:')
        || aliasKey.startsWith('person:blind:');
      if (!selfAssertable) {
        return jsonResponse({ error: 'idp_alias_requires_verification' }, 403);
      }
      if (aliasKey.startsWith('person:blind:') && !tenantId) {
        return jsonResponse({ error: 'blind_alias_requires_tenant_id' }, 400);
      }
      trustLevel = 'self_asserted';
      attestation = {
        kind: 'self_asserted',
        verified_at: nowMs,
      };
    }

    if (aliasKey.startsWith('person:blind:') && !tenantId) {
      return jsonResponse({ error: 'blind_alias_requires_tenant_id' }, 400);
    }

    if (trustLevel === 'self_asserted') {
      // A self-asserted claim proves nothing about the alias, so it may not take an alias
      // away from another DID.
      const existing = await store.getAliasBinding(aliasKey);
      if (existing && existing.did !== manifest.subject_did) {
        return jsonResponse({ error: 'alias_already_bound' }, 409);
      }
    }

    const existingManifest = await store.getManifest(keyHash);
    if (
      existingManifest
      && (manifest.seq < existingManifest.seq
        || (manifest.seq === existingManifest.seq && manifest.proof !== existingManifest.proof))
    ) {
      return jsonResponse({ error: 'stale_manifest_seq' }, 409);
    }
    const aliasSusp = await checkSuspended('alias_key', aliasKey);
    if (aliasSusp) return aliasSusp;
    const keySusp = await checkSuspended('key_hash', keyHash);
    if (keySusp) return keySusp;
    await store.putManifest(keyHash, manifest);
    const record: AliasBindingRecord = {
      alias_key: aliasKey,
      did: manifest.subject_did,
      key_hash: keyHash,
      trust_level: trustLevel,
      display_name: displayName || aliasKey,
      ...(orgDomain ? { org_domain: orgDomain } : {}),
      ...(tenantId ? { tenant_id: tenantId } : {}),
      attestation,
      updated_at: nowMs,
    };
    if (!await store.bindAlias({ ...record, ...(oidcSubject ? { oidc_subject: oidcSubject } : {}) })) {
      return jsonResponse({ error: 'alias_already_bound' }, 409);
    }
    await recordAccessAudit('alias_bind', aliasKey, keyHash);
    return jsonResponse({ ok: true, binding: record }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/bind' && request.method === 'DELETE') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const rootErr = requireRootAuth(auth);
    if (rootErr) return rootErr;

    let rawAlias = url.searchParams.get('alias') ?? '';
    if (!rawAlias) {
      const body = await readJsonObject(request, 16 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (body && typeof body.alias_key === 'string') {
        rawAlias = body.alias_key;
      }
    }
    const aliasKey = normalizeAliasKeyInput(rawAlias);
    if (!aliasKey) return jsonResponse({ error: 'invalid_alias_key' }, 400);

    const existing = await store.getAliasBinding(aliasKey);
    if (!existing) return jsonResponse({ error: 'alias_not_found' }, 404);
    if (existing.did !== auth.did) {
      return jsonResponse({ error: 'alias_owner_mismatch' }, 403);
    }
    if (!await store.deleteAliasBinding(aliasKey, auth.did)) {
      return jsonResponse({ error: 'alias_owner_mismatch' }, 403);
    }
    return jsonResponse({ ok: true, alias_key: aliasKey, deleted: true }, 200);
  }

  if (url.pathname === '/api/delivery/v1/aliases/resolve' && request.method === 'GET') {
    const rawAlias = url.searchParams.get('alias') ?? '';
    const aliasKey = normalizeAliasKeyInput(rawAlias);
    if (!aliasKey) return jsonResponse({ error: 'invalid_alias_key' }, 400);

    const isBlind = aliasKey.startsWith('person:blind:');
    const authHeader = request.headers.get('authorization') ?? '';
    const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
    const hasKeyChallenge = request.headers.has('x-delivery-did')
      && request.headers.has('x-delivery-nonce')
      && request.headers.has('x-delivery-sig');

    if (isBlind && !bearer && !hasKeyChallenge) {
      return jsonResponse({ error: 'blind_alias_requires_tenant_auth' }, 401);
    }

    const aliasSusp = await checkSuspended('alias_key', aliasKey);
    if (aliasSusp) return aliasSusp;

    const binding = await store.getAliasBinding(aliasKey);
    if (binding?.attestation.kind === 'oidc' && binding.attestation.issuer && binding.oidc_subject
      && await oidcAccountDisabled(binding.attestation.issuer, binding.oidc_subject)) {
      return jsonResponse({ error: 'alias_not_found' }, 404);
    }
    const verified = binding?.attestation?.verification_version === 2 && binding.trust_level !== 'self_asserted';
    const verifiedDomain = verified ? binding.org_domain : undefined;
    if (isBlind) {
      let authorized = false;
      if (bearer) {
        if (options.blindAliasReadToken && timingSafeEqualStr(bearer, options.blindAliasReadToken)) {
          authorized = true;
        } else if (binding?.tenant_id && options.tenantAuthTokens?.[binding.tenant_id]) {
          authorized = timingSafeEqualStr(bearer, options.tenantAuthTokens[binding.tenant_id]);
        }
        if (!authorized && binding) {
          const tenantJwt = await verifyTenantBearerJwt({
            token: bearer,
            tenantId: binding.tenant_id,
            orgDomain: verifiedDomain,
            audience: options.vcAudience ?? url.origin,
            trustedIssuerJwks: options.trustedIssuerJwks,
            fetchImpl: options.issuerFetch,
            allowDynamicDiscovery: verified,
            nowSec,
            replayCache: options.tenantJwtReplayCache,
          });
          if (tenantJwt) {
            authorized = true;
          } else if (options.oidcAudience) {
            try {
              const verifiedOidc = await verifyOidcIdToken(bearer, {
                provider: 'google',
                expectedAudience: options.oidcAudience,
                jwks: options.oidcJwks,
                fetchImpl: options.fetchImpl,
                nowSec,
              });
              const { domains } = extractTenantDomainsAndIssuers(binding.tenant_id, verifiedDomain);
              if (verifiedOidc.orgDomain && domains.includes(verifiedOidc.orgDomain.toLowerCase())) {
                authorized = true;
              }
            } catch {
              // Fall through to 401 blind_alias_requires_tenant_auth
            }
          }
        }
      } else if (hasKeyChallenge) {
        const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
        if (!auth.ok) return auth.response;
        if (binding && auth.did === binding.did) {
          authorized = true;
        }
      }
      if (!authorized) {
        return jsonResponse({ error: 'blind_alias_requires_tenant_auth' }, 401);
      }
    }

    if (!binding) return jsonResponse({ error: 'alias_not_found' }, 404);
    const manifest = await store.getManifest(binding.key_hash);
    return jsonResponse({
      alias_key: binding.alias_key,
      did: binding.did,
      key_hash: binding.key_hash,
      trust_level: verified ? binding.trust_level : 'self_asserted',
      ...(verified ? { verified_name: binding.display_name, org_domain: verifiedDomain } : {}),
      tenant_id: binding.tenant_id,
      attestation: binding.attestation,
      updated_at: binding.updated_at,
      manifest,
    }, 200);
  }

  const notificationStore = options.notificationStore ?? defaultNotificationStore;
  const receiptStore = options.receiptStore ?? defaultReceiptStore;
  const streamHub = options.streamHub ?? defaultStreamHub;
  const relayBaseUrl = `${url.origin}/api/delivery/v1`;

  const encodeBase64Url = (bytes: Uint8Array): string => {
    let bin = '';
    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  };

  if (url.pathname === '/api/delivery/v1/submit' && request.method === 'POST') {
    let senderBucket: string | undefined;
    let senderDid: string | undefined;
    let senderActorBucket: string | undefined;
    let senderDelegationDigest: string | undefined;
    if (request.headers.get('x-delivery-did') || request.headers.get('authorization')?.startsWith('Bearer sdd_sess_')) {
      const senderAuth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!senderAuth.ok) return senderAuth.response;
      const scopeErr = requireDelegatedScope(senderAuth, 'envelope:send');
      if (scopeErr) return scopeErr;
      senderBucket = senderAuth.bucket;
      senderDid = senderAuth.did;
      if (senderAuth.delegated) {
        senderActorBucket = senderAuth.actorBucket;
        senderDelegationDigest = senderAuth.delegationDigest;
      }
    }

    const contentType = (request.headers.get('content-type') ?? '').split(';')[0].trim().toLowerCase();
    let recipientBucket = '';
    const validItems: DeliveryEnvelopeInput[] = [];

    if (contentType === 'application/cose') {
      recipientBucket = (
        request.headers.get('x-delivery-recipient-bucket') ??
        url.searchParams.get('recipient_bucket') ??
        ''
      ).trim().toLowerCase();
      if (!HEX_SHA256_RE.test(recipientBucket)) {
        return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
      }
      const rawBuf = await readBody(request, MAX_COSE_BINARY_BYTES).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (rawBuf === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (rawBuf.byteLength === 0) return jsonResponse({ error: 'invalid_envelope' }, 400);
      const bytes = new Uint8Array(rawBuf);
      const envelopeId = await sha256HexBytes(bytes);
      validItems.push({ envelope_id: envelopeId, envelope: `sdd1:${encodeBase64Url(bytes)}` });
    } else {
      const body = await readJsonObject(request, 2 * 1024 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

      recipientBucket = typeof body.recipient_bucket === 'string' ? body.recipient_bucket.toLowerCase() : '';
      if (!HEX_SHA256_RE.test(recipientBucket)) {
        return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
      }
      if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > MAX_BATCH_ITEMS) {
        return jsonResponse({ error: 'invalid_items' }, 400);
      }

      for (const raw of body.items) {
        if (!raw || typeof raw !== 'object') return jsonResponse({ error: 'invalid_item' }, 400);
        const item = raw as Record<string, unknown>;
        const envelopeId = typeof item.envelope_id === 'string' ? item.envelope_id.toLowerCase() : '';
        const envelope = typeof item.envelope === 'string' ? item.envelope : '';
        if (
          !HEX_SHA256_RE.test(envelopeId)
          || (!envelope.startsWith('sdd1:') && !envelope.startsWith('spot1:'))
          || envelope.length > MAX_ENVELOPE_CHARS
        ) {
          return jsonResponse({ error: 'invalid_envelope' }, 400);
        }
        let decodedBytes: Uint8Array;
        try {
          decodedBytes = base64UrlDecodeBytes(envelope.slice(envelope.indexOf(':') + 1));
        } catch {
          return jsonResponse({ error: 'invalid_envelope' }, 400);
        }
        if (decodedBytes.byteLength === 0) {
          return jsonResponse({ error: 'invalid_envelope' }, 400);
        }
        const actualEnvelopeId = await sha256HexBytes(decodedBytes);
        if (actualEnvelopeId !== envelopeId) {
          return jsonResponse({ error: 'envelope_hash_mismatch' }, 400);
        }
        validItems.push({ envelope_id: envelopeId, envelope });
      }
    }

    if (options.allowPublicSubmit === false && !senderBucket) {
      return jsonResponse({ error: 'public_submit_disabled' }, 403);
    }
    if (options.allowedRecipientBuckets && !options.allowedRecipientBuckets.has(recipientBucket)) {
      return jsonResponse({ error: 'recipient_not_allowed' }, 403);
    }
    const recipientSusp = await checkSuspended('key_hash', recipientBucket);
    if (recipientSusp) return recipientSusp;
    if (senderBucket) {
      const senderSusp = await checkSuspended('key_hash', senderBucket);
      if (senderSusp) return senderSusp;
    }

    const gateError = await enforceIntakePolicy(recipientBucket, senderDid, senderBucket, validItems);
    if (gateError) return gateError;

    const relayKey = await resolveRelaySigningKey(options);
    if (!relayKey) return jsonResponse({ error: 'relay_signing_key_policy_denied' }, 503);
    const trusted = await senderTrust(request, store, senderDid) >= trustRank.idp_verified;
    const pending: DeliveryEnvelopeInput[] = [];
    const acknowledged: string[] = [];
    for (const item of validItems) {
      const receipt = await receiptStore.getReceipts(item.envelope_id, recipientBucket);
      if (receipt?.delivery_receipt) acknowledged.push(item.envelope_id);
      else pending.push(item);
    }
    const result = pending.length
      ? await store.putEnvelopes(recipientBucket, pending, nowMs, trusted)
      : { accepted: [], duplicates: [] };
    result.duplicates.push(...acknowledged);
    if (result.quotaExceeded) return jsonResponse({ error: 'inbox_quota_exceeded' }, 429);
    for (const eid of result.accepted) {
      await recordAccessAudit('submit', eid, senderBucket ?? recipientBucket);
    }
    emitCryptoAudit({
      event: 'submit',
      outcome: 'allowed',
      alg: extractAlgFromDidJwk(relayKey.did) ?? extractAlgFromDidJwk(senderDid),
      bucket_prefix: recipientBucket,
    });
    const submissionReceipts: Array<DeliveryReceiptCredential<SubmissionReceiptSubject>> = [];
    for (const item of validItems) {
      const existingRec = await receiptStore.getReceipts(item.envelope_id, recipientBucket);
      if (existingRec?.submission_receipt) {
        if (
          existingRec.recipient_bucket === recipientBucket
          && senderBucket !== undefined
          && existingRec.sender_bucket === senderBucket
          && existingRec.submission_receipt?.credentialSubject.recipient_bucket === recipientBucket
        ) {
          submissionReceipts.push(existingRec.submission_receipt);
        }
        continue;
      }
      const vc = await issueDeliveryReceiptCredential<SubmissionReceiptSubject>({
        receiptType: 'SubmissionReceiptCredential',
        subject: {
          id: senderBucket ?? recipientBucket,
          envelope_id: item.envelope_id,
          recipient_bucket: recipientBucket,
          submitted_at: nowMs,
          relay_url: relayBaseUrl,
          ...(senderBucket ? { sender_bucket: senderBucket } : {}),
          ...(senderActorBucket ? { actor_key_hash: senderActorBucket } : {}),
          ...(senderDelegationDigest ? { delegation_digest: senderDelegationDigest } : {}),
        },
        issuerPrivateJwk: relayKey.privateJwk,
        issuerPublicJwk: relayKey.publicJwk,
        issuedAtMs: nowMs,
      });
      const saved = await receiptStore.upsertReceipt(item.envelope_id, {
        recipient_bucket: recipientBucket,
        ...(senderBucket ? { sender_bucket: senderBucket } : {}),
        submission_receipt: vc,
        updated_at: nowMs,
      });
      if (saved.submission_receipt?.proof.proofValue === vc.proof.proofValue) submissionReceipts.push(vc);
    }

    if (result.accepted.length > 0) {
      const subs = await notificationStore.listSubscriptions(recipientBucket);
      await dispatchZeroKnowledgeNotifications(
        subs,
        {
          type: 'dev.sorane.delivery.inbox.updated',
          recipient_bucket: recipientBucket,
          envelope_ids: result.accepted,
          timestamp_ms: nowMs,
          relay_url: relayBaseUrl,
        },
        { fetchImpl: options.fetchImpl, vapid: options.vapid, streamHub, allowedHosts: options.notificationHosts },
      );
    }

    return jsonResponse(
      {
        ok: true,
        recipient_bucket: recipientBucket,
        ...result,
        submission_receipt: submissionReceipts[0],
        submission_receipts: submissionReceipts,
      },
      200,
    );
  }

  if (url.pathname === '/api/delivery/v1/inbox' && request.method === 'GET') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'inbox:read');
    if (scopeErr) return scopeErr;
    await store.pruneExpiredEnvelopes?.(auth.bucket, nowMs - DEFAULT_DELIVERY_TTL_MS);
    const sinceParam = Number(url.searchParams.get('since') ?? '0');
    const since = Number.isSafeInteger(sinceParam) && sinceParam >= 0 ? sinceParam : 0;
    const rawCursor = url.searchParams.get('cursor');
    const parts = rawCursor?.match(/^(\d{1,16}):([a-f0-9]{64})$/);
    if (rawCursor !== null && (!parts || !Number.isSafeInteger(Number(parts[1])))) {
      return jsonResponse({ error: 'invalid_cursor' }, 400);
    }
    const cursor = parts ? { receivedAt: Number(parts[1]), envelopeId: parts[2] } : undefined;
    const rows = await store.listInbox(auth.bucket, since, cursor);
    const items = rows.slice(0, DELIVERY_INBOX_PAGE_SIZE);
    const last = items.at(-1);
    return jsonResponse({
      recipient_did: auth.did,
      recipient_bucket: auth.bucket,
      items,
      ...(last && rows.length > items.length ? { next_cursor: `${last.received_at}:${last.envelope_id}` } : {}),
    }, 200);
  }

  if (url.pathname === '/api/delivery/v1/inbox/stream' && request.method === 'GET') {
    const isWebSocket = (request.headers.get('upgrade') ?? '').toLowerCase() === 'websocket';
    if (isWebSocket && (url.searchParams.has('access_token') || url.searchParams.has('token'))) {
      return jsonResponse({ error: 'ws_query_token_forbidden' }, 400);
    }
    const hasAuthAttempt =
      Boolean(request.headers.get('authorization')) ||
      (!isWebSocket && Boolean(url.searchParams.get('access_token'))) ||
      Boolean(request.headers.get('x-delivery-did'));

    let authResult: { did: string; bucket: string; expiresAt: number } | null = null;
    if (hasAuthAttempt || !isWebSocket) {
      const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
      if (!auth.ok) return auth.response;
      const scopeErr = requireDelegatedScope(auth, 'inbox:read');
      if (scopeErr) return scopeErr;
      authResult = {
        did: auth.did,
        bucket: auth.bucket,
        expiresAt: Math.min(auth.expiresAt ?? Infinity, nowMs + STREAM_AUTH_TTL_MS),
      };
    }

    if (isWebSocket && options.onWebSocketUpgrade) {
      const wsResponse = await options.onWebSocketUpgrade(request, authResult);
      if (wsResponse) return wsResponse;
    }

    if (!authResult) {
      return jsonResponse({ error: 'missing_challenge_headers' }, 401);
    }
    const authed = authResult;
    const usesSession = request.headers.get('authorization')?.startsWith('Bearer sdd_sess_')
      || url.searchParams.get('access_token')?.startsWith('sdd_sess_');
    const streamDeadline = authResult.expiresAt;
    const currentTime = options.nowMs ?? Date.now;
    let cleanup = () => {};
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let closed = false;
        const check = async () => {
          if (closed || currentTime() >= streamDeadline) return false;
          if (!usesSession) return true;
          const fresh = await verifyKeyChallenge(request, store, currentTime(), sessionStore);
          return fresh.ok && fresh.bucket === authed.bucket && !requireDelegatedScope(fresh, 'inbox:read');
        };
        const close = () => {
          if (closed) return;
          cleanup();
          controller.close();
        };
        const validate = async (chunk?: Uint8Array) => {
          try {
            if (!await check()) close();
            else if (chunk && !closed) {
              if ((controller.desiredSize ?? 0) > 0) controller.enqueue(chunk);
              else close();
            }
          } catch {
            close();
          }
        };
        const enc = new TextEncoder();
        controller.enqueue(enc.encode(`: connected ${authed.bucket}\n\n`));
        const unsubscribe = streamHub.subscribe(authed.bucket, (chunk) => { void validate(chunk); });
        const timer = setInterval(() => { void validate(); }, 5_000);
        cleanup = () => {
          closed = true;
          clearInterval(timer);
          unsubscribe();
        };
      },
      cancel() {
        cleanup();
      },
    }, { highWaterMark: 32 });
    return new Response(stream, {
      status: 200,
      headers: {
        'content-type': 'text/event-stream; charset=utf-8',
        'cache-control': 'no-cache, no-store',
        ...CORS_HEADERS,
      },
    });
  }

  if (url.pathname === '/api/delivery/v1/inbox/ephemeral' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'envelope:send');
    if (scopeErr) return scopeErr;
    const recipientBucket = (
      request.headers.get('x-delivery-recipient-bucket') ??
      url.searchParams.get('recipient_bucket') ??
      ''
    ).trim().toLowerCase();
    if (!HEX_SHA256_RE.test(recipientBucket)) {
      return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
    }
    const gateError = await enforceIntakePolicy(recipientBucket, auth.did, auth.bucket);
    if (gateError) return gateError;
    const rawBuf = await readBody(request, MAX_COSE_BINARY_BYTES).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (rawBuf === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (rawBuf.byteLength === 0) return jsonResponse({ error: 'invalid_envelope' }, 400);
    const bytes = new Uint8Array(rawBuf);
    let delivered = streamHub.publishEphemeralCose(recipientBucket, bytes);
    if (options.onEphemeralCose) {
      delivered += await options.onEphemeralCose(recipientBucket, bytes);
    }
    return jsonResponse({ ok: true, recipient_bucket: recipientBucket, delivered }, 200);
  }

  if (url.pathname === '/api/delivery/v1/inbox/ack' && request.method === 'POST') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'inbox:ack');
    if (scopeErr) return scopeErr;
    const body = await readJsonObject(request, 256 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body || !Array.isArray(body.envelope_ids)) {
      return jsonResponse({ error: 'invalid_envelope_ids' }, 400);
    }
    const ids = body.envelope_ids
      .filter((id): id is string => typeof id === 'string' && HEX_SHA256_RE.test(id))
      .slice(0, MAX_BATCH_ITEMS);

    // Validate optional recipient-signed end-to-end receipt VCs before mutating state
    const validatedRecipientReceipts = new Map<string, DeliveryReceiptCredential<RecipientReceiptSubject>>();
    const rawReceipts =
      body.recipient_receipts && typeof body.recipient_receipts === 'object' && !Array.isArray(body.recipient_receipts)
        ? (body.recipient_receipts as Record<string, unknown>)
        : body.recipient_receipt && ids.length === 1
          ? { [ids[0]]: body.recipient_receipt }
          : null;
    if (rawReceipts) {
      for (const [eid, rawVc] of Object.entries(rawReceipts)) {
        if (!HEX_SHA256_RE.test(eid)) continue;
        const vc = rawVc as DeliveryReceiptCredential<RecipientReceiptSubject>;
        const check = await verifyDeliveryReceiptCredential(vc, undefined, activeAgilityPolicy, { requireMint: true });
        const issuerOk = auth.delegated
          ? vc.issuer === auth.actorDid
            && vc.credentialSubject?.acted_on_behalf_of === auth.did
            && vc.credentialSubject?.delegation_digest === auth.delegationDigest
          : vc.issuer === auth.did;
        if (
          !check.valid
          || check.receiptType !== 'RecipientReceiptCredential'
          || !issuerOk
          || vc.credentialSubject?.envelope_id !== eid
        ) {
          return jsonResponse({ error: 'invalid_recipient_receipt', envelope_id: eid }, 400);
        }
        validatedRecipientReceipts.set(eid, vc);
      }
    }

    if (!ids.length) return jsonResponse({ ok: true, removed: 0, blobs_deleted: 0, delivery_receipts: [] });
    const relayKey = await resolveRelaySigningKey(options);
    if (!relayKey) return jsonResponse({ error: 'relay_signing_key_policy_denied' }, 503);
    const deliveryReceipts: Array<DeliveryReceiptCredential<RelayDeliveryReceiptSubject>> = [];
    const senderNotifyMap = new Map<string, string[]>();
    const acknowledged: string[] = [];
    for (const eid of new Set(ids)) {
      const record = await receiptStore.getReceipts(eid, auth.bucket);
      if (record?.delivery_receipt) {
        deliveryReceipts.push(record.delivery_receipt);
        acknowledged.push(eid);
        continue;
      }
      if (!await store.hasEnvelope(auth.bucket, eid)) continue;
      const deliveryVc = await issueDeliveryReceiptCredential<RelayDeliveryReceiptSubject>({
        receiptType: 'RelayDeliveryReceiptCredential',
        subject: {
          id: auth.bucket,
          envelope_id: eid,
          recipient_bucket: auth.bucket,
          acked_at: nowMs,
          relay_url: relayBaseUrl,
          ...(auth.delegated
            ? {
                acked_by_actor_key_hash: auth.actorBucket,
                delegation_digest: auth.delegationDigest,
              }
            : {}),
        },
        issuerPrivateJwk: relayKey.privateJwk,
        issuerPublicJwk: relayKey.publicJwk,
        issuedAtMs: nowMs,
      });
      const saved = await receiptStore.upsertReceipt(eid, {
        recipient_bucket: auth.bucket,
        delivery_receipt: deliveryVc,
        ...(validatedRecipientReceipts.has(eid)
          ? { recipient_receipt: validatedRecipientReceipts.get(eid) }
          : {}),
        updated_at: nowMs,
      });
      if (!saved.delivery_receipt) continue;
      deliveryReceipts.push(saved.delivery_receipt);
      acknowledged.push(eid);
      if (saved.sender_bucket && saved.delivery_receipt.proof.proofValue === deliveryVc.proof.proofValue) {
        const list = senderNotifyMap.get(saved.sender_bucket) ?? [];
        list.push(eid);
        senderNotifyMap.set(saved.sender_bucket, list);
      }
    }
    if (complianceStore && acknowledged.length > 0) {
      for (const eid of acknowledged) {
        const holds = [
          ...(await complianceStore.getActiveLegalHolds('envelope_id', eid, nowMs)),
          ...(await complianceStore.getActiveLegalHolds('key_hash', auth.bucket, nowMs)),
        ];
        if (holds.length > 0 && store.getEnvelope) {
          const env = await store.getEnvelope(auth.bucket, eid);
          if (env) {
            const maxExpiry = Math.max(...holds.map((h) => h.expires_at));
            await complianceStore.preserveEvidence({
              preserve_id: crypto.randomUUID(),
              target_kind: 'envelope_id',
              target_id: eid,
              recipient_bucket: auth.bucket,
              payload_json: JSON.stringify(env),
              preserved_at: nowMs,
              expires_at: maxExpiry,
            });
          }
        }
      }
    }
    const removed = (await store.ackEnvelopes(auth.bucket, acknowledged)).length;
    let blobsDeleted = 0;
    if (Array.isArray(body.blob_ids)) {
      const blobIds = body.blob_ids
        .filter((id): id is string => typeof id === 'string' && HEX_SHA256_RE.test(id))
        .slice(0, MAX_BATCH_ITEMS);
      for (const blobId of blobIds) {
        if (complianceStore) {
          const blobHolds = await complianceStore.getActiveLegalHolds('blob_id', blobId, nowMs);
          if (blobHolds.length > 0) {
            const meta = blobStore.getBlobMeta ? await blobStore.getBlobMeta(blobId) : null;
            const maxExpiry = Math.max(...blobHolds.map((h) => h.expires_at));
            await complianceStore.preserveEvidence({
              preserve_id: crypto.randomUUID(),
              target_kind: 'blob_id',
              target_id: blobId,
              recipient_bucket: auth.bucket,
              payload_json: JSON.stringify({ blob_id: blobId, meta }),
              preserved_at: nowMs,
              expires_at: maxExpiry,
            });
            // Skip physical deletion while under active legal hold
            continue;
          }
        }
        const pending = await customStorage?.upload(blobId);
        if (pending && (acknowledged.length > 0 || pending.state === 'deleting' || pending.state === 'released')) {
          if (await deleteCustomBlob(blobId, auth.bucket, true) === 'deleted') blobsDeleted++;
          continue;
        }
        if (pending || !acknowledged.length) continue;
        if (blobStore.ackRecipient) {
          const outcome = await blobStore.ackRecipient(blobId, auth.bucket);
          if (outcome === 'deleted') {
            blobsDeleted++;
            await deleteS3BlobIfConfigured(blobId);
          }
          continue;
        }
        const owner = await blobStore.ownerOf(blobId);
        if (owner === null) continue;
        const allowed = blobStore.canDelete
          ? await blobStore.canDelete(blobId, auth.bucket)
          : owner === auth.bucket;
        if (allowed && (await blobStore.delete(blobId))) {
          blobsDeleted++;
          await deleteS3BlobIfConfigured(blobId);
        }
      }
    }

    for (const [senderBucket, eids] of senderNotifyMap.entries()) {
      const subs = await notificationStore.listSubscriptions(senderBucket);
      await dispatchZeroKnowledgeNotifications(
        subs,
        {
          type: 'dev.sorane.delivery.receipt.issued',
          recipient_bucket: senderBucket,
          envelope_ids: eids,
          timestamp_ms: nowMs,
          relay_url: relayBaseUrl,
          receipt_type: 'RelayDeliveryReceiptCredential',
        },
        { fetchImpl: options.fetchImpl, vapid: options.vapid, streamHub, allowedHosts: options.notificationHosts },
      );
    }

    return jsonResponse(
      {
        ok: true,
        removed,
        blobs_deleted: blobsDeleted,
        delivery_receipts: deliveryReceipts,
      },
      200,
    );
  }

  const receiptMatch = url.pathname.match(/^\/api\/delivery\/v1\/receipts\/([a-f0-9]{64})$/);
  if (receiptMatch && request.method === 'GET') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const scopeErr = requireDelegatedScope(auth, 'inbox:read');
    if (scopeErr) return scopeErr;
    const envelopeId = receiptMatch[1];
    const recipient = url.searchParams.get('recipient_bucket');
    if (recipient !== null && !HEX_SHA256_RE.test(recipient)) {
      return jsonResponse({ error: 'invalid_recipient_bucket' }, 400);
    }
    const rec = await receiptStore.getReceipts(envelopeId, recipient ?? undefined, auth.bucket);
    if (!rec) {
      if (await receiptStore.getReceipts(envelopeId, recipient ?? undefined)) {
        return jsonResponse({ error: 'forbidden' }, 403);
      }
      return jsonResponse({ error: 'receipt_not_found' }, 404);
    }
    if (
      (rec.submission_receipt && rec.submission_receipt.credentialSubject.recipient_bucket !== rec.recipient_bucket)
      || (rec.recipient_bucket !== auth.bucket && rec.sender_bucket !== auth.bucket)
    ) {
      return jsonResponse({ error: 'forbidden' }, 403);
    }
    return jsonResponse({ ok: true, ...rec }, 200);
  }

  if (url.pathname === '/api/delivery/v1/notifications/subscriptions') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    if (request.method === 'GET') {
      const scopeErr = requireDelegatedScope(auth, 'notification:read');
      if (scopeErr) return scopeErr;
      const subscriptions = await notificationStore.listSubscriptions(auth.bucket);
      return jsonResponse(
        {
          ok: true,
          recipient_bucket: auth.bucket,
          subscriptions: subscriptions.map(({ webhook_secret: _secret, ...rest }) => rest),
        },
        200,
      );
    }
    if (request.method === 'POST') {
      const rootErr = requireRootAuth(auth);
      if (rootErr) return rootErr;
      const body = await readJsonObject(request, 16 * 1024).catch((err) => {
        if (err instanceof BodyTooLargeError) return 'too_large' as const;
        throw err;
      });
      if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
      if (!body) return jsonResponse({ error: 'invalid_json' }, 400);
      const channel = body.channel;
      if (channel !== 'web_push' && channel !== 'webhook' && channel !== 'email_gateway') {
        return jsonResponse({ error: 'invalid_notification_channel' }, 400);
      }
      const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
      if (!endpoint) {
        return jsonResponse({ error: 'invalid_notification_endpoint' }, 400);
      }
      if (!isAllowedNotificationEndpoint(endpoint, options.notificationHosts)) {
        return jsonResponse({ error: 'ssrf_endpoint_rejected' }, 400);
      }
      const subId =
        typeof body.subscription_id === 'string' && /^[A-Za-z0-9_-]{4,64}$/.test(body.subscription_id)
          ? body.subscription_id
          : `sub_${randomNonceHex()}`;
      const existingSubs = await notificationStore.listSubscriptions(auth.bucket);
      const isUpdate = existingSubs.some((s) => s.subscription_id === subId);
      if (!isUpdate && existingSubs.length >= MAX_SUBSCRIPTIONS_PER_BUCKET) {
        return jsonResponse({ error: 'subscription_limit_exceeded' }, 429);
      }
      const record: NotificationSubscriptionRecord = {
        subscription_id: subId,
        recipient_bucket: auth.bucket,
        channel,
        endpoint,
        ...(typeof body.p256dh === 'string' ? { p256dh: body.p256dh } : {}),
        ...(typeof body.auth === 'string' ? { auth: body.auth } : {}),
        ...(typeof body.webhook_secret === 'string' && body.webhook_secret ? { webhook_secret: body.webhook_secret } : {}),
        created_at: nowMs,
      };
      await notificationStore.putSubscription(record);
      const { webhook_secret: _secret, ...safeRecord } = record;
      return jsonResponse({ ok: true, subscription: safeRecord }, 200);
    }
    if (request.method === 'DELETE') {
      const rootErr = requireRootAuth(auth);
      if (rootErr) return rootErr;
      const body = await readJsonObject(request, 8 * 1024).catch(() => null);
      const subId = typeof body?.subscription_id === 'string'
        ? body.subscription_id
        : url.searchParams.get('subscription_id') ?? '';
      if (!subId) return jsonResponse({ error: 'invalid_subscription_id' }, 400);
      const deleted = await notificationStore.deleteSubscription(auth.bucket, subId);
      return jsonResponse({ ok: true, deleted }, deleted ? 200 : 404);
    }
  }

  if (url.pathname === '/api/delivery/v1/abuse/report' && request.method === 'POST') {
    if (!complianceStore) {
      return jsonResponse({ error: 'abuse_reporting_not_configured' }, 503);
    }
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const body = await readJsonObject(request, 256 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      throw err;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const report = body as unknown as SignedAbuseReport;
    if (report.body?.reporter_did !== auth.did) {
      return jsonResponse({ error: 'reporter_did_mismatch' }, 403);
    }
    const relayKey = await resolveRelaySigningKey(options);
    if (!relayKey) return jsonResponse({ error: 'relay_signing_key_policy_denied' }, 503);
    const verified = await verifyAbuseReport(report, {
      expectedRelayIssuerDid: relayKey.did,
    });
    if (!verified.valid) {
      return jsonResponse({ error: 'invalid_abuse_report', detail: verified.reason }, 400);
    }
    const flaggerTier = options.trustedFlaggerBuckets?.has(auth.bucket)
      ? 'trusted_flagger' as const
      : 'standard' as const;
    await complianceStore.putAbuseReport({
      report_id: report.body.report_id,
      envelope_id: report.body.envelope_id,
      reporter_bucket: auth.bucket,
      sender_did: report.body.sender_did,
      reason_code: report.body.reason_code,
      verified: verified.receiptVerified || verified.senderSignatureVerified,
      flagger_tier: flaggerTier,
      report_json: JSON.stringify(report),
      submitted_at: nowMs,
    });

    // US 18 U.S.C. § 2258A (NCMEC): automatically place a 90-day Legal Hold on CSAM reports
    // upon actual knowledge so evidence cannot be deleted before statutory reporting.
    let autoLegalHoldId: string | undefined;
    if (report.body.reason_code === 'csam') {
      autoLegalHoldId = crypto.randomUUID();
      const csamHoldExpiry = nowMs + 90 * 24 * 60 * 60 * 1000;
      await complianceStore.putLegalHold({
        hold_id: autoLegalHoldId,
        target_kind: 'envelope_id',
        target_id: report.body.envelope_id,
        case_ref: `AUTO-CSAM-${report.body.report_id}`,
        created_at: nowMs,
        expires_at: csamHoldExpiry,
      });
      await complianceStore.appendAdminAudit({
        action: 'auto_csam_legal_hold',
        actor: 'system:csam-guard',
        target_kind: 'envelope_id',
        target_id: report.body.envelope_id,
        case_ref: `AUTO-CSAM-${report.body.report_id}`,
        detail: {
          hold_id: autoLegalHoldId,
          report_id: report.body.report_id,
          flagger_tier: flaggerTier,
          expires_at: csamHoldExpiry,
        },
        occurred_at_ms: nowMs,
      });
    }

    await recordAccessAudit('abuse_report', report.body.envelope_id, auth.bucket);
    return jsonResponse(
      {
        ok: true,
        report_id: report.body.report_id,
        flagger_tier: flaggerTier,
        receipt_verified: verified.receiptVerified,
        sender_signature_verified: verified.senderSignatureVerified,
        ...(autoLegalHoldId ? { auto_legal_hold_id: autoLegalHoldId } : {}),
      },
      200,
    );
  }

  if (url.pathname === '/api/delivery/v1/self/export' && request.method === 'GET') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const rootErr = requireRootAuth(auth);
    if (rootErr) return rootErr;
    const manifest = await store.getManifest(auth.bucket);
    const inbox = await store.listInbox(auth.bucket, 0);
    const subscriptions = await notificationStore.listSubscriptions(auth.bucket);
    const safeSubs = subscriptions.map(({ webhook_secret: _s, ...rest }) => rest);
    return jsonResponse(
      {
        ok: true,
        exported_at_ms: nowMs,
        did: auth.did,
        key_hash: auth.bucket,
        manifest,
        pending_envelope_ids: inbox.map((e) => ({ envelope_id: e.envelope_id, received_at: e.received_at })),
        notification_subscriptions: safeSubs,
      },
      200,
    );
  }

  if (url.pathname === '/api/delivery/v1/self' && request.method === 'DELETE') {
    const auth = await verifyKeyChallenge(request, store, nowMs, sessionStore);
    if (!auth.ok) return auth.response;
    const rootErr = requireRootAuth(auth);
    if (rootErr) return rootErr;
    const held = complianceStore
      ? (await complianceStore.getActiveLegalHolds('key_hash', auth.bucket, nowMs)).length > 0
      : false;
    if (held) {
      return jsonResponse({ error: 'erasure_deferred_legal_hold' }, 423);
    }
    const pending = await store.listInbox(auth.bucket, 0);
    if (complianceStore) {
      const heldEnvelopes = await Promise.all(pending.map((item) =>
        complianceStore.getActiveLegalHolds('envelope_id', item.envelope_id, nowMs)));
      if (heldEnvelopes.some((holds) => holds.length > 0)) {
        return jsonResponse({ error: 'erasure_deferred_legal_hold' }, 423);
      }
    }
    const manifestDeleted = store.deleteManifest ? await store.deleteManifest(auth.bucket) : false;
    const subs = await notificationStore.listSubscriptions(auth.bucket);
    for (const sub of subs) {
      await notificationStore.deleteSubscription(auth.bucket, sub.subscription_id);
    }
    const removedEnvelopes = pending.length > 0
      ? (await store.ackEnvelopes(auth.bucket, pending.map((e) => e.envelope_id))).length
      : 0;
    return jsonResponse(
      {
        ok: true,
        deleted_at_ms: nowMs,
        manifest_deleted: manifestDeleted,
        subscriptions_deleted: subs.length,
        envelopes_deleted: removedEnvelopes,
      },
      200,
    );
  }

  const threadResponse = await handleDeliveryThreadRoutes(
    request,
    url,
    () => verifyKeyChallenge(request, store, nowMs, sessionStore),
    options.threadStore ?? defaultThreadStore,
    nowMs,
    jsonResponse,
    async (bucket) => isRestrictedIntake(await store.getManifest(bucket)),
  );
  if (threadResponse) return threadResponse;

  return jsonResponse({ error: 'not_found' }, 404);
}
