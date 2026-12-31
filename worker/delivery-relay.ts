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
  parseAdminOidcConfig,
  verifyOidcIdToken,
  type AdminOidcConfig,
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
import { handleAdminAndOidcRegistrationRoutes } from './relay-admin-routes.js';
import { handleBlobAndStorageRoutes } from './relay-blob-routes.js';
import type { RelayDispatchContext } from './relay-context.js';
import { handleIdentityAndManifestRoutes } from './relay-identity-routes.js';
import { handleInboxAndSelfRoutes } from './relay-inbox-routes.js';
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
  /** Preferred OIDC + RFC 9449 DPoP + AAL3 verifier protecting `/internal/admin/*` (supersedes `adminAuthToken`). */
  adminOidc?: AdminOidcConfig;
  /** Optional replay cache for DPoP `jti` values on admin endpoints. */
  adminDpopReplayCache?: Set<string>;
  /** @deprecated Legacy static Bearer token protecting `/internal/admin/*` when `adminOidc` is unset. */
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
    | 'adminOidc'
    | 'adminDpopReplayCache'
    | 'complianceStore'
  > & { storageRecords?: StorageRecordStore } = {},
): DeliveryRelayOptions {
  const jwksRaw = typeof env.VC_TRUSTED_ISSUER_JWKS === 'string' ? env.VC_TRUSTED_ISSUER_JWKS : undefined;
  const issuersRaw = typeof env.TRUSTED_VC_ISSUERS === 'string' ? env.TRUSTED_VC_ISSUERS : undefined;
  const tenantRaw = typeof env.DELIVERY_TENANT_AUTH_TOKENS === 'string' ? env.DELIVERY_TENANT_AUTH_TOKENS : undefined;
  const blindRaw = typeof env.DELIVERY_BLIND_READ_TOKEN === 'string' && env.DELIVERY_BLIND_READ_TOKEN.trim()
    ? env.DELIVERY_BLIND_READ_TOKEN.trim()
    : undefined;
  const adminOidc = extra.adminOidc ?? parseAdminOidcConfig(
    typeof env.ADMIN_OIDC_CONFIG === 'string' ? env.ADMIN_OIDC_CONFIG : undefined,
  );
  const adminTokenRaw = !adminOidc && typeof env.ADMIN_AUTH_TOKEN === 'string' && env.ADMIN_AUTH_TOKEN.trim()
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
    ...(adminOidc ? { adminOidc } : {}),
    ...(extra.adminDpopReplayCache ? { adminDpopReplayCache: extra.adminDpopReplayCache } : {}),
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
      const spotPrefix = 'sorane-spot:';
      const portalPrefix = 'sorane-portal:';
      const isPortal = token.startsWith(portalPrefix);
      const isSpot = token.startsWith(spotPrefix);
      if (!isSpot && !isPortal) {
        return jsonResponse({ error: 'invalid_signed_form' }, 400);
      }
      const prefix = isPortal ? portalPrefix : spotPrefix;
      if (!/^[A-Za-z0-9_-]+$/.test(token.slice(prefix.length))) {
        return jsonResponse({ error: 'invalid_signed_form' }, 400);
      }
      const signed = await verifyCoseSign1(base64UrlDecodeBytes(token.slice(prefix.length)),
        publicJwkFromDidJwk(auth.did), undefined, activeAgilityPolicy);
      const form = JSON.parse(decoder.decode(signed.payload));
      const manifest = await store.getManifest(target.owner);
      if (isPortal) {
        const hasInlineFaqs = Array.isArray(form.faqs) && form.faqs.length > 0;
        const faqPackRef = form?.faq_pack_ref && typeof form.faq_pack_ref === 'object' && !Array.isArray(form.faq_pack_ref)
          ? form.faq_pack_ref as Record<string, unknown>
          : null;
        const hasValidFaqPackRef = Boolean(
          faqPackRef
          && typeof faqPackRef.url === 'string' && /^https?:\/\/.+/.test(faqPackRef.url)
          && typeof faqPackRef.sha256 === 'string' && /^[a-f0-9]{64}$/.test(faqPackRef.sha256),
        );
        if (signed.kid !== `${auth.did}#root`
          || form?.schema !== 'sorane.procedure.portal.v1'
          || form.organizer_did !== auth.did
          || !Array.isArray(form.procedures) || form.procedures.length === 0
          || !Array.isArray(form.faqs) || (!hasInlineFaqs && !hasValidFaqPackRef)
          || manifest?.subject_did !== auth.did
          || manifest.relays.length !== 1
          || !['cloudflare', 'custom'].includes(manifest.relays[0].provider)) {
          return jsonResponse({ error: 'invalid_form_recipient' }, 400);
        }
        const expires = form.expires_at;
        if (!Number.isSafeInteger(expires) || expires <= nowSec) {
          return jsonResponse({ error: 'expired_form' }, 400);
        }
        expiresAt = Math.min(nowMs + ONLINE_FORM_TTL_MS, expires * 1000);
      } else {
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
      }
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

  const notificationStore = options.notificationStore ?? defaultNotificationStore;
  const receiptStore = options.receiptStore ?? defaultReceiptStore;
  const streamHub = options.streamHub ?? defaultStreamHub;
  const encodeBase64Url = (bytes: Uint8Array): string => {
    let bin = '';
    for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  };

  const ctx: RelayDispatchContext = {
    request,
    url,
    store,
    options,
    blobStore,
    sessionStore,
    complianceStore,
    notificationStore,
    receiptStore,
    streamHub,
    customStorage,
    activeAgilityPolicy,
    activeProfileName,
    auditCollector,
    nowMs,
    nowSec,
    isAdminRoute,
    CORS_HEADERS,
    HEX_SHA256_RE,
    CHALLENGE_TTL_MS,
    STREAM_AUTH_TTL_MS,
    DEFAULT_DELIVERY_TTL_MS,
    DELIVERY_INBOX_PAGE_SIZE,
    MAX_BATCH_ITEMS,
    MAX_COSE_BINARY_BYTES,
    MAX_ENVELOPE_CHARS,
    MAX_BLOB_BYTES,
    MAX_PRESIGN_BLOB_BYTES,
    DEFAULT_MULTIPART_BLOB_BYTES,
    MAX_MULTIPART_PARTS,
    MAX_MULTIPART_BLOB_BYTES,
    MAX_PRESIGN_PARTS_PER_REQUEST,
    MAX_BLOB_BYTES_PER_KEY,
    MAX_SUBSCRIPTIONS_PER_BUCKET,
    MAX_CHALLENGE_DID_CHARS,
    MAX_CHALLENGE_NONCE_CHARS,
    MAX_CHALLENGE_SIG_CHARS,
    VALID_COMPLIANCE_KINDS,
    trustRank,
    jsonResponse,
    randomNonceHex,
    constantTimeStringEq,
    timingSafeEqualStr,
    encodeBase64Url,
    checkSuspended,
    recordAccessAudit,
    emitCryptoAudit,
    oidcAccountDisabled,
    verifyRegistration,
    isManifestPolicyDenied: (err: unknown) => err instanceof ManifestPolicyDenied,
    verifyKeyChallenge,
    verifyChallengeCredentials,
    requireRootAuth,
    requireDelegatedScope,
    resolveRelaySigningKey,
    verifyOidcBinding,
    oidcAliasForIdentity,
    organizationOidcAliasDecision,
    gbizRoleError,
    normalizeAliasKeyInput,
    senderTrust,
    intakeChallengeBucket,
    fetchS3,
    resolveS3,
    deleteS3BlobIfConfigured,
    deleteCustomBlob,
    enforceIntakePolicy,
  };

  for (const handler of [
    handleAdminAndOidcRegistrationRoutes,
    handleBlobAndStorageRoutes,
    handleIdentityAndManifestRoutes,
    handleInboxAndSelfRoutes,
  ]) {
    const response = await handler(ctx);
    if (response) return response;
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
