// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared dispatch context for modular delivery relay route handlers.

import type { DelegationScope } from '../protocol/agent-delegation.js';
import type { TrustLevel } from '../protocol/alias-normalization.js';
import type { AgilityPolicy } from '../protocol/crypto-agility.js';
import type { EndpointManifest } from '../protocol/delivery-verify.js';
import type { AccessAuditEventType, ComplianceTargetKind, DeliveryComplianceStore } from './compliance.js';
import type { CryptoAuditCollector, CryptoAuditEvent } from './crypto-audit.js';
import type { CustomStorage } from './custom-storage.js';
import type {
  AuthSessionStore,
  DeliveryBlobMeta,
  DeliveryBlobStore,
  DeliveryEnvelopeInput,
  DeliveryNotificationStore,
  DeliveryReceiptStore,
  DeliveryRelayOptions,
  DeliveryRelayStore,
  RelaySigningKeyPair,
} from './delivery-relay.js';
import type { NotificationStreamHub } from './notification-dispatcher.js';
import type { OrganizationAliasDecision } from './oidc-alias-authzen.js';
import type { OidcProviderKind, VerifiedOidcIdentity } from './oidc-provider.js';
import type { S3PresignConfig } from './s3-presign.js';

export type RelayAuthSuccess = {
  ok: true;
  did: string;
  bucket: string;
  expiresAt?: number;
  delegated: false;
} | {
  ok: true;
  did: string;
  bucket: string;
  expiresAt?: number;
  delegated: true;
  actorDid: string;
  actorBucket: string;
  signingKeyId: string;
  scopes: ReadonlySet<DelegationScope>;
  delegationDigest: string;
};

export type RelayAuthResult = RelayAuthSuccess | { ok: false; response: Response };

export interface RelayDispatchContext {
  readonly request: Request;
  readonly url: URL;
  readonly store: DeliveryRelayStore;
  readonly options: DeliveryRelayOptions;
  readonly blobStore: DeliveryBlobStore;
  readonly sessionStore: AuthSessionStore;
  readonly complianceStore: DeliveryComplianceStore | undefined;
  readonly notificationStore: DeliveryNotificationStore;
  readonly receiptStore: DeliveryReceiptStore;
  readonly streamHub: NotificationStreamHub;
  readonly customStorage: CustomStorage | undefined;
  readonly activeAgilityPolicy: AgilityPolicy | undefined;
  readonly activeProfileName: string;
  readonly auditCollector: CryptoAuditCollector;
  readonly nowMs: number;
  readonly nowSec: number;
  readonly isAdminRoute: boolean;
  readonly CORS_HEADERS: Record<string, string>;
  readonly HEX_SHA256_RE: RegExp;
  readonly CHALLENGE_TTL_MS: number;
  readonly STREAM_AUTH_TTL_MS: number;
  readonly DEFAULT_DELIVERY_TTL_MS: number;
  readonly DELIVERY_INBOX_PAGE_SIZE: number;
  readonly MAX_BATCH_ITEMS: number;
  readonly MAX_COSE_BINARY_BYTES: number;
  readonly MAX_ENVELOPE_CHARS: number;
  readonly MAX_BLOB_BYTES: number;
  readonly MAX_PRESIGN_BLOB_BYTES: number;
  readonly DEFAULT_MULTIPART_BLOB_BYTES: number;
  readonly MAX_MULTIPART_PARTS: number;
  readonly MAX_MULTIPART_BLOB_BYTES: number;
  readonly MAX_PRESIGN_PARTS_PER_REQUEST: number;
  readonly MAX_BLOB_BYTES_PER_KEY: number;
  readonly MAX_SUBSCRIPTIONS_PER_BUCKET: number;
  readonly MAX_CHALLENGE_DID_CHARS: number;
  readonly MAX_CHALLENGE_NONCE_CHARS: number;
  readonly MAX_CHALLENGE_SIG_CHARS: number;
  readonly VALID_COMPLIANCE_KINDS: ReadonlySet<ComplianceTargetKind>;
  readonly trustRank: Record<TrustLevel, number>;
  readonly jsonResponse: (body: unknown, status?: number) => Response;
  readonly randomNonceHex: () => string;
  readonly constantTimeStringEq: (a: string, b: string) => boolean;
  readonly timingSafeEqualStr: (a: string, b: string) => boolean;
  readonly encodeBase64Url: (bytes: Uint8Array) => string;
  readonly checkSuspended: (targetKind: ComplianceTargetKind, targetId: string) => Promise<Response | null>;
  readonly recordAccessAudit: (eventType: AccessAuditEventType, targetId: string, actorBucket?: string) => Promise<void>;
  readonly emitCryptoAudit: (ev: Omit<CryptoAuditEvent, 'ts' | 'profile'> & { ts?: number; profile?: string }) => void;
  readonly oidcAccountDisabled: (issuer: string, subject: string) => Promise<boolean>;
  readonly verifyRegistration: (manifest: EndpointManifest, at: number) => Promise<void>;
  readonly isManifestPolicyDenied: (err: unknown) => boolean;
  readonly verifyKeyChallenge: (
    request: Request,
    store: DeliveryRelayStore,
    nowMs: number,
    sessionStore?: AuthSessionStore,
  ) => Promise<RelayAuthResult>;
  readonly verifyChallengeCredentials: (
    did: string,
    nonce: string,
    sigB64: string,
    store: DeliveryRelayStore,
    nowMs: number,
  ) => Promise<{ ok: true; did: string; bucket: string; delegated: false } | { ok: false; response: Response }>;
  readonly requireRootAuth: (auth: RelayAuthSuccess) => Response | null;
  readonly requireDelegatedScope: (auth: RelayAuthSuccess, ...allowedScopes: DelegationScope[]) => Response | null;
  readonly resolveRelaySigningKey: (options: DeliveryRelayOptions) => Promise<RelaySigningKeyPair | null>;
  readonly verifyOidcBinding: (
    provider: OidcProviderKind,
    idToken: string,
    body: Record<string, unknown>,
    keyHash: string,
  ) => Promise<Response | VerifiedOidcIdentity>;
  readonly oidcAliasForIdentity: (identity: VerifiedOidcIdentity, requested: string | null) => string | null;
  readonly organizationOidcAliasDecision: (
    alias: string,
    identity: VerifiedOidcIdentity,
    options: DeliveryRelayOptions,
  ) => Promise<OrganizationAliasDecision>;
  readonly gbizRoleError: (identity: VerifiedOidcIdentity, alias: string) => string | undefined;
  readonly normalizeAliasKeyInput: (raw: string) => string | null;
  readonly senderTrust: (request: Request, store: DeliveryRelayStore, did?: string) => Promise<number>;
  readonly intakeChallengeBucket: (purpose: 'oidc' | 'pow', bucket: string) => Promise<string>;
  readonly fetchS3: (input: string, init: RequestInit) => Promise<Response>;
  readonly resolveS3: (meta: DeliveryBlobMeta | null | undefined) => Promise<S3PresignConfig | undefined>;
  readonly deleteS3BlobIfConfigured: (blobId: string, meta?: DeliveryBlobMeta | null) => Promise<boolean>;
  readonly deleteCustomBlob: (
    blobId: string,
    actor: string,
    recipientAck: boolean,
  ) => Promise<'forbidden' | 'held' | 'retained' | 'deleted' | 'retry' | null>;
  readonly enforceIntakePolicy: (
    targetBucket: string,
    callerDid?: string,
    callerBucket?: string,
    envelopes?: DeliveryEnvelopeInput[],
  ) => Promise<Response | null>;
}
