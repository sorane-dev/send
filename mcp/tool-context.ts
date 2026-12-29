// SPDX-License-Identifier: MIT OR Apache-2.0
// Shared context and dependency types for modularized MCP tool handlers.

import type {
  AgentDelegationCredential,
  DelegationScope,
} from '../protocol/agent-delegation.js';
import type { exchangeDelegatedAuthSession, FetchLike } from '../protocol/delivery-client.js';
import type { EndpointManifest } from '../protocol/delivery-envelope.js';
import type { AgentProfileData } from './profile-store.js';

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface CachedInboxItem {
  envelope_id: string;
  envelope: string;
  received_at: number;
  opened_sender_did?: string;
}

export type VerifiedTrustLevel = 'vc_attested' | 'idp_verified' | 'self_asserted' | 'unknown';

export interface McpLoadedContext {
  profile: AgentProfileData;
  delegationVc?: AgentDelegationCredential;
  delegationDigest?: string;
  activeScopes: Set<DelegationScope>;
  constraints?: AgentDelegationCredential['credentialSubject']['constraints'];
  validUntil?: string;
  delegationError?: string;
}

export interface RecipientPreflightResult {
  manifest_seq: number | null;
  manifest_expires_at: number | null;
  payload_kind: string | null;
  delegated_payload_kinds: string[] | null;
  selected_kem: string | null;
  pqc_required: boolean;
  requires_human_approval: boolean;
  blocking_reasons: string[];
}

export interface AuthenticatedMcpCaller {
  issuer: string;
  subject: string;
  clientId: string;
}

export interface DeliveryAuthzenConfig {
  endpoint: string;
  token: string;
}

export interface McpToolDeps {
  baseDir: string;
  fetchImpl: FetchLike;
  getNowMs: () => number;
  getAllowedFileRoot: () => string;
  deliveryAuthzen?: DeliveryAuthzenConfig;
  inboxCache: Map<string, CachedInboxItem>;
  setInboxCacheEntry: (envelopeId: string, item: CachedInboxItem) => void;
  getVerifiedRecipientTofuInfo: (
    agentName: string,
    recipientDid: string,
  ) => Promise<{ keyHash: string; verifiedAliases: string[]; trustLevel: VerifiedTrustLevel }>;
  primaryRelayUrl: (profile: AgentProfileData, override?: string) => string;
  obtainDelegatedSession: (
    profile: AgentProfileData,
    relayUrl: string,
  ) => ReturnType<typeof exchangeDelegatedAuthSession>;
  fetchManifestByKeyHash: (relayUrl: string, keyHash: string) => Promise<EndpointManifest>;
  recipientPreflight: (
    ctx: McpLoadedContext,
    did: string,
    manifest: EndpointManifest | undefined,
    args: Record<string, unknown>,
  ) => Promise<RecipientPreflightResult>;
  jsonToolResult: (data: unknown, isError?: boolean) => {
    content: Array<{ type: string; text: string }>;
    structuredContent?: unknown;
    isError?: boolean;
  };
}
