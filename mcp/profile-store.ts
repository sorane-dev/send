// SPDX-License-Identifier: MIT OR Apache-2.0
// Secure filesystem profile store for Principal vaults, delegated AI agent
// credentials, HITL drafts, TOFU contacts, and append-only Audit Log v2 chains.

import {
  appendFileSync,
  chmodSync,
  closeSync,
  existsSync,
  fstatSync,
  fsyncSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { randomUUID } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { homedir } from 'node:os';
import {
  GENESIS_AUDIT_HASH,
  computeAuditEntryHash,
  createAuditEntryV2,
  verifyAuditChainV2,
  type ActorType,
  type AgentDelegationCredential,
  type ApprovalAttestation,
  type OrgOpenAuditAction,
  type OrgOpenAuditEntryV2,
} from '../protocol/agent-delegation.js';
import type {
  DeliveryPrivateJwk,
  DeliveryPublicJwk,
  DeliverySigningPrivateJwk,
  DeliverySigningPublicJwk,
  EndpointManifest,
  RelayEndpoint,
  SealedDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import type {
  EphemeralP256JweKeyPair,
  Oid4vpVerifierSession,
} from '../protocol/oid4vp-mdoc.js';
import type { IsolatedPiiRecord } from '../protocol/agent-oid4vp.js';

export interface PrincipalProfileData {
  schema: 'sorane.send.principal-profile.v1';
  name: string;
  did: string;
  keyHash: string;
  signingPrivateJwk: DeliverySigningPrivateJwk;
  signingPublicJwk: DeliverySigningPublicJwk;
  encryptionKeys: Array<{
    id: string;
    alg: string;
    privateJwk: DeliveryPrivateJwk;
    publicJwk: DeliveryPublicJwk;
  }>;
  relays: RelayEndpoint[];
  manifest?: EndpointManifest;
}

export interface AgentProfileData {
  schema: 'sorane.send.agent-profile.v1';
  name: string;
  agentDid: string;
  agentKeyHash: string;
  signingPrivateJwk: DeliverySigningPrivateJwk;
  signingPublicJwk: DeliverySigningPublicJwk;
  encryptionKey?: {
    id: string;
    alg: string;
    privateJwk: DeliveryPrivateJwk;
    publicJwk: DeliveryPublicJwk;
  };
  principalDid?: string;
  signingKeyId?: string;
  delegationVc?: AgentDelegationCredential;
  relays: RelayEndpoint[];
  trustedIacaPems?: string[];
  trusted_iaca_pems?: string[];
}

export interface TofuContactRecord {
  alias: string;
  did: string;
  key_hash: string;
  trust_level: 'vc_attested' | 'idp_verified' | 'self_asserted';
  display_name?: string;
  relays: RelayEndpoint[];
  manifest?: EndpointManifest;
  pinned_at: number;
}

export interface DeliveryDraftRecord {
  schema: 'sorane.send.draft.v1';
  draft_id: string;
  created_at: number;
  created_by_agent_did: string;
  on_behalf_of_did: string;
  delegation_digest: string;
  recipient_did: string;
  recipient_alias?: string;
  recipient_trust_level?: string;
  doc_id: string;
  doc_sha256: string;
  content_type: string;
  payload: Record<string, unknown>;
  requires_human_approval: boolean;
  approval?: ApprovalAttestation;
}

export interface PreparedDraftEnvelope {
  envelopeId: string;
  envelope: string;
  envelopeBytes: number;
  selectedSuite: SealedDeliveryEnvelope['selectedSuite'];
  manifestSeq: number;
  manifestDigest: string;
  delegationDigest: string;
  draftDigest: string;
  relayUrl: string;
  taskId: string | null;
}

export interface IsolatedOid4vpSessionRecord {
  schema: 'sorane.send.oid4vp-session.v1';
  session: Oid4vpVerifierSession;
  ephemeral_private_jwk: EphemeralP256JweKeyPair['privateJwk'];
  created_by_agent_did: string;
  on_behalf_of_did: string;
  delegation_digest: string;
}

export interface IsolatedPiiVaultRecord {
  schema: 'sorane.send.pii-vault.v1';
  vault_ref: string;
  session_id: string;
  holder_did: string;
  stored_at: number;
  record: IsolatedPiiRecord;
}

export function defaultSendHomeDir(): string {
  return process.env.SORANE_SEND_HOME
    ? resolve(process.env.SORANE_SEND_HOME)
    : join(homedir(), '.config', 'sorane-send');
}

function ensureDir(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  }
}

function writeSecretJson(filePath: string, data: unknown): void {
  ensureDir(dirname(filePath));
  writeFileSync(filePath, `${JSON.stringify(data, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
  try {
    chmodSync(filePath, 0o600);
  } catch {
    // Ignore on platforms that do not support POSIX chmod
  }
}

function sanitizeProfileName(name: string): string {
  if (
    name === '.'
    || name === '..'
    || name.includes('..')
    || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name)
  ) {
    throw new Error(`Invalid profile name: "${name}"`);
  }
  return name;
}

export function principalProfilePath(name: string, baseDir = defaultSendHomeDir()): string {
  return join(baseDir, 'principals', sanitizeProfileName(name), 'principal.key.json');
}

export function agentDirPath(name: string, baseDir = defaultSendHomeDir()): string {
  return join(baseDir, 'agents', sanitizeProfileName(name));
}

export function agentProfilePath(name: string, baseDir = defaultSendHomeDir()): string {
  return join(agentDirPath(name, baseDir), 'agent.key.json');
}

export function agentTofuPath(name: string, baseDir = defaultSendHomeDir()): string {
  return join(agentDirPath(name, baseDir), 'tofu-vault.json');
}

export function agentAuditPath(name: string, baseDir = defaultSendHomeDir()): string {
  return join(agentDirPath(name, baseDir), 'audit-chain.jsonl');
}

export function agentDraftPath(name: string, draftId: string, baseDir = defaultSendHomeDir()): string {
  if (!/^[A-Za-z0-9._-]{4,128}$/.test(draftId)) {
    throw new Error(`Invalid draft_id: "${draftId}"`);
  }
  return join(agentDirPath(name, baseDir), 'drafts', `${draftId}.json`);
}

export function agentOid4vpSessionPath(name: string, sessionId: string, baseDir = defaultSendHomeDir()): string {
  if (!/^[A-Za-z0-9._-]{4,128}$/.test(sessionId)) {
    throw new Error(`Invalid session_id: "${sessionId}"`);
  }
  return join(agentDirPath(name, baseDir), 'oid4vp-sessions', `${sessionId}.json`);
}

export function agentPiiVaultPath(name: string, vaultRef: string, baseDir = defaultSendHomeDir()): string {
  if (!/^[A-Za-z0-9._-]{4,128}$/.test(vaultRef)) {
    throw new Error(`Invalid vault_ref: "${vaultRef}"`);
  }
  return join(agentDirPath(name, baseDir), 'pii-vault', `${vaultRef}.json`);
}

export function savePrincipalProfile(data: PrincipalProfileData, baseDir = defaultSendHomeDir()): string {
  const path = principalProfilePath(data.name, baseDir);
  writeSecretJson(path, data);
  return path;
}

export function loadPrincipalProfile(name: string, baseDir = defaultSendHomeDir()): PrincipalProfileData {
  const path = principalProfilePath(name, baseDir);
  if (!existsSync(path)) {
    throw new Error(`Principal profile not found: ${name} (${path})`);
  }
  return JSON.parse(readFileSync(path, 'utf8')) as PrincipalProfileData;
}

export function saveAgentProfile(data: AgentProfileData, baseDir = defaultSendHomeDir()): string {
  const path = agentProfilePath(data.name, baseDir);
  writeSecretJson(path, data);
  return path;
}

export function loadAgentProfile(name: string, baseDir = defaultSendHomeDir()): AgentProfileData {
  const path = agentProfilePath(name, baseDir);
  if (!existsSync(path)) {
    throw new Error(`Agent profile not found: ${name} (${path})`);
  }
  return JSON.parse(readFileSync(path, 'utf8')) as AgentProfileData;
}

export function loadTofuContacts(agentName: string, baseDir = defaultSendHomeDir()): Record<string, TofuContactRecord> {
  const path = agentTofuPath(agentName, baseDir);
  if (!existsSync(path)) return {};
  return JSON.parse(readFileSync(path, 'utf8')) as Record<string, TofuContactRecord>;
}

export function saveTofuContacts(
  agentName: string,
  contacts: Record<string, TofuContactRecord>,
  baseDir = defaultSendHomeDir(),
): void {
  const path = agentTofuPath(agentName, baseDir);
  writeSecretJson(path, contacts);
}

export function pinOrVerifyTofuContact(
  agentName: string,
  incoming: Omit<TofuContactRecord, 'pinned_at'>,
  baseDir = defaultSendHomeDir(),
): { status: 'pinned' | 'new'; record: TofuContactRecord } {
  const contacts = loadTofuContacts(agentName, baseDir);
  const existing = contacts[incoming.alias];
  if (existing) {
    if (existing.did !== incoming.did || existing.key_hash !== incoming.key_hash) {
      throw new Error(
        `TOFU key mismatch for ${incoming.alias}: pinned ${existing.key_hash}, got ${incoming.key_hash}`,
      );
    }
    if (existing.manifest && incoming.manifest && incoming.manifest.seq < existing.manifest.seq) {
      throw new Error(
        `TOFU manifest seq rollback for ${incoming.alias}: pinned seq ${existing.manifest.seq}, got ${incoming.manifest.seq}`,
      );
    }
    const updated: TofuContactRecord = {
      ...existing,
      ...incoming,
      pinned_at: existing.pinned_at,
    };
    contacts[incoming.alias] = updated;
    saveTofuContacts(agentName, contacts, baseDir);
    return { status: 'pinned', record: updated };
  }
  const created: TofuContactRecord = {
    ...incoming,
    pinned_at: Math.floor(Date.now() / 1000),
  };
  contacts[incoming.alias] = created;
  saveTofuContacts(agentName, contacts, baseDir);
  return { status: 'new', record: created };
}

export function saveDraft(
  agentName: string,
  draft: DeliveryDraftRecord,
  baseDir = defaultSendHomeDir(),
): string {
  const path = agentDraftPath(agentName, draft.draft_id, baseDir);
  writeSecretJson(path, draft);
  return path;
}

export function loadDraft(
  agentName: string,
  draftId: string,
  baseDir = defaultSendHomeDir(),
): DeliveryDraftRecord {
  const path = agentDraftPath(agentName, draftId, baseDir);
  if (!existsSync(path)) {
    throw new Error(`Draft not found: ${draftId}`);
  }
  return JSON.parse(readFileSync(path, 'utf8')) as DeliveryDraftRecord;
}

export function loadPreparedDraftEnvelope(
  agentName: string,
  draftId: string,
  baseDir: string,
): PreparedDraftEnvelope | undefined {
  const path = `${agentDraftPath(agentName, draftId, baseDir)}.outbox`;
  try {
    return JSON.parse(readFileSync(path, 'utf8')) as PreparedDraftEnvelope;
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') return undefined;
    throw err;
  }
}

/** Atomically select one ciphertext for this draft before any process submits it. */
export function prepareDraftEnvelope(
  agentName: string,
  draftId: string,
  candidate: PreparedDraftEnvelope,
  baseDir: string,
): PreparedDraftEnvelope {
  const path = `${agentDraftPath(agentName, draftId, baseDir)}.outbox`;
  const tempPath = `${path}.${randomUUID()}.tmp`;
  const fd = openSync(tempPath, 'wx', 0o600);
  try {
    try {
      writeFileSync(fd, JSON.stringify(candidate));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(tempPath, path);
      const directory = openSync(dirname(path), 'r');
      try {
        fsyncSync(directory);
      } finally {
        closeSync(directory);
      }
      return candidate;
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
      const winner = loadPreparedDraftEnvelope(agentName, draftId, baseDir);
      if (!winner) throw new Error('Prepared draft envelope is unavailable');
      return winner;
    }
  } finally {
    unlinkSync(tempPath);
  }
}

export function saveOid4vpSession(
  agentName: string,
  record: IsolatedOid4vpSessionRecord,
  baseDir = defaultSendHomeDir(),
): string {
  const path = agentOid4vpSessionPath(agentName, record.session.session_id, baseDir);
  writeSecretJson(path, record);
  return path;
}

export function loadOid4vpSession(
  agentName: string,
  sessionId: string,
  baseDir = defaultSendHomeDir(),
): IsolatedOid4vpSessionRecord {
  const path = agentOid4vpSessionPath(agentName, sessionId, baseDir);
  if (!existsSync(path)) {
    throw new Error(`OID4VP verifier session not found: ${sessionId}`);
  }
  return JSON.parse(readFileSync(path, 'utf8')) as IsolatedOid4vpSessionRecord;
}

export function saveIsolatedPiiRecord(
  agentName: string,
  record: IsolatedPiiVaultRecord,
  baseDir = defaultSendHomeDir(),
): string {
  const path = agentPiiVaultPath(agentName, record.vault_ref, baseDir);
  writeSecretJson(path, record);
  return path;
}

export function loadIsolatedPiiRecord(
  agentName: string,
  vaultRef: string,
  baseDir = defaultSendHomeDir(),
): IsolatedPiiVaultRecord {
  const path = agentPiiVaultPath(agentName, vaultRef, baseDir);
  if (!existsSync(path)) {
    throw new Error(`Isolated PII vault record not found: ${vaultRef}`);
  }
  return JSON.parse(readFileSync(path, 'utf8')) as IsolatedPiiVaultRecord;
}

export function readAuditEntries(agentName: string, baseDir = defaultSendHomeDir()): OrgOpenAuditEntryV2[] {
  const path = agentAuditPath(agentName, baseDir);
  if (!existsSync(path)) return [];
  const raw = readFileSync(path, 'utf8').trim();
  if (!raw) return [];
  return raw.split('\n').filter(Boolean).map((line) => JSON.parse(line) as OrgOpenAuditEntryV2);
}

function readLastAuditEntry(filePath: string): OrgOpenAuditEntryV2 | undefined {
  if (!existsSync(filePath)) return undefined;
  const fd = openSync(filePath, 'r');
  try {
    const size = fstatSync(fd).size;
    if (size === 0) return undefined;
    let windowSize = Math.min(size, 65536);
    while (true) {
      const start = Math.max(0, size - windowSize);
      const len = size - start;
      const buf = Buffer.allocUnsafe(len);
      readSync(fd, buf, 0, len, start);
      const text = buf.toString('utf8').replace(/\n+$/, '');
      if (!text) return undefined;
      const lastNl = text.lastIndexOf('\n');
      if (lastNl >= 0) {
        const lastLine = text.slice(lastNl + 1).trim();
        if (lastLine) return JSON.parse(lastLine) as OrgOpenAuditEntryV2;
      }
      if (start === 0) {
        const single = text.trim();
        return single ? (JSON.parse(single) as OrgOpenAuditEntryV2) : undefined;
      }
      windowSize = Math.min(size, windowSize * 2);
    }
  } finally {
    closeSync(fd);
  }
}

export async function appendAuditEntry(
  agentProfile: AgentProfileData,
  input: {
    action: OrgOpenAuditAction;
    recipientDid: string;
    envelopeId?: string;
    docId?: string;
    delegationDigest?: string;
    taskId?: string;
    detail?: string;
    actorType?: ActorType;
  },
  baseDir = defaultSendHomeDir(),
): Promise<OrgOpenAuditEntryV2> {
  const path = agentAuditPath(agentProfile.name, baseDir);
  const last = readLastAuditEntry(path);
  const seq = last ? last.seq + 1 : 1;
  const prevEntryHash = last ? await computeAuditEntryHash(last) : GENESIS_AUDIT_HASH;
  const principalDid = agentProfile.principalDid ?? agentProfile.agentDid;
  const kid = agentProfile.signingKeyId
    ? `${principalDid}${agentProfile.signingKeyId}`
    : `${agentProfile.agentDid}#root`;

  const entry = await createAuditEntryV2({
    seq,
    prevEntryHash,
    action: input.action,
    envelopeId: input.envelopeId,
    docId: input.docId,
    recipientDid: input.recipientDid,
    openedByPrivateJwk: agentProfile.signingPrivateJwk,
    openedByPublicJwk: agentProfile.signingPublicJwk,
    openedByKid: kid,
    onBehalfOfDid: principalDid,
    actorType: input.actorType ?? 'ai_agent',
    delegationDigest: input.delegationDigest,
    taskId: input.taskId,
    detail: input.detail,
  });

  ensureDir(dirname(path));
  const existed = existsSync(path);
  appendFileSync(path, `${JSON.stringify(entry)}\n`, { encoding: 'utf8', mode: 0o600 });
  if (!existed) {
    try {
      chmodSync(path, 0o600);
    } catch {
      // Ignore on platforms that do not support POSIX chmod
    }
  }
  return entry;
}

export async function verifyProfileAuditChain(
  agentName: string,
  baseDir = defaultSendHomeDir(),
): Promise<{ valid: boolean; count: number; headHash: string; failedIndex?: number; reason?: string }> {
  const entries = readAuditEntries(agentName, baseDir);
  const res = await verifyAuditChainV2(entries, GENESIS_AUDIT_HASH);
  return {
    ...res,
    count: entries.length,
  };
}
