// SPDX-License-Identifier: MIT OR Apache-2.0
// Legal compliance, takedown, suspension, legal hold, encrypted access audit,
// tamper-evident admin audit chain, and verified abuse report primitives.

import { ml_kem768_x25519, ml_kem1024 } from '../protocol/vendor/xwing.mjs';
import {
  AEAD_ALG_AES_256_GCM,
  AEAD_BY_ALG_NAME,
  HASH_ALG_SHA256,
  HASH_BY_ALG_NAME,
  KDF_ALG_HKDF_SHA256,
  KDF_ALG_HKDF_SHA384,
  KDF_BY_ALG_NAME,
  canMintState,
  canVerifyState,
  effectiveAlgorithmState,
  type AgilityPolicy,
  type HashAlgName,
} from '../protocol/crypto-agility.js';

export type ComplianceTargetKind =
  | 'key_hash'
  | 'alias_key'
  | 'envelope_id'
  | 'blob_id'
  | 'account_subject';

export type AccessAuditEventType =
  | 'manifest_put'
  | 'alias_bind'
  | 'account_bind'
  | 'auth_session'
  | 'submit'
  | 'blob_upload'
  | 'abuse_report';

export interface ClientNetworkInfo {
  ip: string;
  port?: number;
  user_agent?: string;
}

export interface SuspensionRecord {
  target_kind: ComplianceTargetKind;
  target_id: string;
  reason_code: string;
  legal_basis?: string;
  case_ref?: string;
  appeal_url?: string;
  takedown: boolean;
  /** US DMCA §512: temporary quarantine that can be restored on valid counter-notice without permanent deletion. */
  dispute_hold?: boolean;
  /** US DMCA §512(g)(2)(C): earliest epoch ms when dispute-restore is permitted (waiting period floor). */
  restore_after_ms?: number;
  /** EU DSA Art. 17: whether automated detection/decision-making was used. */
  automated_decision?: boolean;
  /** EU DSA Art. 17: available redress mechanisms (e.g. internal_complaint, out_of_court_dispute, judicial_redress). */
  redress_options?: string[];
  created_at: number;
  expires_at?: number;
}

export interface StatementOfReasons {
  reason_code: string;
  legal_basis?: string;
  case_ref?: string;
  action_taken: 'takedown' | 'dispute_hold' | 'suspension';
  automated_decision: boolean;
  redress_options: string[];
  appeal_url?: string;
  decision_at_ms: number;
}

export function buildStatementOfReasons(
  susp: SuspensionRecord,
  defaultAppealUrl?: string,
): StatementOfReasons {
  const appealUrl = susp.appeal_url ?? defaultAppealUrl;
  return {
    reason_code: susp.reason_code,
    ...(susp.legal_basis ? { legal_basis: susp.legal_basis } : {}),
    ...(susp.case_ref ? { case_ref: susp.case_ref } : {}),
    action_taken: susp.dispute_hold ? 'dispute_hold' : susp.takedown ? 'takedown' : 'suspension',
    automated_decision: Boolean(susp.automated_decision),
    redress_options: susp.redress_options && susp.redress_options.length > 0
      ? susp.redress_options
      : ['internal_complaint', 'counter_notice', 'judicial_redress'],
    ...(appealUrl ? { appeal_url: appealUrl } : {}),
    decision_at_ms: susp.created_at,
  };
}

export interface LegalHoldRecord {
  hold_id: string;
  target_kind: ComplianceTargetKind;
  target_id: string;
  case_ref: string;
  created_at: number;
  expires_at: number;
}

export interface PreservedEvidenceRecord {
  preserve_id: string;
  target_kind: 'envelope_id' | 'blob_id';
  target_id: string;
  recipient_bucket?: string;
  payload_json: string;
  preserved_at: number;
  expires_at: number;
}

export interface AccessAuditRecord {
  event_id: string;
  event_type: AccessAuditEventType;
  target_id: string;
  actor_bucket?: string;
  occurred_at_ms: number;
  /** Write-only P-256 ECIES (`eciesp256v1:...`), AES-256-GCM (`aesgcm1:...`), or non-reversible hash marker. */
  sealed_network_info: string;
  expires_at: number;
}

export interface AdminAuditEntry {
  seq: number;
  action: string;
  actor: string;
  target_kind?: ComplianceTargetKind;
  target_id?: string;
  case_ref?: string;
  detail?: Record<string, unknown>;
  occurred_at_ms: number;
  /** Hash algorithm used to compute entry_hash (defaults to 'sha-256' for legacy entries). */
  hash_alg?: HashAlgName;
  prev_hash: string;
  entry_hash: string;
}

export type AbuseFlaggerTier = 'standard' | 'trusted_flagger';

export interface StoredAbuseReport {
  report_id: string;
  envelope_id: string;
  reporter_bucket: string;
  sender_did?: string;
  reason_code: string;
  verified: boolean;
  /** EU DSA Art. 22 priority tier for certified trusted flaggers. */
  flagger_tier?: AbuseFlaggerTier;
  report_json: string;
  submitted_at: number;
}

export interface DeliveryComplianceStore {
  putSuspension(record: SuspensionRecord): Promise<void>;
  getSuspension(targetKind: ComplianceTargetKind, targetId: string, nowMs: number): Promise<SuspensionRecord | null>;
  deleteSuspension(targetKind: ComplianceTargetKind, targetId: string): Promise<boolean>;
  listSuspensions?(nowMs: number, limit?: number): Promise<SuspensionRecord[]>;

  /** US DMCA §512(i) repeat-infringer strike tracking per key_hash. */
  recordInfringementStrike?(keyHash: string, caseRef: string, nowMs: number): Promise<number>;
  getInfringementStrikes?(keyHash: string): Promise<number>;

  putLegalHold(record: LegalHoldRecord): Promise<void>;
  getActiveLegalHolds(targetKind: ComplianceTargetKind, targetId: string, nowMs: number): Promise<LegalHoldRecord[]>;
  deleteLegalHold(holdId: string): Promise<boolean>;
  preserveEvidence(record: PreservedEvidenceRecord): Promise<void>;
  listPreservedEvidence(targetKind: 'envelope_id' | 'blob_id', targetId: string): Promise<PreservedEvidenceRecord[]>;

  appendAccessAudit(record: AccessAuditRecord): Promise<void>;
  queryAccessAudit(filter: {
    target_id?: string;
    actor_bucket?: string;
    from_ms?: number;
    to_ms?: number;
    limit?: number;
  }): Promise<AccessAuditRecord[]>;
  purgeExpiredAccessAudit(nowMs: number): Promise<number>;

  appendAdminAudit(input: Omit<AdminAuditEntry, 'seq' | 'prev_hash' | 'entry_hash'>): Promise<AdminAuditEntry>;
  listAdminAudit(limit?: number): Promise<AdminAuditEntry[]>;

  putAbuseReport(record: StoredAbuseReport): Promise<void>;
  listAbuseReports(limit?: number): Promise<StoredAbuseReport[]>;
}

export const DEFAULT_ACCESS_LOG_TTL_MS = 90 * 24 * 60 * 60 * 1000;
export const GENESIS_ADMIN_AUDIT_HASH = '0'.repeat(64);

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

function encodeBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function decodeBase64Url(input: string): Uint8Array<ArrayBuffer> {
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
  return toHex(new Uint8Array(digest));
}

function parsePort(raw: string | null | undefined): number | undefined {
  if (!raw) return undefined;
  const n = Number(raw.trim());
  if (!Number.isInteger(n) || n < 1 || n > 65535) return undefined;
  return n;
}

/**
 * Parses IP address and TCP source port from request headers (when trustProxy is true)
 * or peer connection info. Preserving TCP source port is required in Japan for CGNAT /
 * MAP-E / DS-Lite subscriber identification under the Information Distribution Platform Act.
 */
export function extractClientNetworkInfo(
  request: Request,
  options: { trustProxy?: boolean; peerIp?: string; peerPort?: number } = {},
): ClientNetworkInfo {
  const headers = request.headers;
  const trustProxy = Boolean(options.trustProxy);
  let ip = options.peerIp ?? '';
  let port = options.peerPort;

  if (trustProxy) {
    const cfIp = headers.get('cf-connecting-ip')?.trim();
    const xff = headers.get('x-forwarded-for');
    const forwarded = headers.get('forwarded');
    const xfp = headers.get('x-forwarded-port') ?? headers.get('x-client-port') ?? headers.get('cf-connecting-port');

    if (cfIp) {
      ip = cfIp;
    } else if (xff) {
      const parts = xff.split(',').map((s) => s.trim()).filter(Boolean);
      if (parts.length > 0) ip = parts[parts.length - 1];
    }
    const parsedXfp = parsePort(xfp);
    if (parsedXfp !== undefined) {
      port = parsedXfp;
    }
    if (forwarded) {
      // RFC 7239: Forwarded: for="[2001:db8::1]:4711" or for=192.0.2.60:4711
      const forMatch = /for=(?:"\[([^\]]+)\]:(\d+)"|"?(\d+\.\d+\.\d+\.\d+):(\d+)"?)/i.exec(forwarded);
      if (forMatch) {
        if (!ip) ip = forMatch[1] ?? forMatch[3] ?? '';
        if (port === undefined) port = parsePort(forMatch[2] ?? forMatch[4]);
      }
    }
  }

  const ua = headers.get('user-agent')?.trim();
  return {
    ip: ip || 'unknown',
    ...(port !== undefined ? { port } : {}),
    ...(ua ? { user_agent: ua.slice(0, 256) } : {}),
  };
}

async function deriveAccessLogKey(secret: string): Promise<CryptoKey> {
  const raw = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(`sorane.access-log.v1:${secret}`));
  return crypto.subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/**
 * Encrypts ClientNetworkInfo with AES-256-GCM so IP/port are never stored in plaintext.
 * If no encryption key is configured, returns a non-reversible hashed marker instead of plaintext.
 */
export async function sealAccessNetworkInfo(
  info: ClientNetworkInfo,
  encryptionSecret?: string,
): Promise<string> {
  if (!encryptionSecret) {
    const hash = await sha256Hex(`${info.ip}:${info.port ?? ''}`);
    return `unsealed_hash:${hash}`;
  }
  const key = await deriveAccessLogKey(encryptionSecret);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(info));
  const ciphertext = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext));
  return `aesgcm1:${encodeBase64Url(iv)}.${encodeBase64Url(ciphertext)}`;
}

export async function openAccessNetworkInfo(
  sealed: string,
  encryptionSecret: string,
): Promise<ClientNetworkInfo> {
  if (!sealed.startsWith('aesgcm1:')) {
    throw new Error('Access audit entry is not AES-GCM sealed');
  }
  const body = sealed.slice('aesgcm1:'.length);
  const dot = body.indexOf('.');
  if (dot <= 0) throw new Error('Malformed sealed access audit entry');
  const iv = decodeBase64Url(body.slice(0, dot));
  const ciphertext = decodeBase64Url(body.slice(dot + 1));
  const key = await deriveAccessLogKey(encryptionSecret);
  const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return JSON.parse(new TextDecoder().decode(plainBuf)) as ClientNetworkInfo;
}

const ECIES_ACCESS_LOG_INFO = new TextEncoder().encode('sorane.access-log.ecies-p256.v1');
const XWING_ACCESS_LOG_INFO = new TextEncoder().encode('sorane.access-log.xwing.v1');
const MLKEM1024_ACCESS_LOG_INFO = new TextEncoder().encode('sorane.access-log.mlkem1024.v1');

/**
 * Write-only asymmetric sealing supporting:
 * - Post-Quantum Hybrid `X-Wing` (`xwing1:...`, HNDL-resistant)
 * - Post-Quantum CNSA 2.0 `ML-KEM-1024` (`mlkem1024v1:...`, Category 5 HNDL-resistant)
 * - Legacy classical P-256 ECIES (`eciesp256v1:...`)
 * The live relay only holds the public JWK and cannot decrypt historical IP/port logs
 * even if compromised; decryption requires the offline/KMS private JWK.
 */
export async function sealAccessNetworkInfoWithPublicJwk(
  info: ClientNetworkInfo,
  recipientPublicJwk: JsonWebKey | Record<string, unknown>,
  agilityPolicy?: AgilityPolicy,
): Promise<string> {
  const jwk = recipientPublicJwk as Record<string, unknown>;
  const plaintext = new TextEncoder().encode(JSON.stringify(info));
  const aead = AEAD_BY_ALG_NAME.get(AEAD_ALG_AES_256_GCM)!;

  if (jwk.kty === 'AKP' && (jwk.alg === 'X-Wing' || jwk.alg === 'ML-KEM-1024') && typeof jwk.pub === 'string') {
    const isMlKem1024 = jwk.alg === 'ML-KEM-1024';
    const kemAlg = isMlKem1024 ? 'ML-KEM-1024' : 'X-Wing';
    const kdfAlg = isMlKem1024 ? KDF_ALG_HKDF_SHA384 : KDF_ALG_HKDF_SHA256;
    if (agilityPolicy) {
      if (!canMintState(effectiveAlgorithmState(agilityPolicy, kemAlg))) {
        throw new Error(`Access log KEM ${kemAlg} is denied for minting by active agility policy`);
      }
      if (!canMintState(effectiveAlgorithmState(agilityPolicy, kdfAlg))) {
        throw new Error(`Access log KDF ${kdfAlg} is denied for minting by active agility policy`);
      }
    }
    const pubBytes = decodeBase64Url(jwk.pub);
    const { cipherText, sharedSecret } = isMlKem1024
      ? ml_kem1024.encapsulate(pubBytes)
      : ml_kem768_x25519.encapsulate(pubBytes);
    const kdf = KDF_BY_ALG_NAME.get(kdfAlg)!;
    const infoLabel = isMlKem1024 ? MLKEM1024_ACCESS_LOG_INFO : XWING_ACCESS_LOG_INFO;
    const key = await kdf.deriveBytes(sharedSecret, cipherText, infoLabel, 32);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await aead.encrypt(key, iv, plaintext, cipherText);
    const prefix = isMlKem1024 ? 'mlkem1024v1:' : 'xwing1:';
    return `${prefix}${encodeBase64Url(cipherText)}.${encodeBase64Url(iv)}.${encodeBase64Url(ciphertext)}`;
  }

  if (agilityPolicy && !canMintState(effectiveAlgorithmState(agilityPolicy, 'ECDH-ES+HKDF-256'))) {
    throw new Error('Access log P-256 ECIES is denied for minting by active agility policy');
  }
  const recipientPub = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x as string, y: jwk.y as string },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const eph = (await crypto.subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits'],
  )) as CryptoKeyPair;
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: recipientPub } as unknown as Parameters<typeof crypto.subtle.deriveBits>[0],
    eph.privateKey,
    256,
  );
  const epkRaw = new Uint8Array((await crypto.subtle.exportKey('raw', eph.publicKey)) as ArrayBuffer);
  const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: epkRaw, info: ECIES_ACCESS_LOG_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt'],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: epkRaw }, aesKey, plaintext),
  );
  return `eciesp256v1:${encodeBase64Url(epkRaw)}.${encodeBase64Url(iv)}.${encodeBase64Url(ciphertext)}`;
}

export async function openAccessNetworkInfoWithPrivateJwk(
  sealed: string,
  recipientPrivateJwk: JsonWebKey | Record<string, unknown>,
  agilityPolicy?: AgilityPolicy,
): Promise<ClientNetworkInfo> {
  const jwk = recipientPrivateJwk as Record<string, unknown>;
  const aead = AEAD_BY_ALG_NAME.get(AEAD_ALG_AES_256_GCM)!;

  if (sealed.startsWith('xwing1:') || sealed.startsWith('mlkem1024v1:')) {
    const isMlKem1024 = sealed.startsWith('mlkem1024v1:');
    const prefix = isMlKem1024 ? 'mlkem1024v1:' : 'xwing1:';
    const kemAlg = isMlKem1024 ? 'ML-KEM-1024' : 'X-Wing';
    const kdfAlg = isMlKem1024 ? KDF_ALG_HKDF_SHA384 : KDF_ALG_HKDF_SHA256;
    if (agilityPolicy) {
      if (!canVerifyState(effectiveAlgorithmState(agilityPolicy, kemAlg))) {
        throw new Error(`Access log KEM ${kemAlg} is denied by active agility policy`);
      }
      if (!canVerifyState(effectiveAlgorithmState(agilityPolicy, kdfAlg))) {
        throw new Error(`Access log KDF ${kdfAlg} is denied by active agility policy`);
      }
    }
    if (jwk.kty !== 'AKP' || jwk.alg !== kemAlg || typeof jwk.priv !== 'string') {
      throw new Error(`Expected ${kemAlg} private JWK to open ${prefix} access audit entry`);
    }
    const parts = sealed.slice(prefix.length).split('.');
    if (parts.length !== 3) throw new Error(`Malformed ${prefix} access audit entry`);
    const kemCt = decodeBase64Url(parts[0]);
    const iv = decodeBase64Url(parts[1]);
    const ciphertext = decodeBase64Url(parts[2]);
    const privBytes = decodeBase64Url(jwk.priv);
    const sharedSecret = isMlKem1024
      ? ml_kem1024.decapsulate(
          kemCt,
          privBytes.length === 64 ? ml_kem1024.keygen(privBytes).secretKey : privBytes,
        )
      : ml_kem768_x25519.decapsulate(kemCt, privBytes);
    const kdf = KDF_BY_ALG_NAME.get(kdfAlg)!;
    const infoLabel = isMlKem1024 ? MLKEM1024_ACCESS_LOG_INFO : XWING_ACCESS_LOG_INFO;
    const key = await kdf.deriveBytes(sharedSecret, kemCt, infoLabel, 32);
    const plainBuf = await aead.decrypt(key, iv, ciphertext, kemCt);
    return JSON.parse(new TextDecoder().decode(plainBuf)) as ClientNetworkInfo;
  }

  if (!sealed.startsWith('eciesp256v1:')) {
    throw new Error('Access audit entry is not P-256 ECIES or PQC KEM sealed');
  }
  if (agilityPolicy && !canVerifyState(effectiveAlgorithmState(agilityPolicy, 'ECDH-ES+HKDF-256'))) {
    throw new Error('Access log P-256 ECIES is denied by active agility policy');
  }
  const parts = sealed.slice('eciesp256v1:'.length).split('.');
  if (parts.length !== 3) throw new Error('Malformed ECIES access audit entry');
  const epkRaw = decodeBase64Url(parts[0]);
  const iv = decodeBase64Url(parts[1]);
  const ciphertext = decodeBase64Url(parts[2]);

  const recipientPriv = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: jwk.x as string, y: jwk.y as string, d: jwk.d as string },
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    ['deriveBits'],
  );
  const epkPub = await crypto.subtle.importKey(
    'raw',
    epkRaw,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    [],
  );
  const sharedBits = await crypto.subtle.deriveBits(
    { name: 'ECDH', public: epkPub } as unknown as Parameters<typeof crypto.subtle.deriveBits>[0],
    recipientPriv,
    256,
  );
  const hkdfKey = await crypto.subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey']);
  const aesKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: epkRaw, info: ECIES_ACCESS_LOG_INFO },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt'],
  );
  const plainBuf = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv, additionalData: epkRaw },
    aesKey,
    ciphertext,
  );
  return JSON.parse(new TextDecoder().decode(plainBuf)) as ClientNetworkInfo;
}

export async function computeAdminAuditHash(
  entry: Omit<AdminAuditEntry, 'entry_hash'>,
  agilityPolicy?: AgilityPolicy,
): Promise<string> {
  const alg: HashAlgName = entry.hash_alg ?? HASH_ALG_SHA256;
  if (agilityPolicy && !canMintState(effectiveAlgorithmState(agilityPolicy, alg))) {
    throw new Error(`Admin audit hash algorithm ${alg} is denied for minting by active agility policy`);
  }
  const canonicalObj: Record<string, unknown> = {
    seq: entry.seq,
    action: entry.action,
    actor: entry.actor,
    target_kind: entry.target_kind ?? null,
    target_id: entry.target_id ?? null,
    case_ref: entry.case_ref ?? null,
    detail: entry.detail ?? null,
    occurred_at_ms: entry.occurred_at_ms,
    ...(entry.hash_alg ? { hash_alg: entry.hash_alg } : {}),
    prev_hash: entry.prev_hash,
  };
  const canonical = JSON.stringify(canonicalObj);
  if (!entry.hash_alg || entry.hash_alg === HASH_ALG_SHA256) {
    return sha256Hex(canonical);
  }
  const provider = HASH_BY_ALG_NAME.get(alg);
  if (!provider) {
    throw new Error(`Unsupported admin audit hash algorithm: ${alg}`);
  }
  return provider.digestHex(new TextEncoder().encode(canonical));
}

export async function verifyAdminAuditChain(
  entries: readonly AdminAuditEntry[],
  agilityPolicy?: AgilityPolicy,
): Promise<boolean> {
  let expectedPrev = GENESIS_ADMIN_AUDIT_HASH;
  let expectedSeq = 1;
  for (const entry of entries) {
    if (entry.seq !== expectedSeq || entry.prev_hash !== expectedPrev) return false;
    const alg: HashAlgName = entry.hash_alg ?? HASH_ALG_SHA256;
    if (agilityPolicy && !canVerifyState(effectiveAlgorithmState(agilityPolicy, alg))) {
      return false;
    }
    const expectedHash = await computeAdminAuditHash({
      seq: entry.seq,
      action: entry.action,
      actor: entry.actor,
      target_kind: entry.target_kind,
      target_id: entry.target_id,
      case_ref: entry.case_ref,
      detail: entry.detail,
      occurred_at_ms: entry.occurred_at_ms,
      ...(entry.hash_alg ? { hash_alg: entry.hash_alg } : {}),
      prev_hash: entry.prev_hash,
    });
    if (entry.entry_hash !== expectedHash) return false;
    expectedPrev = entry.entry_hash;
    expectedSeq += 1;
  }
  return true;
}

export function createMemoryComplianceStore(): DeliveryComplianceStore {
  const suspensions = new Map<string, SuspensionRecord>();
  const strikes = new Map<string, Array<{ case_ref: string; recorded_at: number }>>();
  const holds = new Map<string, LegalHoldRecord>();
  const preserved: PreservedEvidenceRecord[] = [];
  const accessLogs: AccessAuditRecord[] = [];
  const adminLogs: AdminAuditEntry[] = [];
  const abuseReports: StoredAbuseReport[] = [];

  const suspKey = (kind: ComplianceTargetKind, id: string) => `${kind}:${id}`;

  return {
    async putSuspension(record) {
      suspensions.set(suspKey(record.target_kind, record.target_id), { ...record });
    },
    async getSuspension(targetKind, targetId, nowMs) {
      const rec = suspensions.get(suspKey(targetKind, targetId));
      if (!rec) return null;
      if (rec.expires_at !== undefined && rec.expires_at <= nowMs) {
        suspensions.delete(suspKey(targetKind, targetId));
        return null;
      }
      return { ...rec };
    },
    async deleteSuspension(targetKind, targetId) {
      return suspensions.delete(suspKey(targetKind, targetId));
    },
    async listSuspensions(nowMs, limit = 500) {
      const out: SuspensionRecord[] = [];
      for (const [k, rec] of suspensions.entries()) {
        if (rec.expires_at !== undefined && rec.expires_at <= nowMs) {
          suspensions.delete(k);
          continue;
        }
        out.push({ ...rec });
        if (out.length >= limit) break;
      }
      return out;
    },
    async recordInfringementStrike(keyHash, caseRef, nowMs) {
      const list = strikes.get(keyHash) ?? [];
      list.push({ case_ref: caseRef, recorded_at: nowMs });
      strikes.set(keyHash, list);
      return list.length;
    },
    async getInfringementStrikes(keyHash) {
      return strikes.get(keyHash)?.length ?? 0;
    },

    async putLegalHold(record) {
      holds.set(record.hold_id, { ...record });
    },
    async getActiveLegalHolds(targetKind, targetId, nowMs) {
      const out: LegalHoldRecord[] = [];
      for (const rec of holds.values()) {
        if (rec.target_kind === targetKind && rec.target_id === targetId && rec.expires_at > nowMs) {
          out.push({ ...rec });
        }
      }
      return out;
    },
    async deleteLegalHold(holdId) {
      return holds.delete(holdId);
    },
    async preserveEvidence(record) {
      preserved.push({ ...record });
    },
    async listPreservedEvidence(targetKind, targetId) {
      return preserved
        .filter((p) => p.target_kind === targetKind && p.target_id === targetId)
        .map((p) => ({ ...p }));
    },

    async appendAccessAudit(record) {
      accessLogs.push({ ...record });
    },
    async queryAccessAudit(filter) {
      const limit = Math.min(Math.max(filter.limit ?? 200, 1), 1000);
      const out: AccessAuditRecord[] = [];
      for (const rec of accessLogs) {
        if (filter.target_id && rec.target_id !== filter.target_id) continue;
        if (filter.actor_bucket && rec.actor_bucket !== filter.actor_bucket) continue;
        if (filter.from_ms !== undefined && rec.occurred_at_ms < filter.from_ms) continue;
        if (filter.to_ms !== undefined && rec.occurred_at_ms > filter.to_ms) continue;
        out.push({ ...rec });
        if (out.length >= limit) break;
      }
      return out;
    },
    async purgeExpiredAccessAudit(nowMs) {
      let removed = 0;
      for (let i = accessLogs.length - 1; i >= 0; i--) {
        const rec = accessLogs[i];
        if (rec.expires_at <= nowMs) {
          // Do not purge access logs whose target or actor is under an active legal hold.
          let held = false;
          for (const h of holds.values()) {
            if (h.expires_at > nowMs && (h.target_id === rec.target_id || (rec.actor_bucket && h.target_id === rec.actor_bucket))) {
              held = true;
              break;
            }
          }
          if (!held) {
            accessLogs.splice(i, 1);
            removed += 1;
          }
        }
      }
      return removed;
    },

    async appendAdminAudit(input) {
      const prev = adminLogs.length > 0 ? adminLogs[adminLogs.length - 1] : undefined;
      const base: Omit<AdminAuditEntry, 'entry_hash'> = {
        ...input,
        seq: prev ? prev.seq + 1 : 1,
        prev_hash: prev ? prev.entry_hash : GENESIS_ADMIN_AUDIT_HASH,
      };
      const entry_hash = await computeAdminAuditHash(base);
      const entry: AdminAuditEntry = { ...base, entry_hash };
      adminLogs.push(entry);
      return { ...entry };
    },
    async listAdminAudit(limit = 200) {
      const n = Math.min(Math.max(limit, 1), 1000);
      return adminLogs.slice(-n).map((e) => ({ ...e }));
    },

    async putAbuseReport(record) {
      abuseReports.push({ ...record });
    },
    async listAbuseReports(limit = 200) {
      const n = Math.min(Math.max(limit, 1), 1000);
      return abuseReports.slice(-n).map((r) => ({ ...r }));
    },
  };
}
