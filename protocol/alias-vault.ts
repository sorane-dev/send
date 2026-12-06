// SPDX-License-Identifier: MIT OR Apache-2.0
// DID Name Resolution Step 3:
// Local Vault TOFU address-book cache + one-click reconciliation (FIELDMATCH / ABR / Corporate Number)
// to AliasKey resolution & manifest pinning.

import {
  corporateAliasKey,
  derivePersonBlindAlias,
  isValidCorporateNumber,
  normalizeAddress,
  normalizeJapaneseOrgName,
  type Basic4InfoInput,
  type TrustLevel,
} from './alias-resolver.js';
import {
  base64UrlEncodeBytes,
  keyHashFromDid,
  verifyKeySuccessionCert,
  verifySignedManifest,
  type EndpointManifest,
  type KeySuccessionCert,
} from './delivery-verify.js';
import type { FetchLike } from './delivery-client.js';

export interface AliasVaultEntry {
  aliasKey: string;
  did: string;
  manifest: EndpointManifest;
  trustLevel: TrustLevel;
  verifiedName: string;
  orgDomain?: string;
  cachedAt: number;
  pinned: boolean;
  source: 'relay' | 'reconcile' | 'manual';
}

export interface AliasVaultStore {
  get(aliasKey: string): AliasVaultEntry | null;
  pin(entry: AliasVaultEntry): void;
  list(): AliasVaultEntry[];
  remove(aliasKey: string): boolean;
}

export interface ReconcileCandidateInput {
  corporateNumber?: string;
  orgName?: string;
  address?: string;
  basic4Info?: Basic4InfoInput;
  tenantPepper?: Uint8Array | string;
}

const DEFAULT_STORAGE_KEY = 'sorane.delivery.aliasVault.v1';

export function createAliasVaultStore(
  storage?: Pick<Storage, 'getItem' | 'setItem'> | null,
  storageKey = DEFAULT_STORAGE_KEY,
): AliasVaultStore {
  const targetStorage = storage === undefined
    ? (typeof localStorage !== 'undefined' ? localStorage : null)
    : storage;

  const entries = new Map<string, AliasVaultEntry>();

  if (targetStorage) {
    try {
      const raw = targetStorage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw) as AliasVaultEntry[];
        if (Array.isArray(parsed)) {
          for (const item of parsed) {
            if (item && typeof item.aliasKey === 'string' && typeof item.did === 'string' && item.manifest) {
              entries.set(item.aliasKey, item);
            }
          }
        }
      }
    } catch {
      // Ignore corrupt localStorage entries
    }
  }

  const persist = (): void => {
    if (!targetStorage) return;
    try {
      targetStorage.setItem(storageKey, JSON.stringify(Array.from(entries.values())));
    } catch {
      // Ignore storage quota errors
    }
  };

  return {
    get(aliasKey) {
      return entries.get(aliasKey) ?? null;
    },
    pin(entry) {
      entries.set(entry.aliasKey, entry);
      persist();
    },
    list() {
      return Array.from(entries.values()).sort((a, b) => b.cachedAt - a.cachedAt);
    },
    remove(aliasKey) {
      const deleted = entries.delete(aliasKey);
      if (deleted) persist();
      return deleted;
    },
  };
}

export function normalizeQueryToAliasKey(rawQuery: string): string | null {
  const q = rawQuery.trim();
  if (!q || q.startsWith('did:jwk:')) return null;

  if (q.startsWith('github:')) {
    const login = q.slice('github:'.length).trim().toLowerCase();
    return login ? `github:${login}` : null;
  }
  if (q.startsWith('gitlab:')) {
    const rest = q.slice('gitlab:'.length).trim();
    const colon = rest.indexOf(':');
    if (colon <= 0) return null;
    const host = rest.slice(0, colon).trim().toLowerCase();
    const user = rest.slice(colon + 1).trim().toLowerCase();
    return host && user ? `gitlab:${host}:${user}` : null;
  }
  if (q.startsWith('google:email:')) {
    const email = q.slice('google:email:'.length).trim().toLowerCase();
    return email.includes('@') ? `google:email:${email}` : null;
  }
  if (q.startsWith('google:hd:')) {
    const domain = q.slice('google:hd:'.length).trim().toLowerCase();
    return domain ? `google:hd:${domain}` : null;
  }
  if (q.startsWith('corp:jp:')) {
    const num = q.slice('corp:jp:'.length).trim();
    return isValidCorporateNumber(num) ? corporateAliasKey(num) : null;
  }
  if (q.startsWith('person:blind:')) {
    const hex = q.slice('person:blind:'.length).trim().toLowerCase();
    return /^[a-f0-9]{64}$/.test(hex) ? `person:blind:${hex}` : null;
  }

  // Raw 13-digit Japanese corporate number (with fullwidth/hyphens allowed)
  if (isValidCorporateNumber(q)) {
    return corporateAliasKey(q);
  }

  // Plain email address -> google:email:<email>
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(q)) {
    return `google:email:${q.toLowerCase()}`;
  }

  // @username or github.com/username -> github:<username>
  if (q.startsWith('@') && q.length > 1) {
    return `github:${q.slice(1).trim().toLowerCase()}`;
  }
  const ghUrlMatch = q.match(/^https?:\/\/github\.com\/([a-z0-9._-]+)\/?$/i);
  if (ghUrlMatch) {
    return `github:${ghUrlMatch[1].toLowerCase()}`;
  }

  return q;
}

export async function resolveAliasWithVaultCache(
  rawQuery: string,
  options: {
    vault?: AliasVaultStore;
    relayUrls?: string[];
    fetchImpl?: FetchLike;
    tenantReadToken?: string;
    forceRefresh?: boolean;
    allowDidChange?: boolean;
    nowMs?: () => number;
    source?: 'relay' | 'reconcile' | 'manual';
  } = {},
): Promise<(AliasVaultEntry & { fromCache: boolean }) | null> {
  const aliasKey = normalizeQueryToAliasKey(rawQuery);
  if (!aliasKey) return null;

  const vault = options.vault;
  const existingPinned = vault?.get(aliasKey) ?? null;
  if (existingPinned && !options.forceRefresh) {
    return { ...existingPinned, fromCache: true };
  }

  const nowMs = options.nowMs ? options.nowMs() : Date.now();
  const nowSec = Math.floor(nowMs / 1000);

  const fetchImpl = options.fetchImpl ?? fetch;
  const relayUrls = (options.relayUrls && options.relayUrls.length > 0)
    ? options.relayUrls
    : ['/api/delivery/v1'];

  let securityError: Error | null = null;

  for (const baseRaw of relayUrls) {
    const base = baseRaw.replace(/\/+$/g, '');
    try {
      const headers: Record<string, string> = {};
      if (options.tenantReadToken) {
        headers.authorization = `Bearer ${options.tenantReadToken}`;
      }
      const res = await fetchImpl(`${base}/aliases/resolve?alias=${encodeURIComponent(aliasKey)}`, {
        headers,
      });
      if (res.ok) {
        const data = (await res.json()) as {
          alias_key?: string;
          did?: string;
          trust_level?: TrustLevel;
          verified_name?: string;
          org_domain?: string;
          manifest?: EndpointManifest;
          successor?: KeySuccessionCert;
        };
        if (data.manifest && data.did) {
          if (data.alias_key !== undefined && data.alias_key !== aliasKey) {
            throw new Error(`Alias response key mismatch: expected ${aliasKey}, got ${data.alias_key}`);
          }
          await verifySignedManifest(data.manifest, nowSec);
          if (data.manifest.subject_did !== data.did) {
            throw new Error('Alias DID does not match manifest subject_did');
          }
          if (existingPinned) {
            if (existingPinned.did !== data.did && !options.allowDidChange) {
              const cert = data.manifest.successor ?? data.successor;
              if (!cert) {
                throw new Error(`TOFU DID mismatch for ${aliasKey}: pinned ${existingPinned.did}, got ${data.did}`);
              }
              await verifyKeySuccessionCert(cert, existingPinned.did, data.did);
            }
            if (existingPinned.did === data.did) {
              if (data.manifest.seq < existingPinned.manifest.seq) {
                throw new Error(
                  `Manifest seq rollback for ${aliasKey}: pinned ${existingPinned.manifest.seq}, got ${data.manifest.seq}`,
                );
              }
              if (
                data.manifest.seq === existingPinned.manifest.seq
                && data.manifest.proof !== existingPinned.manifest.proof
              ) {
                throw new Error(`Manifest equivocation at seq ${data.manifest.seq} for ${aliasKey}`);
              }
            }
          }
          const entry: AliasVaultEntry = {
            aliasKey,
            did: data.did,
            manifest: data.manifest,
            trustLevel: data.trust_level ?? 'self_asserted',
            verifiedName: data.verified_name ?? aliasKey,
            orgDomain: data.org_domain,
            cachedAt: nowMs,
            pinned: true,
            source: options.source ?? 'relay',
          };
          vault?.pin(entry);
          return { ...entry, fromCache: false };
        }
      }

      // Legacy fallback for relays that only implement /accounts?subject=...
      if (res.status === 404 && !aliasKey.startsWith('person:blind:') && !aliasKey.startsWith('corp:jp:')) {
        const accRes = await fetchImpl(`${base}/accounts?subject=${encodeURIComponent(aliasKey)}`);
        if (accRes.ok) {
          const accData = (await accRes.json()) as {
            binding?: { did?: string; display_name?: string; org_domain?: string };
            manifest?: EndpointManifest;
          };
          if (accData.manifest) {
            await verifySignedManifest(accData.manifest, nowSec);
            const accDid = accData.manifest.subject_did;
            if (accData.binding?.did && accData.binding.did !== accDid) {
              throw new Error('Account binding DID does not match manifest subject_did');
            }
            if (existingPinned) {
              if (existingPinned.did !== accDid && !options.allowDidChange) {
                const cert = accData.manifest.successor;
                if (!cert) {
                  throw new Error(`TOFU DID mismatch for ${aliasKey}: pinned ${existingPinned.did}, got ${accDid}`);
                }
                await verifyKeySuccessionCert(cert, existingPinned.did, accDid);
              }
              if (existingPinned.did === accDid) {
                if (accData.manifest.seq < existingPinned.manifest.seq) {
                  throw new Error(
                    `Manifest seq rollback for ${aliasKey}: pinned ${existingPinned.manifest.seq}, got ${accData.manifest.seq}`,
                  );
                }
                if (
                  accData.manifest.seq === existingPinned.manifest.seq
                  && accData.manifest.proof !== existingPinned.manifest.proof
                ) {
                  throw new Error(`Manifest equivocation at seq ${accData.manifest.seq} for ${aliasKey}`);
                }
              }
            }
            const entry: AliasVaultEntry = {
              aliasKey,
              did: accDid,
              manifest: accData.manifest,
              trustLevel: 'idp_verified',
              verifiedName: accData.binding?.display_name ?? aliasKey,
              orgDomain: accData.binding?.org_domain,
              cachedAt: nowMs,
              pinned: true,
              source: options.source ?? 'relay',
            };
            vault?.pin(entry);
            return { ...entry, fromCache: false };
          }
        }
      }
    } catch (err) {
      if (
        err instanceof Error
        && (
          err.message.startsWith('TOFU ')
          || err.message.startsWith('Manifest ')
          || err.message.startsWith('Alias response key mismatch')
        )
      ) {
        securityError = err;
      }
      // Try next relay mirror
    }
  }

  if (securityError) {
    throw securityError;
  }

  return null;
}

export async function resolveReconcileCandidateToAlias(
  candidate: ReconcileCandidateInput,
  options: {
    vault?: AliasVaultStore;
    relayUrls?: string[];
    fetchImpl?: FetchLike;
    tenantReadToken?: string;
    forceRefresh?: boolean;
    nowMs?: () => number;
  } = {},
): Promise<{
  aliasKey: string;
  normalizedLabel: string;
  normalizedAddress?: string;
  resolved: (AliasVaultEntry & { fromCache: boolean }) | null;
}> {
  const normalizedAddress = candidate.address ? normalizeAddress(candidate.address) : undefined;

  if (candidate.corporateNumber) {
    const aliasKey = corporateAliasKey(candidate.corporateNumber);
    const normalizedLabel = candidate.orgName
      ? normalizeJapaneseOrgName(candidate.orgName)
      : aliasKey;
    const resolved = await resolveAliasWithVaultCache(aliasKey, {
      ...options,
      source: 'reconcile',
    });
    return { aliasKey, normalizedLabel, normalizedAddress, resolved };
  }

  if (candidate.basic4Info && candidate.tenantPepper) {
    const { aliasKey, normalized } = await derivePersonBlindAlias(
      candidate.basic4Info,
      candidate.tenantPepper,
    );
    const resolved = await resolveAliasWithVaultCache(aliasKey, {
      ...options,
      source: 'reconcile',
    });
    return {
      aliasKey,
      normalizedLabel: normalized.name,
      normalizedAddress: normalized.address,
      resolved,
    };
  }

  throw new Error('Reconcile candidate must include corporateNumber or (basic4Info + tenantPepper)');
}

export function formatTrustBadgeLabel(trustLevel: TrustLevel): string {
  switch (trustLevel) {
    case 'vc_attested':
      return '公的VC検証済';
    case 'idp_verified':
      return 'IdP検証済';
    case 'self_asserted':
      return '自己署名・要注意';
  }
}

export interface CitizenVcClaimsInput {
  name?: string;
  surname?: string;
  given_names?: string;
  birth_date?: string;
  birthDate?: string;
  address?: string;
  gender?: string;
  sex?: string;
}

/**
 * Derives a tenant-scoped `person:blind:<hmac>` alias from My Number Card / Driver's License /
 * ePassport SD-JWT/mDOC claims (`name`, `birth_date`, `address`, `gender`).
 */
export async function deriveBlindAliasFromCitizenVcClaims(
  claims: CitizenVcClaimsInput,
  tenantPepper: Uint8Array | string,
  options: { fallbackAddress?: string } = {},
) {
  const name = (claims.name ?? (
    claims.surname && claims.given_names ? `${claims.surname}${claims.given_names}` : ''
  )).trim();
  const birthDate = (claims.birth_date ?? claims.birthDate ?? '').trim();
  const address = (claims.address ?? options.fallbackAddress ?? '').trim();
  const sex = (claims.gender ?? claims.sex ?? '9').trim();
  return derivePersonBlindAlias({ name, birthDate, address, sex }, tenantPepper);
}

/**
 * Strips sensitive SD-JWT disclosures (e.g. `name`, `address`, `birth_date`, `gender`, `my_number`)
 * before presenting a VC to a zero-knowledge Relay for `person:blind:*` attestation.
 */
export function stripSdJwtDisclosures(
  sdJwtCompact: string,
  excludeClaimNames: readonly string[] = ['name', 'address', 'birth_date', 'gender', 'my_number', 'face_photo'],
): string {
  const excluded = new Set(excludeClaimNames);
  const parts = sdJwtCompact.split('~');
  const issuerJwt = parts[0] ?? '';
  const trailing = parts.slice(1);
  const last = trailing[trailing.length - 1] ?? '';
  const hasKb = last.split('.').length === 3;
  const disclosures = (hasKb ? trailing.slice(0, -1) : trailing).filter(Boolean);

  const kept: string[] = [];
  for (const raw of disclosures) {
    try {
      const padded = raw.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (raw.length % 4)) % 4);
      const bin = atob(padded);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      const decoded = JSON.parse(new TextDecoder().decode(bytes)) as unknown;
      if (Array.isArray(decoded) && typeof decoded[1] === 'string' && excluded.has(decoded[1])) {
        continue;
      }
      kept.push(raw);
    } catch {
      // Drop malformed disclosures
    }
  }
  return `${[issuerJwt, ...kept].join('~')}~`;
}


/**
 * Presents an SD-JWT to a Relay's `aliases/bind` as its holder: fetches a one-time challenge for
 * the holder's bucket (`GET {relay}/challenge`) and appends an SD-JWT key-binding JWT
 * (`typ: kb+jwt`, ES256 by the holder key) naming the Relay's origin (`aud`), the challenge
 * (`nonce`), the time (`iat`) and the hash of the presented SD-JWT (`sd_hash`). The Relay
 * rejects an SD-JWT without it.
 */
export async function presentSdJwtWithKeyBinding(input: {
  sdJwt: string;
  holderDid: string;
  holderPrivateJwk: JsonWebKey | { kty: 'AKP'; alg: 'ML-DSA-65'; pub: string; priv: string };
  relayBaseUrl: string;
  fetchImpl?: FetchLike;
  nowSec?: number;
}): Promise<string> {
  const fetchImpl = input.fetchImpl ?? fetch;
  const base = input.relayBaseUrl.replace(/\/+$/g, '');
  const bucket = await keyHashFromDid(input.holderDid);
  const res = await fetchImpl(`${base}/challenge?recipient_bucket=${bucket}`);
  const challenge = (await res.json()) as { nonce?: string; error?: string };
  if (!res.ok || typeof challenge.nonce !== 'string') {
    throw new Error(`Relay challenge failed: ${challenge.error ?? res.status}`);
  }
  const audience = new URL(base, typeof location === 'undefined' ? undefined : location.href).origin;

  // Drop any key binding already on the credential; keep the issuer JWT and disclosures.
  const parts = input.sdJwt.split('~');
  const last = parts[parts.length - 1] ?? '';
  const withoutKb = parts.length > 1 && last.split('.').length === 3 ? parts.slice(0, -1) : parts;
  const presented = `${withoutKb.filter((part, i) => i === 0 || part.length > 0).join('~')}~`;

  const isMlDsa = input.holderPrivateJwk.kty === 'AKP' && input.holderPrivateJwk.alg === 'ML-DSA-65';
  const encoder = new TextEncoder();
  const sdHash = base64UrlEncodeBytes(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(presented))));
  const header = base64UrlEncodeBytes(encoder.encode(JSON.stringify({
    alg: isMlDsa ? 'ML-DSA-65' : 'ES256',
    typ: 'kb+jwt',
  })));
  const payload = base64UrlEncodeBytes(encoder.encode(JSON.stringify({
    aud: audience,
    nonce: challenge.nonce,
    iat: input.nowSec ?? Math.floor(Date.now() / 1000),
    sd_hash: sdHash,
  })));
  const signingInput = encoder.encode(`${header}.${payload}`);
  let signature: Uint8Array;
  if (isMlDsa) {
    const { signMlDsa65 } = await import('./ml-dsa.js');
    signature = await signMlDsa65(
      signingInput,
      input.holderPrivateJwk as { kty: 'AKP'; alg: 'ML-DSA-65'; pub: string; priv: string },
    );
  } else {
    const key = await crypto.subtle.importKey('jwk', input.holderPrivateJwk as JsonWebKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    signature = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, signingInput),
    );
  }
  return `${presented}${header}.${payload}.${base64UrlEncodeBytes(signature)}`;
}
