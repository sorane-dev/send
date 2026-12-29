// SPDX-License-Identifier: MIT OR Apache-2.0
// Challenge, delegated auth session, manifest, account, and alias routes for delivery relay.

import {
  computeEffectiveScopes,
  verifyAgentDelegationCredential,
  type AgentDelegationCredential,
} from '../protocol/agent-delegation.js';
import {
  corporateAliasKey,
  normalizeJapaneseCorporateNumber,
  parseCorporateAliasKey,
  type TrustLevel,
} from '../protocol/alias-normalization.js';
import {
  base64UrlDecodeBytes,
  canonicalPublicP256Jwk,
  didJwkFromPublicJwk,
  keyHashFromDid,
  publicJwkFromDidJwk,
  verifyCoseSign1,
  verifyKeySuccessionCert,
  verifySignedManifest,
  type EndpointManifest,
  type KeySuccessionCert,
  type P256PublicJwk,
} from '../protocol/delivery-verify.js';
import {
  canonicalPublicMlDsaJwk,
  SIGNING_ALG_ML_DSA_65,
  SIGNING_ALG_ML_DSA_87,
  type MlDsaPublicJwk,
} from '../protocol/ml-dsa.js';
import { extractAlgFromDidJwk } from './crypto-audit.js';
import type { AccountBindingRecord, AliasAttestation, AliasBindingRecord } from './delivery-relay.js';
import { fetchGitAccountProfile, type GitProviderKind } from './git-provider.js';
import { verifyOidcIdToken, type OidcProviderKind } from './oidc-provider.js';
import { BodyTooLargeError, readJsonObject } from './request-body.js';
import { accountSignalTakesPrecedence } from './shared-signals.js';
import { extractTenantDomainsAndIssuers, verifyAliasVcAttestation, verifyTenantBearerJwt } from './vc-verifier.js';
import type { RelayDispatchContext } from './relay-context.js';

export async function handleIdentityAndManifestRoutes(
  ctx: RelayDispatchContext,
): Promise<Response | null> {
  const {
    request,
    url,
    store,
    options,
    sessionStore,
    activeAgilityPolicy,
    nowMs,
    nowSec,
    HEX_SHA256_RE,
    CHALLENGE_TTL_MS,
    MAX_CHALLENGE_DID_CHARS,
    MAX_CHALLENGE_NONCE_CHARS,
    MAX_CHALLENGE_SIG_CHARS,
    jsonResponse,
    randomNonceHex,
    timingSafeEqualStr,
    checkSuspended,
    recordAccessAudit,
    emitCryptoAudit,
    oidcAccountDisabled,
    verifyRegistration,
    isManifestPolicyDenied,
    verifyKeyChallenge,
    verifyChallengeCredentials,
    requireRootAuth,
    resolveRelaySigningKey,
    verifyOidcBinding,
    oidcAliasForIdentity,
    organizationOidcAliasDecision,
    gbizRoleError,
    normalizeAliasKeyInput,
    intakeChallengeBucket,
  } = ctx;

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
          error_code: isManifestPolicyDenied(err) ? 'manifest_policy_denied' : 'invalid_manifest',
          bucket_prefix: keyHash,
        });
        return jsonResponse(
          { error: 'invalid_manifest', ...(isManifestPolicyDenied(err) ? { reason: 'manifest_policy_denied' } : {}), detail: err instanceof Error ? err.message : String(err) },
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


  return null;
}
