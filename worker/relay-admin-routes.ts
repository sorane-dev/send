// SPDX-License-Identifier: MIT OR Apache-2.0
// Admin compliance, crypto posture, and OIDC browser registration routes for delivery relay.

import {
  CryptoAlgorithmTelemetry,
  DEFAULT_AGILITY_POLICY,
  DEFAULT_EXTERNAL_STANDARD_DEPENDENCIES,
} from '../protocol/crypto-agility.js';
import { sha256HexBytes } from '../protocol/delivery-verify.js';
import { verifyAdminAuditChain, type ComplianceTargetKind } from './compliance.js';
import { createMemoryCryptoAuditCollector } from './crypto-audit.js';
import type { DeliveryStoredEnvelope } from './delivery-relay.js';
import { handleGitHubAppOAuthRequest } from './github-oauth.js';
import { verifyAdminOidcRequest, type VerifiedOidcIdentity } from './oidc-provider.js';
import {
  beginOidcRegistration,
  exchangeOidcRegistrationCode,
  OIDC_REGISTRATION_PATH,
  OIDC_REGISTRATION_TTL_MS,
  oidcRegistrationChallengeScope,
  oidcRegistrationResult,
  readOidcRegistration,
} from './oidc-registration.js';
import { BodyTooLargeError, readJsonObject } from './request-body.js';
import { accountSignalTakesPrecedence } from './shared-signals.js';
import type { RelayDispatchContext } from './relay-context.js';

export async function handleAdminAndOidcRegistrationRoutes(
  ctx: RelayDispatchContext,
): Promise<Response | null> {
  const {
    request,
    url,
    store,
    options,
    blobStore,
    sessionStore,
    complianceStore,
    activeAgilityPolicy,
    activeProfileName,
    auditCollector,
    nowMs,
    nowSec,
    isAdminRoute,
    CORS_HEADERS,
    HEX_SHA256_RE,
    VALID_COMPLIANCE_KINDS,
    jsonResponse,
    constantTimeStringEq,
    checkSuspended,
    recordAccessAudit,
    oidcAccountDisabled,
    verifyRegistration,
    verifyKeyChallenge,
    requireRootAuth,
    oidcAliasForIdentity,
    organizationOidcAliasDecision,
    normalizeAliasKeyInput,
  } = ctx;

  if (isAdminRoute) {
    if (!options.adminOidc && !options.adminAuthToken) {
      return jsonResponse({ error: 'admin_compliance_not_configured' }, 503);
    }
    let verifiedAdminActor: string | null = null;
    if (options.adminOidc) {
      const auth = await verifyAdminOidcRequest(request, options.adminOidc, {
        nowSec,
        replayCache: options.adminDpopReplayCache,
      });
      if (!auth.ok) {
        return jsonResponse({ error: auth.error }, auth.status);
      }
      verifiedAdminActor = auth.principal.actor;
    } else {
      const authHeader = request.headers.get('authorization') ?? '';
      const provided = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : '';
      if (!provided || !options.adminAuthToken || !constantTimeStringEq(provided, options.adminAuthToken)) {
        return jsonResponse({ error: 'unauthorized' }, 401);
      }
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
    const adminActor = verifiedAdminActor
      ?? ((request.headers.get('x-admin-actor') ?? 'admin').trim().slice(0, 128) || 'admin');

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
    {
      resolveRelaySigningKey: () => ctx.resolveRelaySigningKey(options),
      nowSec,
    },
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

  return null;
}
