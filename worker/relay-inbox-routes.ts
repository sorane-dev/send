// SPDX-License-Identifier: MIT OR Apache-2.0
// Submit, inbox, stream, ephemeral, ack, receipt, notification, abuse, and self routes for delivery relay.

import { verifyAbuseReport, type SignedAbuseReport } from '../protocol/abuse-report.js';
import {
  issueDeliveryReceiptCredential,
  verifyDeliveryReceiptCredential,
  type DeliveryReceiptCredential,
  type RecipientReceiptSubject,
  type RelayDeliveryReceiptSubject,
  type SubmissionReceiptSubject,
} from '../protocol/delivery-receipt.js';
import { base64UrlDecodeBytes, sha256HexBytes } from '../protocol/delivery-verify.js';
import { extractAlgFromDidJwk } from './crypto-audit.js';
import type { DeliveryEnvelopeInput } from './delivery-relay.js';
import { isAllowedNotificationEndpoint } from './https-endpoint.js';
import {
  dispatchZeroKnowledgeNotifications,
  type NotificationChannel,
  type NotificationSubscriptionRecord,
} from './notification-dispatcher.js';
import { BodyTooLargeError, readBody, readJsonObject } from './request-body.js';
import type { RelayDispatchContext } from './relay-context.js';

export async function handleInboxAndSelfRoutes(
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
    notificationStore,
    receiptStore,
    streamHub,
    customStorage,
    activeAgilityPolicy,
    nowMs,
    CORS_HEADERS,
    HEX_SHA256_RE,
    STREAM_AUTH_TTL_MS,
    DEFAULT_DELIVERY_TTL_MS,
    DELIVERY_INBOX_PAGE_SIZE,
    MAX_BATCH_ITEMS,
    MAX_COSE_BINARY_BYTES,
    MAX_ENVELOPE_CHARS,
    MAX_SUBSCRIPTIONS_PER_BUCKET,
    trustRank,
    jsonResponse,
    randomNonceHex,
    encodeBase64Url,
    checkSuspended,
    recordAccessAudit,
    emitCryptoAudit,
    verifyKeyChallenge,
    requireRootAuth,
    requireDelegatedScope,
    resolveRelaySigningKey,
    senderTrust,
    deleteS3BlobIfConfigured,
    deleteCustomBlob,
    enforceIntakePolicy,
  } = ctx;
  const relayBaseUrl = `${url.origin}/api/delivery/v1`;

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

  return null;
}
