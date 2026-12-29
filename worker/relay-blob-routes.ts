// SPDX-License-Identifier: MIT OR Apache-2.0
// Custom storage buckets, presigned/multipart uploads, and direct blob routes for delivery relay.

import { sha256HexBytes } from '../protocol/delivery-verify.js';
import { extractAlgFromDidJwk } from './crypto-audit.js';
import {
  configureCustomStorage,
  maintainCustomUpload,
  SHARED_FILE_BYTES,
  STORAGE_ID,
  storageProfileSummary,
  type CustomUpload,
} from './custom-storage.js';
import { BodyTooLargeError, readBody, readJsonObject } from './request-body.js';
import { presignS3Url, signS3Request } from './s3-presign.js';
import type { RelayDispatchContext } from './relay-context.js';

export async function handleBlobAndStorageRoutes(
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
    customStorage,
    nowMs,
    CORS_HEADERS,
    HEX_SHA256_RE,
    CHALLENGE_TTL_MS,
    DEFAULT_DELIVERY_TTL_MS,
    MAX_BLOB_BYTES,
    MAX_PRESIGN_BLOB_BYTES,
    DEFAULT_MULTIPART_BLOB_BYTES,
    MAX_MULTIPART_PARTS,
    MAX_MULTIPART_BLOB_BYTES,
    MAX_PRESIGN_PARTS_PER_REQUEST,
    MAX_BLOB_BYTES_PER_KEY,
    jsonResponse,
    checkSuspended,
    emitCryptoAudit,
    verifyKeyChallenge,
    requireRootAuth,
    requireDelegatedScope,
    fetchS3,
    resolveS3,
    deleteS3BlobIfConfigured,
    deleteCustomBlob,
    enforceIntakePolicy,
  } = ctx;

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

  return null;
}
