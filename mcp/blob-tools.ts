// SPDX-License-Identifier: MIT OR Apache-2.0
// Encrypted blob upload and download MCP tools with sandboxed file paths and SSRF checks.

import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { basename, dirname } from 'node:path';
import {
  matchesAllowedRecipient,
  sha256HexBytes,
} from '../protocol/agent-delegation.js';
import {
  DEFAULT_BLOB_CHUNK_SIZE,
  decryptBlobBytes,
  encryptBlobChunks,
  keyHashFromDid,
  type DeliveryBlobRef,
} from '../protocol/delivery-envelope.js';
import {
  concatBytes,
  toArrayBuffer,
} from '../protocol/cose-envelope.js';
import {
  validateSafeHttpsUrl,
  validateSafeHttpsUrlWithDns,
} from '../protocol/delivery-client.js';
import {
  appendAuditEntry,
} from './profile-store.js';
import {
  resolveSandboxedFilePath,
} from './helpers.js';
import type { JsonRpcResponse, McpLoadedContext, McpToolDeps, VerifiedTrustLevel } from './tool-context.js';

export async function handleBlobToolCall(
  id: string | number | null,
  toolName: string,
  args: Record<string, unknown>,
  ctx: McpLoadedContext,
  deps: McpToolDeps,
): Promise<JsonRpcResponse | null> {
  const {
    baseDir,
    fetchImpl,
    getAllowedFileRoot,
    inboxCache,
    getVerifiedRecipientTofuInfo,
    primaryRelayUrl,
    obtainDelegatedSession,
    jsonToolResult,
  } = deps;

  if (toolName === 'send_upload_blob') {
    const rawFilePath = String(args.file_path ?? '').trim();
    if (!rawFilePath) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'missing_file_path' }, true),
      };
    }
    const docId = typeof args.doc_id === 'string' && args.doc_id.trim()
      ? args.doc_id.trim()
      : `doc-${randomBytes(8).toString('hex')}`;
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;

    let sandboxedFilePath: string;
    try {
      sandboxedFilePath = resolveSandboxedFilePath(rawFilePath, 'read', getAllowedFileRoot(), baseDir);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId,
          recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `send_upload_blob blocked unsafe file_path: ${reason}`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'path_access_denied', reason }, true),
      };
    }

    const filename = typeof args.filename === 'string' && args.filename.trim()
      ? args.filename.trim()
      : basename(sandboxedFilePath);
    const mimeType = typeof args.mime_type === 'string' && args.mime_type.trim()
      ? args.mime_type.trim()
      : 'application/octet-stream';
    const chunkSize = typeof args.chunk_size === 'number' && Number.isSafeInteger(args.chunk_size)
      ? Math.min(16 * 1024 * 1024, Math.max(4096, args.chunk_size))
      : DEFAULT_BLOB_CHUNK_SIZE;
    const recipientDids = Array.isArray(args.recipient_dids)
      ? (args.recipient_dids as unknown[]).filter((d): d is string => typeof d === 'string' && d.trim().length > 0).map((d) => d.trim())
      : [];

    for (const recDid of recipientDids) {
      const recTofu = await getVerifiedRecipientTofuInfo(ctx.profile.name, recDid);
      if (!matchesAllowedRecipient(recDid, [recTofu.keyHash, ...recTofu.verifiedAliases], ctx.constraints?.allowed_recipients)) {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            recipientDid: recDid,
            docId,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: 'Blob upload blocked: recipient outside allowed_recipients constraint',
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'recipient_not_allowed_by_delegation', recipient_did: recDid }, true),
        };
      }
    }

    const plainBytes = new Uint8Array(readFileSync(sandboxedFilePath));
    if (
      ctx.constraints?.max_blob_bytes !== undefined
      && plainBytes.byteLength > ctx.constraints.max_blob_bytes
    ) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId,
          recipientDid: recipientDids[0] ?? ctx.profile.principalDid!,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Blob upload blocked: plaintext (${plainBytes.byteLength} bytes) exceeds max_blob_bytes (${ctx.constraints.max_blob_bytes})`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          { error_code: 'blob_size_exceeds_delegation_limit', max_blob_bytes: ctx.constraints.max_blob_bytes },
          true,
        ),
      };
    }

    const encChunks: Uint8Array[] = [];
    const gen = encryptBlobChunks([plainBytes], { docId, filename, mimeType, chunkSize });
    let blobRef: DeliveryBlobRef;
    while (true) {
      const step = await gen.next();
      if (step.done) {
        blobRef = step.value;
        break;
      }
      encChunks.push(step.value.encryptedChunk);
    }
    const encryptedBytes = concatBytes(...encChunks);

    const relayUrl = primaryRelayUrl(ctx.profile);
    const sess = await obtainDelegatedSession(ctx.profile, relayUrl);
    const recipientBuckets: string[] = [];
    for (const recDid of recipientDids) {
      recipientBuckets.push(await keyHashFromDid(recDid));
    }

    let uploadMode: 'presign' | 'fallback' = 'fallback';
    const presignRes = await fetchImpl(`${relayUrl}/blobs/presign-upload`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...sess.headers },
      body: JSON.stringify({
        blob_id: blobRef.blob_id,
        size_bytes: encryptedBytes.byteLength,
        recipients: recipientBuckets,
      }),
    });
    if (presignRes.ok) {
      const presignJson = (await presignRes.json()) as { upload_url?: string };
      if (typeof presignJson.upload_url === 'string' && presignJson.upload_url) {
        try {
          validateSafeHttpsUrl(presignJson.upload_url);
        } catch (err) {
          const reason = err instanceof Error ? err.message : String(err);
          await appendAuditEntry(
            ctx.profile,
            {
              action: 'policy_denied',
              docId,
              recipientDid: recipientDids[0] ?? ctx.profile.principalDid!,
              delegationDigest: ctx.delegationDigest,
              taskId,
              detail: `Blocked unsafe presigned upload_url: ${reason}`,
            },
            baseDir,
          );
          return {
            jsonrpc: '2.0',
            id,
            result: jsonToolResult({ error_code: 'ssrf_blocked_presign_url', reason }, true),
          };
        }
        const putRes = await fetchImpl(presignJson.upload_url, {
          method: 'PUT',
          headers: { 'content-type': 'application/octet-stream' },
          body: toArrayBuffer(encryptedBytes),
          redirect: 'error',
        });
        if (!putRes.ok) {
          return {
            jsonrpc: '2.0',
            id,
            result: jsonToolResult(
              { error_code: 'blob_presign_put_failed', status: putRes.status, body: await putRes.text() },
              true,
            ),
          };
        }
        uploadMode = 'presign';
      }
    }
    if (uploadMode === 'fallback') {
      const headers: Record<string, string> = {
        'content-type': 'application/octet-stream',
        ...sess.headers,
      };
      if (recipientBuckets.length > 0) {
        headers['x-delivery-recipients'] = recipientBuckets.join(',');
      }
      const putRes = await fetchImpl(`${relayUrl}/blobs/${blobRef.blob_id}`, {
        method: 'PUT',
        headers,
        body: toArrayBuffer(encryptedBytes),
        redirect: 'error',
      });
      if (!putRes.ok) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult(
            { error_code: 'blob_upload_failed', status: putRes.status, body: await putRes.text() },
            true,
          ),
        };
      }
    }

    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'draft',
        docId,
        recipientDid: recipientDids[0] ?? ctx.profile.principalDid!,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `blob_upload=${blobRef.blob_id};mode=${uploadMode};bytes=${encryptedBytes.byteLength}`,
      },
      baseDir,
    );

    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        blob_ref: blobRef,
        doc_id: docId,
        encrypted_size_bytes: encryptedBytes.byteLength,
        upload_mode: uploadMode,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  if (toolName === 'send_download_blob') {
    const blobRef = args.blob_ref as DeliveryBlobRef | undefined;
    const rawOutputPath = String(args.output_path ?? '').trim();
    const docId = typeof args.doc_id === 'string' && args.doc_id.trim() ? args.doc_id.trim() : undefined;
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;

    if (!blobRef || typeof blobRef !== 'object' || typeof blobRef.blob_id !== 'string' || !/^[a-f0-9]{64}$/.test(blobRef.blob_id)) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'invalid_blob_ref' }, true),
      };
    }
    if (!rawOutputPath) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'missing_output_path' }, true),
      };
    }

    let sandboxedOutputPath: string;
    try {
      sandboxedOutputPath = resolveSandboxedFilePath(rawOutputPath, 'write', getAllowedFileRoot(), baseDir);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId,
          recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `send_download_blob blocked unsafe output_path: ${reason}`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'path_access_denied', reason }, true),
      };
    }

    // Look up sender trust level strictly from a verified opened envelope in inboxCache
    // + local TOFU/alias vault (never trust caller-supplied sender_did or sender_trust_level).
    let resolvedSenderDid: string | undefined;
    if (typeof args.envelope_id === 'string' && args.envelope_id.trim()) {
      resolvedSenderDid = inboxCache.get(args.envelope_id.trim().toLowerCase())?.opened_sender_did;
    }
    let senderTrustLevel: VerifiedTrustLevel = 'unknown';
    if (resolvedSenderDid) {
      try {
        const senderTofu = await getVerifiedRecipientTofuInfo(ctx.profile.name, resolvedSenderDid);
        senderTrustLevel = senderTofu.trustLevel;
      } catch {
        senderTrustLevel = 'unknown';
      }
    }

    let encryptedBytes: Uint8Array;
    if (typeof blobRef.blob_url === 'string' && blobRef.blob_url.trim()) {
      const externalUrl = blobRef.blob_url.trim();
      try {
        validateSafeHttpsUrl(externalUrl);
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            docId,
            recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: `Blocked unsafe external blob_url: ${reason}`,
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'ssrf_blocked_blob_url', reason }, true),
        };
      }
      if (senderTrustLevel === 'unknown' || senderTrustLevel === 'self_asserted') {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            docId,
            recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: `Blocked external blob_url download for ${senderTrustLevel} sender`,
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'external_blob_url_quarantined', sender_trust_level: senderTrustLevel }, true),
        };
      }
      try {
        await validateSafeHttpsUrlWithDns(externalUrl);
      } catch (err) {
        const reason = err instanceof Error ? err.message : String(err);
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            docId,
            recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: `Blocked unsafe external blob_url: ${reason}`,
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'ssrf_blocked_blob_url', reason }, true),
        };
      }
      const maxEncryptedBytes =
        Math.min(ctx.constraints?.max_blob_bytes ?? 64 * 1024 * 1024, 64 * 1024 * 1024) + 65_536;
      const readBoundedResponse = async (res: Response): Promise<Uint8Array | null> => {
        const contentLen = Number(res.headers.get('content-length') ?? '0');
        if (Number.isFinite(contentLen) && contentLen > maxEncryptedBytes) {
          await res.body?.cancel().catch(() => undefined);
          return null;
        }
        if (!res.body) {
          const buf = new Uint8Array(await res.arrayBuffer());
          return buf.byteLength > maxEncryptedBytes ? null : buf;
        }
        const reader = res.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              total += value.byteLength;
              if (total > maxEncryptedBytes) {
                await reader.cancel().catch(() => undefined);
                return null;
              }
              chunks.push(value);
            }
          }
        } finally {
          reader.releaseLock();
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          merged.set(c, offset);
          offset += c.byteLength;
        }
        return merged;
      };
      const dlRes = await fetchImpl(externalUrl, {
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      });
      if (!dlRes.ok) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'blob_download_failed', status: dlRes.status }, true),
        };
      }
      const boundedExt = await readBoundedResponse(dlRes);
      if (!boundedExt) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'blob_too_large', max_bytes: maxEncryptedBytes }, true),
        };
      }
      encryptedBytes = boundedExt;
    } else {
      const maxEncryptedBytes =
        Math.min(ctx.constraints?.max_blob_bytes ?? 64 * 1024 * 1024, 64 * 1024 * 1024) + 65_536;
      const relayUrl = primaryRelayUrl(ctx.profile);
      const sess = await obtainDelegatedSession(ctx.profile, relayUrl);
      let dlRes: Response | null = null;
      const presignRes = await fetchImpl(`${relayUrl}/blobs/${blobRef.blob_id}/presign-download`, {
        headers: sess.headers,
        redirect: 'error',
        signal: AbortSignal.timeout(30_000),
      });
      if (presignRes.ok) {
        const presignJson = (await presignRes.json()) as { download_url?: string };
        if (typeof presignJson.download_url === 'string' && presignJson.download_url) {
          try {
            validateSafeHttpsUrl(presignJson.download_url);
          } catch (err) {
            const reason = err instanceof Error ? err.message : String(err);
            await appendAuditEntry(
              ctx.profile,
              {
                action: 'policy_denied',
                docId,
                recipientDid: ctx.profile.principalDid ?? ctx.profile.agentDid,
                delegationDigest: ctx.delegationDigest,
                taskId,
                detail: `Blocked unsafe presigned download_url: ${reason}`,
              },
              baseDir,
            );
            return {
              jsonrpc: '2.0',
              id,
              result: jsonToolResult({ error_code: 'ssrf_blocked_presign_url', reason }, true),
            };
          }
          dlRes = await fetchImpl(presignJson.download_url, {
            redirect: 'error',
            signal: AbortSignal.timeout(30_000),
          });
        }
      }
      if (!dlRes) {
        dlRes = await fetchImpl(`${relayUrl}/blobs/${blobRef.blob_id}`, {
          headers: sess.headers,
          redirect: 'error',
          signal: AbortSignal.timeout(30_000),
        });
      }
      if (!dlRes.ok) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'blob_download_failed', status: dlRes.status }, true),
        };
      }
      const contentLen = Number(dlRes.headers.get('content-length') ?? '0');
      if (Number.isFinite(contentLen) && contentLen > maxEncryptedBytes) {
        await dlRes.body?.cancel().catch(() => undefined);
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'blob_too_large', max_bytes: maxEncryptedBytes }, true),
        };
      }
      if (!dlRes.body) {
        const buf = new Uint8Array(await dlRes.arrayBuffer());
        if (buf.byteLength > maxEncryptedBytes) {
          return {
            jsonrpc: '2.0',
            id,
            result: jsonToolResult({ error_code: 'blob_too_large', max_bytes: maxEncryptedBytes }, true),
          };
        }
        encryptedBytes = buf;
      } else {
        const reader = dlRes.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value) {
              total += value.byteLength;
              if (total > maxEncryptedBytes) {
                await reader.cancel().catch(() => undefined);
                return {
                  jsonrpc: '2.0',
                  id,
                  result: jsonToolResult({ error_code: 'blob_too_large', max_bytes: maxEncryptedBytes }, true),
                };
              }
              chunks.push(value);
            }
          }
        } finally {
          reader.releaseLock();
        }
        encryptedBytes = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          encryptedBytes.set(c, offset);
          offset += c.byteLength;
        }
      }
    }

    const plainBytes = await decryptBlobBytes(encryptedBytes, blobRef, docId);
    mkdirSync(dirname(sandboxedOutputPath), { recursive: true, mode: 0o700 });
    writeFileSync(sandboxedOutputPath, plainBytes, { mode: 0o600 });
    chmodSync(sandboxedOutputPath, 0o600);

    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'open',
        docId,
        recipientDid: ctx.profile.principalDid!,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `blob_download=${blobRef.blob_id};plain_bytes=${plainBytes.byteLength}`,
      },
      baseDir,
    );

    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        ok: true,
        output_path: sandboxedOutputPath,
        blob_id: blobRef.blob_id,
        size_bytes: plainBytes.byteLength,
        plain_sha256: blobRef.plain_sha256,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  return null;
}
