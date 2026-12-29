// SPDX-License-Identifier: MIT OR Apache-2.0
// Delivery, draft, acknowledgment, receipt verification, and audit export MCP tools.

import { randomBytes } from 'node:crypto';
import {
  matchesAllowedRecipient,
  sha256HexBytes,
  verifyAgentDelegationCredential,
  verifyApprovalAttestation,
  verifyAuditChainV2,
  type ActorClaim,
  type AgentDelegationCredential,
  type ApprovalAttestation,
  type OrgOpenAuditEntryV2,
} from '../protocol/agent-delegation.js';
import {
  RecipientEncryptionPolicyError,
  assertRecipientMatches,
  extractRecipientDidFromDocument,
  keyHashFromDid,
  sealDeliveryEnvelope,
  selectRecipientEncryptionAlgorithm,
  type DeliveryBlobRef,
  type EndpointManifest,
} from '../protocol/delivery-envelope.js';
import {
  canonicalManifestPayloadBytes,
} from '../protocol/delivery-verify.js';
import {
  issueAgentRecipientReceiptCredential,
  verifyDeliveryReceiptCredential,
  type DeliveryReceiptCredential,
} from '../protocol/delivery-receipt.js';
import {
  appendAuditEntry,
  loadDraft,
  loadPreparedDraftEnvelope,
  loadTofuContacts,
  prepareDraftEnvelope,
  readAuditEntries,
  saveDraft,
  verifyProfileAuditChain,
  type DeliveryDraftRecord,
} from './profile-store.js';
import { evaluateAuthzen } from '../worker/authzen-evaluation.js';
import { SERVER_INFO } from './catalog.js';
import type { AuthenticatedMcpCaller, JsonRpcResponse, McpLoadedContext, McpToolDeps } from './tool-context.js';

export async function handleDeliveryToolCall(
  id: string | number | null,
  toolName: string,
  args: Record<string, unknown>,
  ctx: McpLoadedContext,
  deps: McpToolDeps,
  caller?: AuthenticatedMcpCaller,
): Promise<JsonRpcResponse | null> {
  const {
    baseDir,
    fetchImpl,
    getNowMs,
    deliveryAuthzen,
    inboxCache,
    getVerifiedRecipientTofuInfo,
    primaryRelayUrl,
    obtainDelegatedSession,
    fetchManifestByKeyHash,
    recipientPreflight,
    jsonToolResult,
  } = deps;

  if (toolName === 'send_create_draft') {
    const recipientDid = String(args.recipient_did ?? '').trim();
    const rawRecipientAlias = typeof args.recipient_alias === 'string' ? args.recipient_alias.trim() : undefined;
    const kind = String(args.kind ?? 'document').trim();
    const docId = typeof args.doc_id === 'string' && args.doc_id.trim()
      ? args.doc_id.trim()
      : `doc-${randomBytes(8).toString('hex')}`;
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;

    // Enforce document-bound anti-misdelivery check when markdown document is provided
    if (typeof args.document_markdown === 'string') {
      const extracted = extractRecipientDidFromDocument(args.document_markdown, 'markdown');
      assertRecipientMatches(extracted, recipientDid);
    }

    // NEVER trust caller-supplied recipient_alias to satisfy allowed_recipients;
    // validate strictly against recipient_did, resolved key_hash, and TOFU-verified aliases.
    const tofuInfo = await getVerifiedRecipientTofuInfo(ctx.profile.name, recipientDid);
    const verifiedIdentifiers = [tofuInfo.keyHash, ...tofuInfo.verifiedAliases];
    if (!matchesAllowedRecipient(recipientDid, verifiedIdentifiers, ctx.constraints?.allowed_recipients)) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          recipientDid,
          docId,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: 'Draft blocked: recipient outside allowed_recipients constraint',
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'recipient_not_allowed_by_delegation', recipient_did: recipientDid }, true),
      };
    }

    if (
      ctx.constraints?.allowed_payload_kinds
      && ctx.constraints.allowed_payload_kinds.length > 0
      && (!kind || !ctx.constraints.allowed_payload_kinds.includes(kind))
    ) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'payload_kind_not_allowed', kind }, true),
      };
    }

    const attachedBlobRef = args.blob_ref && typeof args.blob_ref === 'object'
      ? (args.blob_ref as Partial<DeliveryBlobRef>)
      : undefined;
    if (
      attachedBlobRef
      && ctx.constraints?.max_blob_bytes !== undefined
      && (typeof attachedBlobRef.size !== 'number'
        || !Number.isFinite(attachedBlobRef.size)
        || attachedBlobRef.size > ctx.constraints.max_blob_bytes)
    ) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          recipientDid,
          docId,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Draft blocked: blob size exceeds max_blob_bytes (${ctx.constraints.max_blob_bytes})`,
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

    const verifiedAlias = rawRecipientAlias && tofuInfo.verifiedAliases.includes(rawRecipientAlias)
      ? rawRecipientAlias
      : tofuInfo.verifiedAliases[0];
    const payload: Record<string, unknown> = {
      kind,
      ...(args.require_pqc === true ? { require_pqc: true } : {}),
      ...(typeof args.text === 'string' ? { text: args.text } : {}),
      ...(typeof args.filename === 'string' ? { filename: args.filename } : {}),
      ...(attachedBlobRef ? { blob_ref: attachedBlobRef } : {}),
      ...(typeof args.document_markdown === 'string' ? { markdown: args.document_markdown } : {}),
    };
    const docSha256 = await sha256HexBytes(new TextEncoder().encode(JSON.stringify(payload)));
    const requiresApproval = Boolean(
      ctx.constraints?.require_human_countersign_for?.includes('envelope:send'),
    );
    const draftId = `draft_${randomBytes(8).toString('hex')}`;
    const draft: DeliveryDraftRecord = {
      schema: 'sorane.send.draft.v1',
      draft_id: draftId,
      created_at: Math.floor(getNowMs() / 1000),
      created_by_agent_did: ctx.profile.agentDid,
      on_behalf_of_did: ctx.profile.principalDid!,
      delegation_digest: ctx.delegationDigest!,
      recipient_did: recipientDid,
      ...(verifiedAlias ? { recipient_alias: verifiedAlias } : {}),
      recipient_trust_level: tofuInfo.trustLevel,
      doc_id: docId,
      doc_sha256: docSha256,
      content_type: 'application/json',
      payload,
      requires_human_approval: requiresApproval,
    };
    saveDraft(ctx.profile.name, draft, baseDir);
    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'draft',
        docId,
        recipientDid,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `draft_id=${draftId}`,
      },
      baseDir,
    );
    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        draft_id: draftId,
        doc_id: docId,
        doc_sha256: docSha256,
        recipient_did: recipientDid,
        requires_human_approval: requiresApproval,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  if (toolName === 'send_deliver_document') {
    const draftId = String(args.draft_id ?? '').trim();
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;
    const draft = loadDraft(ctx.profile.name, draftId, baseDir);
    const approval = (args.approval as ApprovalAttestation | undefined) ?? draft.approval;

    // Re-verify active delegation expiry and constraints before sealing & sending
    const nowMs = getNowMs();
    const validUntilMs = ctx.validUntil ? Date.parse(ctx.validUntil) : NaN;
    if (!ctx.delegationVc || !Number.isFinite(validUntilMs) || nowMs >= validUntilMs) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: delegation expired or invalid for draft ${draftId}`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'delegation_expired_or_invalid' }, true),
      };
    }

    // Re-verify recipient against TOFU/relay-verified aliases and DID/key_hash
    const tofuInfo = await getVerifiedRecipientTofuInfo(ctx.profile.name, draft.recipient_did);
    const verifiedIdentifiers = [tofuInfo.keyHash, ...tofuInfo.verifiedAliases];
    if (!matchesAllowedRecipient(draft.recipient_did, verifiedIdentifiers, ctx.constraints?.allowed_recipients)) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: recipient outside allowed_recipients constraint for draft ${draftId}`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          { error_code: 'recipient_not_allowed_by_delegation', recipient_did: draft.recipient_did },
          true,
        ),
      };
    }

    // Re-verify allowed_payload_kinds
    const draftKind = typeof draft.payload?.kind === 'string' ? draft.payload.kind.trim() : '';
    if (
      ctx.constraints?.allowed_payload_kinds
      && ctx.constraints.allowed_payload_kinds.length > 0
      && (!draftKind || !ctx.constraints.allowed_payload_kinds.includes(draftKind))
    ) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: payload kind "${draftKind}" outside allowed_payload_kinds`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'payload_kind_not_allowed', kind: draftKind || null }, true),
      };
    }

    // Re-verify max_blob_bytes for attached blobs
    const nestedBody = draft.payload?.body && typeof draft.payload.body === 'object'
      ? (draft.payload.body as Record<string, unknown>)
      : undefined;
    const draftBlobRef = (draft.payload?.blob_ref ?? nestedBody?.blob_ref) as Partial<DeliveryBlobRef> | undefined;
    if (
      ctx.constraints?.max_blob_bytes !== undefined
      && draftBlobRef
      && typeof draftBlobRef === 'object'
      && (typeof draftBlobRef.size !== 'number'
        || !Number.isFinite(draftBlobRef.size)
        || draftBlobRef.size > ctx.constraints.max_blob_bytes)
    ) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: blob size exceeds max_blob_bytes (${ctx.constraints.max_blob_bytes})`,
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

    // Verify draft payload hash integrity before approval check and sealing
    const computedDocSha256 = await sha256HexBytes(new TextEncoder().encode(JSON.stringify(draft.payload)));
    if (draft.doc_sha256 !== computedDocSha256) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: draft ${draftId} doc_sha256 integrity mismatch`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'draft_integrity_mismatch', draft_id: draftId }, true),
      };
    }

    const relayUrl = primaryRelayUrl(ctx.profile);
    const recipientBucket = tofuInfo.keyHash;
    const recipientManifest = await fetchManifestByKeyHash(relayUrl, recipientBucket);
    const pinnedContacts = Object.values(loadTofuContacts(ctx.profile.name, baseDir));
    if (pinnedContacts.some((contact) => contact.did === draft.recipient_did
      && (contact.manifest?.seq ?? 0) > recipientManifest.seq)) {
      return { jsonrpc: '2.0', id, result: jsonToolResult({ error_code: 'recipient_manifest_rollback' }, true) };
    }
    const preflight = await recipientPreflight(ctx, draft.recipient_did, recipientManifest, {
      payload_kind: draftKind,
      require_pqc: draft.payload.require_pqc,
    });
    if (preflight.blocking_reasons.length) {
      await appendAuditEntry(ctx.profile, {
        action: 'policy_denied',
        recipientDid: draft.recipient_did,
        docId: draft.doc_id,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: preflight.blocking_reasons.join(', '),
      }, baseDir);
      return {
        jsonrpc: '2.0', id,
        result: jsonToolResult({ error_code: preflight.blocking_reasons[0], preflight }, true),
      };
    }

    const needsHumanApproval = Boolean(
      draft.requires_human_approval
      || preflight.requires_human_approval,
    );

    if (needsHumanApproval) {
      if (!approval) {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            docId: draft.doc_id,
            recipientDid: draft.recipient_did,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: `HITL approval required for draft ${draftId}`,
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult(
            {
              error_code: 'human_approval_required',
              requires_human_approval: true,
              draft_id: draftId,
              doc_sha256: computedDocSha256,
              recipient_did: draft.recipient_did,
            },
            true,
          ),
        };
      }
      const check = await verifyApprovalAttestation(approval, {
        principalDid: ctx.profile.principalDid!,
        recipientDid: draft.recipient_did,
        docSha256: computedDocSha256,
        delegationDigest: ctx.delegationDigest!,
        nowSec: Math.floor(nowMs / 1000),
      });
      if (!check.valid) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'invalid_human_approval', reason: check.reason }, true),
        };
      }
    }

    if (deliveryAuthzen) {
      const decision = await evaluateAuthzen(deliveryAuthzen, {
        subject: {
          type: 'workload', id: ctx.profile.agentDid,
          properties: { principal_did: ctx.profile.principalDid },
        },
        action: { name: 'send_deliver_document' },
        resource: { type: 'send-recipient', id: draft.recipient_did },
        context: {
          document_kind: draftKind,
          ...(caller ? {
            oauth_issuer: caller.issuer, oauth_subject: caller.subject, oauth_client_id: caller.clientId,
          } : {}),
        },
      }, fetchImpl);
      if (decision !== 'allow') {
        const error = decision === 'deny' ? 'delivery_authorization_denied' : 'delivery_authorization_unavailable';
        await appendAuditEntry(ctx.profile, {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: error,
        }, baseDir);
        return { jsonrpc: '2.0', id, result: jsonToolResult({ error_code: error }, true) };
      }
    }

    const act: ActorClaim = {
      actor_type: ctx.delegationVc.credentialSubject.actor_type,
      actor_did: ctx.profile.agentDid,
      on_behalf_of: ctx.profile.principalDid!,
      signing_key_id: ctx.profile.signingKeyId!,
      delegation_digest: ctx.delegationDigest!,
      delegation_vc: ctx.delegationVc,
      runtime: {
        client: `${SERVER_INFO.name}/${SERVER_INFO.version}`,
        ...(taskId ? { task_id: taskId } : {}),
      },
      ...(approval ? { human_approval: approval } : {}),
    };

    const { proof: _proof, ...manifestBody } = recipientManifest;
    const manifestDigest = await sha256HexBytes(canonicalManifestPayloadBytes(manifestBody));
    let sealed = loadPreparedDraftEnvelope(ctx.profile.name, draftId, baseDir);
    if (!sealed) {
      const candidate = await sealDeliveryEnvelope({
        senderPrivateJwk: ctx.profile.signingPrivateJwk,
        senderPublicJwk: ctx.profile.signingPublicJwk,
        senderDid: ctx.profile.principalDid!,
        senderSigningKeyId: `${ctx.profile.principalDid!}${ctx.profile.signingKeyId!}`,
        recipientManifest,
        docId: draft.doc_id,
        contentType: draft.content_type,
        payload: { ...draft.payload, doc_sha256: computedDocSha256, act },
        requirePqcEncryption: preflight.pqc_required,
        now: Math.floor(nowMs / 1000),
      });
      sealed = prepareDraftEnvelope(ctx.profile.name, draftId, {
        envelopeId: candidate.envelopeId,
        envelope: candidate.envelope,
        envelopeBytes: candidate.bytes.byteLength,
        selectedSuite: candidate.selectedSuite,
        manifestSeq: recipientManifest.seq,
        manifestDigest,
        delegationDigest: ctx.delegationDigest!,
        draftDigest: computedDocSha256,
        relayUrl,
        taskId: taskId ?? null,
      }, baseDir);
    }
    if (sealed.manifestSeq !== recipientManifest.seq || sealed.manifestDigest !== manifestDigest || sealed.relayUrl !== relayUrl
      || sealed.delegationDigest !== ctx.delegationDigest || sealed.draftDigest !== computedDocSha256
      || sealed.taskId !== (taskId ?? null) || sealed.selectedSuite?.kem !== preflight.selected_kem) {
      return {
        jsonrpc: '2.0', id,
        result: jsonToolResult({
          error_code: 'prepared_delivery_context_changed',
          envelope_id: sealed.envelopeId,
        }, true),
      };
    }

    // Re-verify max_envelope_bytes BEFORE transmitting to relay
    if (
      ctx.constraints?.max_envelope_bytes !== undefined
      && sealed.envelopeBytes > ctx.constraints.max_envelope_bytes
    ) {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          docId: draft.doc_id,
          recipientDid: draft.recipient_did,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `Delivery blocked: sealed envelope (${sealed.envelopeBytes} bytes) exceeds max_envelope_bytes (${ctx.constraints.max_envelope_bytes})`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: 'envelope_size_exceeds_delegation_limit',
            envelope_bytes: sealed.envelopeBytes,
            max_envelope_bytes: ctx.constraints.max_envelope_bytes,
          },
          true,
        ),
      };
    }

    const sess = await obtainDelegatedSession(ctx.profile, relayUrl);
    const submitRes = await fetchImpl(`${relayUrl}/submit`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...sess.headers },
      body: JSON.stringify({
        recipient_bucket: recipientBucket,
        items: [{ envelope_id: sealed.envelopeId, envelope: sealed.envelope }],
      }),
    });
    if (!submitRes.ok) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          { error_code: 'relay_submit_failed', status: submitRes.status, body: await submitRes.text() },
          true,
        ),
      };
    }
    const submitJson = (await submitRes.json()) as {
      submission_receipt?: DeliveryReceiptCredential;
    };
    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'send',
        envelopeId: sealed.envelopeId,
        docId: draft.doc_id,
        recipientDid: draft.recipient_did,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `draft_id=${draftId};human_approved=${Boolean(approval)}`,
      },
      baseDir,
    );
    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        envelope_id: sealed.envelopeId,
        doc_id: draft.doc_id,
        doc_sha256: computedDocSha256,
        human_approved: Boolean(approval),
        encryption: sealed.selectedSuite,
        submission_receipt: submitJson.submission_receipt ?? null,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  if (toolName === 'send_ack_envelope') {
    const envelopeId = String(args.envelope_id ?? '').toLowerCase();
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;
    const blobIds = Array.isArray(args.blob_ids)
      ? (args.blob_ids as unknown[]).filter((b): b is string => typeof b === 'string' && /^[a-f0-9]{64}$/.test(b))
      : [];
    const relayUrl = primaryRelayUrl(ctx.profile);
    const sess = await obtainDelegatedSession(ctx.profile, relayUrl);
    let agentReceipt: DeliveryReceiptCredential<object> | undefined;
    if (args.issue_agent_receipt !== false && typeof args.doc_sha256 === 'string' && typeof args.sender_did === 'string') {
      agentReceipt = await issueAgentRecipientReceiptCredential({
        envelopeId,
        docSha256: args.doc_sha256,
        senderDid: args.sender_did,
        principalDid: ctx.profile.principalDid!,
        delegationDigest: ctx.delegationDigest!,
        agentPrivateJwk: ctx.profile.signingPrivateJwk,
        agentPublicJwk: ctx.profile.signingPublicJwk,
        verifiedAtMs: getNowMs(),
      });
    }
    const ackRes = await fetchImpl(`${relayUrl}/inbox/ack`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...sess.headers },
      body: JSON.stringify({
        envelope_ids: [envelopeId],
        ...(blobIds.length > 0 ? { blob_ids: blobIds } : {}),
        ...(agentReceipt ? { recipient_receipts: { [envelopeId]: agentReceipt } } : {}),
      }),
    });
    if (!ackRes.ok) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'ack_failed', status: ackRes.status, body: await ackRes.text() }, true),
      };
    }
    const ackJson = await ackRes.json();
    inboxCache.delete(envelopeId);
    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'ack',
        envelopeId,
        recipientDid: ctx.profile.principalDid!,
        delegationDigest: ctx.delegationDigest,
        taskId,
      },
      baseDir,
    );
    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        ...(ackJson as Record<string, unknown>),
        agent_recipient_receipt: agentReceipt ?? null,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  if (toolName === 'send_verify_evidence') {
    const report: Record<string, unknown> = {};
    if (args.delegation_vc) {
      report.delegation = await verifyAgentDelegationCredential(
        args.delegation_vc as AgentDelegationCredential,
        { nowMs: getNowMs() },
      );
    }
    if (args.receipt_vc) {
      report.receipt = await verifyDeliveryReceiptCredential(
        args.receipt_vc as DeliveryReceiptCredential,
        typeof args.expected_receipt_issuer === 'string' ? args.expected_receipt_issuer : undefined,
      );
    }
    const rawApproval = (args.approval_attestation ?? args.approval) as ApprovalAttestation | undefined;
    if (rawApproval && typeof rawApproval === 'object') {
      const principalDid = typeof args.expected_principal_did === 'string' && args.expected_principal_did.trim()
        ? args.expected_principal_did.trim()
        : String(rawApproval.approved_by_did ?? '');
      const recipientDid = typeof args.expected_recipient_did === 'string' && args.expected_recipient_did.trim()
        ? args.expected_recipient_did.trim()
        : String(rawApproval.recipient_did ?? '');
      const docSha256 = typeof args.expected_doc_sha256 === 'string' && args.expected_doc_sha256.trim()
        ? args.expected_doc_sha256.trim()
        : typeof rawApproval.doc_sha256 === 'string'
          ? rawApproval.doc_sha256
          : undefined;
      const delegationDigest = typeof args.expected_delegation_digest === 'string' && args.expected_delegation_digest.trim()
        ? args.expected_delegation_digest.trim()
        : String(rawApproval.delegation_digest ?? '');
      report.approval = await verifyApprovalAttestation(rawApproval, {
        principalDid,
        recipientDid,
        docSha256,
        delegationDigest,
        nowSec: Math.floor(getNowMs() / 1000),
      });
    }
    if (Array.isArray(args.audit_entries)) {
      report.audit_chain = await verifyAuditChainV2(args.audit_entries as OrgOpenAuditEntryV2[]);
    }
    return { jsonrpc: '2.0', id, result: jsonToolResult(report) };
  }

  if (toolName === 'send_export_audit_bundle') {
    const entries = readAuditEntries(ctx.profile.name, baseDir);
    const chainCheck = await verifyAuditChainV2(entries);
    let relayReceipts: unknown = null;
    if (typeof args.envelope_id === 'string' && /^[a-f0-9]{64}$/.test(args.envelope_id)) {
      const relayUrl = primaryRelayUrl(ctx.profile);
      const sess = await obtainDelegatedSession(ctx.profile, relayUrl);
      const recRes = await fetchImpl(`${relayUrl}/receipts/${args.envelope_id}`, { headers: sess.headers });
      if (recRes.ok) {
        relayReceipts = await recRes.json();
      }
    }
    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        schema: 'sorane.send.audit-bundle.v1',
        exported_at: Math.floor(getNowMs() / 1000),
        agent_did: ctx.profile.agentDid,
        principal_did: ctx.profile.principalDid ?? null,
        delegation_digest: ctx.delegationDigest ?? null,
        delegation_vc: ctx.delegationVc ?? null,
        relay_receipts: relayReceipts,
        audit_chain_verification: chainCheck,
        audit_entries: entries,
      }),
    };
  }

  return null;
}
