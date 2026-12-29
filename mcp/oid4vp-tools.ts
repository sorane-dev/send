// SPDX-License-Identifier: MIT OR Apache-2.0
// OpenID4VP verification request and response MCP tools.

import { randomBytes } from 'node:crypto';
import {
  matchesAllowedRecipient,
  sha256HexBytes,
  verifyApprovalAttestation,
  type ActorClaim,
  type ApprovalAttestation,
} from '../protocol/agent-delegation.js';
import {
  keyHashFromDid,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  base64UrlDecode,
} from '../protocol/cose-envelope.js';
import {
  canonicalPublicP256Jwk,
  type P256PublicJwk,
} from '../protocol/delivery-verify.js';
import {
  buildStrictDcqlQuery,
  createOid4vpVerifierSession,
  extractDeviceResponseCbor,
  extractX5chainFromDeviceResponse,
  isIndividualNumberClaim,
  verifyX5chainAndExtractLeafP256Jwk,
  type DcqlClaimSpec,
  type Oid4vpRequestPayload,
  type StatutoryBasis,
} from '../protocol/oid4vp-mdoc.js';
import {
  computeP256JwkThumbprint,
  redactSensitiveMdocClaimsForLlm,
  signOid4vpRequestJwt,
  validateAgentOid4vpDcqlPolicy,
  verifyAndConsumeAgentOid4vpSession,
} from '../protocol/agent-oid4vp.js';
import {
  appendAuditEntry,
  loadOid4vpSession,
  saveIsolatedPiiRecord,
  saveOid4vpSession,
} from './profile-store.js';
import { verifyX5ChainWithIacaPems, type VerifiedX5ChainInfo } from './helpers.js';
import type { JsonRpcResponse, McpLoadedContext, McpToolDeps } from './tool-context.js';

export async function handleOid4vpToolCall(
  id: string | number | null,
  toolName: string,
  args: Record<string, unknown>,
  ctx: McpLoadedContext,
  deps: McpToolDeps,
): Promise<JsonRpcResponse | null> {
  const {
    baseDir,
    fetchImpl,
    getNowMs,
    inboxCache,
    getVerifiedRecipientTofuInfo,
    primaryRelayUrl,
    obtainDelegatedSession,
    fetchManifestByKeyHash,
    jsonToolResult,
  } = deps;

  if (toolName === 'send_create_oid4vp_request') {
    const expectedHolderDid = String(args.expected_holder_did ?? '').trim();
    const docType = String(args.doc_type ?? '').trim();
    const queryId = typeof args.query_id === 'string' && args.query_id.trim() ? args.query_id.trim() : 'mdl';
    const claims = Array.isArray(args.claims) ? (args.claims as DcqlClaimSpec[]) : [];
    const clientId = String(args.client_id ?? '').trim();
    const expectedOrigin = String(args.expected_origin ?? '').trim();
    const ttlSeconds = typeof args.ttl_seconds === 'number' && Number.isFinite(args.ttl_seconds)
      ? Math.min(3600, Math.max(30, Math.floor(args.ttl_seconds)))
      : 300;
    const statutoryBasis = args.statutory_basis as StatutoryBasis | undefined;
    const approval = args.approval as ApprovalAttestation | undefined;
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;

    if (!expectedHolderDid || !docType || !clientId || !expectedOrigin || claims.length === 0) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult({ error_code: 'invalid_oid4vp_request_arguments' }, true),
      };
    }

    const hasIndividualNumber = claims.some((c) => isIndividualNumberClaim(String(c?.claim_name ?? '')));
    let dcqlQueryJson: string;
    let validatedClaims: DcqlClaimSpec[];
    try {
      dcqlQueryJson = buildStrictDcqlQuery(
        queryId,
        docType,
        claims,
        statutoryBasis,
      );
      validatedClaims = validateAgentOid4vpDcqlPolicy(dcqlQueryJson, {
        isSignedRequest: true,
        statutoryBasis,
        enforceAgentConstraints: ctx.constraints ?? {},
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      const isStatutoryBlock = hasIndividualNumber
        || reason.includes('individual_number')
        || reason.includes('statutory');
      await appendAuditEntry(
        ctx.profile,
        {
          action: isStatutoryBlock ? 'statutory_guard_blocked' : 'policy_denied',
          recipientDid: expectedHolderDid,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: `OID4VP request blocked: ${reason}`,
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: isStatutoryBlock ? 'statutory_guard_blocked' : 'oid4vp_policy_denied',
            reason,
          },
          true,
        ),
      };
    }

    // Individual Number requests ALWAYS require a Principal-signed ApprovalAttestation
    // cryptographically bound to the canonical DCQL query + statutory_basis digest.
    if (hasIndividualNumber) {
      const bindingPayload = JSON.stringify({
        client_id: clientId,
        dcql_query_json: dcqlQueryJson,
        expected_holder_did: expectedHolderDid,
        statutory_basis: statutoryBasis,
      });
      const requiredDocSha256 = await sha256HexBytes(new TextEncoder().encode(bindingPayload));
      if (!approval) {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'statutory_guard_blocked',
            recipientDid: expectedHolderDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: 'Individual Number OID4VP request requires Principal-signed ApprovalAttestation',
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult(
            {
              error_code: 'human_approval_required_for_individual_number',
              requires_human_approval: true,
              required_doc_sha256: requiredDocSha256,
              recipient_did: expectedHolderDid,
              delegation_digest: ctx.delegationDigest,
            },
            true,
          ),
        };
      }
      const check = await verifyApprovalAttestation(approval, {
        principalDid: ctx.profile.principalDid!,
        recipientDid: expectedHolderDid,
        docSha256: requiredDocSha256,
        delegationDigest: ctx.delegationDigest!,
      });
      if (!check.valid) {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'statutory_guard_blocked',
            recipientDid: expectedHolderDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: `Invalid Principal approval for Individual Number request: ${check.reason ?? 'unknown'}`,
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult(
            { error_code: 'invalid_human_approval', reason: check.reason },
            true,
          ),
        };
      }
    }

    const nowSec = Math.floor(getNowMs() / 1000);
    const expiresAtSec = nowSec + ttlSeconds;
    const session = await createOid4vpVerifierSession({
      sessionId: `vp_${randomBytes(12).toString('hex')}`,
      verifierDid: ctx.profile.principalDid!,
      expectedHolderDid,
      expectedOrigin,
      clientId,
      saltHex: randomBytes(16).toString('hex'),
      allowedClaims: validatedClaims,
      statutoryBasis,
      expiresAtSec,
    });
    if (
      ctx.profile.signingPrivateJwk.kty !== 'EC'
      || ctx.profile.signingPublicJwk.kty !== 'EC'
      || typeof ctx.profile.signingPrivateJwk.d !== 'string'
    ) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          { error_code: 'unsupported_oid4vp_signing_key', detail: 'OID4VP JAR signing requires an EC P-256 signing key' },
          true,
        ),
      };
    }
    const signedRequestJwt = await signOid4vpRequestJwt({
      signerPrivateJwk: ctx.profile.signingPrivateJwk as P256PublicJwk & { d: string },
      signerPublicJwk: ctx.profile.signingPublicJwk as P256PublicJwk,
      clientId,
      nonce: session.bound_nonce,
      dcqlQueryJson,
      ephemeralPublicJwk: session.ephemeral_jwe_key.publicJwk,
      statutoryBasis,
      iatSec: nowSec,
      expSec: expiresAtSec,
    });
    const jwkThumbprint = await computeP256JwkThumbprint(session.ephemeral_jwe_key.publicJwk);

    // Persist private ephemeral JWE key strictly inside isolated store (NEVER expose private key to LLM).
    saveOid4vpSession(
      ctx.profile.name,
      {
        schema: 'sorane.send.oid4vp-session.v1',
        session: {
          ...session,
          // Strip private key from nested session metadata copy
          ephemeral_jwe_key: {
            kid: session.ephemeral_jwe_key.kid,
            publicJwk: session.ephemeral_jwe_key.publicJwk,
            privateJwk: { ...session.ephemeral_jwe_key.publicJwk, d: '' },
          },
        },
        ephemeral_private_jwk: session.ephemeral_jwe_key.privateJwk,
        created_by_agent_did: ctx.profile.agentDid,
        on_behalf_of_did: ctx.profile.principalDid!,
        delegation_digest: ctx.delegationDigest!,
      },
      baseDir,
    );

    const oid4vpRequest: Oid4vpRequestPayload = {
      protocol: 'openid4vp-v1-signed',
      nonce: session.bound_nonce,
      client_id: clientId,
      dcql_query_json: dcqlQueryJson,
      signed_request_jwt: signedRequestJwt,
      ephemeral_public_jwk_json: JSON.stringify(session.ephemeral_jwe_key.publicJwk),
      ...(statutoryBasis ? { statutory_basis: statutoryBasis } : {}),
    };

    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'oid4vp_request',
        recipientDid: expectedHolderDid,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `session_id=${session.session_id};claims=${validatedClaims.map((c) => `${c.namespace}:${c.claim_name}`).join(',')};statutory=${hasIndividualNumber}`,
      },
      baseDir,
    );

    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        session_id: session.session_id,
        expires_at: expiresAtSec,
        bound_nonce: session.bound_nonce,
        jwk_thumbprint: jwkThumbprint,
        allowed_claims: validatedClaims,
        oid4vp_request: oid4vpRequest,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  if (toolName === 'send_verify_oid4vp_response') {
    const sessionId = String(args.session_id ?? '').trim();
    const envelopeIdArg = typeof args.envelope_id === 'string' && args.envelope_id.trim()
      ? args.envelope_id.trim().toLowerCase()
      : undefined;
    const callerSenderDid = typeof args.actual_sender_did === 'string' ? args.actual_sender_did.trim() : '';
    const queryId = typeof args.query_id === 'string' && args.query_id.trim() ? args.query_id.trim() : 'mdl';
    const taskId = typeof args.task_id === 'string' ? args.task_id : undefined;

    if (!envelopeIdArg) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: 'oid4vp_envelope_id_required',
            detail: 'envelope_id from send_open_envelope is required to bind verified sender_did',
          },
          true,
        ),
      };
    }
    const cached = inboxCache.get(envelopeIdArg);
    if (!cached || !cached.opened_sender_did) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: 'oid4vp_envelope_not_opened',
            detail: 'Envelope must be opened via send_open_envelope before verifying its OID4VP response',
          },
          true,
        ),
      };
    }
    if (callerSenderDid && callerSenderDid !== cached.opened_sender_did) {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: 'oid4vp_sender_did_mismatch',
            detail: 'Caller-supplied actual_sender_did does not match verified envelope sender_did',
          },
          true,
        ),
      };
    }
    const actualSenderDid = cached.opened_sender_did;

    const stored = loadOid4vpSession(ctx.profile.name, sessionId, baseDir);
    let isJweEncrypted = false;
    let deviceResponseCbor: Uint8Array;
    if (typeof args.credential_json === 'string' && args.credential_json.trim()) {
      try {
        const parsedCred = JSON.parse(args.credential_json) as { data?: { response?: unknown } };
        isJweEncrypted = typeof parsedCred?.data?.response === 'string';
      } catch {
        isJweEncrypted = false;
      }
      deviceResponseCbor = await extractDeviceResponseCbor(
        args.credential_json,
        stored.ephemeral_private_jwk,
        queryId,
      );
    } else if (typeof args.device_response_b64u === 'string' && args.device_response_b64u.trim()) {
      isJweEncrypted = false;
      deviceResponseCbor = base64UrlDecode(args.device_response_b64u.trim());
    } else {
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          { error_code: 'missing_oid4vp_response_payload', detail: 'Provide credential_json or device_response_b64u' },
          true,
        ),
      };
    }

    let issuerPublicJwk: P256PublicJwk;
    let pkixInfo: VerifiedX5ChainInfo | null = null;
    const rawProfilePems = ctx.profile.trustedIacaPems ?? ctx.profile.trusted_iaca_pems;
    const profileIacaPems = Array.isArray(rawProfilePems)
      ? rawProfilePems.filter((p): p is string => typeof p === 'string' && p.trim().length > 0)
      : [];

    if (profileIacaPems.length > 0) {
      const chains = extractX5chainFromDeviceResponse(deviceResponseCbor);
      if (chains.length === 0 || chains[0].length === 0) {
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult({ error_code: 'x5chain_missing' }, true),
        };
      }
      pkixInfo = await verifyX5ChainWithIacaPems(chains[0], profileIacaPems, getNowMs());
      issuerPublicJwk = pkixInfo.leafPublicJwk;
    } else if (args.issuer_public_jwk && typeof args.issuer_public_jwk === 'object') {
      if (process.env.SORANE_SEND_ALLOW_DEV_ISSUER_JWK !== '1') {
        await appendAuditEntry(
          ctx.profile,
          {
            action: 'policy_denied',
            recipientDid: actualSenderDid,
            delegationDigest: ctx.delegationDigest,
            taskId,
            detail: 'Blocked caller-supplied issuer_public_jwk (SORANE_SEND_ALLOW_DEV_ISSUER_JWK!=1)',
          },
          baseDir,
        );
        return {
          jsonrpc: '2.0',
          id,
          result: jsonToolResult(
            {
              error_code: 'dev_issuer_jwk_disabled',
              detail: 'Caller-supplied issuer_public_jwk is disabled unless SORANE_SEND_ALLOW_DEV_ISSUER_JWK=1',
            },
            true,
          ),
        };
      }
      issuerPublicJwk = canonicalPublicP256Jwk(args.issuer_public_jwk as P256PublicJwk);
    } else {
      await appendAuditEntry(
        ctx.profile,
        {
          action: 'policy_denied',
          recipientDid: actualSenderDid,
          delegationDigest: ctx.delegationDigest,
          taskId,
          detail: 'Blocked OID4VP verification: no trusted IACA PEMs configured in agent profile',
        },
        baseDir,
      );
      return {
        jsonrpc: '2.0',
        id,
        result: jsonToolResult(
          {
            error_code: 'missing_issuer_trust_anchor',
            detail: 'Configure trustedIacaPems / trusted_iaca_pems in the agent profile (caller-supplied roots are not trusted)',
          },
          true,
        ),
      };
    }

    const nowSec = Math.floor(getNowMs() / 1000);
    const verified = await verifyAndConsumeAgentOid4vpSession({
      session: stored.session,
      actualSenderDid,
      deviceResponseCbor,
      issuerPublicJwk,
      isJweEncrypted,
      nowSec,
    });

    // Persist consumed state immediately (1-time use anti-replay enforcement).
    saveOid4vpSession(
      ctx.profile.name,
      { ...stored, session: verified.session },
      baseDir,
    );

    // Isolate any Individual Number claims into local 0600 PII vault so raw numbers NEVER reach the LLM.
    const redacted = redactSensitiveMdocClaimsForLlm(verified.documents, nowSec);
    const isolatedRefs: Array<{ vault_ref: string; doc_type: string; namespace: string; claim_name: string }> = [];
    for (const pii of redacted.isolated_pii) {
      saveIsolatedPiiRecord(
        ctx.profile.name,
        {
          schema: 'sorane.send.pii-vault.v1',
          vault_ref: pii.vault_ref,
          session_id: sessionId,
          holder_did: actualSenderDid,
          stored_at: nowSec,
          record: pii,
        },
        baseDir,
      );
      isolatedRefs.push({
        vault_ref: pii.vault_ref,
        doc_type: pii.doc_type,
        namespace: pii.namespace,
        claim_name: pii.claim_name,
      });
    }

    const auditEntry = await appendAuditEntry(
      ctx.profile,
      {
        action: 'oid4vp_verify',
        recipientDid: actualSenderDid,
        delegationDigest: ctx.delegationDigest,
        taskId,
        detail: `session_id=${sessionId};docs=${verified.documents.length};x5chain=${Boolean(pkixInfo)};isolated_pii=${isolatedRefs.length}`,
      },
      baseDir,
    );

    return {
      jsonrpc: '2.0',
      id,
      result: jsonToolResult({
        session_id: sessionId,
        verified: true,
        holder_did: actualSenderDid,
        x5chain_verified: Boolean(pkixInfo),
        pkix: pkixInfo
          ? {
              leaf_subject: pkixInfo.leafSubject,
              issuer_subject: pkixInfo.issuerSubject,
              trusted_root_subject: pkixInfo.trustedRootSubject,
              chain_length: pkixInfo.chainLength,
            }
          : null,
        documents: redacted.redacted_documents,
        isolated_pii_refs: isolatedRefs,
        audit_seq: auditEntry.seq,
      }),
    };
  }

  return null;
}
