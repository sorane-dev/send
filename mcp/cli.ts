#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// soraneSend Principal & AI Agent Delegation CLI + MCP launcher.
// Supports structured JSON output for deterministic automation and HITL workflows.

import { existsSync, openAsBlob, readdirSync, readFileSync, realpathSync } from 'node:fs';
import { link, open, rm } from 'node:fs/promises';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomUUID } from 'node:crypto';
import {
  ackInboxEnvelopes,
  collectInboxFromRelays,
  downloadBlobToWritable,
  requestStorageBuckets,
  sealAndDeliverDocumentAuto,
  type RegisterStorageBucketInput,
} from '../protocol/delivery-client.js';
import {
  computeDelegationDigest,
  isDelegationScope,
  issueAgentDelegationCredential,
  issueApprovalAttestation,
  sha256HexBytes,
  verifyAgentDelegationCredential,
  type DelegationScope,
} from '../protocol/agent-delegation.js';
import {
  SIGNING_ALG_ES256,
  SIGNING_ALG_ML_DSA_65,
  createSignedManifest,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  verifySignedManifest,
  type DeliveryBlobRef,
  type EndpointManifest,
  type ManifestEncryptionKey,
  type ManifestSigningKey,
} from '../protocol/delivery-envelope.js';
import { createLegalIntakeConfig, loadLegalIntake, parseLegalIntakeConfig } from '../protocol/legal-intake.js';
import { collectSpotRosterV2 } from '../protocol/spot-intake.js';
import type { StatutoryBasis } from '../protocol/oid4vp-mdoc.js';
import { validateAgentOid4vpDcqlPolicy } from '../protocol/agent-oid4vp.js';
import {
  assessManifestPqcReadiness,
  migrateIdentityToPqc,
  type PqcSigningAlg,
} from '../protocol/pqc-migration.js';
import {
  createAliasVaultStore,
  formatTrustBadgeLabel,
  normalizeQueryToAliasKey,
  resolveAliasWithVaultCache,
} from '../protocol/alias-vault.js';
import {
  createChannelInvitation,
  verifyChannelInvitation,
  type ChannelInvitation,
} from '../protocol/social-graph.js';
import {
  defaultSendHomeDir,
  loadAgentProfile,
  loadDraft,
  loadPrincipalProfile,
  saveAgentProfile,
  saveDraft,
  savePrincipalProfile,
  verifyProfileAuditChain,
  type AgentProfileData,
  type PrincipalProfileData,
} from './profile-store.js';
import { runStdioMcpServer } from './server.js';

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return undefined;
  return args[idx + 1];
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function parseCsv(val: string | undefined): string[] {
  if (!val) return [];
  return val.split(',').map((s) => s.trim()).filter(Boolean);
}

async function publishManifestToRelays(
  principal: PrincipalProfileData,
  overrideRelay?: string,
): Promise<Array<{ url: string; status: number; ok: boolean }>> {
  if (!principal.manifest) throw new Error('No manifest prepared for principal');
  const targets = overrideRelay
    ? [overrideRelay.replace(/\/+$/, '')]
    : principal.relays.map((r) => r.url.replace(/\/+$/, ''));
  const results: Array<{ url: string; status: number; ok: boolean }> = [];
  for (const base of targets) {
    const res = await fetch(`${base}/manifests/${principal.keyHash}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(principal.manifest),
    });
    results.push({ url: base, status: res.status, ok: res.ok });
  }
  return results;
}

export async function runSendCli(argv: string[], baseDir = defaultSendHomeDir()): Promise<{ code: number; output?: unknown }> {
  const [cmd, sub, ...rest] = argv;
  if (!cmd || cmd === '--help' || cmd === '-h') {
    return {
      code: 0,
      output: {
        usage: [
          'principal init --name <name> --relay <url>',
          'manifest publish --principal <name> [--relay <url>]',
          'legal configure --principal <name>',
          'legal collect --principal <name> --config <json> --output <new file> [--ack]',
          'file send --principal <name> --recipient <key_hash> --file <path> [--storage <id>]',
          'file save --principal <name> --envelope <id> --output <path>',
          'storage list|register|default|disable --principal <name> [--input <registration.json>] [--storage <id>]',
          'agent init --profile <name> --relay <url> [--with-decrypt-key]',
          'delegate grant --principal <p> --agent-profile <a> --label <label> --scopes <csv> [--ttl-hours 24] [--allow-recipients <csv>] [--allow-oid4vp-claims <csv>] [--allow-statutory-mynumber] [--require-approval <csv>] [--grant-decrypt] [--publish]',
          'delegate list --principal <p>',
          'delegate revoke --principal <p> --kid <signing_key_id> [--publish]',
          'approve --principal <p> --agent-profile <a> --draft <draft_id>',
          'oid4vp check-dcql <dcql_or_request.json> [--signed] [--statutory-basis <basis.json>]',
          'whoami --profile <a>',
          'audit verify --profile <a>',
          'pqc audit --principal <p>',
          'pqc migrate --principal <p> [--alg ML-DSA-65|FN-DSA-512|SLH-DSA-SHA2-128f|SLH-DSA-SHAKE-128f] [--keep-classical-fallback] [--publish] [--relay <url>]',
          'social invite-create --principal <p> [--ttl-seconds 3600] [--max-uses 1]',
          'social invite-verify --input <invitation.json>',
          'alias resolve --query <alias_or_query> --relay <url> [--force-refresh]',
          'mcp serve --profile <a>',
        ],
      },
    };
  }

  if (cmd === 'legal' && (sub === 'configure' || sub === 'collect')) {
    const name = getFlag(rest, '--principal');
    if (!name) throw new Error('Missing --principal');
    const principal = loadPrincipalProfile(name, baseDir);
    const signing = { privateJwk: principal.signingPrivateJwk, publicJwk: principal.signingPublicJwk };
    if (sub === 'configure') {
      if (principal.relays.length !== 1) throw new Error('Legal intake requires a dedicated single-relay principal');
      return { code: 0, output: await createLegalIntakeConfig(principal.relays[0].url, signing) };
    }

    const configPath = getFlag(rest, '--config');
    const output = getFlag(rest, '--output');
    if (!configPath || !output) throw new Error('Missing --config or --output');
    const config = parseLegalIntakeConfig(JSON.parse(readFileSync(configPath, 'utf8')));
    if (config.receiverDid !== principal.did) throw new Error('Legal intake config does not belong to this principal');
    const form = await loadLegalIntake(config);
    const collected = await collectSpotRosterV2(form, {
      signing, encryption: principal.encryptionKeys.map((key) => key.privateJwk),
    }, []);
    if (collected.relayErrors.length > 0) throw new Error('Could not read the legal intake inbox');
    const count = collected.rows.length;
    if (count === 0) return { code: 0, output: { collected: count, rejected: collected.rejected } };

    const temporary = `${output}.${randomUUID()}.tmp`;
    const file = await open(temporary, 'wx', 0o600);
    try {
      await file.writeFile(JSON.stringify(collected.rows, null, 2) + '\n');
      await file.sync();
      await file.close();
      await link(temporary, output);
    } finally {
      await file.close().catch(() => {});
      await rm(temporary, { force: true });
    }
    if (!hasFlag(rest, '--ack')) {
      return { code: 0, output: { collected: count, rejected: collected.rejected, saved: output } };
    }
    const ack = await ackInboxEnvelopes(form.manifest.relays, signing.privateJwk, signing.publicJwk, collected.relayEnvelopeIds);
    const acknowledged = ack.removed;
    return {
      code: acknowledged === count ? 0 : 1,
      output: { collected: count, rejected: collected.rejected, saved: output, acknowledged },
    };
  }

  if (cmd === 'storage' || cmd === 'file') {
    const required = (flag: string) => {
      const value = getFlag(rest, flag);
      if (!value) throw new Error(`Missing ${flag}`);
      return value;
    };
    const principal = loadPrincipalProfile(required('--principal'), baseDir);
    const relay = [...principal.relays].sort((a, b) => a.priority - b.priority)[0];
    if (!relay) throw new Error('Principal has no relay');
    const relayBase = relay.url.replace(/\/+$/, '');
    const auth = { rootPrivateJwk: principal.signingPrivateJwk, rootPublicJwk: principal.signingPublicJwk };
    const storageId = getFlag(rest, '--storage');
    if (cmd === 'storage') {
      if (sub === 'list') return { code: 0, output: await requestStorageBuckets(relay, { method: 'GET' }, { auth }) };
      if (sub === 'register') {
        const body = JSON.parse(readFileSync(required('--input'), 'utf8')) as RegisterStorageBucketInput;
        return { code: 0, output: await requestStorageBuckets(relay, { method: 'POST', body }, { auth }) };
      }
      if (sub === 'default') {
        return { code: 0, output: await requestStorageBuckets(relay, { method: 'PATCH', body: { storage_id: storageId ?? null } }, { auth }) };
      }
      if (sub === 'disable') {
        return { code: 0, output: await requestStorageBuckets(relay, { method: 'DELETE', body: { storage_id: required('--storage') } }, { auth }) };
      }
    }
    if (cmd === 'file' && sub === 'send') {
      const recipient = required('--recipient');
      if (!/^[a-f0-9]{64}$/.test(recipient)) throw new Error('Invalid recipient key hash');
      const response = await fetch(`${relayBase}/manifests/${recipient}`);
      if (!response.ok) throw new Error(`Recipient manifest request failed: ${response.status}`);
      const manifest = await response.json() as EndpointManifest;
      await verifySignedManifest(manifest);
      if (await keyHashFromDid(manifest.subject_did) !== recipient) throw new Error('Recipient manifest key mismatch');
      const first = [...manifest.relays].sort((a, b) => a.priority - b.priority)[0];
      if (first?.url.replace(/\/+$/, '') !== relayBase) throw new Error('Select the recipient relay before sending a file');
      const path = required('--file');
      const sent = await sealAndDeliverDocumentAuto({
        senderPrivateJwk: auth.rootPrivateJwk,
        senderPublicJwk: auth.rootPublicJwk,
        recipientManifest: manifest,
        docId: randomUUID(),
        source: await openAsBlob(path),
        filename: basename(path),
        mimeType: 'application/octet-stream',
        storageBucketId: storageId ?? 'default',
      });
      return { code: sent.result.succeeded.length ? 0 : 1, output: sent.result };
    }
    if (cmd === 'file' && sub === 'save') {
      const envelope = required('--envelope');
      const output = required('--output');
      const inbox = await collectInboxFromRelays([relay], auth.rootPrivateJwk, auth.rootPublicJwk);
      const item = inbox.items.find((entry) => entry.envelope_id === envelope);
      if (!item) throw new Error('Envelope not found');
      const opened = await openDeliveryEnvelope<{
        blob_ref?: DeliveryBlobRef; body_bytes?: string; body?: { bytes_b64?: string };
      }>(item.envelope, {
        recipientPrivateJwk: principal.encryptionKeys.map((key) => key.privateJwk),
        recipientDid: principal.did,
      });
      const temporary = `${output}.${randomUUID()}.tmp`;
      const file = await open(temporary, 'wx', 0o600);
      try {
        if (opened.payload.blob_ref) {
          await downloadBlobToWritable([relay], opened.payload.blob_ref, opened.docId,
            new WritableStream({
              async write(chunk) { await file.writeFile(chunk); },
              async close() { await file.sync(); },
            }), { auth });
        } else {
          const inline = opened.payload.body_bytes ?? opened.payload.body?.bytes_b64;
          if (typeof inline !== 'string') throw new Error('Envelope has no attachment');
          await file.writeFile(Buffer.from(inline, 'base64url'));
          await file.sync();
        }
        await file.close();
        await link(temporary, output);
      } finally {
        await file.close().catch(() => {});
        await rm(temporary, { force: true });
      }
      return { code: 0, output: { saved: output } };
    }
    throw new Error(`Unknown ${cmd} command`);
  }

  if (cmd === 'principal' && sub === 'init') {
    const name = getFlag(rest, '--name') ?? 'default';
    const relayUrl = getFlag(rest, '--relay') ?? 'https://send.sorane.dev/api/delivery/v1';
    const signature = getFlag(rest, '--signing-alg') ?? SIGNING_ALG_ES256;
    if (signature !== SIGNING_ALG_ES256 && signature !== SIGNING_ALG_ML_DSA_65) {
      throw new Error('--signing-alg must be ES256 or ML-DSA-65');
    }
    const signing = await generateSigningKeyPair(signature);
    const enc = await generateEncryptionKeyPair('#enc-primary');
    const keyHash = await keyHashFromDid(signing.did);
    const relays = [{ priority: 1, url: relayUrl, provider: 'custom' as const }];
    const manifest = await createSignedManifest({
      rootPrivateJwk: signing.privateJwk,
      rootPublicJwk: signing.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: enc.id, alg: enc.alg, role: 'primary', publicKeyJwk: enc.publicJwk }],
      signingKeys: [],
      relays,
      ...(hasFlag(rest, '--require-pqc') ? { submissionPolicy: { require_pqc_encryption: true } } : {}),
    });
    const data: PrincipalProfileData = {
      schema: 'sorane.send.principal-profile.v1',
      name,
      did: signing.did,
      keyHash,
      signingPrivateJwk: signing.privateJwk,
      signingPublicJwk: signing.publicJwk,
      encryptionKeys: [{ id: enc.id, alg: enc.alg, privateJwk: enc.privateJwk, publicJwk: enc.publicJwk }],
      relays,
      manifest,
    };
    const savedPath = savePrincipalProfile(data, baseDir);
    return { code: 0, output: { ok: true, name, did: signing.did, key_hash: keyHash, path: savedPath } };
  }

  if (cmd === 'manifest' && sub === 'publish') {
    const principalName = getFlag(rest, '--principal') ?? 'default';
    const overrideRelay = getFlag(rest, '--relay');
    const principal = loadPrincipalProfile(principalName, baseDir);
    const results = await publishManifestToRelays(principal, overrideRelay);
    return { code: 0, output: { ok: results.every((r) => r.ok), seq: principal.manifest?.seq, results } };
  }

  if (cmd === 'agent' && sub === 'init') {
    const profileName = getFlag(rest, '--profile') ?? 'default-agent';
    const relayUrl = getFlag(rest, '--relay') ?? 'https://send.sorane.dev/api/delivery/v1';
    const signature = getFlag(rest, '--signing-alg') ?? SIGNING_ALG_ES256;
    if (signature !== SIGNING_ALG_ES256 && signature !== SIGNING_ALG_ML_DSA_65) {
      throw new Error('--signing-alg must be ES256 or ML-DSA-65');
    }
    const signing = await generateSigningKeyPair(signature);
    const agentKeyHash = await keyHashFromDid(signing.did);
    const withDecrypt = hasFlag(rest, '--with-decrypt-key');
    const enc = withDecrypt ? await generateEncryptionKeyPair(`#enc-agent-${profileName}`) : undefined;
    const data: AgentProfileData = {
      schema: 'sorane.send.agent-profile.v1',
      name: profileName,
      agentDid: signing.did,
      agentKeyHash,
      signingPrivateJwk: signing.privateJwk,
      signingPublicJwk: signing.publicJwk,
      ...(enc ? { encryptionKey: { id: enc.id, alg: enc.alg, privateJwk: enc.privateJwk, publicJwk: enc.publicJwk } } : {}),
      relays: [{ priority: 1, url: relayUrl, provider: 'custom' }],
    };
    const savedPath = saveAgentProfile(data, baseDir);
    return {
      code: 0,
      output: {
        ok: true,
        profile: profileName,
        agent_did: signing.did,
        agent_key_hash: agentKeyHash,
        has_encryption_key: Boolean(enc),
        path: savedPath,
      },
    };
  }

  if (cmd === 'delegate' && sub === 'grant') {
    const principalName = getFlag(rest, '--principal') ?? 'default';
    const agentProfileName = getFlag(rest, '--agent-profile');
    if (!agentProfileName) throw new Error('Missing --agent-profile');
    const label = getFlag(rest, '--label') ?? agentProfileName;
    const rawScopes = parseCsv(getFlag(rest, '--scopes'));
    if (rawScopes.length === 0 || !rawScopes.every(isDelegationScope)) {
      throw new Error(`Invalid --scopes: ${rawScopes.join(',')}`);
    }
    const scopes = rawScopes as DelegationScope[];
    const ttlHours = Number(getFlag(rest, '--ttl-hours') ?? '24');
    if (!Number.isFinite(ttlHours) || ttlHours <= 0) throw new Error('Invalid --ttl-hours');
    const allowedRecipients = parseCsv(getFlag(rest, '--allow-recipients'));
    const allowedKinds = parseCsv(getFlag(rest, '--allow-kinds'));
    const allowedOid4vpClaims = parseCsv(getFlag(rest, '--allow-oid4vp-claims'));
    const allowStatutoryMyNumber = hasFlag(rest, '--allow-statutory-mynumber');
    const requireApprovalRaw = parseCsv(getFlag(rest, '--require-approval'));
    if (!requireApprovalRaw.every(isDelegationScope)) {
      throw new Error(`Invalid --require-approval scopes: ${requireApprovalRaw.join(',')}`);
    }
    const grantDecrypt = hasFlag(rest, '--grant-decrypt');
    const publish = hasFlag(rest, '--publish');

    const principal = loadPrincipalProfile(principalName, baseDir);
    const agent = loadAgentProfile(agentProfileName, baseDir);
    const nowMs = Date.now();
    const validUntilMs = nowMs + Math.round(ttlHours * 3600 * 1000);
    const signingKeyId = `#agent-${agentProfileName}`;
    const nextSeq = (principal.manifest?.seq ?? 0) + 1;

    const existingSignKeys: ManifestSigningKey[] = (principal.manifest?.signing_keys ?? []).filter(
      (sk) => sk.id !== signingKeyId,
    );
    existingSignKeys.push({
      id: signingKeyId,
      alg: agent.signingPublicJwk.kty === 'AKP' ? agent.signingPublicJwk.alg : SIGNING_ALG_ES256,
      actor_type: 'ai_agent',
      actor_did: agent.agentDid,
      agent_label: label,
      scopes,
      expires_at: Math.floor(validUntilMs / 1000),
      publicKeyJwk: agent.signingPublicJwk,
    });

    const existingEncKeys: ManifestEncryptionKey[] = (principal.manifest?.encryption_keys ?? []).filter(
      (ek) => !agent.encryptionKey || ek.id !== agent.encryptionKey.id,
    );
    if (grantDecrypt) {
      if (!agent.encryptionKey) {
        throw new Error('Agent profile has no encryption key; initialize with --with-decrypt-key first');
      }
      existingEncKeys.push({
        id: agent.encryptionKey.id,
        alg: agent.encryptionKey.alg,
        role: 'agent_delegate',
        status: 'active',
        holder_label: label,
        publicKeyJwk: agent.encryptionKey.publicJwk,
      });
    }

    const updatedManifest = await createSignedManifest({
      rootPrivateJwk: principal.signingPrivateJwk,
      rootPublicJwk: principal.signingPublicJwk,
      seq: nextSeq,
      encryptionKeys: existingEncKeys,
      signingKeys: existingSignKeys,
      submissionPolicy: principal.manifest?.submission_policy,
      relays: principal.relays,
      now: Math.floor(nowMs / 1000),
    });

    const delegationVc = await issueAgentDelegationCredential({
      issuerPrivateJwk: principal.signingPrivateJwk,
      issuerPublicJwk: principal.signingPublicJwk,
      validFromMs: nowMs,
      validUntilMs,
      subject: {
        id: agent.agentDid,
        principal_did: principal.did,
        signing_key_id: signingKeyId,
        ...(grantDecrypt && agent.encryptionKey ? { encryption_key_id: agent.encryptionKey.id } : {}),
        actor_type: 'ai_agent',
        agent_label: label,
        scopes,
        constraints: {
          ...(allowedRecipients.length > 0 ? { allowed_recipients: allowedRecipients } : {}),
          ...(allowedKinds.length > 0 ? { allowed_payload_kinds: allowedKinds } : {}),
          ...(allowedOid4vpClaims.length > 0 ? { allowed_oid4vp_claims: allowedOid4vpClaims } : {}),
          ...(allowStatutoryMyNumber ? { allow_statutory_individual_number: true } : {}),
          ...(requireApprovalRaw.length > 0
            ? { require_human_countersign_for: requireApprovalRaw as DelegationScope[] }
            : {}),
          max_delegation_depth: 0,
        },
        min_manifest_seq: nextSeq,
      },
    });
    const digest = await computeDelegationDigest(delegationVc);

    principal.manifest = updatedManifest;
    savePrincipalProfile(principal, baseDir);

    agent.principalDid = principal.did;
    agent.signingKeyId = signingKeyId;
    agent.delegationVc = delegationVc;
    agent.relays = principal.relays;
    saveAgentProfile(agent, baseDir);

    const publishResults = publish ? await publishManifestToRelays(principal) : undefined;
    return {
      code: 0,
      output: {
        ok: true,
        principal_did: principal.did,
        agent_did: agent.agentDid,
        signing_key_id: signingKeyId,
        manifest_seq: nextSeq,
        delegation_digest: digest,
        scopes,
        valid_until: delegationVc.validUntil,
        ...(publishResults ? { publish_results: publishResults } : {}),
      },
    };
  }

  if (cmd === 'delegate' && sub === 'list') {
    const principalName = getFlag(rest, '--principal') ?? 'default';
    const principal = loadPrincipalProfile(principalName, baseDir);
    return {
      code: 0,
      output: {
        principal_did: principal.did,
        manifest_seq: principal.manifest?.seq ?? 0,
        delegated_signing_keys: (principal.manifest?.signing_keys ?? []).map((sk) => ({
          id: sk.id,
          actor_type: sk.actor_type ?? 'principal',
          actor_did: sk.actor_did ?? null,
          agent_label: sk.agent_label ?? null,
          scopes: sk.scopes ?? null,
          expires_at: sk.expires_at ?? null,
        })),
        delegated_encryption_keys: (principal.manifest?.encryption_keys ?? [])
          .filter((ek) => ek.role === 'agent_delegate')
          .map((ek) => ({ id: ek.id, holder_label: ek.holder_label ?? null, status: ek.status ?? 'active' })),
      },
    };
  }

  if (cmd === 'delegate' && sub === 'revoke') {
    const principalName = getFlag(rest, '--principal') ?? 'default';
    const kid = getFlag(rest, '--kid');
    if (!kid) throw new Error('Missing --kid');
    const explicitEncKid = getFlag(rest, '--encryption-key-id') ?? getFlag(rest, '--enc-kid');
    const publish = hasFlag(rest, '--publish');
    const principal = loadPrincipalProfile(principalName, baseDir);
    if (!principal.manifest) throw new Error('Principal has no manifest');
    const nextSeq = principal.manifest.seq + 1;
    const removedKey = (principal.manifest.signing_keys ?? []).find((sk) => sk.id === kid);
    const remainingSign = (principal.manifest.signing_keys ?? []).filter((sk) => sk.id !== kid);

    const removedEncIds = new Set<string>();
    if (explicitEncKid) removedEncIds.add(explicitEncKid);
    const recordEncKeyId = (removedKey as (ManifestSigningKey & { encryption_key_id?: string }) | undefined)?.encryption_key_id;
    if (typeof recordEncKeyId === 'string' && recordEncKeyId.trim()) {
      removedEncIds.add(recordEncKeyId.trim());
    }
    const agentsDir = join(baseDir, 'agents');
    if (existsSync(agentsDir)) {
      for (const entry of readdirSync(agentsDir)) {
        try {
          const agent = loadAgentProfile(entry, baseDir);
          const matchesAgent = agent.principalDid === principal.did
            && (agent.signingKeyId === kid || (removedKey?.actor_did && agent.agentDid === removedKey.actor_did));
          if (matchesAgent) {
            const vcEncId = agent.delegationVc?.credentialSubject?.encryption_key_id;
            if (typeof vcEncId === 'string' && vcEncId.trim()) removedEncIds.add(vcEncId.trim());
            if (agent.encryptionKey?.id) removedEncIds.add(agent.encryptionKey.id);
          }
        } catch {
          // ignore unreadable/unrelated agent directories
        }
      }
    }

    const remainingEnc = principal.manifest.encryption_keys.filter((ek) => {
      if (ek.role !== 'agent_delegate') return true;
      if (removedEncIds.size > 0) {
        return !removedEncIds.has(ek.id);
      }
      return !(removedKey?.agent_label && ek.holder_label === removedKey.agent_label);
    });
    principal.manifest = await createSignedManifest({
      rootPrivateJwk: principal.signingPrivateJwk,
      rootPublicJwk: principal.signingPublicJwk,
      seq: nextSeq,
      encryptionKeys: remainingEnc,
      signingKeys: remainingSign,
      submissionPolicy: principal.manifest.submission_policy,
      relays: principal.relays,
    });
    savePrincipalProfile(principal, baseDir);
    const publishResults = publish ? await publishManifestToRelays(principal) : undefined;
    return {
      code: 0,
      output: {
        ok: true,
        revoked_kid: kid,
        found: Boolean(removedKey),
        manifest_seq: nextSeq,
        ...(publishResults ? { publish_results: publishResults } : {}),
      },
    };
  }

  if (cmd === 'approve') {
    const allArgs = [sub, ...rest].filter((v): v is string => typeof v === 'string');
    const principalName = getFlag(allArgs, '--principal') ?? 'default';
    const agentProfileName = getFlag(allArgs, '--agent-profile');
    const draftId = getFlag(allArgs, '--draft');
    if (!agentProfileName || !draftId) throw new Error('Missing --agent-profile or --draft');
    const principal = loadPrincipalProfile(principalName, baseDir);
    const draft = loadDraft(agentProfileName, draftId, baseDir);
    if (draft.on_behalf_of_did !== principal.did) {
      throw new Error('Draft principal DID does not match selected principal profile');
    }
    if (!draft.payload || typeof draft.payload !== 'object') {
      throw new Error('Draft payload is missing or invalid');
    }
    const computedDocSha256 = await sha256HexBytes(new TextEncoder().encode(JSON.stringify(draft.payload)));
    if (draft.doc_sha256 && draft.doc_sha256 !== computedDocSha256) {
      throw new Error(`Draft doc_sha256 mismatch: stored ${draft.doc_sha256}, computed ${computedDocSha256}`);
    }
    draft.doc_sha256 = computedDocSha256;
    const approval = await issueApprovalAttestation({
      principalPrivateJwk: principal.signingPrivateJwk,
      principalPublicJwk: principal.signingPublicJwk,
      recipientDid: draft.recipient_did,
      docSha256: computedDocSha256,
      delegationDigest: draft.delegation_digest,
    });
    draft.approval = approval;
    saveDraft(agentProfileName, draft, baseDir);
    return {
      code: 0,
      output: {
        ok: true,
        draft_id: draftId,
        approved_by_did: principal.did,
        recipient_did: draft.recipient_did,
        doc_sha256: computedDocSha256,
        approval,
      },
    };
  }

  if (cmd === 'whoami') {
    const allArgs = [sub, ...rest].filter((v): v is string => typeof v === 'string');
    const profileName = getFlag(allArgs, '--profile') ?? 'default-agent';
    const agent = loadAgentProfile(profileName, baseDir);
    const verified = agent.delegationVc
      ? await verifyAgentDelegationCredential(agent.delegationVc, {
          expectedPrincipalDid: agent.principalDid,
          expectedActorDid: agent.agentDid,
        })
      : null;
    return {
      code: 0,
      output: {
        profile: agent.name,
        agent_did: agent.agentDid,
        agent_key_hash: agent.agentKeyHash,
        principal_did: agent.principalDid ?? null,
        signing_key_id: agent.signingKeyId ?? null,
        delegation_valid: verified?.valid ?? false,
        delegation_reason: verified?.reason ?? null,
        scopes: verified?.valid ? verified.scopes : [],
        valid_until: agent.delegationVc?.validUntil ?? null,
      },
    };
  }

  if (cmd === 'audit' && sub === 'verify') {
    const profileName = getFlag(rest, '--profile') ?? 'default-agent';
    const result = await verifyProfileAuditChain(profileName, baseDir);
    return { code: result.valid ? 0 : 5, output: result };
  }

  if (cmd === 'oid4vp' && sub === 'check-dcql') {
    const filePath = rest[0];
    if (!filePath || filePath.startsWith('--')) {
      throw new Error('Missing <dcql_or_request.json>');
    }
    const raw = JSON.parse(readFileSync(filePath, 'utf8')) as Record<string, unknown>;
    const signedFlag = hasFlag(rest, '--signed');
    const basisPath = getFlag(rest, '--statutory-basis');
    const dcqlJson = typeof raw.dcql_query_json === 'string'
      ? raw.dcql_query_json
      : typeof raw.dcqlQueryJson === 'string'
        ? raw.dcqlQueryJson
        : JSON.stringify(raw);
    const isSigned = signedFlag
      || raw.protocol === 'openid4vp-v1-signed';
    const statutoryBasis: StatutoryBasis | undefined = basisPath
      ? (JSON.parse(readFileSync(basisPath, 'utf8')) as StatutoryBasis)
      : (raw.statutory_basis as StatutoryBasis | undefined);
    try {
      const claims = validateAgentOid4vpDcqlPolicy(dcqlJson, {
        isSignedRequest: isSigned,
        statutoryBasis,
      });
      return {
        code: 0,
        output: {
          valid: true,
          is_signed_request: isSigned,
          claims,
          has_statutory_basis: Boolean(statutoryBasis),
        },
      };
    } catch (err) {
      return {
        code: 4,
        output: {
          valid: false,
          reason: err instanceof Error ? err.message : String(err),
        },
      };
    }
  }

  if (cmd === 'pqc' && sub === 'audit') {
    const principalName = getFlag(rest, '--principal') ?? 'default-principal';
    const principal = loadPrincipalProfile(principalName, baseDir);
    if (!principal.manifest) throw new Error('Principal has no manifest to audit');
    return {
      code: 0,
      output: assessManifestPqcReadiness(principal.manifest),
    };
  }

  if (cmd === 'pqc' && sub === 'migrate') {
    const principalName = getFlag(rest, '--principal') ?? 'default-principal';
    const principal = loadPrincipalProfile(principalName, baseDir);
    if (!principal.manifest) throw new Error('Principal has no manifest to migrate');
    const targetSigningAlg = (getFlag(rest, '--alg') ?? 'ML-DSA-65') as PqcSigningAlg;
    const keepClassicalFallbackEncKey = hasFlag(rest, '--keep-classical-fallback');
    const publish = hasFlag(rest, '--publish');
    const overrideRelay = getFlag(rest, '--relay');

    const migrated = await migrateIdentityToPqc({
      oldPrivateJwk: principal.signingPrivateJwk,
      oldPublicJwk: principal.signingPublicJwk,
      currentManifest: principal.manifest,
      targetSigningAlg,
      keepClassicalFallbackEncKey,
      requirePqcEncryption: true,
    });

    const published: Array<{ url: string; status: number; ok: boolean }> = [];
    if (publish) {
      const targets = overrideRelay
        ? [overrideRelay.replace(/\/+$/, '')]
        : principal.relays.map((r) => r.url.replace(/\/+$/, ''));
      for (const base of targets) {
        const res = await fetch(`${base}/manifests/${migrated.oldKeyHash}/succeed`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            cert: migrated.successionCert,
            new_manifest: migrated.newManifest,
          }),
        });
        published.push({ url: base, status: res.status, ok: res.ok });
      }
    }

    principal.did = migrated.newDid;
    principal.keyHash = migrated.newKeyHash;
    principal.signingPrivateJwk = migrated.newSigning.privateJwk;
    principal.signingPublicJwk = migrated.newSigning.publicJwk;
    principal.encryptionKeys = [
      {
        id: migrated.newEncryption.id,
        alg: migrated.newEncryption.alg,
        privateJwk: migrated.newEncryption.privateJwk,
        publicJwk: migrated.newEncryption.publicJwk,
      },
      ...(keepClassicalFallbackEncKey
        ? principal.encryptionKeys.filter((k) => k.alg !== migrated.newEncryption.alg)
        : []),
    ];
    principal.manifest = migrated.newManifest;
    savePrincipalProfile(principal, baseDir);

    return {
      code: 0,
      output: {
        principal: principal.name,
        old_did: migrated.oldDid,
        new_did: migrated.newDid,
        old_key_hash: migrated.oldKeyHash,
        new_key_hash: migrated.newKeyHash,
        target_signing_alg: targetSigningAlg,
        readiness: assessManifestPqcReadiness(migrated.newManifest),
        succession_cert: migrated.successionCert,
        ...(publish ? { published } : {}),
      },
    };
  }

  if (cmd === 'social' && sub === 'invite-create') {
    const principalName = getFlag(rest, '--principal') ?? 'default-principal';
    const principal = loadPrincipalProfile(principalName, baseDir);
    const ttlSeconds = Number(getFlag(rest, '--ttl-seconds') ?? '3600');
    const maxUses = Number(getFlag(rest, '--max-uses') ?? '1');
    const withAnchor = hasFlag(rest, '--with-anchor');
    const { invitation, identity } = await createChannelInvitation({
      relays: principal.relays,
      ttlSeconds: Number.isFinite(ttlSeconds) && ttlSeconds > 0 ? ttlSeconds : 3600,
      maxUses: Number.isFinite(maxUses) && maxUses > 0 ? maxUses : 1,
      ...(withAnchor ? {
        anchorSigner: {
          anchorDid: principal.did,
          anchorPrivateJwk: principal.signingPrivateJwk,
        },
      } : {}),
    });
    return {
      code: 0,
      output: {
        channel_bucket: identity.bucket,
        channel_did: identity.did,
        invitation,
      },
    };
  }

  if (cmd === 'social' && sub === 'invite-verify') {
    const inputPath = getFlag(rest, '--input');
    if (!inputPath) throw new Error('Missing --input <invitation.json>');
    const raw = JSON.parse(readFileSync(inputPath, 'utf8')) as ChannelInvitation | { invitation: ChannelInvitation };
    const invitation = 'invitation' in raw && raw.invitation ? raw.invitation : (raw as ChannelInvitation);
    const anchorTrust = getFlag(rest, '--anchor-trust') as 'vc_attested' | 'idp_verified' | 'self_asserted' | undefined;
    const verified = await verifyChannelInvitation(invitation, anchorTrust ? { anchorTrust } : {});
    return {
      code: verified.ok ? 0 : 4,
      output: verified,
    };
  }

  if (cmd === 'alias' && sub === 'resolve') {
    const rawQuery = getFlag(rest, '--query');
    const relayUrl = getFlag(rest, '--relay');
    if (!rawQuery) throw new Error('Missing --query <alias_or_query>');
    if (!relayUrl) throw new Error('Missing --relay <url>');
    const normalized = normalizeQueryToAliasKey(rawQuery);
    if (!normalized) {
      return { code: 4, output: { error: 'invalid_alias_query', query: rawQuery } };
    }
    const vault = createAliasVaultStore();
    const resolved = await resolveAliasWithVaultCache(rawQuery, {
      vault,
      relayUrls: [relayUrl],
      forceRefresh: hasFlag(rest, '--force-refresh'),
    });
    if (!resolved) {
      return { code: 4, output: { found: false, alias_key: normalized } };
    }
    return {
      code: 0,
      output: {
        found: true,
        alias_key: resolved.aliasKey,
        did: resolved.did,
        key_hash: await keyHashFromDid(resolved.did),
        trust_level: resolved.trustLevel,
        trust_badge: formatTrustBadgeLabel(resolved.trustLevel),
        from_cache: resolved.fromCache,
      },
    };
  }

  if (cmd === 'mcp' && sub === 'serve') {
    const profileName = getFlag(rest, '--profile') ?? process.env.SORANE_SEND_AGENT_PROFILE;
    if (!profileName) throw new Error('Missing --profile');
    runStdioMcpServer({ profileName, baseDir });
    return { code: 0 };
  }

  return { code: 2, output: { error_code: 'unknown_command', argv } };
}

if (process.argv[1] && existsSync(process.argv[1]) && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  runSendCli(process.argv.slice(2))
    .then((res) => {
      if (res.output !== undefined) {
        process.stdout.write(`${JSON.stringify(res.output, null, 2)}\n`);
      }
      if (res.code !== 0) process.exit(res.code);
    })
    .catch((err) => {
      process.stderr.write(`${JSON.stringify({ error: err instanceof Error ? err.message : String(err) })}\n`);
      process.exit(1);
    });
}
