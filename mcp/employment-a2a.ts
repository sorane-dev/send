// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { listenLoopback } from './fetch-listener.js';
import type { DatabaseSync } from 'node:sqlite';
import {
  ENCRYPTION_ALG_XWING, keyHashFromDid, openDeliveryEnvelope, sealDeliveryEnvelope, selectRecipientEncryptionAlgorithm, verifySignedManifest,
  type DeliveryPrivateJwk, type DeliverySigningPrivateJwk, type EndpointManifest,
} from '../protocol/delivery-envelope.js';
import { canonicalPublicSigningJwk, didJwkFromPublicJwk } from '../protocol/delivery-verify.js';
import { issueRecipientReceiptCredential } from '../protocol/delivery-receipt.js';
import { SIGNING_ALG_ML_DSA_65, signMlDsa65 } from '../protocol/ml-dsa.js';
import { WEBFINGER_SEND_REL } from '../protocol/findability.js';
import { EMPLOYMENT_MESSAGE_SCHEMA, UUID_PATTERN, parseEmploymentMessage, type EmploymentMessage } from '../protocol/employment-message.js';
import { BodyTooLargeError, readBody } from '../worker/request-body.js';

export const SEND_COSE_EXTENSION = 'https://send.sorane.dev/developers/spec/send-cose-a2a-v1.md';
const COSE_MEDIA_TYPE = 'application/cose';
const MESSAGE_TYPE = 'application/json';
const MAX_REQUEST_BYTES = 128 * 1024;
const payloadSchema = readFileSync(new URL('../docs/schemas/employment-v1.schema.json', import.meta.url), 'utf8');

export interface EmploymentAgentConfig {
  origin: string;
  manifest: EndpointManifest;
  signingKey: DeliverySigningPrivateJwk;
  encryptionKeys: DeliveryPrivateJwk[];
  peers: { bearer: string; manifest: EndpointManifest }[];
  database: DatabaseSync;
}

type JsonObject = Record<string, unknown>;
type TaskState = 'TASK_STATE_INPUT_REQUIRED' | 'TASK_STATE_COMPLETED' | 'TASK_STATE_CANCELED';
interface Task {
  id: string;
  contextId: string;
  status: { state: TaskState; timestamp: string; message?: JsonObject };
  metadata?: { recipientReceipt: unknown };
}
interface StoredTask {
  task: string;
  case_ref: string;
  reply_id: string | null;
}

class RpcError extends Error {
  constructor(readonly code: number, message: string) {
    super(message);
  }
}

function object(value: unknown): JsonObject | undefined {
  return value && typeof value === 'object' && !Array.isArray(value) ? value as JsonObject : undefined;
}

function hash(value: string): Buffer {
  return createHash('sha256').update(value).digest();
}

function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) return '[' + value.map(canonicalJson).join(',') + ']';
  const fields = object(value);
  if (fields) return '{' + Object.keys(fields).sort().map(
    (key) => JSON.stringify(key) + ':' + canonicalJson(fields[key]),
  ).join(',') + '}';
  return JSON.stringify(value);
}

function withTransaction<T>(db: DatabaseSync, run: () => T): T {
  db.exec('BEGIN IMMEDIATE');
  try {
    const result = run();
    db.exec('COMMIT');
    return result;
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}

export async function createEmploymentAgent(config: EmploymentAgentConfig): Promise<(request: Request) => Promise<Response>> {
  const { manifest, signingKey, database, encryptionKeys } = config;
  const origin = new URL(config.origin);
  if ((origin.protocol !== 'https:' && !(origin.protocol === 'http:' && origin.hostname === '127.0.0.1'))
    || origin.href !== origin.origin + '/') throw new Error('Set the agent HTTPS origin or an IPv4 loopback demo origin');
  const signingPublic = canonicalPublicSigningJwk(signingKey as unknown as JsonObject);
  if (didJwkFromPublicJwk(signingPublic) !== manifest.subject_did) throw new Error('Agent signing key does not match its Manifest');
  if (signingKey.kty !== 'EC' && signingKey.alg !== SIGNING_ALG_ML_DSA_65) {
    throw new Error('Employment agent requires an ES256 or ML-DSA-65 signing key');
  }
  await verifySignedManifest(manifest);
  selectRecipientEncryptionAlgorithm(manifest, true);
  if (!encryptionKeys.some((key) => key.kty === 'AKP' && key.alg === ENCRYPTION_ALG_XWING
    && manifest.encryption_keys.some((entry) => entry.status !== 'retiring' && 'pub' in entry.publicKeyJwk && entry.publicKeyJwk.pub === key.pub))) {
    throw new Error('Missing agent decryption keys');
  }
  const peers = await Promise.all(config.peers.map(async (peer) => {
    const verified = await verifySignedManifest(peer.manifest);
    selectRecipientEncryptionAlgorithm(verified, true);
    if (!/^[A-Za-z0-9_-]{43,256}$/.test(peer.bearer)) throw new Error('Use a random base64url bearer token of at least 32 bytes per peer');
    return { tokenDigest: hash(peer.bearer), manifest: verified };
  }));
  if (new Set(peers.map((peer) => peer.tokenDigest.toString('hex'))).size !== peers.length) {
    throw new Error('Peer bearer tokens must be unique');
  }
  database.exec(`
    PRAGMA busy_timeout = 3000;
    CREATE TABLE IF NOT EXISTS employment_tasks (
      id TEXT PRIMARY KEY, peer TEXT NOT NULL, case_ref TEXT NOT NULL, context_id TEXT NOT NULL,
      phase TEXT NOT NULL, reply_id TEXT, task TEXT NOT NULL, UNIQUE (peer, case_ref)
    );
    CREATE TABLE IF NOT EXISTS employment_messages (
      peer TEXT NOT NULL, id TEXT NOT NULL, digest TEXT NOT NULL, task TEXT NOT NULL, PRIMARY KEY (peer, id)
    );
  `);
  const byId = database.prepare('SELECT task, case_ref, reply_id FROM employment_tasks WHERE peer=? AND id=?');
  const byCase = database.prepare('SELECT task, case_ref, reply_id FROM employment_tasks WHERE peer=? AND case_ref=?');
  const byMessage = database.prepare('SELECT digest, task FROM employment_messages WHERE peer=? AND id=?');
  const insertTask = database.prepare(`INSERT INTO employment_tasks (id, peer, case_ref, context_id, phase, reply_id, task)
    VALUES (?, ?, ?, ?, ?, ?, ?)`);
  const updateTask = database.prepare('UPDATE employment_tasks SET phase=?, reply_id=?, task=? WHERE peer=? AND id=?');
  const insertMessage = database.prepare('INSERT INTO employment_messages (peer, id, digest, task) VALUES (?, ?, ?, ?)');
  const list = database.prepare(`SELECT task FROM employment_tasks WHERE peer=? AND id>?
    AND (? IS NULL OR context_id=?) AND (? IS NULL OR phase=?) ORDER BY id LIMIT ?`);
  const manifestUrl = new URL('/.well-known/send-employment-manifest.json', origin).href;
  const descriptorUrl = new URL('/.well-known/sorane-send.json', origin).href;
  const cardUrl = new URL('/.well-known/agent-card.json', origin).href;
  const webFingerSubject = `acct:employment@${origin.hostname}`;
  const descriptor = {
    schema: 'sorane.delivery.wellknown.v1',
    subject_did: manifest.subject_did,
    key_hash: await keyHashFromDid(manifest.subject_did),
    manifest,
  };
  const schemaUrl = new URL('/employment/schema.json', origin).href;
  const card = {
    name: 'soraneSend synthetic employment intake',
    description: 'Accepts synthetic employment confirmation requests and returns encrypted correction and acceptance messages.',
    version: '1.0.0',
    supportedInterfaces: [{ url: new URL('/a2a', origin).href, protocolBinding: 'JSONRPC', protocolVersion: '1.0' }],
    capabilities: { extensions: [{
      uri: SEND_COSE_EXTENSION, description: 'Binary Send COSE envelopes with required X-Wing recipient wraps.',
      required: true, params: { manifestUrl, schemaUrl, kem: ENCRYPTION_ALG_XWING },
    }] },
    securitySchemes: { peerBearer: { httpAuthSecurityScheme: { scheme: 'bearer' } } },
    securityRequirements: [{ schemes: { peerBearer: {} } }],
    defaultInputModes: [COSE_MEDIA_TYPE],
    defaultOutputModes: [COSE_MEDIA_TYPE],
    skills: [{
      id: 'employment-confirmation', name: 'Synthetic employment confirmation',
      description: 'Submit a synthetic reference, provide a missing start date, and verify receipt.',
      tags: ['employment', 'pqc', 'synthetic'],
    }],
  };
  // Sign the card as emitted, with omitted protobuf defaults and no signatures member.
  const alg = signingKey.kty === 'EC' ? 'ES256' : SIGNING_ALG_ML_DSA_65;
  const protectedHeader = Buffer.from(JSON.stringify({
    alg, typ: 'JOSE', kid: `${manifest.subject_did}#root`,
  })).toString('base64url');
  const jwsInput = Buffer.from(protectedHeader + '.' + Buffer.from(canonicalJson(card)).toString('base64url'));
  const signature = signingKey.kty === 'EC'
    ? new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' },
      await crypto.subtle.importKey('jwk', signingKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']), jwsInput))
    : await signMlDsa65(jwsInput, signingKey);
  const signedCard = { ...card, signatures: [{ protected: protectedHeader, signature: Buffer.from(signature).toString('base64url') }] };
  const getTask = (peer: string, id: string) => byId.get(peer, id) as StoredTask | undefined;

  async function processMessage(params: JsonObject, peerManifest: EndpointManifest): Promise<Task> {
    const message = object(params.message);
    const part = Array.isArray(message?.parts) && message.parts.length === 1 ? object(message.parts[0]) : undefined;
    if (typeof message?.messageId !== 'string' || !UUID_PATTERN.test(message.messageId) || message.role !== 'ROLE_USER') {
      throw new RpcError(-32602, 'Expected a client message with a UUID messageId');
    }
    if (part?.mediaType !== COSE_MEDIA_TYPE || typeof part.raw !== 'string'
      || part.text !== undefined || part.url !== undefined || part.data !== undefined) {
      throw new RpcError(-32005, 'Expected one raw application/cose part');
    }
    const encrypted = Buffer.from(part.raw, 'base64');
    if (!encrypted.length || encrypted.toString('base64') !== part.raw) {
      throw new RpcError(-32602, 'Invalid base64 COSE part');
    }
    await verifySignedManifest(manifest);
    await verifySignedManifest(peerManifest);
    const peer = peerManifest.subject_did;
    let opened;
    let incoming: EmploymentMessage;
    try {
      opened = await openDeliveryEnvelope(encrypted, {
        recipientPrivateJwk: encryptionKeys,
        recipientDid: manifest.subject_did,
        recipientSubmissionPolicy: manifest.submission_policy,
        requirePqcEncryption: true,
        expectedSenderDid: peer,
        senderManifest: peerManifest,
      });
      incoming = parseEmploymentMessage(opened.payload);
    } catch {
      throw new RpcError(-32602, 'Invalid encrypted employment request');
    }
    if (opened.docId !== incoming.message_id || message.messageId !== incoming.message_id
      || opened.contentType !== MESSAGE_TYPE || !['employment.request', 'employment.resubmission'].includes(incoming.kind)) {
      throw new RpcError(-32602, 'Invalid message binding or operation');
    }

    const priorResult = () => {
      const previous = byMessage.get(peer, incoming.message_id);
      if (!previous) return undefined;
      if (previous.digest !== opened.envelopeId) throw new RpcError(-32602, 'Message ID already used for a different envelope');
      return JSON.parse(String(previous.task)) as Task;
    };
    const replay = priorResult();
    if (replay) return replay;

    const previous = byCase.get(peer, incoming.case_ref) as StoredTask | undefined;
    const current = previous ? JSON.parse(previous.task) as Task : undefined;
    const first = incoming.kind === 'employment.request';
    if (first) {
      if (previous || message.taskId !== undefined || message.contextId !== undefined) {
        throw new RpcError(-32602, 'Use an unused case reference for a new request');
      }
    } else if (!current || message.taskId !== current.id
      || (message.contextId !== undefined && message.contextId !== current.contextId)) {
      throw new RpcError(-32001, 'Task not found');
    } else if (current.status.state !== 'TASK_STATE_INPUT_REQUIRED'
      || incoming.kind !== 'employment.resubmission' || incoming.in_reply_to !== previous?.reply_id) {
      throw new RpcError(-32602, 'Resubmission must answer the outstanding correction');
    }

    const needsCorrection = incoming.kind === 'employment.request' && incoming.employment_start === undefined;
    const response = parseEmploymentMessage({
      schema: EMPLOYMENT_MESSAGE_SCHEMA, case_ref: incoming.case_ref, message_id: randomUUID(),
      in_reply_to: incoming.message_id,
      ...(needsCorrection ? { kind: 'employment.correction_requested', missing: 'employment_start' }
        : { kind: 'employment.accepted' }),
    });
    const taskId = current?.id ?? randomUUID();
    const contextId = current?.contextId ?? randomUUID();
    const receipt = await issueRecipientReceiptCredential({
      envelopeId: opened.envelopeId,
      docSha256: hash(JSON.stringify(incoming)).toString('hex'),
      senderDid: opened.senderDid,
      recipientPrivateJwk: signingKey,
      recipientPublicJwk: signingPublic,
    });
    const reply = await sealDeliveryEnvelope({
      senderPrivateJwk: signingKey, senderPublicJwk: signingPublic, recipientManifest: peerManifest,
      requirePqcEncryption: true, docId: response.message_id, contentType: MESSAGE_TYPE, payload: response,
    });
    const task: Task = {
      id: taskId,
      contextId,
      status: {
        state: needsCorrection ? 'TASK_STATE_INPUT_REQUIRED' : 'TASK_STATE_COMPLETED',
        timestamp: new Date().toISOString(),
        message: {
          messageId: response.message_id, taskId, contextId, role: 'ROLE_AGENT', extensions: [SEND_COSE_EXTENSION],
          parts: [{ mediaType: COSE_MEDIA_TYPE, raw: Buffer.from(reply.bytes).toString('base64') }],
        },
      },
      metadata: { recipientReceipt: receipt },
    };
    return withTransaction(database, () => {
      const raced = priorResult();
      if (raced) return raced;
      const latest = byCase.get(peer, incoming.case_ref);
      if (latest?.task !== previous?.task) throw new RpcError(-32602, 'The task changed while processing the request');
      const serialized = JSON.stringify(task);
      if (first) insertTask.run(task.id, peer, incoming.case_ref, task.contextId, task.status.state, response.message_id, serialized);
      else updateTask.run(task.status.state, response.message_id, serialized, peer, task.id);
      insertMessage.run(peer, incoming.message_id, opened.envelopeId, serialized);
      return task;
    });
  }

  return async (request) => {
    const path = new URL(request.url).pathname;
    if (request.method === 'GET') {
      const headers = { 'cache-control': 'public, max-age=60', 'access-control-allow-origin': '*' };
      if (path === '/.well-known/agent-card.json') return Response.json(signedCard, { headers });
      if (path === '/.well-known/send-employment-manifest.json') return Response.json(manifest, { headers });
      if (path === '/.well-known/sorane-send.json') return Response.json(descriptor, { headers });
      if (path === '/.well-known/webfinger') {
        const query = new URL(request.url).searchParams;
        if (!query.has('resource')) return new Response(null, { status: 400 });
        if (query.get('resource') !== webFingerSubject) return new Response(null, { status: 404 });
        const rels = query.getAll('rel');
        const links = [
          { rel: WEBFINGER_SEND_REL, type: 'application/json', href: descriptorUrl },
          { rel: 'service-desc', type: 'application/json', href: cardUrl },
        ].filter((link) => !rels.length || rels.includes(link.rel));
        return Response.json({ subject: webFingerSubject, links }, { headers: {
          ...headers, 'content-type': 'application/jrd+json',
        } });
      }
      if (path === '/employment/schema.json') return new Response(payloadSchema, { headers: {
        ...headers, 'content-type': 'application/schema+json',
      } });
    }
    if (path !== '/a2a' || request.method !== 'POST') return new Response(null, { status: 404 });
    const auth = request.headers.get('authorization') ?? '';
    const digest = hash(auth.startsWith('Bearer ') ? auth.slice(7) : '');
    const peer = peers.find((connection) => timingSafeEqual(connection.tokenDigest, digest));
    if (!peer) return new Response(null, { status: 401, headers: { 'www-authenticate': 'Bearer' } });
    let id: string | number | null = null;
    const headers = { 'cache-control': 'no-store', 'a2a-version': '1.0', 'a2a-extensions': SEND_COSE_EXTENSION };
    try {
      let req: JsonObject | undefined;
      try {
        req = object(JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(await readBody(request, MAX_REQUEST_BYTES))));
      } catch (err) {
        if (err instanceof BodyTooLargeError) return new Response(null, { status: 413 });
        throw new RpcError(-32700, 'Invalid JSON');
      }
      if (!req || req.jsonrpc !== '2.0' || typeof req.method !== 'string'
        || !(typeof req.id === 'string' || typeof req.id === 'number')) throw new RpcError(-32600, 'Invalid JSON-RPC request');
      id = req.id;
      if ((request.headers.get('a2a-version') ?? '1.0') !== '1.0') throw new RpcError(-32009, 'Unsupported A2A version');
      if (!request.headers.get('a2a-extensions')?.split(',').map((value) => value.trim()).includes(SEND_COSE_EXTENSION)) {
        throw new RpcError(-32008, 'Send COSE extension is required');
      }
      const params = object(req.params) ?? {};
      let result: unknown;
      if (req.method === 'SendMessage') result = { task: await processMessage(params, peer.manifest) };
      else if (req.method === 'ListTasks') {
        const context = typeof params.contextId === 'string' ? params.contextId : null;
        const state = typeof params.status === 'string' ? params.status : null;
        const after = typeof params.pageToken === 'string' ? params.pageToken : '';
        const size = typeof params.pageSize === 'number' ? params.pageSize : 50;
        if (!Number.isInteger(size) || size < 1 || size > 100 || (after && !UUID_PATTERN.test(after))) {
          throw new RpcError(-32602, 'Invalid pagination');
        }
        const rows = list.all(peer.manifest.subject_did, after, context, context, state, state, size + 1);
        const tasks = rows.slice(0, size).map((row) => JSON.parse(String(row.task)) as Task);
        result = { tasks, pageSize: tasks.length, nextPageToken: rows.length > size ? tasks.at(-1)?.id : '' };
      } else if (req.method === 'GetTask' || req.method === 'CancelTask') {
        const taskId = typeof params.id === 'string' ? params.id : '';
        const did = peer.manifest.subject_did;
        result = withTransaction(database, () => {
          const row = getTask(did, taskId);
          if (!row) throw new RpcError(-32001, 'Task not found');
          const task = JSON.parse(row.task) as Task;
          if (req.method === 'CancelTask') {
            if (task.status.state !== 'TASK_STATE_INPUT_REQUIRED') throw new RpcError(-32002, 'Task cannot be canceled');
            task.status = { state: 'TASK_STATE_CANCELED', timestamp: new Date().toISOString() };
            updateTask.run(task.status.state, null, JSON.stringify(task), did, task.id);
          }
          return task;
        });
      } else if (/PushNotificationConfig$|PushNotificationConfigs$/.test(req.method)) {
        throw new RpcError(-32003, 'Push notification configuration is unavailable');
      } else if (['SendStreamingMessage', 'SubscribeToTask', 'GetExtendedAgentCard'].includes(req.method)) {
        throw new RpcError(-32004, 'Operation unavailable');
      } else throw new RpcError(-32601, 'Method not found');
      return Response.json({ jsonrpc: '2.0', id, result }, { headers });
    } catch (err) {
      const error = err instanceof RpcError ? { code: err.code, message: err.message }
        : { code: -32603, message: 'Internal error' };
      return Response.json({ jsonrpc: '2.0', id, error }, { headers });
    }
  };
}

export function listenEmploymentAgent(
  config: Omit<EmploymentAgentConfig, 'origin'>,
  options: { port?: number; publicOrigin?: string } = {},
) {
  return listenLoopback((origin) => createEmploymentAgent({ ...config, origin }), options);
}
