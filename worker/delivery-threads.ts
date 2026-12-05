// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-knowledge bidirectional thread & human handoff store/routes for Delivery v2.

import { BodyTooLargeError, readJsonObject } from './request-body.js';

export type DeliveryThreadStatus =
  | 'submitted'
  | 'needs_clarification'
  | 'escalated'
  | 'resubmitted'
  | 'accepted';

export type DeliveryThreadMessageKind =
  | 'submission'
  | 'validation_report'
  | 'clarification_request'
  | 'handoff'
  | 'acceptance';

export interface DeliveryThreadMessage {
  message_id: string;
  thread_id: string;
  sender_bucket: string;
  kind: DeliveryThreadMessageKind;
  envelope: string;
  created_at: number;
}

export interface DeliveryThreadRecord {
  thread_id: string;
  procedure: string;
  participants: string[];
  status: DeliveryThreadStatus;
  created_at: number;
  updated_at: number;
}

export interface DeliveryThreadStore {
  createThread(
    record: DeliveryThreadRecord,
    initialMessage?: DeliveryThreadMessage,
  ): Promise<'created' | 'duplicate' | 'full'>;
  getThread(threadId: string): Promise<DeliveryThreadRecord | null>;
  appendMessage(input: {
    message: DeliveryThreadMessage;
    nextStatus: DeliveryThreadStatus;
    inviteBucket?: string;
  }): Promise<
    | { ok: true; thread: DeliveryThreadRecord; duplicate: boolean }
    | { ok: false; reason: 'not_found' | 'forbidden' | 'full' }
  >;
  listMessages(threadId: string, since: number): Promise<DeliveryThreadMessage[]>;
  listThreadsForParticipant(
    bucket: string,
    status?: DeliveryThreadStatus,
  ): Promise<DeliveryThreadRecord[]>;
}

const HEX_SHA256_RE = /^[a-f0-9]{64}$/;
const THREAD_ID_RE = /^[A-Za-z0-9_-]{4,128}$/;
const MAX_THREAD_ENVELOPE_CHARS = 256 * 1024;
// A thread is a handful of parties; this also stops a creator from filling arbitrary buckets' lists.
const MAX_THREAD_PARTICIPANTS = 16;
const VALID_KINDS = new Set<DeliveryThreadMessageKind>([
  'submission',
  'validation_report',
  'clarification_request',
  'handoff',
  'acceptance',
]);
const VALID_STATUSES = new Set<DeliveryThreadStatus>([
  'submitted',
  'needs_clarification',
  'escalated',
  'resubmitted',
  'accepted',
]);

export interface MemoryDeliveryThreadStoreLimits {
  maxThreads?: number;
  maxMessagesPerThread?: number;
  maxEnvelopeChars?: number;
}

// Keys are free to mint, so the in-isolate store needs hard ceilings rather than per-key quotas.
export function createMemoryDeliveryThreadStore(
  limits: MemoryDeliveryThreadStoreLimits = {},
): DeliveryThreadStore {
  const maxThreads = limits.maxThreads ?? 2_000;
  const maxMessagesPerThread = limits.maxMessagesPerThread ?? 200;
  const maxEnvelopeChars = limits.maxEnvelopeChars ?? 64 * 1024 * 1024;
  const threads = new Map<string, DeliveryThreadRecord>();
  const messages = new Map<string, DeliveryThreadMessage[]>();
  let envelopeChars = 0;

  return {
    async createThread(record, initialMessage) {
      if (threads.has(record.thread_id)) {
        return 'duplicate';
      }
      const initialChars = initialMessage?.envelope.length ?? 0;
      if (threads.size >= maxThreads || envelopeChars + initialChars > maxEnvelopeChars) {
        return 'full';
      }
      envelopeChars += initialChars;
      threads.set(record.thread_id, {
        ...record,
        participants: [...new Set(record.participants)],
      });
      messages.set(record.thread_id, initialMessage ? [initialMessage] : []);
      return 'created';
    },

    async getThread(threadId) {
      const record = threads.get(threadId);
      return record ? { ...record, participants: [...record.participants] } : null;
    },

    async appendMessage({ message, nextStatus, inviteBucket }) {
      const thread = threads.get(message.thread_id);
      if (!thread) {
        return { ok: false, reason: 'not_found' };
      }
      if (!thread.participants.includes(message.sender_bucket)) {
        return { ok: false, reason: 'forbidden' };
      }
      const list = messages.get(message.thread_id) ?? [];
      if (list.some((item) => item.message_id === message.message_id)) {
        return {
          ok: true,
          thread: { ...thread, participants: [...thread.participants] },
          duplicate: true,
        };
      }
      const addsParticipant = Boolean(inviteBucket && !thread.participants.includes(inviteBucket));
      if (
        list.length >= maxMessagesPerThread
        || envelopeChars + message.envelope.length > maxEnvelopeChars
        || (addsParticipant && thread.participants.length >= MAX_THREAD_PARTICIPANTS)
      ) {
        return { ok: false, reason: 'full' };
      }
      envelopeChars += message.envelope.length;
      list.push(message);
      messages.set(message.thread_id, list);
      if (inviteBucket && addsParticipant) {
        thread.participants.push(inviteBucket);
      }
      thread.status = nextStatus;
      thread.updated_at = message.created_at;
      return {
        ok: true,
        thread: { ...thread, participants: [...thread.participants] },
        duplicate: false,
      };
    },

    async listMessages(threadId, since) {
      const list = messages.get(threadId) ?? [];
      return list.filter((item) => item.created_at >= since);
    },

    async listThreadsForParticipant(bucket, status) {
      const out: DeliveryThreadRecord[] = [];
      for (const thread of threads.values()) {
        if (!thread.participants.includes(bucket)) continue;
        if (status && thread.status !== status) continue;
        out.push({ ...thread, participants: [...thread.participants] });
      }
      out.sort((a, b) => b.updated_at - a.updated_at);
      return out;
    },
  };
}

function nextStatusForMessage(
  current: DeliveryThreadStatus,
  kind: DeliveryThreadMessageKind,
): DeliveryThreadStatus {
  if (current === 'accepted') {
    return 'accepted';
  }
  switch (kind) {
    case 'submission':
      return current === 'needs_clarification' || current === 'escalated'
        ? 'resubmitted'
        : 'submitted';
    case 'validation_report':
      return current;
    case 'clarification_request':
      return 'needs_clarification';
    case 'handoff':
      return 'escalated';
    case 'acceptance':
      return 'accepted';
  }
}

export type KeyChallengeVerifier = () => Promise<
  | { ok: true; did: string; bucket: string; delegated?: boolean; scopes?: ReadonlySet<string> }
  | { ok: false; response: Response }
>;

function hasThreadScope(
  auth: { delegated?: boolean; scopes?: ReadonlySet<string> },
  requiredScope: string,
): boolean {
  if (!auth.delegated) return true;
  return Boolean(auth.scopes?.has(requiredScope));
}

export async function handleDeliveryThreadRoutes(
  request: Request,
  url: URL,
  verifyKeyChallenge: KeyChallengeVerifier,
  threadStore: DeliveryThreadStore,
  nowMs: number,
  jsonResponse: (body: unknown, status?: number) => Response,
  restrictedIntake: (bucket: string) => Promise<boolean> = async () => false,
): Promise<Response | null> {
  if (url.pathname === '/api/delivery/v1/threads' && request.method === 'POST') {
    const auth = await verifyKeyChallenge();
    if (!auth.ok) return auth.response;
    if (!hasThreadScope(auth, 'thread:post:submission')) {
      return jsonResponse({ error: 'insufficient_delegation_scope', required_scope: 'thread:post:submission' }, 403);
    }

    const body = await readJsonObject(request, 512 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      return null;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const threadId = typeof body.thread_id === 'string' ? body.thread_id.trim() : '';
    const procedure = typeof body.procedure === 'string' ? body.procedure.trim() : '';
    if (!THREAD_ID_RE.test(threadId) || !procedure || procedure.length > 128) {
      return jsonResponse({ error: 'invalid_thread_metadata' }, 400);
    }

    const participantsRaw = Array.isArray(body.participants) ? body.participants : [];
    const participants = new Set<string>([auth.bucket]);
    for (const entry of participantsRaw) {
      if (typeof entry !== 'string' || !HEX_SHA256_RE.test(entry.toLowerCase())) {
        return jsonResponse({ error: 'invalid_participant_bucket' }, 400);
      }
      participants.add(entry.toLowerCase());
    }
    if (participants.size > MAX_THREAD_PARTICIPANTS) {
      return jsonResponse({ error: 'too_many_participants' }, 400);
    }

    for (const bucket of participants) {
      if (bucket !== auth.bucket && await restrictedIntake(bucket)) {
        return jsonResponse({ error: 'recipient_requires_intake_authorization' }, 403);
      }
    }

    let initialMessage: DeliveryThreadMessage | undefined;
    if (body.envelope !== undefined || body.message_id !== undefined) {
      const messageId = typeof body.message_id === 'string' ? body.message_id.trim() : '';
      const envelope = typeof body.envelope === 'string' ? body.envelope : '';
      if (!THREAD_ID_RE.test(messageId) || !envelope || envelope.length > MAX_THREAD_ENVELOPE_CHARS) {
        return jsonResponse({ error: 'invalid_initial_message' }, 400);
      }
      initialMessage = {
        message_id: messageId,
        thread_id: threadId,
        sender_bucket: auth.bucket,
        kind: 'submission',
        envelope,
        created_at: nowMs,
      };
    }

    const record: DeliveryThreadRecord = {
      thread_id: threadId,
      procedure,
      participants: [...participants],
      status: 'submitted',
      created_at: nowMs,
      updated_at: nowMs,
    };
    const outcome = await threadStore.createThread(record, initialMessage);
    if (outcome === 'duplicate') {
      return jsonResponse({ error: 'thread_already_exists' }, 409);
    }
    if (outcome === 'full') {
      return jsonResponse({ error: 'thread_store_full' }, 507);
    }
    return jsonResponse({ ok: true, thread: record }, 201);
  }

  if (url.pathname === '/api/delivery/v1/threads/message' && request.method === 'POST') {
    const auth = await verifyKeyChallenge();
    if (!auth.ok) return auth.response;

    const body = await readJsonObject(request, 512 * 1024).catch((err) => {
      if (err instanceof BodyTooLargeError) return 'too_large' as const;
      return null;
    });
    if (body === 'too_large') return jsonResponse({ error: 'payload_too_large' }, 413);
    if (!body) return jsonResponse({ error: 'invalid_json' }, 400);

    const threadId = typeof body.thread_id === 'string' ? body.thread_id.trim() : '';
    const messageId = typeof body.message_id === 'string' ? body.message_id.trim() : '';
    const kind = body.kind as DeliveryThreadMessageKind;
    const envelope = typeof body.envelope === 'string' ? body.envelope : '';
    if (
      !THREAD_ID_RE.test(threadId)
      || !THREAD_ID_RE.test(messageId)
      || !VALID_KINDS.has(kind)
      || !envelope
      || envelope.length > MAX_THREAD_ENVELOPE_CHARS
    ) {
      return jsonResponse({ error: 'invalid_thread_message' }, 400);
    }

    const requiredScope = `thread:post:${kind}`;
    if (!hasThreadScope(auth, requiredScope)) {
      return jsonResponse({ error: 'insufficient_delegation_scope', required_scope: requiredScope }, 403);
    }

    let inviteBucket: string | undefined;
    if (body.invite_bucket !== undefined) {
      if (kind !== 'handoff') {
        return jsonResponse({ error: 'invite_requires_handoff' }, 400);
      }
      if (typeof body.invite_bucket !== 'string' || !HEX_SHA256_RE.test(body.invite_bucket.toLowerCase())) {
        return jsonResponse({ error: 'invalid_invite_bucket' }, 400);
      }
      inviteBucket = body.invite_bucket.toLowerCase();
    }

    const existing = await threadStore.getThread(threadId);
    if (!existing) {
      return jsonResponse({ error: 'thread_not_found' }, 404);
    }
    if (!existing.participants.includes(auth.bucket)) {
      return jsonResponse({ error: 'forbidden' }, 403);
    }

    if (inviteBucket && inviteBucket !== auth.bucket && await restrictedIntake(inviteBucket)) {
      return jsonResponse({ error: 'recipient_requires_intake_authorization' }, 403);
    }
    const nextStatus = nextStatusForMessage(existing.status, kind);
    const result = await threadStore.appendMessage({
      message: {
        message_id: messageId,
        thread_id: threadId,
        sender_bucket: auth.bucket,
        kind,
        envelope,
        created_at: nowMs,
      },
      nextStatus,
      inviteBucket,
    });
    if (!result.ok && result.reason === 'full') {
      return jsonResponse({ error: 'thread_full' }, 507);
    }
    if (!result.ok) {
      return jsonResponse(
        { error: result.reason === 'not_found' ? 'thread_not_found' : 'forbidden' },
        result.reason === 'not_found' ? 404 : 403,
      );
    }
    return jsonResponse(
      { ok: true, duplicate: result.duplicate, thread: result.thread },
      result.duplicate ? 200 : 201,
    );
  }

  if (url.pathname === '/api/delivery/v1/threads' && request.method === 'GET') {
    const auth = await verifyKeyChallenge();
    if (!auth.ok) return auth.response;
    if (!hasThreadScope(auth, 'thread:read')) {
      return jsonResponse({ error: 'insufficient_delegation_scope', required_scope: 'thread:read' }, 403);
    }

    const threadId = (url.searchParams.get('thread_id') ?? '').trim();
    if (!THREAD_ID_RE.test(threadId)) {
      return jsonResponse({ error: 'invalid_thread_id' }, 400);
    }
    const thread = await threadStore.getThread(threadId);
    if (!thread) {
      return jsonResponse({ error: 'thread_not_found' }, 404);
    }
    if (!thread.participants.includes(auth.bucket)) {
      return jsonResponse({ error: 'forbidden' }, 403);
    }

    const sinceParam = Number(url.searchParams.get('since') ?? '0');
    const since = Number.isFinite(sinceParam) && sinceParam >= 0 ? sinceParam : 0;
    const items = await threadStore.listMessages(threadId, since);
    return jsonResponse({ thread, items }, 200);
  }

  if (url.pathname === '/api/delivery/v1/threads/list' && request.method === 'GET') {
    const auth = await verifyKeyChallenge();
    if (!auth.ok) return auth.response;
    if (!hasThreadScope(auth, 'thread:read')) {
      return jsonResponse({ error: 'insufficient_delegation_scope', required_scope: 'thread:read' }, 403);
    }

    const statusParam = url.searchParams.get('status')?.trim();
    let status: DeliveryThreadStatus | undefined;
    if (statusParam) {
      if (!VALID_STATUSES.has(statusParam as DeliveryThreadStatus)) {
        return jsonResponse({ error: 'invalid_status' }, 400);
      }
      status = statusParam as DeliveryThreadStatus;
    }
    const items = await threadStore.listThreadsForParticipant(auth.bucket, status);
    return jsonResponse({ recipient_bucket: auth.bucket, items }, 200);
  }

  return null;
}
