// SPDX-License-Identifier: MIT OR Apache-2.0
// Firestore adapter for Distributed Document Delivery v2 (Public Node B on Firebase).
// Uses a minimal FirestoreLike interface so it works with firebase-admin/firestore
// and can also be unit-tested without external network calls.

import type {
  AccountBindingRecord,
  AliasBindingRecord,
  DeliveryEnvelopeInput,
  DeliveryRelayStore,
  DeliveryStoredEnvelope,
} from '../../worker/delivery-relay.js';
import type {
  DeliveryThreadMessage,
  DeliveryThreadMessageKind,
  DeliveryThreadRecord,
  DeliveryThreadStatus,
  DeliveryThreadStore,
} from '../../worker/delivery-threads.js';
import type { EndpointManifest } from '../../protocol/delivery-verify.js';

export interface FirestoreDocSnapshotLike {
  exists: boolean;
  data(): Record<string, unknown> | undefined;
}

export interface FirestoreDocRefLike {
  get(): Promise<FirestoreDocSnapshotLike>;
  set(data: Record<string, unknown>, options?: { merge?: boolean }): Promise<unknown>;
  delete(): Promise<unknown>;
}

export interface FirestoreQuerySnapshotLike {
  docs: Array<{ data(): Record<string, unknown> }>;
}

export interface FirestoreQueryLike {
  where(field: string, op: '>=' | '==' | 'array-contains', value: unknown): FirestoreQueryLike;
  orderBy(field: string, direction?: 'asc' | 'desc'): FirestoreQueryLike;
  get(): Promise<FirestoreQuerySnapshotLike>;
}

export interface FirestoreCollectionLike {
  doc(id: string): FirestoreDocRefLike;
  where(field: string, op: '>=' | '==' | 'array-contains', value: unknown): FirestoreQueryLike;
}

export interface FirestoreLike {
  collection(name: string): FirestoreCollectionLike;
}

export function createFirestoreDeliveryRelayStore(
  db: FirestoreLike,
  prefix = 'sdd_',
): DeliveryRelayStore {
  const manifestsCol = () => db.collection(`${prefix}manifests`);
  const accountsCol = () => db.collection(`${prefix}accounts`);
  const aliasesCol = () => db.collection(`${prefix}aliases`);
  const challengesCol = () => db.collection(`${prefix}challenges`);
  const envelopesCol = (bucket: string) => db.collection(`${prefix}inbox_${bucket}`);

  return {
    async putManifest(keyHash, manifest) {
      const ref = manifestsCol().doc(keyHash);
      const snap = await ref.get();
      if (snap.exists) {
        const currentSeq = Number(snap.data()?.seq ?? 0);
        if (manifest.seq <= currentSeq) {
          return 'stale_seq';
        }
      }
      await ref.set({
        seq: manifest.seq,
        manifest_json: JSON.stringify(manifest),
      });
      return 'stored';
    },

    async getManifest(keyHash) {
      const snap = await manifestsCol().doc(keyHash).get();
      if (!snap.exists) return null;
      const raw = snap.data()?.manifest_json;
      return typeof raw === 'string' ? (JSON.parse(raw) as EndpointManifest) : null;
    },

    async bindAccount(record) {
      await accountsCol().doc(encodeURIComponent(record.subject)).set({
        record_json: JSON.stringify(record),
      });
    },

    async getAccountBinding(subject) {
      const snap = await accountsCol().doc(encodeURIComponent(subject)).get();
      if (!snap.exists) return null;
      const raw = snap.data()?.record_json;
      return typeof raw === 'string' ? (JSON.parse(raw) as AccountBindingRecord) : null;
    },

    async bindAlias(record) {
      await aliasesCol().doc(encodeURIComponent(record.alias_key)).set({
        record_json: JSON.stringify(record),
      });
    },

    async getAliasBinding(aliasKey) {
      const snap = await aliasesCol().doc(encodeURIComponent(aliasKey)).get();
      if (!snap.exists) return null;
      const raw = snap.data()?.record_json;
      return typeof raw === 'string' ? (JSON.parse(raw) as AliasBindingRecord) : null;
    },

    async deleteAliasBinding(aliasKey) {
      const ref = aliasesCol().doc(encodeURIComponent(aliasKey));
      const snap = await ref.get();
      if (!snap.exists) return false;
      await ref.delete();
      return true;
    },

    async putChallenge(nonce, recipientBucket, expiresAt) {
      await challengesCol().doc(nonce).set({
        recipient_bucket: recipientBucket,
        expires_at: expiresAt,
      });
    },

    async consumeChallenge(nonce, recipientBucket, now) {
      const ref = challengesCol().doc(nonce);
      const snap = await ref.get();
      if (!snap.exists) return false;
      const data = snap.data();
      await ref.delete();
      return data?.recipient_bucket === recipientBucket && Number(data?.expires_at ?? 0) > now;
    },

    async putEnvelopes(recipientBucket, items, now) {
      const col = envelopesCol(recipientBucket);
      const accepted: string[] = [];
      const duplicates: string[] = [];
      for (const item of items) {
        const ref = col.doc(item.envelope_id);
        const snap = await ref.get();
        if (snap.exists) {
          duplicates.push(item.envelope_id);
          continue;
        }
        await ref.set({
          envelope_id: item.envelope_id,
          recipient_bucket: recipientBucket,
          envelope: item.envelope,
          received_at: now,
        });
        accepted.push(item.envelope_id);
      }
      return { accepted, duplicates };
    },

    async listInbox(recipientBucket, since) {
      const q = await envelopesCol(recipientBucket)
        .where('received_at', '>=', since)
        .orderBy('received_at', 'asc')
        .get();
      return q.docs.map((doc) => {
        const d = doc.data();
        return {
          envelope_id: String(d.envelope_id),
          recipient_bucket: String(d.recipient_bucket),
          envelope: String(d.envelope),
          received_at: Number(d.received_at),
        } satisfies DeliveryStoredEnvelope;
      });
    },

    async ackEnvelopes(recipientBucket, envelopeIds) {
      const col = envelopesCol(recipientBucket);
      let removed = 0;
      for (const id of envelopeIds) {
        const ref = col.doc(id);
        const snap = await ref.get();
        if (snap.exists) {
          await ref.delete();
          removed++;
        }
      }
      return removed;
    },
  };
}

export function createFirestoreDeliveryThreadStore(
  db: FirestoreLike,
  prefix = 'sdd_',
): DeliveryThreadStore {
  const threadsCol = () => db.collection(`${prefix}threads`);
  const messagesCol = (threadId: string) => db.collection(`${prefix}thread_msgs_${threadId}`);

  const docToThread = (data: Record<string, unknown> | undefined): DeliveryThreadRecord => ({
    thread_id: String(data?.thread_id ?? ''),
    procedure: String(data?.procedure ?? ''),
    participants: Array.isArray(data?.participants)
      ? data.participants.map((p) => String(p))
      : [],
    status: String(data?.status ?? 'submitted') as DeliveryThreadStatus,
    created_at: Number(data?.created_at ?? 0),
    updated_at: Number(data?.updated_at ?? 0),
  });

  return {
    async createThread(record, initialMessage) {
      const ref = threadsCol().doc(record.thread_id);
      const snap = await ref.get();
      if (snap.exists) {
        return 'duplicate';
      }
      const participants = [...new Set(record.participants)];
      await ref.set({
        thread_id: record.thread_id,
        procedure: record.procedure,
        participants,
        status: record.status,
        created_at: record.created_at,
        updated_at: record.updated_at,
      });
      if (initialMessage) {
        await messagesCol(record.thread_id).doc(initialMessage.message_id).set({
          message_id: initialMessage.message_id,
          thread_id: initialMessage.thread_id,
          sender_bucket: initialMessage.sender_bucket,
          kind: initialMessage.kind,
          envelope: initialMessage.envelope,
          created_at: initialMessage.created_at,
        });
      }
      return 'created';
    },

    async getThread(threadId) {
      const snap = await threadsCol().doc(threadId).get();
      if (!snap.exists) return null;
      return docToThread(snap.data());
    },

    async appendMessage({ message, nextStatus, inviteBucket }) {
      const threadRef = threadsCol().doc(message.thread_id);
      const threadSnap = await threadRef.get();
      if (!threadSnap.exists) {
        return { ok: false, reason: 'not_found' };
      }
      const thread = docToThread(threadSnap.data());
      if (!thread.participants.includes(message.sender_bucket)) {
        return { ok: false, reason: 'forbidden' };
      }
      const msgRef = messagesCol(message.thread_id).doc(message.message_id);
      const msgSnap = await msgRef.get();
      if (msgSnap.exists) {
        return { ok: true, thread, duplicate: true };
      }
      const addsParticipant = Boolean(inviteBucket && !thread.participants.includes(inviteBucket));
      if (addsParticipant && thread.participants.length >= 16) {
        return { ok: false, reason: 'full' };
      }
      if (addsParticipant && inviteBucket) {
        thread.participants.push(inviteBucket);
      }
      await msgRef.set({
        message_id: message.message_id,
        thread_id: message.thread_id,
        sender_bucket: message.sender_bucket,
        kind: message.kind,
        envelope: message.envelope,
        created_at: message.created_at,
      });
      await threadRef.set(
        {
          participants: thread.participants,
          status: nextStatus,
          updated_at: message.created_at,
        },
        { merge: true },
      );
      thread.status = nextStatus;
      thread.updated_at = message.created_at;
      return { ok: true, thread, duplicate: false };
    },

    async listMessages(threadId, since) {
      const q = await messagesCol(threadId)
        .where('created_at', '>=', since)
        .orderBy('created_at', 'asc')
        .get();
      return q.docs.map((doc) => {
        const d = doc.data();
        return {
          message_id: String(d.message_id),
          thread_id: String(d.thread_id),
          sender_bucket: String(d.sender_bucket),
          kind: String(d.kind) as DeliveryThreadMessageKind,
          envelope: String(d.envelope),
          created_at: Number(d.created_at),
        } satisfies DeliveryThreadMessage;
      });
    },

    async listThreadsForParticipant(bucket, status) {
      let query = threadsCol().where('participants', 'array-contains', bucket);
      if (status) {
        query = query.where('status', '==', status);
      }
      const q = await query.get();
      return q.docs
        .map((doc) => docToThread(doc.data()))
        .sort((a, b) => b.updated_at - a.updated_at);
    },
  };
}
