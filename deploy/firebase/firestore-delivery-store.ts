// SPDX-License-Identifier: MIT OR Apache-2.0
// Firestore adapter for Distributed Document Delivery v2 (Public Node B on Firebase).
// Uses a minimal FirestoreLike interface so it works with firebase-admin/firestore
// and can also be unit-tested without external network calls.

import { DELIVERY_INBOX_PAGE_SIZE } from '../../worker/delivery-relay.js';
import type {
  AccountBindingRecord,
  AliasBindingRecord,
  DeliveryBlobMeta,
  DeliveryBlobStore,
  DeliveryEnvelopeInput,
  DeliveryNotificationStore,
  DeliveryReceiptRecord,
  DeliveryReceiptStore,
  DeliveryRelayStore,
  DeliveryStoredEnvelope,
} from '../../worker/delivery-relay.js';
import type { NotificationSubscriptionRecord } from '../../worker/notification-dispatcher.js';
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
  startAfter?(...values: unknown[]): FirestoreQueryLike;
  limit?(size: number): FirestoreQueryLike;
  get(): Promise<FirestoreQuerySnapshotLike>;
}

export interface FirestoreCollectionLike {
  doc(id: string): FirestoreDocRefLike;
  where(field: string, op: '>=' | '==' | 'array-contains', value: unknown): FirestoreQueryLike;
}

export interface FirestoreTransactionLike {
  get(ref: FirestoreDocRefLike): Promise<FirestoreDocSnapshotLike>;
  set(ref: FirestoreDocRefLike, data: Record<string, unknown>): unknown;
  delete(ref: FirestoreDocRefLike): unknown;
}

export interface FirestoreLike {
  runTransaction?<T>(update: (tx: FirestoreTransactionLike) => Promise<T>): Promise<T>;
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

    async listInbox(recipientBucket, since, cursor) {
      let query = envelopesCol(recipientBucket).where('received_at', '>=', since).orderBy('received_at', 'asc');
      const paged = Boolean(query.limit && query.startAfter);
      if (paged) {
        query = query.orderBy('__name__', 'asc');
        if (cursor) query = query.startAfter!(cursor.receivedAt, cursor.envelopeId);
        query = query.limit!(DELIVERY_INBOX_PAGE_SIZE + 1);
      }
      const snapshot = await query.get();
      return snapshot.docs.map((doc) => {
        const d = doc.data();
        return {
          envelope_id: String(d.envelope_id),
          recipient_bucket: String(d.recipient_bucket),
          envelope: String(d.envelope),
          received_at: Number(d.received_at),
        } satisfies DeliveryStoredEnvelope;
      }).filter(({ received_at, envelope_id }) => !cursor || received_at > cursor.receivedAt
        || (received_at === cursor.receivedAt && envelope_id > cursor.envelopeId))
        .sort((a, b) => a.received_at - b.received_at || a.envelope_id.localeCompare(b.envelope_id))
        .slice(0, DELIVERY_INBOX_PAGE_SIZE + 1);
    },

    async ackEnvelopes(recipientBucket, envelopeIds) {
      const col = envelopesCol(recipientBucket);
      const entries = [...new Set(envelopeIds)].map((id) => ({ id, ref: col.doc(id) }));
      const remove = async (tx?: FirestoreTransactionLike) => {
        const existing = await Promise.all(entries.map(({ ref }) => tx ? tx.get(ref) : ref.get()));
        const removed: string[] = [];
        for (let i = 0; i < entries.length; i++) {
          if (!existing[i].exists) continue;
          const { id, ref } = entries[i];
          if (tx) tx.delete(ref);
          else await ref.delete();
          removed.push(id);
        }
        return removed;
      };
      return db.runTransaction ? db.runTransaction((tx) => remove(tx)) : remove();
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

export function createFirestoreNotificationStore(
  db: FirestoreLike,
  prefix = 'sdd_',
): DeliveryNotificationStore {
  const subsCol = (bucket: string) => db.collection(`${prefix}notif_subs_${bucket}`);

  return {
    async putSubscription(record) {
      await subsCol(record.recipient_bucket).doc(record.subscription_id).set({
        subscription_id: record.subscription_id,
        recipient_bucket: record.recipient_bucket,
        record_json: JSON.stringify(record),
        created_at: record.created_at,
      });
    },

    async deleteSubscription(recipientBucket, subscriptionId) {
      const ref = subsCol(recipientBucket).doc(subscriptionId);
      const snap = await ref.get();
      if (!snap.exists) return false;
      await ref.delete();
      return true;
    },

    async listSubscriptions(recipientBucket) {
      const q = await subsCol(recipientBucket)
        .where('recipient_bucket', '==', recipientBucket)
        .get();
      return q.docs
        .map((doc) => {
          const raw = doc.data()?.record_json;
          return typeof raw === 'string' ? (JSON.parse(raw) as NotificationSubscriptionRecord) : null;
        })
        .filter((r): r is NotificationSubscriptionRecord => r !== null)
        .sort((a, b) => a.created_at - b.created_at);
    },
  };
}

export function createFirestoreReceiptStore(
  db: FirestoreLike,
  prefix = 'sdd_',
): DeliveryReceiptStore {
  const receiptsCol = () => db.collection(`${prefix}receipts`);

  return {
    async upsertReceipt(envelopeId, patch) {
      const ref = receiptsCol().doc(envelopeId);
      const update = async (tx?: FirestoreTransactionLike) => {
        const snap = await (tx ? tx.get(ref) : ref.get());
        const existingRaw = snap.exists ? snap.data()?.record_json : undefined;
        const existing =
          typeof existingRaw === 'string' ? (JSON.parse(existingRaw) as DeliveryReceiptRecord) : null;
        if (existing && (existing.recipient_bucket !== patch.recipient_bucket
          || (patch.submission_receipt && existing.submission_receipt))) return existing;
        const merged: DeliveryReceiptRecord = {
          envelope_id: envelopeId,
          recipient_bucket: patch.recipient_bucket ?? existing?.recipient_bucket ?? '',
          ...(patch.sender_bucket ?? existing?.sender_bucket
            ? { sender_bucket: patch.sender_bucket ?? existing?.sender_bucket }
            : {}),
          ...(patch.submission_receipt ?? existing?.submission_receipt
            ? { submission_receipt: patch.submission_receipt ?? existing?.submission_receipt }
            : {}),
          ...(patch.delivery_receipt ?? existing?.delivery_receipt
            ? { delivery_receipt: patch.delivery_receipt ?? existing?.delivery_receipt }
            : {}),
          ...(patch.recipient_receipt ?? existing?.recipient_receipt
            ? { recipient_receipt: patch.recipient_receipt ?? existing?.recipient_receipt }
            : {}),
          updated_at: patch.updated_at ?? Date.now(),
        };
        const data = {
          envelope_id: envelopeId,
          record_json: JSON.stringify(merged),
          updated_at: merged.updated_at,
        };
        if (tx) tx.set(ref, data);
        else await ref.set(data);
        return merged;
      };
      return db.runTransaction ? db.runTransaction((tx) => update(tx)) : update();
    },

    async getReceipts(envelopeId) {
      const snap = await receiptsCol().doc(envelopeId).get();
      if (!snap.exists) return null;
      const raw = snap.data()?.record_json;
      return typeof raw === 'string' ? (JSON.parse(raw) as DeliveryReceiptRecord) : null;
    },
  };
}

/**
 * Firestore-backed Blob metadata store for S3/GCS Presigned URL data plane
 * (with optional in-memory byte cache for small fallback PUT/GET).
 */
export function createFirestoreBlobStore(
  db: FirestoreLike,
  prefix = 'sdd_',
): DeliveryBlobStore {
  const blobsCol = () => db.collection(`${prefix}blobs_meta`);
  const fallbackBytes = new Map<string, Uint8Array>();

  const readMeta = async (blobId: string): Promise<DeliveryBlobMeta | null> => {
    const snap = await blobsCol().doc(blobId).get();
    if (!snap.exists) return null;
    const d = snap.data();
    if (!d || typeof d.owner !== 'string') return null;
    return {
      owner: d.owner,
      sizeBytes: Number(d.size ?? 0),
      ...(typeof d.multipart_part_bytes === 'number' ? { multipartPartBytes: d.multipart_part_bytes } : {}),
      recipients: Array.isArray(d.recipients) ? d.recipients.map(String) : [],
      ...(typeof d.expires_at === 'number' ? { expiresAt: d.expires_at } : {}),
    };
  };

  const ownerBytesUsed = async (ownerBucket: string): Promise<number> => {
    const q = await blobsCol().where('owner', '==', ownerBucket).get();
    let total = 0;
    for (const doc of q.docs) {
      total += Number(doc.data()?.size ?? 0);
    }
    return total;
  };

  return {
    async reserveBlob(blobId, ownerBucket, sizeBytes, limits) {
      const existing = await readMeta(blobId);
      if (existing) {
        return existing.owner === ownerBucket ? 'duplicate' : 'conflict';
      }
      if (limits?.maxOwnerBytes !== undefined) {
        const used = await ownerBytesUsed(ownerBucket);
        if (used + sizeBytes > limits.maxOwnerBytes) return 'quota';
      }
      await blobsCol().doc(blobId).set({
        owner: ownerBucket,
        size: sizeBytes,
        ...(limits.multipartPartBytes ? { multipart_part_bytes: limits.multipartPartBytes } : {}),
        recipients: limits?.recipients ? [...new Set(limits.recipients)] : [],
        ...(limits?.expiresAt !== undefined ? { expires_at: limits.expiresAt } : {}),
      });
      return 'stored';
    },

    async put(blobId, bytes, ownerBucket, limits) {
      const existing = await readMeta(blobId);
      if (existing) {
        if (existing.owner !== ownerBucket) return 'conflict';
        fallbackBytes.set(blobId, new Uint8Array(bytes));
        return 'duplicate';
      }
      if (limits?.maxOwnerBytes !== undefined) {
        const used = await ownerBytesUsed(ownerBucket);
        if (used + bytes.byteLength > limits.maxOwnerBytes) return 'quota';
      }
      await blobsCol().doc(blobId).set({
        owner: ownerBucket,
        size: bytes.byteLength,
        recipients: limits?.recipients ? [...new Set(limits.recipients)] : [],
        ...(limits?.expiresAt !== undefined ? { expires_at: limits.expiresAt } : {}),
      });
      fallbackBytes.set(blobId, new Uint8Array(bytes));
      return 'stored';
    },

    async get(blobId) {
      const bytes = fallbackBytes.get(blobId);
      return bytes ? new Uint8Array(bytes) : null;
    },

    async getBlobMeta(blobId) {
      return readMeta(blobId);
    },

    async ownerOf(blobId) {
      const meta = await readMeta(blobId);
      return meta ? meta.owner : null;
    },

    async canDelete(blobId, callerBucket) {
      const meta = await readMeta(blobId);
      if (!meta) return false;
      return meta.owner === callerBucket || meta.recipients.includes(callerBucket);
    },

    async ackRecipient(blobId, callerBucket) {
      const meta = await readMeta(blobId);
      if (!meta) return 'not_found';
      if (meta.owner === callerBucket && meta.recipients.length === 0) {
        await blobsCol().doc(blobId).delete();
        fallbackBytes.delete(blobId);
        return 'deleted';
      }
      if (!meta.recipients.includes(callerBucket)) {
        return meta.owner === callerBucket ? 'retained' : 'forbidden';
      }
      const remaining = meta.recipients.filter((r) => r !== callerBucket);
      if (remaining.length === 0) {
        await blobsCol().doc(blobId).delete();
        fallbackBytes.delete(blobId);
        return 'deleted';
      }
      await blobsCol().doc(blobId).set({ recipients: remaining }, { merge: true });
      return 'retained';
    },

    async delete(blobId) {
      const existing = await readMeta(blobId);
      if (!existing) return false;
      await blobsCol().doc(blobId).delete();
      fallbackBytes.delete(blobId);
      return true;
    },
  };
}
