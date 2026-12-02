// SPDX-License-Identifier: MIT OR Apache-2.0
// Firebase Cloud Functions v2 entry point for Distributed Document Delivery v2 (Public Node B).

import { initializeApp } from 'firebase-admin/app';
import { getFirestore } from 'firebase-admin/firestore';
import { onRequest } from 'firebase-functions/v2/https';
import { deliveryRelayOptionsFromEnv, dispatchDeliveryRelay } from '../../worker/delivery-relay.js';
import {
  createFirestoreBlobStore,
  createFirestoreDeliveryRelayStore,
  createFirestoreDeliveryThreadStore,
  createFirestoreNotificationStore,
  createFirestoreReceiptStore,
  type FirestoreLike,
} from './firestore-delivery-store.js';

initializeApp();
const db = getFirestore() as unknown as FirestoreLike;
const store = createFirestoreDeliveryRelayStore(db);
const threadStore = createFirestoreDeliveryThreadStore(db);
const blobStore = createFirestoreBlobStore(db);
const notificationStore = createFirestoreNotificationStore(db);
const receiptStore = createFirestoreReceiptStore(db);

export const deliveryRelay = onRequest({ cors: false, region: 'asia-northeast1' }, async (req, res) => {
  const protocol = req.headers['x-forwarded-proto'] || 'https';
  const host = req.headers.host || 'localhost';
  const url = `${protocol}://${host}${req.originalUrl}`;

  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === 'string') headers.set(key, value);
    else if (Array.isArray(value)) headers.set(key, value.join(', '));
  }

  const body = req.method === 'GET' || req.method === 'HEAD'
    ? undefined
    : (req.rawBody ? new Uint8Array(req.rawBody) : JSON.stringify(req.body ?? {}));

  const webReq = new Request(url, {
    method: req.method,
    headers,
    body,
  });

  const webRes = await dispatchDeliveryRelay(webReq, store, {
    ...deliveryRelayOptionsFromEnv(process.env, {
      blobStore,
      threadStore,
      notificationStore,
      receiptStore,
    }),
  });
  if (!webRes) {
    res.status(404).json({ error: 'not_found' });
    return;
  }

  res.status(webRes.status);
  webRes.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  const buf = Buffer.from(await webRes.arrayBuffer());
  res.send(buf);
});
