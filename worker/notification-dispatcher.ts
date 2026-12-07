// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-knowledge notification dispatcher for Distributed Document Delivery v2:
// - CloudEvents v1.0 Webhook (with optional HMAC-SHA256 signature)
// - Web Push (RFC 8030 / VAPID ES256 JWT)
// - Email gateway trigger (zero-knowledge wake-up only)
// - Real-time SSE stream hub (Web Standard ReadableStream)

import {
  HASH_ALG_SHA256,
  HASH_ALG_SHA384,
  HASH_ALG_SHA512,
  HASH_ALG_SHA3_256,
  canMintState,
  effectiveAlgorithmState,
  hmacSha3_256,
  type AgilityPolicy,
  type HashAlgName,
} from '../protocol/crypto-agility.js';
import { isAllowedNotificationEndpoint } from './https-endpoint.js';
import type { FetchLike } from './git-provider.js';

function base64UrlEncode(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

export type NotificationChannel = 'web_push' | 'webhook' | 'email_gateway';

export interface NotificationSubscriptionRecord {
  subscription_id: string;
  recipient_bucket: string;
  channel: NotificationChannel;
  endpoint: string;
  p256dh?: string;
  auth?: string;
  webhook_secret?: string;
  /** Optional webhook HMAC hash algorithm (defaults to 'sha-256'). */
  webhook_hmac_alg?: HashAlgName;
  created_at: number;
}

export interface VapidConfig {
  subject: string; // e.g. mailto:ops@sorane.dev
  publicKeyBase64Url: string; // 65-byte uncompressed P-256 public key
  privateJwk: JsonWebKey;
}

export interface ZeroKnowledgeNotificationEvent {
  type: 'dev.sorane.delivery.inbox.updated' | 'dev.sorane.delivery.receipt.issued';
  recipient_bucket: string;
  envelope_ids: string[];
  timestamp_ms: number;
  relay_url: string;
  receipt_type?: string;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function signWebhookHmac(
  secret: string,
  body: string,
  hashAlg: HashAlgName = HASH_ALG_SHA256,
  agilityPolicy?: AgilityPolicy,
): Promise<string> {
  if (agilityPolicy && !canMintState(effectiveAlgorithmState(agilityPolicy, hashAlg))) {
    throw new Error(`Webhook HMAC hash algorithm ${hashAlg} is denied by active agility policy`);
  }
  const secretBytes = new TextEncoder().encode(secret);
  const bodyBytes = new TextEncoder().encode(body);
  if (hashAlg === HASH_ALG_SHA3_256) {
    return `sha3-256=${toHex(hmacSha3_256(secretBytes, bodyBytes))}`;
  }
  const webCryptoHash = hashAlg === HASH_ALG_SHA384
    ? 'SHA-384'
    : hashAlg === HASH_ALG_SHA512
      ? 'SHA-512'
      : 'SHA-256';
  const prefix = hashAlg === HASH_ALG_SHA384
    ? 'sha384'
    : hashAlg === HASH_ALG_SHA512
      ? 'sha512'
      : 'sha256';
  const key = await crypto.subtle.importKey(
    'raw',
    secretBytes,
    { name: 'HMAC', hash: webCryptoHash },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, bodyBytes);
  return `${prefix}=${toHex(new Uint8Array(sig))}`;
}

async function createVapidAuthHeader(endpointUrl: string, vapid: VapidConfig, nowMs: number): Promise<string> {
  const aud = new URL(endpointUrl).origin;
  const exp = Math.floor(nowMs / 1000) + 3600;
  const header = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ typ: 'JWT', alg: 'ES256' })));
  const claims = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ aud, exp, sub: vapid.subject })));
  const signingInput = `${header}.${claims}`;

  const key = await crypto.subtle.importKey(
    'jwk',
    vapid.privateJwk,
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign(
    { name: 'ECDSA', hash: 'SHA-256' },
    key,
    new TextEncoder().encode(signingInput),
  );
  const jwt = `${signingInput}.${base64UrlEncode(new Uint8Array(sig))}`;
  return `vapid t=${jwt}, k=${vapid.publicKeyBase64Url}`;
}

export class NotificationStreamHub {
  private listeners = new Map<string, Set<(chunk: Uint8Array) => void>>();

  subscribe(bucket: string, onEvent: (chunk: Uint8Array) => void): () => void {
    let set = this.listeners.get(bucket);
    if (!set) {
      set = new Set();
      this.listeners.set(bucket, set);
    }
    set.add(onEvent);
    return () => {
      set?.delete(onEvent);
      if (set && set.size === 0) {
        this.listeners.delete(bucket);
      }
    };
  }

  publish(event: ZeroKnowledgeNotificationEvent): number {
    const set = this.listeners.get(event.recipient_bucket);
    if (!set || set.size === 0) return 0;
    const ssePayload = `event: ${event.type}\ndata: ${JSON.stringify(event)}\n\n`;
    const bytes = new TextEncoder().encode(ssePayload);
    let delivered = 0;
    for (const cb of set) {
      try {
        cb(bytes);
        delivered++;
      } catch {
        // Listener closed
      }
    }
    return delivered;
  }

  publishEphemeralCose(recipientBucket: string, coseBytes: Uint8Array): number {
    const set = this.listeners.get(recipientBucket);
    if (!set || set.size === 0) return 0;
    const ssePayload = `event: dev.sorane.delivery.ephemeral.cose\ndata: ${base64UrlEncode(coseBytes)}\n\n`;
    const bytes = new TextEncoder().encode(ssePayload);
    let delivered = 0;
    for (const cb of set) {
      try {
        cb(bytes);
        delivered++;
      } catch {
        // Listener closed
      }
    }
    return delivered;
  }
}

export async function dispatchZeroKnowledgeNotifications(
  subscriptions: NotificationSubscriptionRecord[],
  event: ZeroKnowledgeNotificationEvent,
  options: {
    fetchImpl?: FetchLike;
    vapid?: VapidConfig;
    streamHub?: NotificationStreamHub;
    allowedHosts?: ReadonlySet<string>;
    agilityPolicy?: AgilityPolicy;
  } = {},
): Promise<{ attempted: number; delivered: number }> {
  const fetchImpl = options.fetchImpl ?? fetch;
  let attempted = 0;
  let delivered = 0;

  if (options.streamHub) {
    const streamCount = options.streamHub.publish(event);
    delivered += streamCount;
  }

  const eventId = `${event.recipient_bucket.slice(0, 12)}-${event.timestamp_ms}`;
  const cloudEvent = {
    specversion: '1.0',
    id: eventId,
    source: event.relay_url,
    type: event.type,
    time: new Date(event.timestamp_ms).toISOString(),
    datacontenttype: 'application/json',
    data: {
      recipient_bucket: event.recipient_bucket,
      envelope_ids: event.envelope_ids,
      timestamp_ms: event.timestamp_ms,
      ...(event.receipt_type ? { receipt_type: event.receipt_type } : {}),
    },
  };

  await Promise.all(
    subscriptions.map(async (sub) => {
      if (!isAllowedNotificationEndpoint(sub.endpoint, options.allowedHosts)) return;
      attempted++;
      const request = { method: 'POST', redirect: 'error', signal: AbortSignal.timeout(5_000) } as const;
      try {
        if (sub.channel === 'webhook' || sub.channel === 'email_gateway') {
          const body = JSON.stringify(cloudEvent);
          const headers: Record<string, string> = {
            'content-type': 'application/cloudevents+json; charset=utf-8',
          };
          if (sub.webhook_secret) {
            headers['x-sorane-signature-256'] = await signWebhookHmac(
              sub.webhook_secret,
              body,
              sub.webhook_hmac_alg ?? HASH_ALG_SHA256,
              options.agilityPolicy,
            );
          }
          const res = await fetchImpl(sub.endpoint, { ...request, headers, body });
          if (res.ok) delivered++;
          await res.body?.cancel();
          return;
        }
        if (sub.channel === 'web_push') {
          const headers: Record<string, string> = {
            ttl: '86400',
            urgency: 'high',
          };
          if (options.vapid) {
            headers['authorization'] = await createVapidAuthHeader(sub.endpoint, options.vapid, event.timestamp_ms);
          }
          // Zero-knowledge trigger: no plaintext metadata sent in push payload.
          const res = await fetchImpl(sub.endpoint, { ...request, headers });
          if (res.ok) delivered++;
          await res.body?.cancel();
        }
      } catch {
        // Best-effort delivery; client polling / stream remains authoritative.
      }
    }),
  );

  return { attempted, delivered };
}
