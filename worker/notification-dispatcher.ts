// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-knowledge notification dispatcher for Distributed Document Delivery v2:
// - CloudEvents v1.0 Webhook (with optional HMAC-SHA256 signature)
// - Web Push (RFC 8030 / VAPID ES256 JWT)
// - Email gateway trigger (zero-knowledge wake-up only)
// - Real-time SSE stream hub (Web Standard ReadableStream)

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

async function signWebhookHmac(secret: string, body: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return `sha256=${toHex(new Uint8Array(sig))}`;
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
            headers['x-sorane-signature-256'] = await signWebhookHmac(sub.webhook_secret, body);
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
