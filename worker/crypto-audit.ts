// SPDX-License-Identifier: MIT OR Apache-2.0
// Zero-knowledge live cryptography audit logger and posture summarizer (DS-5x1 CA-GOV-04, CA-INV-04).
// Records only algorithm telemetry, policy outcomes, and error codes — never plaintext, filenames, or secret keys.

export type CryptoAuditEventKind =
  | 'manifest_put'
  | 'manifest_succeed'
  | 'challenge_auth'
  | 'oidc_bind'
  | 'vc_bind'
  | 'oid4vp_gate'
  | 'submit'
  | 'blob_put'
  | 'blob_delete';

export interface CryptoAuditEvent {
  ts: number;
  event: CryptoAuditEventKind;
  outcome: 'allowed' | 'denied';
  profile: string;
  alg?: string;
  error_code?: string;
  bucket_prefix?: string;
}

export interface CryptoAuditSummary {
  total_events: number;
  allowed: number;
  denied: number;
  pqc_events: number;
  classical_events: number;
  classical_ratio: number;
  by_alg: Record<string, number>;
  by_event: Record<string, { allowed: number; denied: number }>;
  by_error: Record<string, number>;
}

export interface CryptoAuditCollector {
  record(ev: CryptoAuditEvent): void;
  listEvents(): CryptoAuditEvent[];
  summarize(): CryptoAuditSummary;
  toJsonl(): string;
}

const PQC_OR_QUANTUM_SAFE_ALGS = new Set([
  'ML-DSA-65',
  'ML-DSA-87',
  'X-Wing',
  'ML-KEM-1024',
  'SLH-DSA-SHA2-128f',
  'SLH-DSA-SHAKE-128f',
  'SLH-DSA-SHA2-256f',
  'SLH-DSA-SHAKE-256f',
  'FN-DSA-512',
  'AES-256-GCM',
  'Camellia-256-GCM',
  'ChaCha20-Poly1305',
]);

export function isPqcAlgorithmName(alg: string): boolean {
  return PQC_OR_QUANTUM_SAFE_ALGS.has(alg);
}

export function extractAlgFromDidJwk(did?: string): string | undefined {
  if (!did || !did.startsWith('did:jwk:')) return undefined;
  try {
    const b64 = did.slice('did:jwk:'.length);
    const pad = '='.repeat((4 - (b64.length % 4)) % 4);
    const jsonStr = new TextDecoder().decode(
      Uint8Array.from(atob((b64 + pad).replaceAll('-', '+').replaceAll('_', '/')), (c) => c.charCodeAt(0)),
    );
    const jwk = JSON.parse(jsonStr) as { kty?: string; crv?: string; alg?: string };
    if (typeof jwk.alg === 'string' && jwk.alg) return jwk.alg;
    if (jwk.kty === 'EC' && jwk.crv === 'P-256') return 'ES256';
    if (jwk.kty === 'RSA') return 'RS256';
  } catch {
    // ignore malformed DID
  }
  return undefined;
}

export function createMemoryCryptoAuditCollector(maxEvents = 2000): CryptoAuditCollector {
  const capacity = Math.max(1, Math.floor(maxEvents));
  const events: CryptoAuditEvent[] = [];

  return {
    record(ev) {
      const alg = ev.alg?.trim();
      const errorCode = ev.error_code?.trim();
      const sanitized: CryptoAuditEvent = {
        ts: ev.ts,
        event: ev.event,
        outcome: ev.outcome,
        profile: ev.profile || 'compat-default',
        ...(alg ? { alg } : {}),
        ...(errorCode ? { error_code: errorCode } : {}),
        ...(ev.bucket_prefix ? { bucket_prefix: Array.from(ev.bucket_prefix).slice(0, 12).join('') } : {}),
      };
      if (events.length >= capacity) {
        events.shift();
      }
      events.push(sanitized);
    },
    listEvents() {
      return [...events];
    },
    summarize() {
      let allowed = 0;
      let denied = 0;
      let pqcEvents = 0;
      let classicalEvents = 0;
      const byAlg: Record<string, number> = {};
      const byEvent: Record<string, { allowed: number; denied: number }> = {};
      const byError: Record<string, number> = {};

      for (const ev of events) {
        if (ev.outcome === 'allowed') allowed++;
        else denied++;

        if (ev.alg) {
          byAlg[ev.alg] = (byAlg[ev.alg] ?? 0) + 1;
          if (isPqcAlgorithmName(ev.alg)) pqcEvents++;
          else classicalEvents++;
        }

        const slot = byEvent[ev.event] ?? { allowed: 0, denied: 0 };
        if (ev.outcome === 'allowed') slot.allowed++;
        else slot.denied++;
        byEvent[ev.event] = slot;

        if (ev.error_code) {
          byError[ev.error_code] = (byError[ev.error_code] ?? 0) + 1;
        }
      }

      const totalAlgEvents = pqcEvents + classicalEvents;
      const classicalRatio = totalAlgEvents > 0
        ? Number((classicalEvents / totalAlgEvents).toFixed(4))
        : 0;

      return {
        total_events: events.length,
        allowed,
        denied,
        pqc_events: pqcEvents,
        classical_events: classicalEvents,
        classical_ratio: classicalRatio,
        by_alg: byAlg,
        by_event: byEvent,
        by_error: byError,
      };
    },
    toJsonl() {
      return events.map((ev) => JSON.stringify(ev)).join('\n') + (events.length > 0 ? '\n' : '');
    },
  };
}

// Same bounded window as the Rust SQLite relay. The persistent record omits
// recipient prefixes and accepts only short operational labels.
export const auditWindowMs = 30 * 86_400_000;
export const auditCapacity = 2000;
export function auditRecord(ev: CryptoAuditEvent): CryptoAuditEvent {
  const label = (s: string) => /^[a-zA-Z0-9._:-]{1,64}$/.test(s) ? s : 'unknown';
  return {
    ts: ev.ts, event: ev.event, outcome: ev.outcome, profile: label(ev.profile),
    ...(ev.alg ? { alg: label(ev.alg) } : {}),
    ...(ev.error_code ? { error_code: label(ev.error_code) } : {}),
  };
}

export function createAuditJournal(
  execute: (query: string, ...args: (string | number)[]) => void,
  rows: (query: string, cutoff: number) => { payload: string }[],
) {
  execute('CREATE TABLE IF NOT EXISTS crypto_audit (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL)');
  execute('CREATE INDEX IF NOT EXISTS crypto_audit_ts ON crypto_audit(ts)');
  return {
    append(events: CryptoAuditEvent[], now = Date.now()) {
      for (const event of events) {
        execute('INSERT INTO crypto_audit(ts,payload) VALUES(?,?)', event.ts, JSON.stringify(auditRecord(event)));
      }
      execute('DELETE FROM crypto_audit WHERE ts < ?', now - auditWindowMs);
      execute('DELETE FROM crypto_audit WHERE id <= (SELECT MAX(id) FROM crypto_audit) - ?', auditCapacity);
    },
    read(now = Date.now()): CryptoAuditEvent[] {
      return rows('SELECT payload FROM crypto_audit WHERE ts >= ? ORDER BY id', now - auditWindowMs)
        .map(row => JSON.parse(row.payload) as CryptoAuditEvent);
    },
  };
}
