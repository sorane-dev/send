// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecodeBytes } from '../protocol/delivery-verify.js';
import { type JwkKeyEntry, verifyJwtSignature } from './oidc-provider.js';
import { BodyTooLargeError, readBody } from './request-body.js';

export const SSF_PUSH_PATH = '/api/delivery/v1/ssf/push';
const ACCOUNT_DISABLED = 'https://schemas.openid.net/secevent/risc/event-type/account-disabled';
const ACCOUNT_ENABLED = 'https://schemas.openid.net/secevent/risc/event-type/account-enabled';
const STREAM_VERIFICATION = 'https://schemas.openid.net/secevent/ssf/event-type/verification';

export interface SsfReceiverConfig {
  issuer: string;
  audience: string;
  keys: JwkKeyEntry[];
  streamId?: string;
  verificationState?: string;
}

export interface OidcAccountSignal {
  issuedAt: number;
  disabled: boolean;
}

export interface OidcAccountSignalStore {
  getOidcAccountSignal(issuer: string, subject: string): Promise<OidcAccountSignal | undefined>;
  recordOidcAccountSignal(issuer: string, subject: string, next: OidcAccountSignal): Promise<void>;
}

export function accountSignalTakesPrecedence(next: OidcAccountSignal, current?: OidcAccountSignal): boolean {
  return !current || next.issuedAt > current.issuedAt
    || (next.issuedAt === current.issuedAt && next.disabled && !current.disabled);
}

function object(value: unknown): Record<string, unknown> | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined;
}

export function parseSsfReceiverConfig(raw: unknown): SsfReceiverConfig | undefined {
  if (typeof raw !== 'string') return undefined;
  try {
    const config = object(JSON.parse(raw));
    if (!config || typeof config.issuer !== 'string' || typeof config.audience !== 'string' || !config.audience.trim()) return undefined;
    const issuer = new URL(config.issuer);
    if (issuer.protocol !== 'https:' || issuer.username || issuer.password || issuer.hash || issuer.search) return undefined;
    const keys = object(config.jwks)?.keys;
    if (!Array.isArray(keys) || keys.length === 0 || keys.length > 16 || keys.some((key) => !object(key))) return undefined;
    const { stream_id: streamId, verification_state: verificationState } = config;
    if (streamId !== undefined && !isEventIdentifier(streamId)) return undefined;
    if (verificationState !== undefined && (!streamId || !isEventIdentifier(verificationState))) return undefined;
    return { issuer: config.issuer, audience: config.audience, keys, streamId, verificationState };
  } catch {
    return undefined;
  }
}

const SET_ERRORS = {
  invalid_request: 'The request is not a valid Security Event Token delivery.',
  invalid_issuer: 'The token issuer is not trusted by this receiver.',
  invalid_audience: 'The token does not name this receiver as an audience.',
  invalid_key: 'The token signature could not be verified with a trusted key.',
  invalid_state: 'The stream verification state does not match the expected value.',
};

function isEventIdentifier(value: unknown): value is string {
  return typeof value === 'string' && /^[\x21-\x7e]{1,255}$/.test(value);
}

function setError(err: keyof typeof SET_ERRORS, status = 400): Response {
  return Response.json({ err, description: SET_ERRORS[err] }, {
    status, headers: { 'cache-control': 'no-store', 'content-language': 'en' },
  });
}

export async function receiveSsfPush(
  request: Request, config: SsfReceiverConfig, store: OidcAccountSignalStore, nowSec: number,
): Promise<Response> {
  if (request.headers.get('content-type')?.split(';', 1)[0].trim().toLowerCase() !== 'application/secevent+jwt') {
    return setError('invalid_request', 415);
  }
  let header: Record<string, unknown> | undefined;
  let claims: Record<string, unknown> | undefined;
  let parts: string[];
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
    parts = decoder.decode(await readBody(request, 16 * 1024)).split('.');
    if (parts.length !== 3 || parts.some((part) => !/^[A-Za-z0-9_-]+$/.test(part))) return setError('invalid_request');
    header = object(JSON.parse(decoder.decode(base64UrlDecodeBytes(parts[0]))));
    claims = object(JSON.parse(decoder.decode(base64UrlDecodeBytes(parts[1]))));
  } catch (error) {
    return setError('invalid_request', error instanceof BodyTooLargeError ? 413 : 400);
  }
  if (!header || (header.typ !== 'secevent+jwt' && header.typ !== 'application/secevent+jwt')
    || (header.alg !== 'RS256' && header.alg !== 'ES256') || 'crit' in header || 'b64' in header
    || (header.kid !== undefined && (typeof header.kid !== 'string' || !header.kid))) return setError('invalid_request');
  if (!claims || 'exp' in claims || 'sub' in claims || typeof claims.jti !== 'string' || !claims.jti
    || typeof claims.iat !== 'number' || !Number.isSafeInteger(claims.iat) || claims.iat < 0
    || claims.iat > nowSec + 60) return setError('invalid_request');
  if (claims.iss !== config.issuer) return setError('invalid_issuer');
  const aud = claims.aud;
  if (aud !== config.audience && !(Array.isArray(aud) && aud.every((item) => typeof item === 'string') && aud.includes(config.audience))) {
    return setError('invalid_audience');
  }

  const alg = header.alg;
  const kid = header.kid;
  const keys = config.keys.filter((key) => (key.use === undefined || key.use === 'sig')
    && (key.alg === undefined || key.alg === alg) && (kid === undefined || key.kid === kid)
    && (alg === 'RS256' ? key.kty === 'RSA' : key.kty === 'EC' && key.crv === 'P-256'));
  if (keys.length === 0 || (kid === undefined && keys.length !== 1)) return setError('invalid_key');
  try {
    await verifyJwtSignature(`${parts[0]}.${parts[1]}`, parts[2], { alg, kid }, { keys });
  } catch {
    return setError('invalid_key');
  }

  const events = object(claims.events);
  const subject = object(claims.sub_id);
  if (!events || Object.keys(events).length === 0 || Object.values(events).some((event) => !object(event))
    || typeof subject?.format !== 'string' || !subject.format) return setError('invalid_request');
  const verification = object(events[STREAM_VERIFICATION]);
  if (verification) {
    if (subject.format !== 'opaque' || !isEventIdentifier(subject.id)
      || (config.streamId !== undefined && config.streamId !== subject.id)) return setError('invalid_request');
    // A transmitter-initiated verification carries no state. An echoed state
    // must match the configured request when the receiver is bound to a stream.
    if (verification.state !== undefined && (!isEventIdentifier(verification.state)
      || (config.streamId !== undefined && verification.state !== config.verificationState))) return setError('invalid_state');
  }
  const disabled = Object.hasOwn(events, ACCOUNT_DISABLED);
  const enabled = Object.hasOwn(events, ACCOUNT_ENABLED);
  if (disabled || enabled) {
    if ((disabled && enabled) || subject.format !== 'iss_sub' || subject.iss !== config.issuer
      || !isEventIdentifier(subject.sub)) return setError('invalid_request');
    await store.recordOidcAccountSignal(config.issuer, subject.sub, { issuedAt: claims.iat, disabled });
  }
  return new Response(null, { status: 202, headers: { 'cache-control': 'no-store' } });
}
