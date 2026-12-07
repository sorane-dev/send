// SPDX-License-Identifier: MIT OR Apache-2.0
import { readJsonObject } from '../../worker/request-body.js';

export const RISC_ACCOUNT_EVENTS = ['account-disabled', 'account-enabled']
  .map((event) => `https://schemas.openid.net/secevent/risc/event-type/${event}`);

function httpsUrl(raw) {
  if (typeof raw !== 'string') throw new Error('Missing HTTPS URL');
  const url = new URL(raw);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) {
    throw new Error('Expected an HTTPS URL without credentials, query, or fragment');
  }
  return url;
}

const READ_SCOPE = 'ssf.read';
const MANAGE_SCOPE = 'ssf.manage';

function clientCredentialsTokens({ tokenEndpoint, clientId, clientSecret }, fetcher) {
  const url = httpsUrl(tokenEndpoint);
  if (!clientId || !clientSecret) throw new Error('SSF client ID and secret are required');
  const basicPart = (value) => new URLSearchParams({ v: value }).toString().slice(2);
  const basic = btoa(`${basicPart(clientId)}:${basicPart(clientSecret)}`);
  const tokens = new Map();

  return async (scope, rejectedToken) => {
    const cached = tokens.get(scope);
    if (cached && cached.token !== rejectedToken && Date.now() < cached.expiresAt) return cached.token;
    const requestedAt = Date.now();
    const response = await fetcher(url, {
      method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(8000),
      headers: { accept: 'application/json', authorization: `Basic ${basic}` },
      body: new URLSearchParams({ grant_type: 'client_credentials', scope }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`SSF token endpoint returned HTTP ${response.status}`);
    }
    const issued = await readJsonObject(response, 64 * 1024);
    const token = issued?.access_token;
    if (typeof token !== 'string' || !/^[A-Za-z0-9._~+/-]+=*$/.test(token)
      || typeof issued.token_type !== 'string' || issued.token_type.toLowerCase() !== 'bearer' || issued.error !== undefined) {
      throw new Error('Invalid SSF token response');
    }
    if (issued.scope !== undefined) {
      const granted = typeof issued.scope === 'string' ? issued.scope.split(' ') : [];
      if (!granted.includes(scope) && !(scope === READ_SCOPE && granted.includes(MANAGE_SCOPE))) {
        throw new Error('SSF access token lacks the requested scope');
      }
    }
    const lifetime = issued.expires_in;
    if (lifetime !== undefined && (!Number.isSafeInteger(lifetime) || lifetime <= 0)) {
      throw new Error('Invalid SSF access token lifetime');
    }
    if (lifetime !== undefined) tokens.set(scope, { token, expiresAt: requestedAt + (lifetime - 1) * 1000 });
    return token;
  };
}

export async function connectSsfTransmitter({ issuer, metadataUrl, audience, token, credentials }, fetcher = fetch) {
  const { origin } = httpsUrl(issuer);
  if (!audience || Boolean(token) === Boolean(credentials)) {
    throw new Error('An SSF audience and either a management token or OAuth client credentials are required');
  }
  const getToken = credentials ? clientCredentialsTokens(credentials, fetcher) : () => token;
  const endpoint = (raw) => {
    const url = httpsUrl(raw);
    if (url.origin !== origin) throw new Error('SSF endpoint does not belong to the configured issuer origin');
    return url;
  };
  const call = async (url, method = 'GET', body, scope = method === 'GET' ? READ_SCOPE : MANAGE_SCOPE) => {
    const send = (bearer) => fetcher(url, {
      method, redirect: 'manual', signal: AbortSignal.timeout(8000),
      headers: {
        accept: 'application/json',
        ...(bearer ? { authorization: `Bearer ${bearer}` } : {}),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const bearer = scope && await getToken(scope);
    let result = await send(bearer);
    if (credentials && bearer && result.status === 401
      && /\bBearer\s+[^\r\n]*\berror\s*=\s*"?invalid_token\b/i.test(result.headers.get('www-authenticate') ?? '')) {
      await result.body?.cancel();
      result = await send(await getToken(scope, bearer));
    }
    if (!result.ok) {
      await result.body?.cancel();
      throw new Error(`${method} ${url.pathname} returned HTTP ${result.status}`);
    }
    return result;
  };
  const json = async (...args) => {
    const value = await readJsonObject(await call(...args), 64 * 1024);
    if (!value) throw new Error('Invalid SSF JSON response');
    return value;
  };
  const metadata = await json(endpoint(metadataUrl ?? `${issuer.replace(/\/$/, '')}/.well-known/ssf-configuration`), 'GET', undefined, null);
  if (metadata.issuer !== issuer) throw new Error('SSF discovery issuer mismatch');
  const configurationEndpoint = endpoint(metadata.configuration_endpoint);
  const verificationEndpoint = endpoint(metadata.verification_endpoint);
  const jwksEndpoint = endpoint(metadata.jwks_uri);
  const streamUrl = (id, url = configurationEndpoint) => {
    if (typeof id !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(id)) throw new Error('Invalid SSF stream ID');
    const target = new URL(url);
    target.searchParams.set('stream_id', id);
    return target;
  };
  const validate = (stream) => {
    streamUrl(stream.stream_id);
    if (stream.iss !== issuer) throw new Error('SSF stream issuer mismatch');
    if (stream.aud !== audience && !(Array.isArray(stream.aud) && stream.aud.includes(audience))) {
      throw new Error('SSF stream audience mismatch');
    }
    return stream;
  };
  const read = async (id) => {
    const stream = validate(await json(streamUrl(id)));
    if (stream.stream_id !== id) throw new Error('SSF stream ID mismatch');
    return stream;
  };
  const remove = async (id) => { await call(streamUrl(id), 'DELETE'); };
  return {
    issuer, audience,
    keys: () => json(jwksEndpoint, 'GET', undefined, null),
    async create(pushEndpoint, events = RISC_ACCOUNT_EVENTS) {
      const stream = await json(configurationEndpoint, 'POST', {
        delivery: { method: 'urn:ietf:rfc:8935', endpoint_url: httpsUrl(pushEndpoint).href },
        events_requested: events,
      });
      try {
        return validate(stream);
      } catch (error) {
        await remove(stream.stream_id).catch(() => {});
        throw error;
      }
    },
    read,
    status: async (id) => json(streamUrl(id, endpoint(metadata.status_endpoint))),
    async verify(id, state) {
      if (typeof state !== 'string' || !/^[\x21-\x7e]{1,255}$/.test(state)) throw new Error('Invalid SSF verification state');
      await read(id);
      await call(verificationEndpoint, 'POST', { stream_id: id, state });
    },
    remove,
  };
}
