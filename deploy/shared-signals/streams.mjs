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

export async function connectSsfTransmitter({ issuer, metadataUrl, audience, token }, fetcher = fetch) {
  const { origin } = httpsUrl(issuer);
  if (!audience || !token) throw new Error('An SSF audience and management token are required');
  const endpoint = (raw) => {
    const url = httpsUrl(raw);
    if (url.origin !== origin) throw new Error('SSF endpoint does not belong to the configured issuer origin');
    return url;
  };
  const call = async (url, method = 'GET', body, sendToken = true) => {
    const result = await fetcher(url, {
      method, redirect: 'manual', signal: AbortSignal.timeout(8000),
      headers: {
        accept: 'application/json',
        ...(sendToken ? { authorization: `Bearer ${token}` } : {}),
        ...(body === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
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
  const metadata = await json(endpoint(metadataUrl ?? `${issuer.replace(/\/$/, '')}/.well-known/ssf-configuration`), 'GET', undefined, false);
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
    keys: () => json(jwksEndpoint, 'GET', undefined, false),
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
