// SPDX-License-Identifier: MIT OR Apache-2.0
import { realpathSync } from 'node:fs';
import { isAbsolute, relative, sep } from 'node:path';
import { BodyTooLargeError, readJsonObject } from '../worker/request-body.js';
import { createSendMcpHandler, type JsonRpcRequest, type SendMcpOptions } from './server.js';

const PROTOCOL_VERSION = '2026-07-28';
const VERSION_META = 'io.modelcontextprotocol/protocolVersion';
const RESOURCE_SCOPE = 'send:mcp';
const MAX_JSON_BYTES = 128 * 1024;
const RESPONSE_HEADERS = { 'cache-control': 'no-store' };
const METHODS_WITH_NAME = new Map([
  ['tools/call', 'name'], ['prompts/get', 'name'], ['resources/read', 'uri'],
]);

export interface McpHttpOptions {
  resource: string;
  authorizationServer: string;
  introspectionEndpoint: string;
  introspectionClientId: string;
  introspectionClientSecret: string;
  grants: { subject: string; clientId: string; profile: string; fileRoot: string; allowedScopes?: string[] }[];
  baseDir: string;
  fetchImpl?: typeof fetch;
  relayFetch?: SendMcpOptions['fetchImpl'];
  deliveryAuthzen?: SendMcpOptions['deliveryAuthzen'];
}

function httpsUrl(value: string): URL {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash || url.search) {
    throw new Error('MCP OAuth URLs must use HTTPS without credentials or query strings');
  }
  return url;
}

function headerNameValue(value: string | null): string | null {
  if (value === null) return null;
  if (!value.startsWith('=?base64?') || !value.endsWith('?=')) {
    return /^[\x20-\x7e\t]+$/.test(value) ? value : null;
  }
  const encoded = value.slice(9, -2);
  const bytes = Buffer.from(encoded, 'base64');
  if (bytes.toString('base64') !== encoded) return null;
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

export function createMcpHttpHandler(options: McpHttpOptions): (req: Request) => Promise<Response> {
  const resource = httpsUrl(options.resource);
  httpsUrl(options.authorizationServer);
  const introspection = httpsUrl(options.introspectionEndpoint);
  const metadata = new URL('/.well-known/oauth-protected-resource' + resource.pathname, resource.origin);
  if (resource.pathname === '/' || !options.introspectionClientId || !options.introspectionClientSecret
    || !options.grants.length || !isAbsolute(options.baseDir)) {
    throw new Error('Configure a resource path, introspection credentials, an absolute profile directory and OAuth grants');
  }
  const grantKey = (subject: string, id: string) => JSON.stringify([subject, id]);
  const handlers = new Map<string, { handler: ReturnType<typeof createSendMcpHandler>; allowedScopes?: string[] }>();
  const profiles = new Map<string, { handler: ReturnType<typeof createSendMcpHandler>; fileRoot: string }>();
  const profileRoot = realpathSync(options.baseDir);
  const contains = (root: string, file: string) => {
    const child = relative(root, file);
    return child === '' || (child !== '..' && !child.startsWith('..' + sep) && !isAbsolute(child));
  };
  for (const grant of options.grants) {
    if (!grant.subject || !grant.clientId || !grant.profile || !isAbsolute(grant.fileRoot)) {
      throw new Error('Each OAuth grant requires a subject, client ID, profile and absolute sandbox path');
    }
    const key = grantKey(grant.subject, grant.clientId);
    if (handlers.has(key)) throw new Error('Duplicate OAuth subject and client ID');
    const fileRoot = realpathSync(grant.fileRoot);
    if (contains(profileRoot, fileRoot) || contains(fileRoot, profileRoot)) {
      throw new Error('MCP file sandbox must be outside the profile directory');
    }
    const existing = profiles.get(grant.profile);
    if (existing && existing.fileRoot !== fileRoot) throw new Error('Configure one sandbox per MCP profile');
    const handler = existing?.handler ?? createSendMcpHandler({
      profileName: grant.profile, fileRoot, baseDir: profileRoot,
      ...(options.relayFetch ? { fetchImpl: options.relayFetch } : {}),
      ...(options.deliveryAuthzen ? { deliveryAuthzen: options.deliveryAuthzen } : {}),
    });
    profiles.set(grant.profile, { handler, fileRoot });
    handlers.set(key, {
      handler,
      ...(grant.allowedScopes ? { allowedScopes: [...grant.allowedScopes] } : {}),
    });
  }
  const encodeOAuth = (value: string) => new URLSearchParams({ v: value }).toString().slice(2);
  const credential = Buffer.from(
    encodeOAuth(options.introspectionClientId) + ':' + encodeOAuth(options.introspectionClientSecret),
  ).toString('base64');
  const fetchImpl = options.fetchImpl ?? fetch;
  const challenge = (status: number, error?: string) => new Response(null, { status, headers: {
    ...RESPONSE_HEADERS,
    'www-authenticate': `Bearer resource_metadata="${metadata.href}"`
      + (error ? `, error="${error}"` : '')
      + (status === 403 ? `, scope="${RESOURCE_SCOPE}"` : ''),
  } });
  return async (request) => {
    const path = new URL(request.url).pathname;
    const origin = request.headers.get('origin');
    if (origin && origin !== resource.origin) return new Response(null, { status: 403, headers: RESPONSE_HEADERS });
    if (path === metadata.pathname && request.method === 'GET') {
      return Response.json({
        resource: resource.href,
        authorization_servers: [options.authorizationServer],
        scopes_supported: [RESOURCE_SCOPE],
        bearer_methods_supported: ['header'],
      }, { headers: RESPONSE_HEADERS });
    }
    if (path !== resource.pathname) return new Response(null, { status: 404 });
    if (request.method !== 'POST') return new Response(null, { status: 405, headers: { allow: 'POST' } });
    const provided = request.headers.get('authorization')?.match(/^Bearer ([A-Za-z0-9._~+/-]+=*)$/i)?.[1];
    if (!provided || provided.length > 8192) return challenge(401);

    let token: Awaited<ReturnType<typeof readJsonObject>>;
    try {
      const checked = await fetchImpl(introspection, {
        method: 'POST',
        headers: { authorization: `Basic ${credential}`, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token: provided, token_type_hint: 'access_token' }),
        redirect: 'error', signal: AbortSignal.timeout(5000),
      });
      if (!checked.ok) throw new Error('Introspection unavailable');
      token = await readJsonObject(checked, 64 * 1024);
    } catch {
      return new Response(null, { status: 503, headers: RESPONSE_HEADERS });
    }
    const now = Math.floor(Date.now() / 1000);
    const audience = Array.isArray(token?.aud) ? token.aud : [token?.aud];
    if (token?.active !== true || !audience.includes(resource.href)
      || (token.iss !== undefined && token.iss !== options.authorizationServer)
      || typeof token.exp !== 'number' || !Number.isSafeInteger(token.exp) || token.exp <= now
      || (token.nbf !== undefined && (typeof token.nbf !== 'number' || token.nbf > now))
      || typeof token.sub !== 'string' || typeof token.client_id !== 'string') {
      return challenge(401, 'invalid_token');
    }
    const entry = handlers.get(grantKey(token.sub, token.client_id));
    const tokenScopes = typeof token.scope === 'string' ? token.scope.split(/\s+/).filter(Boolean) : [];
    if (!entry || !tokenScopes.includes(RESOURCE_SCOPE)) {
      return challenge(403, 'insufficient_scope');
    }
    // Lean theorem `mcp_http_double_attenuation`: intersect fine-grained OAuth token scopes
    // and optional grant-level scope ceilings with the Profile E AgentDelegationCredential.
    const tokenFineScopes = tokenScopes.filter((s) => s !== RESOURCE_SCOPE && s.includes(':'));
    let effectiveOAuthScopes: string[] | undefined;
    if (tokenFineScopes.length > 0 && entry.allowedScopes) {
      const grantSet = new Set(entry.allowedScopes);
      effectiveOAuthScopes = tokenFineScopes.filter((s) => grantSet.has(s));
    } else if (tokenFineScopes.length > 0) {
      effectiveOAuthScopes = tokenFineScopes;
    } else if (entry.allowedScopes) {
      effectiveOAuthScopes = entry.allowedScopes;
    }
    if (request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json') {
      return new Response(null, { status: 415, headers: RESPONSE_HEADERS });
    }
    let body: Awaited<ReturnType<typeof readJsonObject>>;
    try {
      body = await readJsonObject(request, MAX_JSON_BYTES);
    } catch (err) {
      if (err instanceof BodyTooLargeError) return new Response(null, { status: 413, headers: RESPONSE_HEADERS });
      throw err;
    }
    const id = typeof body?.id === 'string' || Number.isSafeInteger(body?.id) ? body?.id : null;
    const error = (code: number, message: string, data?: unknown) => Response.json({
      jsonrpc: '2.0', id, error: { code, message, ...(data ? { data } : {}) },
    }, { status: 400, headers: RESPONSE_HEADERS });
    if (body?.jsonrpc !== '2.0' || typeof body.method !== 'string' || id === null) {
      return error(-32600, 'Invalid JSON-RPC request');
    }
    const params = body.params as JsonRpcRequest['params'];
    const meta = params?._meta as Record<string, unknown> | undefined;
    const version = request.headers.get('mcp-protocol-version');
    const nameKey = METHODS_WITH_NAME.get(body.method);
    if (!version || version !== meta?.[VERSION_META] || request.headers.get('mcp-method') !== body.method
      || (nameKey && (typeof params?.[nameKey] !== 'string'
        || headerNameValue(request.headers.get('mcp-name')) !== params?.[nameKey]))) {
      return error(-32020, 'Required MCP headers must match the request body');
    }
    if (version !== PROTOCOL_VERSION) {
      return error(-32022, 'Unsupported protocol version', { supported: [PROTOCOL_VERSION], requested: version });
    }
    const reply = await entry.handler.handleMessage(
      body as unknown as JsonRpcRequest,
      {
        ...(effectiveOAuthScopes ? { allowedScopes: effectiveOAuthScopes } : {}),
        caller: { issuer: options.authorizationServer, subject: token.sub, clientId: token.client_id },
      },
    );
    if (!reply) return new Response(null, { status: 202, headers: RESPONSE_HEADERS });
    const result = body.method === 'server/discover' && reply.result
      ? { ...reply, result: { ...reply.result, supportedVersions: [PROTOCOL_VERSION] } }
      : reply;
    return Response.json(result, { status: reply.error?.code === -32601 ? 404 : 200, headers: RESPONSE_HEADERS });
  };
}
