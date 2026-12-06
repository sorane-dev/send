// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash, createPrivateKey, randomBytes, sign, timingSafeEqual, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { pathToFileURL } from 'node:url';
import { inflateSync } from 'node:zlib';
import {
  buildOid4vpRedirectTranscript,
  buildStrictDcqlQuery,
  decodeMdocCborExact,
  decryptJweCompactEcdhEs,
  extractX5chainFromDeviceResponse,
  generateEphemeralP256JweKey,
  mdocAuthorityKeyIdentifier,
  verifyMdocDeviceResponseStrict,
  verifyMdocStatusCwt,
  verifyX5chainAndExtractLeafP256Jwk,
} from '../../protocol/oid4vp-mdoc.js';

const ttlSeconds = 300;
const maxSessions = 128;
const maxMessageBytes = 256 * 1024;
const queryId = 'mdl';
const docType = 'org.iso.18013.5.1.mDL';
const claims = [{ namespace: 'org.iso.18013.5.1', claim_name: 'family_name' }];
const sha256 = (input) => createHash('sha256').update(input).digest();
const randomId = () => randomBytes(32).toString('base64url');
const encodeJson = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

function certsFromPem(pem) {
  return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [])
    .map((entry) => new X509Certificate(entry));
}

function b64url(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) throw new Error('Invalid base64url');
  const bytes = Buffer.from(value, 'base64url');
  if (bytes.toString('base64url') !== value) throw new Error('Non-canonical base64url');
  return bytes;
}

function httpsOrigin(value) {
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.href !== url.origin + '/') throw new Error('Expected HTTPS origin');
  return url.origin;
}

async function readBytes(stream, limit) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stream.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > limit) throw new Error('Body too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function readForm(req, limit) {
  if (req.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/x-www-form-urlencoded') {
    throw new Error('Expected form body');
  }
  return new URLSearchParams(new TextDecoder('utf-8', { fatal: true }).decode(await readBytes(req, limit)));
}

function fetchStatus(uri, type, allowedOrigins, ca) {
  const url = new URL(uri);
  if (!allowedOrigins.has(url.origin) || url.username || url.password || url.hash) {
    throw new Error('Status URL outside configured origins');
  }
  // No redirects, cookies, or proxy settings. Trust comes from operator-configured origins and CA.
  return new Promise((resolve, reject) => {
    const req = request(url, {
      ca,
      headers: { accept: type },
      signal: AbortSignal.timeout(5000),
    }, async (res) => {
      try {
        if (res.statusCode !== 200 || res.headers['content-type']?.split(';')[0].trim() !== type) {
          throw new Error('Invalid status list response');
        }
        resolve(await readBytes(res, maxMessageBytes));
      } catch (err) {
        res.destroy();
        reject(err);
      }
    });
    req.on('error', reject);
    req.end();
  });
}

async function verifyStatus(status, iaca, nowSec, statusOrigins, statusCa) {
  if (status === undefined) return;
  const list = status instanceof Map && status.size === 1 && status.get('status_list');
  const identifiers = status instanceof Map && status.size === 1 && status.get('identifier_list');
  const ref = list || identifiers;
  if (!(ref instanceof Map) || typeof ref.get('uri') !== 'string' || ref.has('certificate')) {
    throw new Error('Unsupported mdoc status reference');
  }
  const uri = ref.get('uri');
  const type = list ? 'application/statuslist+cwt' : 'application/identifierlist+cwt';
  const token = await fetchStatus(uri, type, statusOrigins, statusCa);
  const cwt = await verifyMdocStatusCwt(token, type, iaca, nowSec);
  if (cwt.get(2) !== uri || !Number.isSafeInteger(cwt.get(4)) || cwt.get(4) <= nowSec ||
      !Number.isSafeInteger(cwt.get(6)) || cwt.get(6) > nowSec + 30) {
    throw new Error('Invalid status list subject or timestamps');
  }
  if (list) {
    const entries = cwt.get(65533);
    const index = ref.get('idx');
    const bits = entries instanceof Map && entries.get('bits');
    const compressed = entries instanceof Map && entries.get('lst');
    if (!Number.isSafeInteger(index) || index < 0 || ![1, 2, 4, 8].includes(bits) ||
        !(compressed instanceof Uint8Array)) throw new Error('Invalid status list');
    const unpacked = inflateSync(compressed, { maxOutputLength: 1024 * 1024 });
    const byte = Math.floor(index / (8 / bits));
    const shift = (index % (8 / bits)) * bits;
    if (byte >= unpacked.length || ((unpacked[byte] >> shift) & ((1 << bits) - 1)) !== 0) {
      throw new Error('Credential status is not valid');
    }
  } else {
    const entries = cwt.get(65530);
    const ids = entries instanceof Map && entries.get('identifiers');
    const id = ref.get('id');
    if (!(id instanceof Uint8Array) || !(ids instanceof Map)) throw new Error('Invalid identifier list');
    for (const listed of ids.keys()) {
      if (!(listed instanceof Uint8Array) || Buffer.from(id).equals(listed)) {
        throw new Error('Invalid identifier list or revoked credential');
      }
    }
  }
}

export function createVerifier({
  origin, signingKey, signingChainPem, iacaPem, adminToken, statusOrigins = [], statusCa, tls, onReject,
}) {
  origin = httpsOrigin(origin);
  const allowedStatusOrigins = new Set(statusOrigins.map(httpsOrigin));
  if (!adminToken || adminToken.length < 32) throw new Error('Configure an admin token of at least 32 characters');
  const adminDigest = sha256(`Bearer ${adminToken}`);
  const signingChain = certsFromPem(signingChainPem);
  const reader = signingChain[0];
  const key = createPrivateKey(signingKey);
  const now = Date.now();
  if (!reader || reader.ca || !reader.checkPrivateKey(key) || key.asymmetricKeyDetails?.namedCurve !== 'prime256v1' ||
      now < Date.parse(reader.validFrom) || now >= Date.parse(reader.validTo) ||
      signingChain.some((cert) => cert.checkIssued(cert) && cert.verify(cert.publicKey))) {
    throw new Error('Configure a valid CA-issued P-256 signing certificate chain without its trust anchor');
  }
  const clientId = `x509_hash:${sha256(reader.raw).toString('base64url')}`;
  const jarHeader = encodeJson({ alg: 'ES256', typ: 'oauth-authz-req+jwt', x5c: signingChain.map((c) => c.raw.toString('base64')) });
  const iacas = certsFromPem(iacaPem);
  if (!iacas.length || iacas.some((cert) => !cert.ca)) throw new Error('Configure trusted IACA CA certificates');
  const aki = [...new Set(iacas.map((cert) => mdocAuthorityKeyIdentifier(cert.raw)).filter(Boolean))];
  const dcql = JSON.parse(buildStrictDcqlQuery(queryId, docType, claims));
  if (aki.length) dcql.credentials[0].trusted_authorities = [{ type: 'aki', values: aki }];
  const sessions = new Map();

  function issueJar(session, walletNonce) {
    const payload = {
      iss: clientId,
      aud: 'https://self-issued.me/v2',
      client_id: clientId,
      response_uri: session.responseUri,
      response_type: 'vp_token',
      response_mode: 'direct_post.jwt',
      nonce: session.nonce,
      state: session.state,
      iat: session.issued,
      exp: session.expires,
      dcql_query: dcql,
      client_metadata: {
        jwks: { keys: [{ ...session.encryption.publicJwk, use: 'enc', alg: 'ECDH-ES' }] },
        encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        vp_formats_supported: { mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } },
      },
    };
    if (walletNonce !== null) payload.wallet_nonce = walletNonce;
    const input = `${jarHeader}.${encodeJson(payload)}`;
    return `${input}.${sign('sha256', Buffer.from(input), { key, dsaEncoding: 'ieee-p1363' }).toString('base64url')}`;
  }

  async function decryptResponse(session, response) {
    const header = JSON.parse(b64url(response.split('.')[0]).toString('utf8'));
    if (header.kid !== session.encryption.kid || header.crit !== undefined || header.zip !== undefined) {
      throw new Error('Invalid response JWE header');
    }
    const clear = await decryptJweCompactEcdhEs(session.encryption.privateJwk, response);
    const body = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clear));
    if (body?.state !== session.state) throw new Error('Response state mismatch');
    return body;
  }

  async function validatePresentation(session, body) {
    const vp = body?.vp_token;
    if (body.error !== undefined || !vp ||
        Object.keys(vp).length !== 1 || !Array.isArray(vp[queryId]) || vp[queryId].length !== 1) {
      throw new Error('Response DCQL mismatch');
    }
    const cbor = b64url(vp[queryId][0]);
    const deviceResponse = decodeMdocCborExact(cbor);
    if (!(deviceResponse instanceof Map) || deviceResponse.get('version') !== '1.0' ||
        deviceResponse.get('status') !== 0 || deviceResponse.has('documentErrors')) {
      throw new Error('Invalid DeviceResponse');
    }
    const chains = extractX5chainFromDeviceResponse(cbor);
    if (chains.length !== 1 || chains[0].length === 0) throw new Error('Expected a single issuer-signed mdoc');
    const nowSec = Math.floor(Date.now() / 1000);
    let issuer;
    let iaca;
    for (const cert of iacas) {
      issuer = await verifyX5chainAndExtractLeafP256Jwk(chains[0], [cert.raw], nowSec).catch(() => undefined);
      if (issuer) { iaca = cert.raw; break; }
    }
    if (!issuer) throw new Error('Untrusted mdoc issuer');
    const transcript = await buildOid4vpRedirectTranscript(clientId, session.nonce, session.encryption.publicJwk, session.responseUri);
    const [doc] = await verifyMdocDeviceResponseStrict(cbor, transcript, issuer, {
      nowRfc3339: new Date(nowSec * 1000).toISOString(), allowedClaims: claims,
    });
    if (doc.doc_type !== docType || !claims.every((c) =>
      Object.hasOwn(doc.claims[c.namespace] ?? {}, c.claim_name))) throw new Error('DCQL credential or claim missing');
    await verifyStatus(doc.status, iaca, nowSec, allowedStatusOrigins, statusCa);
  }

  const server = createServer({ ...tls, requestTimeout: 12_000, headersTimeout: 8_000 }, async (req, res) => {
    const reply = (code, value, type = 'application/json') => {
      res.writeHead(code, { 'content-type': type, 'cache-control': 'no-store', 'x-content-type-options': 'nosniff', 'referrer-policy': 'no-referrer' });
      res.end(type === 'application/json' ? JSON.stringify(value) : value);
    };
    const nowSec = Math.floor(Date.now() / 1000);
    if (req.url === '/sessions' && req.method === 'POST') {
      if (!timingSafeEqual(sha256(req.headers.authorization ?? ''), adminDigest)) return reply(401, { error: 'unauthorized' });
      for (const [id, entry] of sessions) {
        if (entry.expires <= nowSec) sessions.delete(id);
      }
      if (sessions.size >= maxSessions) return reply(429, { error: 'session_limit' });
      const id = randomId();
      const responseUri = `${origin}/response/${id}`;
      const browserKey = randomId();
      const session = {
        responseUri, expires: nowSec + ttlSeconds, issued: nowSec,
        nonce: randomId(), state: randomId(), result: 'pending',
        browserDigest: sha256(browserKey),
      };
      // Reserve capacity before key generation so concurrent requests share the same limit.
      sessions.set(id, session);
      try {
        session.encryption = await generateEphemeralP256JweKey(randomId());
        const params = new URLSearchParams({
          client_id: clientId, request_uri: `${origin}/request/${id}`, request_uri_method: 'post',
        });
        res.setHeader('set-cookie', `__Host-oid4vp-${id}=${browserKey}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${ttlSeconds}`);
        return reply(201, { authorization_request: `openid4vp://?${params}`, result_uri: `${origin}/result/${id}` });
      } catch {
        sessions.delete(id);
        return reply(500, { error: 'session_creation_failed' });
      }
    }
    const [pathname, query] = (req.url ?? '').split('?');
    const path = /^\/(request|response|result)\/([\w-]{43})$/.exec(pathname);
    const session = path && sessions.get(path[2]);
    if (!session?.encryption || session.expires <= nowSec) return reply(404, { error: 'unknown_session' });
    const route = path[1];
    try {
      if (route === 'request' && ['GET', 'POST'].includes(req.method)) {
        const form = req.method === 'POST' ? await readForm(req, 16 * 1024) : new URLSearchParams();
        const nonce = form.getAll('wallet_nonce');
        if (nonce.length > 1 || nonce.some((v) => !v || v.length > 512)) throw new Error('Invalid wallet_nonce');
        return reply(200, issueJar(session, nonce[0] ?? null), 'application/oauth-authz-req+jwt');
      }
      if (route === 'response' && req.method === 'POST') {
        const form = await readForm(req, maxMessageBytes);
        if (form.getAll('response').length !== 1 || !form.get('response') || session.result !== 'pending') {
          throw new Error('Invalid or reused response');
        }
        const body = await decryptResponse(session, form.get('response'));
        if (session.result !== 'pending' || session.expires <= Math.floor(Date.now() / 1000)) {
          throw new Error('Reused or expired response');
        }
        session.result = 'verifying';
        try {
          await validatePresentation(session, body);
          if (session.expires <= Math.floor(Date.now() / 1000)) throw new Error('Session expired');
          session.result = 'awaiting_return';
          session.responseCode = randomId();
          return reply(200, { redirect_uri: `${origin}/result/${path[2]}?response_code=${session.responseCode}` });
        } catch (err) {
          session.result = 'rejected';
          onReject?.(err); // For in-process tests and local diagnostics.
          return reply(400, { error: 'invalid_request' });
        }
      }
      if (route === 'result' && req.method === 'GET') {
        const cookiePrefix = `__Host-oid4vp-${path[2]}=`;
        const browserKey = req.headers.cookie?.split(';').map((s) => s.trim())
          .find((s) => s.startsWith(cookiePrefix))?.slice(cookiePrefix.length) ?? '';
        if (!timingSafeEqual(sha256(browserKey), session.browserDigest)) return reply(403, { error: 'wrong_browser' });
        if (query !== undefined) {
          const codes = new URLSearchParams(query).getAll('response_code');
          if (session.result !== 'awaiting_return' || codes.length !== 1 ||
              !timingSafeEqual(sha256(codes[0]), sha256(session.responseCode))) {
            return reply(400, { error: 'invalid_response_code' });
          }
          session.result = 'verified';
          delete session.responseCode;
          res.writeHead(303, { location: pathname, 'cache-control': 'no-store', 'referrer-policy': 'no-referrer' });
          return res.end();
        }
        const labels = {
          pending: 'Waiting for presentation', verifying: 'Verifying', awaiting_return: 'Waiting for wallet return',
          verified: 'Presentation verified', rejected: 'Presentation rejected',
        };
        return reply(200, `<!doctype html><html lang="en"><meta charset="utf-8"><title>Credential verification</title><h1>${labels[session.result]}</h1></html>`, 'text/html; charset=utf-8');
      }
      return reply(405, { error: 'method_not_allowed' });
    } catch {
      return reply(400, { error: 'invalid_request' });
    }
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const env = process.env;
  const file = (name) => readFileSync(env[name], 'utf8');
  const server = createVerifier({
    origin: env.OID4VP_ORIGIN,
    adminToken: env.OID4VP_ADMIN_TOKEN,
    signingKey: file('OID4VP_SIGNING_KEY'),
    signingChainPem: file('OID4VP_SIGNING_CHAIN'),
    iacaPem: file('OID4VP_IACA_ROOTS'),
    statusOrigins: (env.OID4VP_STATUS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    statusCa: env.OID4VP_STATUS_TLS_CA ? file('OID4VP_STATUS_TLS_CA') : undefined,
    tls: { key: file('OID4VP_TLS_KEY'), cert: file('OID4VP_TLS_CERT') },
  });
  server.listen(Number(env.PORT ?? 8793), env.BIND_HOST ?? '127.0.0.1');
}
