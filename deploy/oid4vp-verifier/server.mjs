// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash, createPrivateKey, randomBytes, sign, timingSafeEqual, verify, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { createServer, request } from 'node:https';
import { pathToFileURL } from 'node:url';
import { inflateSync } from 'node:zlib';
import {
  buildOid4vpDcApiTranscript,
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
import { verifySdJwtPresentation } from '../../worker/vc-verifier.js';
import { longfellowAgeCircuit, longfellowVerifierUrl, verifyLongfellowAge } from './longfellow.mjs';

const ttlSeconds = 300;
const maxSessions = 128;
const maxMessageBytes = 256 * 1024;
const mdlDocType = 'org.iso.18013.5.1.mDL';
const pidDocType = 'eu.europa.ec.eudi.pid.1';
const ageDocType = 'eu.europa.ec.av.1';
const sdJwtVct = 'urn:eudi:pid:1';
const sha256 = (input) => createHash('sha256').update(input).digest();
const randomId = () => randomBytes(32).toString('base64url');
const encodeJson = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');
const dcApiScript = readFileSync(new URL('./present.js', import.meta.url), 'utf8');
const dcApiPage = '<!doctype html><html lang="en"><meta charset="utf-8"><title>Send credential verification</title>' +
  '<h1>Verify a credential</h1><button disabled>Continue with a wallet</button><p role="status"></p>' +
  '<script src="/present.js" defer></script></html>';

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
    requireValidStatusIndex(ref.get('idx'), entries?.get('bits'), entries?.get('lst'));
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

function requireValidStatusIndex(index, bits, compressed) {
  if (!Number.isSafeInteger(index) || index < 0 || ![1, 2, 4, 8].includes(bits) ||
      !(compressed instanceof Uint8Array)) throw new Error('Invalid status list');
  const unpacked = inflateSync(compressed, { maxOutputLength: 1024 * 1024 });
  const byte = Math.floor(index / (8 / bits));
  const shift = (index % (8 / bits)) * bits;
  if (byte >= unpacked.length || ((unpacked[byte] >> shift) & ((1 << bits) - 1)) !== 0) {
    throw new Error('Credential status is not valid');
  }
}

function readJwt(jwt) {
  const parts = jwt.split('.');
  if (parts.length !== 3) throw new Error('Invalid JWT');
  const json = (part) => JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(b64url(part)));
  const [header, payload] = parts.slice(0, 2).map(json);
  if (header?.alg !== 'ES256' || header.crit !== undefined || header.b64 !== undefined) {
    throw new Error('Unsupported JWT signature');
  }
  return { header, payload, signature: b64url(parts[2]), signingInput: Buffer.from(parts.slice(0, 2).join('.')) };
}

async function validateSdJwtPresentation(token, {
  roots, issuers, audience, nonce, nowSec, statusOrigins, statusCa, claim,
}) {
  if (typeof token !== 'string') throw new Error('Expected an SD-JWT VC');
  const [issuerJwt, ...parts] = token.split('~');
  const { header, payload } = readJwt(issuerJwt);
  const issuerUrl = new URL(payload.iss);
  if (header.typ !== 'dc+sd-jwt' || issuerUrl.username || issuerUrl.password || issuerUrl.hash ||
      !issuers.has(issuerUrl.origin) || payload.vct !== sdJwtVct ||
      (payload._sd_alg !== undefined && payload._sd_alg !== 'sha-256') ||
      !Array.isArray(header.x5c) || !header.x5c.length || header.x5c.length > 8) {
    throw new Error('Unexpected SD-JWT VC issuer, type or signing parameters');
  }
  const chain = header.x5c.map((entry) => {
    const der = Buffer.from(entry, 'base64');
    if (der.toString('base64') !== entry) throw new Error('Invalid credential certificate chain');
    return der;
  });
  if (new X509Certificate(chain[0]).ca) throw new Error('Expected a credential signer certificate');
  const key = await verifyX5chainAndExtractLeafP256Jwk(chain, roots, nowSec);
  const verified = await verifySdJwtPresentation(token, { [payload.iss]: key }, { audience }, nowSec);
  const value = verified.claims[claim];
  if (verified.keyBindingNonce !== nonce || typeof value !== 'string' || !value) {
    throw new Error('SD-JWT VC nonce or DCQL claim mismatch');
  }
  const disclosures = parts.slice(0, -1);
  if (disclosures.length !== 1 || JSON.parse(b64url(disclosures[0]).toString())[1] !== claim) {
    throw new Error('SD-JWT VC disclosure does not match the DCQL query');
  }

  if (payload.status === undefined) return;
  const reference = payload.status?.status_list;
  if (typeof reference?.uri !== 'string' || !Number.isSafeInteger(reference.idx) || reference.idx < 0) {
    throw new Error('Invalid SD-JWT VC status reference');
  }
  const serialized = await fetchStatus(reference.uri, 'application/statuslist+jwt', statusOrigins, statusCa);
  const status = readJwt(serialized.toString());
  if (status.header.typ !== 'statuslist+jwt' ||
      !verify('sha256', status.signingInput, { key, format: 'jwk', dsaEncoding: 'ieee-p1363' }, status.signature) ||
      status.payload.sub !== reference.uri || !Number.isSafeInteger(status.payload.iat) || status.payload.iat > nowSec + 30 ||
      !Number.isSafeInteger(status.payload.exp) || status.payload.exp <= nowSec) {
    throw new Error('Invalid SD-JWT VC status token');
  }
  const { bits, lst } = status.payload.status_list ?? {};
  requireValidStatusIndex(reference.idx, bits, b64url(lst));
}

export function createVerifier({
  origin, signingKey, signingChainPem, iacaPem, adminToken, statusOrigins = [], statusCa, tls, onReject,
  credentialFormat = 'iso_mdl', sdJwtIssuerRootsPem, sdJwtIssuerOrigins = [],
  purpose = 'identification', responseMode = 'direct_post.jwt', registrationCertificate, longfellowUrl,
}) {
  origin = httpsOrigin(origin);
  if (!['identification', 'eudi_age_over_18', 'eudi_proof_of_age'].includes(purpose) ||
      !['direct_post.jwt', 'dc_api.jwt'].includes(responseMode)) throw new Error('Unsupported Verifier profile');
  const dcApi = responseMode === 'dc_api.jwt';
  const ageCheck = purpose !== 'identification';
  const longfellow = longfellowUrl !== undefined;
  if (longfellow && (purpose !== 'eudi_proof_of_age' || !dcApi)) {
    throw new Error('Longfellow requires the EU Proof of Age profile over dc_api.jwt');
  }
  const longfellowEndpoint = longfellow && longfellowVerifierUrl(longfellowUrl);
  const queryId = ageCheck ? 'age' : 'mdl';
  const docType = purpose === 'eudi_proof_of_age' ? ageDocType : ageCheck ? pidDocType : mdlDocType;
  const claim = ageCheck ? 'age_over_18' : 'family_name';
  const namespace = ageCheck ? docType : 'org.iso.18013.5.1';
  const claims = [{ namespace, claim_name: claim }];
  if (registrationCertificate !== undefined &&
      (typeof registrationCertificate !== 'string' || registrationCertificate.length > 48 * 1024 ||
        !/^[\w-]+\.[\w-]+\.[\w-]+$/.test(registrationCertificate))) {
    throw new Error('Expected a compact signed Wallet Relying Party registration certificate');
  }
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
  if (!['iso_mdl', 'sd_jwt_vc'].includes(credentialFormat)) throw new Error('Unsupported credential format');
  const sdJwt = credentialFormat === 'sd_jwt_vc';
  if (sdJwt && ageCheck) throw new Error('The age profiles require an ISO mdoc');
  const authorities = certsFromPem(sdJwt ? sdJwtIssuerRootsPem ?? '' : iacaPem ?? '');
  if (!authorities.length || authorities.some((cert) => !cert.ca)) throw new Error('Configure trusted credential CA certificates');
  const allowedSdJwtIssuers = new Set(sdJwtIssuerOrigins.map(httpsOrigin));
  if (sdJwt && !allowedSdJwtIssuers.size) throw new Error('Configure trusted SD-JWT VC issuer origins');
  const roots = authorities.map((cert) => cert.raw);
  const dcql = sdJwt ? { credentials: [{
    id: queryId, format: 'dc+sd-jwt', meta: { vct_values: [sdJwtVct] }, claims: [{ path: [claim] }],
  }] } : JSON.parse(buildStrictDcqlQuery(queryId, docType, claims));
  if (ageCheck) dcql.credentials[0].claims[0].values = [true];
  if (longfellow) {
    dcql.credentials[0].format = 'mso_mdoc_zk';
    dcql.credentials[0].meta.zk_system_type = [longfellowAgeCircuit];
  }
  const aki = sdJwt ? [] : [...new Set(roots.map(mdocAuthorityKeyIdentifier).filter(Boolean))];
  if (aki.length) dcql.credentials[0].trusted_authorities = [{ type: 'aki', values: aki }];
  const formats = sdJwt ? { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] } }
    : { [dcql.credentials[0].format]: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } };
  const sessions = new Map();

  function issueJar(session, walletNonce) {
    const payload = {
      iss: clientId,
      aud: 'https://self-issued.me/v2',
      client_id: clientId,
      response_type: 'vp_token',
      response_mode: responseMode,
      nonce: session.nonce,
      ...(dcApi ? { expected_origins: [origin] } : { response_uri: session.responseUri, state: session.state }),
      ...(registrationCertificate && { verifier_info: [{ format: 'registration_cert', data: registrationCertificate }] }),
      iat: session.issued,
      exp: session.expires,
      dcql_query: dcql,
      client_metadata: {
        jwks: { keys: [{ ...session.encryption.publicJwk, use: 'enc', alg: 'ECDH-ES' }] },
        encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
        vp_formats_supported: formats,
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
    const nowSec = Math.floor(Date.now() / 1000);
    if (sdJwt) {
      return validateSdJwtPresentation(vp[queryId][0], {
        roots, issuers: allowedSdJwtIssuers, audience: dcApi ? `origin:${origin}` : clientId, nonce: session.nonce, nowSec,
        statusOrigins: allowedStatusOrigins, statusCa, claim,
      });
    }
    const cbor = b64url(vp[queryId][0]);
    const transcript = dcApi
      ? await buildOid4vpDcApiTranscript(origin, session.nonce, session.encryption.publicJwk)
      : await buildOid4vpRedirectTranscript(clientId, session.nonce, session.encryption.publicJwk, session.responseUri);
    if (longfellow) {
      return verifyLongfellowAge({
        bytes: cbor, transcript, docType, namespace, roots, endpoint: longfellowEndpoint, nowSec,
      });
    }
    const deviceResponse = decodeMdocCborExact(cbor);
    if (!(deviceResponse instanceof Map) || deviceResponse.get('version') !== '1.0' ||
        deviceResponse.get('status') !== 0 || deviceResponse.has('documentErrors')) {
      throw new Error('Invalid DeviceResponse');
    }
    const chains = extractX5chainFromDeviceResponse(cbor);
    if (chains.length !== 1 || chains[0].length === 0) throw new Error('Expected a single issuer-signed mdoc');
    let issuer;
    let iaca;
    for (const root of roots) {
      issuer = await verifyX5chainAndExtractLeafP256Jwk(chains[0], [root], nowSec, 'mdoc-document').catch(() => undefined);
      if (issuer) { iaca = root; break; }
    }
    if (!issuer) throw new Error('Untrusted mdoc issuer');
    const [doc] = await verifyMdocDeviceResponseStrict(cbor, transcript, issuer, {
      nowRfc3339: new Date(nowSec * 1000).toISOString(), allowedClaims: claims,
    });
    if (doc.doc_type !== docType || !claims.every((c) =>
      Object.hasOwn(doc.claims[c.namespace] ?? {}, c.claim_name))) throw new Error('DCQL credential or claim missing');
    if (ageCheck && doc.claims[namespace][claim] !== true) throw new Error('Age condition not satisfied');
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
        nonce: randomId(), state: dcApi ? undefined : randomId(), result: 'pending',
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
        return reply(201, {
          ...(dcApi ? { presentation_uri: `${origin}/present/${id}` } : { authorization_request: `openid4vp://?${params}` }),
          result_uri: `${origin}/result/${id}`,
        });
      } catch {
        sessions.delete(id);
        return reply(500, { error: 'session_creation_failed' });
      }
    }
    const [pathname, query] = (req.url ?? '').split('?');
    if (dcApi && pathname === '/present.js' && req.method === 'GET') {
      return reply(200, dcApiScript, 'text/javascript; charset=utf-8');
    }
    const path = /^\/(request|response|result|present)\/([\w-]{43})$/.exec(pathname);
    const session = path && sessions.get(path[2]);
    if (!session?.encryption || session.expires <= nowSec) return reply(404, { error: 'unknown_session' });
    const route = path[1];
    const browserCookie = `__Host-oid4vp-${path[2]}=`;
    const browserKey = req.headers.cookie?.split(';').map((s) => s.trim())
      .find((s) => s.startsWith(browserCookie))?.slice(browserCookie.length) ?? '';
    if ((route === 'result' || dcApi) && !timingSafeEqual(sha256(browserKey), session.browserDigest)) {
      return reply(403, { error: 'wrong_browser' });
    }
    try {
      if (dcApi && route === 'present' && req.method === 'GET') {
        res.setHeader('content-security-policy', "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'");
        return reply(200, dcApiPage, 'text/html; charset=utf-8');
      }
      if (dcApi && route === 'request' && req.method === 'GET' && session.result === 'pending') {
        return reply(200, {
          requests: [{ protocol: 'openid4vp-v1-signed', data: { request: issueJar(session, null) } }],
        });
      }
      if (!dcApi && route === 'request' && ['GET', 'POST'].includes(req.method)) {
        const form = req.method === 'POST' ? await readForm(req, 16 * 1024) : new URLSearchParams();
        const nonce = form.getAll('wallet_nonce');
        if (nonce.length > 1 || nonce.some((v) => !v || v.length > 512)) throw new Error('Invalid wallet_nonce');
        return reply(200, issueJar(session, nonce[0] ?? null), 'application/oauth-authz-req+jwt');
      }
      if (route === 'response' && req.method === 'POST') {
        if (dcApi && req.headers.origin !== origin) return reply(403, { error: 'wrong_origin' });
        const form = await readForm(req, longfellow ? 2 * 1024 * 1024 : maxMessageBytes);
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
  const credentialFormat = env.OID4VP_CREDENTIAL_FORMAT ?? 'iso_mdl';
  const server = createVerifier({
    origin: env.OID4VP_ORIGIN,
    adminToken: env.OID4VP_ADMIN_TOKEN,
    signingKey: file('OID4VP_SIGNING_KEY'),
    signingChainPem: file('OID4VP_SIGNING_CHAIN'),
    credentialFormat,
    purpose: env.OID4VP_PURPOSE,
    responseMode: env.OID4VP_RESPONSE_MODE,
    registrationCertificate: env.OID4VP_REGISTRATION_CERTIFICATE ? file('OID4VP_REGISTRATION_CERTIFICATE').trim() : undefined,
    longfellowUrl: env.OID4VP_LONGFELLOW_URL,
    iacaPem: credentialFormat === 'iso_mdl' ? file('OID4VP_IACA_ROOTS') : undefined,
    sdJwtIssuerRootsPem: credentialFormat === 'sd_jwt_vc' ? file('OID4VP_SD_JWT_ISSUER_ROOTS') : undefined,
    sdJwtIssuerOrigins: (env.OID4VP_SD_JWT_ISSUER_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    statusOrigins: (env.OID4VP_STATUS_ORIGINS ?? '').split(',').map((s) => s.trim()).filter(Boolean),
    statusCa: env.OID4VP_STATUS_TLS_CA ? file('OID4VP_STATUS_TLS_CA') : undefined,
    tls: { key: file('OID4VP_TLS_KEY'), cert: file('OID4VP_TLS_CERT') },
  });
  server.listen(Number(env.PORT ?? 8793), env.BIND_HOST ?? '127.0.0.1');
}
