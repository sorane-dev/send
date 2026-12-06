// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';
import { request } from 'node:https';
import { setTimeout as sleep } from 'node:timers/promises';
import { parseCredentialReusePolicy } from './reuse-policy.mjs';
import {
  decryptJweCompactEcdhEs,
  encryptJweCompactEcdhEs,
  generateEphemeralP256JweKey,
  jwkThumbprintSha256,
  verifyIssuedMdoc,
} from '../../protocol/oid4vp-mdoc.js';

const now = () => Math.floor(Date.now() / 1000);
export const randomToken = () => randomBytes(32).toString('base64url');
const sha = (value) => createHash('sha256').update(value).digest('base64url');
const json64 = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

export function signingKey() {
  const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return { key: pair.privateKey, jwk: pair.publicKey.export({ format: 'jwk' }) };
}

export function signWalletJwt(key, header, payload) {
  const body = `${json64({ ...header, alg: 'ES256' })}.${json64(payload)}`;
  const signature = sign('sha256', Buffer.from(body), { key, dsaEncoding: 'ieee-p1363' });
  return `${body}.${signature.toString('base64url')}`;
}

function requireString(value, name, max = 8192) {
  if (typeof value !== 'string' || value.length === 0 || value.length > max) throw new Error(`Invalid ${name}`);
  return value;
}

function httpsUrl(value) {
  const url = new URL(requireString(value, 'HTTPS URL'));
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) throw new Error('Invalid HTTPS URL');
  return url;
}

function trustedEndpoint(value, authority) {
  const url = httpsUrl(value);
  if (url.origin !== authority.origin) throw new Error('Endpoint outside its configured authority');
  return url;
}

function discovery(uri, type) {
  if (uri.search) throw new Error('Issuer identifiers cannot contain a query');
  const path = type === 'oauth-authorization-server' ? uri.pathname.replace(/\/$/, '') : uri.pathname;
  return new URL(`/.well-known/${type}${path === '/' ? '' : path}`, uri.origin);
}

export function httpsTransport({ ca } = {}) {
  return (url, options = {}) => new Promise((resolve, reject) => {
    const req = request(httpsUrl(url.toString()), {
      method: options.method ?? 'GET', headers: options.headers, ca,
      signal: AbortSignal.timeout(12_000),
    }, async (res) => {
      try {
        const chunks = [];
        let bytes = 0;
        for await (const chunk of res) {
          bytes += chunk.length;
          if (bytes > 1024 * 1024) throw new Error('Issuer response is too large');
          chunks.push(chunk);
        }
        resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString('utf8') });
      } catch (err) { reject(err); }
    });
    req.on('error', reject);
    req.end(options.body);
  });
}

function mediaType(response) {
  return response.headers['content-type']?.split(';')[0].trim().toLowerCase();
}

function json(response) {
  if (mediaType(response) !== 'application/json') throw new Error('Expected issuer JSON response');
  const body = JSON.parse(response.body);
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error('Invalid issuer JSON response');
  return body;
}

function checkStatus(response, allowed, operation) {
  if (!allowed.includes(response.status)) throw new Error(`${operation} returned HTTP ${response.status}`);
  return response;
}

function posted(body, type) {
  return { method: 'POST', headers: { 'content-type': type }, body };
}

function form(values) {
  return posted(new URLSearchParams(values).toString(), 'application/x-www-form-urlencoded');
}

function decodeCredential(value) {
  const encoded = requireString(value, 'mdoc credential', 512 * 1024);
  const raw = Buffer.from(encoded, 'base64url');
  if (raw.toString('base64url') !== encoded) throw new Error('Invalid mdoc encoding');
  return raw;
}

function encAlgorithm(supported) {
  if (supported?.includes('A256GCM')) return 'A256GCM';
  if (supported?.includes('A128GCM')) return 'A128GCM';
  throw new Error('Unsupported credential encryption algorithms');
}

function responseNonce(response, header) {
  const value = response.headers[header];
  if (value !== undefined) return requireString(value, header, 2048);
  return undefined;
}

export function createIssuanceWallet({
  issuer, authorizationServer = issuer, clientId, redirectUri, configurationId, docType,
  trustedIacas, attestClient, attestKeys, save, transport = httpsTransport(),
}) {
  const issuerUrl = httpsUrl(issuer);
  const asUrl = httpsUrl(authorizationServer);
  const callbackUrl = httpsUrl(redirectUri);
  if (callbackUrl.search || !trustedIacas?.length) throw new Error('Configure a callback and trusted mdoc IACAs');
  requireString(clientId, 'client ID', 256);
  requireString(configurationId, 'credential configuration ID', 256);
  requireString(docType, 'mdoc doctype', 256);
  if (typeof attestClient !== 'function' || typeof save !== 'function') throw new Error('Configure a Wallet attester and vault');

  async function readOffer(value) {
    const link = new URL(requireString(value, 'credential offer link', 64 * 1024));
    if (link.protocol !== 'openid-credential-offer:' || link.host || link.username || link.password ||
        (link.pathname !== '' && link.pathname !== '/') || link.hash) {
      throw new Error('Invalid credential offer link');
    }
    const embedded = link.searchParams.getAll('credential_offer');
    const references = link.searchParams.getAll('credential_offer_uri');
    if (embedded.length + references.length !== 1) throw new Error('Expected exactly one credential offer');
    const offer = embedded.length
      ? JSON.parse(embedded[0])
      : json(checkStatus(await transport(trustedEndpoint(references[0], issuerUrl), {
        headers: { accept: 'application/json' },
      }), [200], 'Credential offer'));
    if (offer?.credential_issuer !== issuer || !Array.isArray(offer.credential_configuration_ids) ||
        !offer.credential_configuration_ids.includes(configurationId) ||
        !offer.credential_configuration_ids.every((id) => typeof id === 'string')) {
      throw new Error('Credential offer does not match the configured issuer and credential');
    }
    if (offer.grants === undefined) return {};
    const grant = offer.grants?.authorization_code;
    if (!grant || typeof grant !== 'object' || Array.isArray(grant) ||
        (grant.authorization_server !== undefined && grant.authorization_server !== authorizationServer)) {
      throw new Error('Credential offer does not authorize the configured authorization code flow');
    }
    return grant.issuer_state === undefined ? {} : {
      issuer_state: requireString(grant.issuer_state, 'issuer state', 8192),
    };
  }

  async function begin({ credentialOffer } = {}) {
    const offerParameters = credentialOffer === undefined ? {} : await readOffer(credentialOffer);
    const ci = json(checkStatus(await transport(discovery(issuerUrl, 'openid-credential-issuer')), [200], 'Issuer metadata'));
    if (ci.credential_issuer !== issuer || !(ci.authorization_servers ?? [issuer]).includes(authorizationServer)) {
      throw new Error('Credential issuer metadata mismatch');
    }
    const as = json(checkStatus(await transport(discovery(asUrl, 'oauth-authorization-server')), [200], 'OAuth metadata'));
    if (as.issuer !== authorizationServer) throw new Error('OAuth metadata issuer mismatch');
    const config = Object.hasOwn(ci.credential_configurations_supported ?? {}, configurationId)
      ? ci.credential_configurations_supported[configurationId] : null;
    if (config?.format !== 'mso_mdoc' || config.doctype !== docType ||
        !as.code_challenge_methods_supported?.includes('S256') ||
        !as.dpop_signing_alg_values_supported?.includes('ES256')) throw new Error('Unsupported issuance profile');
    const reusePolicy = parseCredentialReusePolicy(config.credential_metadata?.credential_reuse_policy);
    const scope = requireString(config.scope, 'credential scope', 256);
    const authorization = trustedEndpoint(as.authorization_endpoint, asUrl);
    const par = trustedEndpoint(as.pushed_authorization_request_endpoint, asUrl);
    const token = trustedEndpoint(as.token_endpoint, asUrl);
    const challengeUrl = as.challenge_endpoint && trustedEndpoint(as.challenge_endpoint, asUrl);
    const nonceUrl = trustedEndpoint(ci.nonce_endpoint, issuerUrl);
    const credential = trustedEndpoint(ci.credential_endpoint, issuerUrl);
    const deferred = ci.deferred_credential_endpoint && trustedEndpoint(ci.deferred_credential_endpoint, issuerUrl);
    const notification = ci.notification_endpoint && trustedEndpoint(ci.notification_endpoint, issuerUrl);
    const [state, verifier] = [randomToken(), randomToken()];
    const clientKey = signingKey();
    const dpop = signingKey();
    const attestation = requireString(await attestClient({ issuer, clientId, publicKey: clientKey.jwk }), 'Wallet attestation', 16384);
    const nonces = {};

    async function dpopRequest(url, options, domain, { accessToken, clientAuth } = {}) {
      let attestationChallenge;
      if (clientAuth && challengeUrl) {
        const response = checkStatus(await transport(challengeUrl, { method: 'POST' }), [200], 'Client attestation challenge');
        attestationChallenge = requireString(responseNonce(response, 'oauth-client-attestation-challenge') ??
          json(response).attestation_challenge, 'client attestation challenge', 2048);
      }
      for (let attempt = 0; attempt < 3; attempt++) {
        const htu = new URL(url);
        htu.search = '';
        const claims = { htu: htu.href, htm: 'POST', jti: randomToken(), iat: now() };
        if (nonces[domain]) claims.nonce = nonces[domain];
        if (accessToken) claims.ath = sha(accessToken);
        const headers = { ...options.headers, dpop: signWalletJwt(dpop.key, { typ: 'dpop+jwt', jwk: dpop.jwk }, claims) };
        if (accessToken) headers.authorization = `DPoP ${accessToken}`;
        if (clientAuth) {
          const iat = now();
          const pop = { iss: clientId, aud: authorizationServer, jti: randomToken(), iat, exp: iat + 60 };
          if (attestationChallenge) pop.challenge = attestationChallenge;
          headers['oauth-client-attestation'] = attestation;
          headers['oauth-client-attestation-pop'] = signWalletJwt(clientKey.key, { typ: 'oauth-client-attestation-pop+jwt' }, pop);
        }
        const response = await transport(url, { ...options, headers });
        const nonce = responseNonce(response, 'dpop-nonce');
        if (nonce) nonces[domain] = nonce;
        if (![400, 401].includes(response.status)) return response;
        const error = mediaType(response) === 'application/json' ? json(response).error : undefined;
        const dpopChallenge = typeof response.headers['www-authenticate'] === 'string' &&
          /^DPoP\s+[^\r\n]*\berror="use_dpop_nonce"(?:\s*,|\s*$)/i.test(response.headers['www-authenticate']);
        if (nonce && (error === 'use_dpop_nonce' || (response.status === 401 && dpopChallenge))) continue;
        const challenge = responseNonce(response, 'oauth-client-attestation-challenge');
        if (clientAuth && challenge && error === 'use_attestation_challenge') {
          attestationChallenge = challenge;
          continue;
        }
        return response;
      }
      throw new Error('Issuer challenge retry limit exceeded');
    }

    const pushed = json(checkStatus(await dpopRequest(par, form({
      response_type: 'code', client_id: clientId, scope, redirect_uri: redirectUri,
      state, code_challenge_method: 'S256', code_challenge: sha(verifier),
      dpop_jkt: await jwkThumbprintSha256(dpop.jwk), ...offerParameters,
    }), 'as', { clientAuth: true }), [201], 'PAR'));
    authorization.searchParams.set('client_id', clientId);
    authorization.searchParams.set('request_uri', requireString(pushed.request_uri, 'PAR reference', 2048));
    const expires = now() + Math.min(Number.isSafeInteger(pushed.expires_in) ? pushed.expires_in : 60, 300);
    let used = false;

    async function receive(returnUrl) {
      const returned = httpsUrl(returnUrl);
      if (returned.origin !== callbackUrl.origin || returned.pathname !== callbackUrl.pathname ||
          returned.searchParams.getAll('state').length !== 1 || returned.searchParams.get('state') !== state ||
          returned.searchParams.getAll('iss').length !== 1 || returned.searchParams.get('iss') !== authorizationServer ||
          used || now() >= expires) throw new Error('Invalid or expired authorization callback');
      used = true;
      if (returned.searchParams.has('error')) throw new Error('Authorization declined');
      if (returned.searchParams.getAll('code').length !== 1) throw new Error('Missing authorization code');
      const code = requireString(returned.searchParams.get('code'), 'authorization code');
      const tokens = json(checkStatus(await dpopRequest(token, form({
        grant_type: 'authorization_code', client_id: clientId, redirect_uri: redirectUri, code, code_verifier: verifier,
      }), 'as', { clientAuth: true }), [200], 'Token exchange'));
      if (tokens.token_type?.toLowerCase() !== 'dpop') throw new Error('Expected a DPoP access token');
      const accessToken = requireString(tokens.access_token, 'access token');
      const grants = tokens.authorization_details;
      const grant = Array.isArray(grants) && grants.find((detail) =>
        detail?.type === 'openid_credential' && detail.credential_configuration_id === configurationId);
      if (grants !== undefined && !grant) throw new Error('The access token did not authorize the requested credential');
      const identifier = grant?.credential_identifiers?.[0];
      if (identifier !== undefined) requireString(identifier, 'credential identifier', 1024);

      const nonceResponse = checkStatus(await transport(nonceUrl, { method: 'POST' }), [200], 'Credential nonce');
      const cNonce = requireString(json(nonceResponse).c_nonce, 'credential nonce', 2048);
      const rsNonce = responseNonce(nonceResponse, 'dpop-nonce');
      if (rsNonce) nonces.rs = rsNonce;
      const n = ci.batch_credential_issuance?.batch_size;
      const holderKeys = Array.from({
        length: reusePolicy?.batchSize ?? (Number.isSafeInteger(n) && n > 1 ? 2 : 1),
      }, signingKey);
      const types = config.proof_types_supported;
      const jwt = types?.jwt?.proof_signing_alg_values_supported?.includes('ES256');
      const standalone = types?.attestation?.proof_signing_alg_values_supported?.includes('ES256');
      const needAttestation = jwt ? !!types.jwt.key_attestations_required : standalone;
      if ((!jwt && !standalone) || (needAttestation && typeof attestKeys !== 'function')) throw new Error('Unsupported holder proof policy');
      const keyAttestation = needAttestation ? requireString(await attestKeys({
        issuer, nonce: cNonce, publicKeys: holderKeys.map((holder) => holder.jwk),
      }), 'key attestation', 16384) : undefined;
      const proofs = jwt
        ? { jwt: holderKeys.map((holder) => signWalletJwt(holder.key, {
          typ: 'openid4vci-proof+jwt', jwk: holder.jwk, ...(keyAttestation && { key_attestation: keyAttestation }),
        }, { iss: clientId, aud: issuer, iat: now(), nonce: cNonce })) }
        : { attestation: [keyAttestation] };
      const auth = { accessToken };
      const policy = ci.credential_request_encryption;
      const responsePolicy = ci.credential_response_encryption;
      const encryptResponse = responsePolicy?.encryption_required === true ||
        (!!policy && responsePolicy?.alg_values_supported?.includes('ECDH-ES'));
      const encryptRequest = encryptResponse || policy?.encryption_required === true;

      async function credentialRequest(endpoint, payload) {
        let responseKey;
        let enc;
        if (encryptResponse) {
          enc = encAlgorithm(responsePolicy.enc_values_supported);
          responseKey = await generateEphemeralP256JweKey(randomToken());
          payload.credential_response_encryption = {
            jwk: { ...responseKey.publicJwk, use: 'enc', alg: 'ECDH-ES' }, enc,
          };
        }
        let options;
        if (encryptRequest) {
          const key = policy?.jwks?.keys?.find((jwk) =>
            jwk.kty === 'EC' && jwk.crv === 'P-256' && jwk.d === undefined && jwk.alg === 'ECDH-ES' && jwk.use === 'enc');
          if (!key) throw new Error('Missing issuer request encryption key');
          options = posted(await encryptJweCompactEcdhEs(key, Buffer.from(JSON.stringify(payload)),
            encAlgorithm(policy.enc_values_supported)), 'application/jwt');
        } else {
          options = posted(JSON.stringify(payload), 'application/json');
        }
        const response = checkStatus(await dpopRequest(endpoint, options, 'rs', auth), [200, 202], 'Credential request');
        if (!responseKey) return { body: json(response), status: response.status };
        const protectedHeader = JSON.parse(Buffer.from(response.body.split('.')[0], 'base64url').toString());
        if (mediaType(response) !== 'application/jwt' || protectedHeader.kid !== responseKey.kid ||
            protectedHeader.enc !== enc || protectedHeader.zip !== undefined || protectedHeader.crit !== undefined) {
          throw new Error('Invalid encrypted credential response');
        }
        const clear = await decryptJweCompactEcdhEs(responseKey.privateJwk, response.body);
        return { body: JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(clear)), status: response.status };
      }

      let response = await credentialRequest(credential, {
        ...(identifier ? { credential_identifier: identifier } : { credential_configuration_id: configurationId }), proofs,
      });
      if (response.status === 202) {
        const transaction = requireString(response.body.transaction_id, 'credential transaction ID', 1024);
        if (!deferred) throw new Error('Issuer did not advertise a deferred endpoint');
        const deadline = now() + 90;
        while (response.status === 202) {
          const interval = response.body.interval;
          if (response.body.transaction_id !== transaction || !Number.isSafeInteger(interval) ||
              interval < 1 || now() + interval >= deadline) throw new Error('Deferred issuance exceeded its polling budget');
          await sleep(interval * 1000);
          response = await credentialRequest(deferred, { transaction_id: transaction });
        }
      }
      const { credentials, notification_id: notificationId, transaction_id: pending } = response.body;
      if (pending !== undefined || !Array.isArray(credentials) || !credentials.length || credentials.length > holderKeys.length) {
        throw new Error('Invalid credential count');
      }
      const boundKeys = new Map(await Promise.all(holderKeys.map(async ({ key, jwk }) => [await jwkThumbprintSha256(jwk), key])));
      const verified = [];
      for (const record of credentials) {
        const issued = await verifyIssuedMdoc(decodeCredential(record?.credential), docType, trustedIacas, now());
        const thumbprint = await jwkThumbprintSha256(issued.device_key_jwk);
        const holder = boundKeys.get(thumbprint);
        if (!holder) throw new Error('Credential bound to an unknown or duplicate holder key');
        boundKeys.delete(thumbprint);
        verified.push({ credential: record.credential, holderKey: holder.export({ type: 'pkcs8', format: 'pem' }) });
      }
      await save({
        issuer, configurationId, docType, receivedAt: now(), credentials: verified,
        ...(reusePolicy && { reusePolicy }),
      });
      if (notificationId !== undefined && notification) {
        const id = requireString(notificationId, 'notification ID', 1024);
        const result = await dpopRequest(notification, posted(JSON.stringify({
          notification_id: id, event: 'credential_accepted',
        }), 'application/json'), 'rs', auth).catch(() => undefined);
        return { count: verified.length, notified: result?.status === 204 };
      }
      return { count: verified.length, notified: null };
    }

    return { url: authorization.href, receive };
  }

  return { begin };
}
