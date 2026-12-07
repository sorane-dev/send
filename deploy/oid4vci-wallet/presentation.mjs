// SPDX-License-Identifier: MIT OR Apache-2.0
import { createHash, createPrivateKey, sign, verify, X509Certificate } from 'node:crypto';
import {
  buildOid4vpRedirectTranscript, CborTag, decodeMdocCborExact, encodeMdocCbor, encryptJweCompactEcdhEs,
  jwkThumbprintSha256, mdocAuthorityKeyIdentifier, verifyIssuedMdoc, verifyX5chainAndExtractLeafP256Jwk,
} from '../../protocol/oid4vp-mdoc.js';
import { httpsTransport, randomToken } from './wallet.mjs';

const utf8 = new TextDecoder('utf-8', { fatal: true });
const seconds = () => Math.floor(Date.now() / 1000);

function bytes(value, format = 'base64url') {
  if (typeof value !== 'string' || !value.length) throw new Error('Missing encoded data');
  const decoded = Buffer.from(value, format);
  if (decoded.toString(format) !== value) throw new Error('Invalid encoded data');
  return decoded;
}

export function readerCertificates(pem) {
  return (pem.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g) ?? [])
    .map((certificate) => new X509Certificate(certificate))
    .filter((certificate) => certificate.ca)
    .map((certificate) => certificate.raw);
}

function verifierUrl(value, origin, { allowFragment = false } = {}) {
  if (typeof value !== 'string') throw new Error('Missing Verifier URL');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.origin !== origin || url.username || url.password || (!allowFragment && url.hash)) {
    throw new Error('URL is outside the configured Verifier origin');
  }
  return url;
}

function object(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

async function readRequest(link, origin, readerRoots, transport) {
  if (typeof link !== 'string' || link.length > 8192) throw new Error('Invalid OID4VP link');
  const request = new URL(link);
  const param = (key) => {
    const values = request.searchParams.getAll(key);
    if (values.length > 1) throw new Error('Duplicate OID4VP request parameter');
    return values[0];
  };
  const clientId = param('client_id');
  if (request.protocol !== 'openid4vp:' || request.host || request.hash ||
      (request.pathname !== '' && request.pathname !== '/') ||
      !clientId?.startsWith('x509_hash:') || param('request') !== undefined) {
    throw new Error('Expected a signed OID4VP request_uri with x509_hash');
  }
  const uri = verifierUrl(param('request_uri'), origin);
  const mode = param('request_uri_method') ?? 'get';
  if (!['get', 'post'].includes(mode)) throw new Error('Unsupported request_uri method');
  const walletNonce = mode === 'post' ? randomToken() : undefined;
  const formats = { mso_mdoc: { issuerauth_alg_values: [-7], deviceauth_alg_values: [-7] } };
  const headers = { accept: 'application/oauth-authz-req+jwt' };
  const response = await transport(uri, mode === 'post' ? {
    method: 'POST', headers: { ...headers, 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      wallet_nonce: walletNonce,
      wallet_metadata: JSON.stringify({ vp_formats_supported: formats, request_object_signing_alg_values_supported: ['ES256'] }),
    }).toString(),
  } : { headers });
  if (response.status !== 200 || response.body.length > 64 * 1024 ||
      response.headers['content-type']?.split(';')[0].trim().toLowerCase() !== 'application/oauth-authz-req+jwt') {
    throw new Error('Could not retrieve the signed Request Object');
  }
  const parts = response.body.split('.');
  if (parts.length !== 3) throw new Error('Invalid Request Object');
  const header = JSON.parse(utf8.decode(bytes(parts[0])));
  if (header?.typ !== 'oauth-authz-req+jwt' || header.alg !== 'ES256' || header.crit !== undefined ||
      header.b64 !== undefined || !Array.isArray(header.x5c) || !header.x5c.length || header.x5c.length > 8) {
    throw new Error('Unsupported Request Object signature');
  }
  const certificates = header.x5c.map((cert) => bytes(cert, 'base64'));
  if (new X509Certificate(certificates[0]).ca ||
      clientId !== `x509_hash:${createHash('sha256').update(certificates[0]).digest('base64url')}`) {
    throw new Error('Request Object client_id does not identify the Reader certificate');
  }
  const jwk = await verifyX5chainAndExtractLeafP256Jwk(certificates, readerRoots, seconds());
  if (!verify('sha256', Buffer.from(parts.slice(0, 2).join('.')),
    { key: jwk, format: 'jwk', dsaEncoding: 'ieee-p1363' }, bytes(parts[2]))) {
    throw new Error('Invalid Request Object signature');
  }
  const body = JSON.parse(utf8.decode(bytes(parts[1])));
  const now = seconds();
  // OID4VP uses client_id to identify the Verifier even when the Request Object contains iss.
  if (body?.client_id !== clientId ||
      (body.aud !== undefined && body.aud !== 'https://self-issued.me/v2') ||
      body.response_type !== 'vp_token' || body.response_mode !== 'direct_post.jwt' ||
      body.redirect_uri !== undefined || body.request !== undefined || body.request_uri !== undefined ||
      typeof body.nonce !== 'string' || !body.nonce || body.nonce.length > 1024 ||
      (body.state !== undefined && (typeof body.state !== 'string' || !body.state || body.state.length > 2048)) ||
      body.wallet_nonce !== walletNonce ||
      (body.exp !== undefined && (!Number.isSafeInteger(body.exp) || body.exp <= now)) ||
      (body.nbf !== undefined && (!Number.isSafeInteger(body.nbf) || body.nbf > now)) ||
      (body.iat !== undefined && (!Number.isSafeInteger(body.iat) || body.iat > now + 30)) ||
      body.transaction_data !== undefined) {
    throw new Error('Invalid or unsupported OID4VP Request Object claims');
  }
  return body;
}

async function responseEncryption(metadata) {
  const keys = metadata?.jwks?.keys;
  if (!Array.isArray(keys) || keys.length > 16) throw new Error('Missing Verifier encryption keys');
  const algorithms = metadata.encrypted_response_enc_values_supported ?? ['A128GCM'];
  const enc = ['A256GCM', 'A128GCM'].find((value) => Array.isArray(algorithms) && algorithms.includes(value));
  if (!enc) throw new Error('Unsupported OID4VP response encryption');
  for (const key of keys) {
    if (key?.kty !== 'EC' || key.crv !== 'P-256' || key.d !== undefined ||
        (key.use !== undefined && key.use !== 'enc') || (key.alg !== undefined && key.alg !== 'ECDH-ES') ||
        (key.key_ops !== undefined && !key.key_ops?.includes('deriveKey') && !key.key_ops?.includes('deriveBits')) ||
        (key.kid !== undefined && (typeof key.kid !== 'string' || !key.kid || key.kid.length > 512))) continue;
    const { kty, crv, x, y, kid } = key;
    const publicKey = { kty, crv, x, y };
    try {
      await crypto.subtle.importKey('jwk', publicKey, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
      return { key: { ...publicKey, kid }, enc };
    } catch {
      // A Verifier can advertise multiple keys. Try the next compatible public key.
    }
  }
  throw new Error('No usable Verifier encryption key');
}

function mdocItems(credential) {
  const namespaces = new Map();
  for (const [namespace, items] of credential.get('nameSpaces') ?? []) {
    const byName = new Map();
    for (const item of items) {
      const decoded = decodeMdocCborExact(item.value);
      byName.set(decoded.get('elementIdentifier'), {
        item, value: decoded.get('elementValue'),
      });
    }
    namespaces.set(namespace, byName);
  }
  return namespaces;
}

function selectClaims(query, namespaces) {
  if (query.claims === undefined) {
    if (query.claim_sets !== undefined) throw new Error('DCQL claim_sets requires claims');
    return [];
  }
  if (!Array.isArray(query.claims) || !query.claims.length || query.claims.length > 128) {
    throw new Error('Invalid DCQL claims');
  }
  const claims = query.claims.map((claim) => {
    const path = claim?.path;
    if (!Array.isArray(path) || path.length !== 2 || path.some((part) => typeof part !== 'string' || !part) ||
        (claim.values !== undefined && (!Array.isArray(claim.values) || !claim.values.length))) {
      throw new Error('Invalid DCQL mdoc claim path or values');
    }
    const [namespace, name] = path;
    const candidate = namespaces.get(namespace)?.get(name);
    const value = candidate?.value instanceof CborTag ? candidate.value.value : candidate?.value;
    const matched = candidate && (claim.values === undefined ||
      claim.values.some((allowed) => ['string', 'boolean', 'number'].includes(typeof allowed) && allowed === value));
    return { id: claim.id, namespace, name, item: matched ? candidate.item : undefined };
  });
  if (query.claim_sets === undefined) return claims.every((claim) => claim.item) ? claims : undefined;
  const byId = new Map(claims.map((claim) => [claim.id, claim]));
  if (byId.size !== claims.length || claims.some((claim) => typeof claim.id !== 'string' || !claim.id) ||
      !Array.isArray(query.claim_sets) || !query.claim_sets.length || query.claim_sets.length > 32 ||
      query.claim_sets.some((set) => !Array.isArray(set) || !set.length || new Set(set).size !== set.length ||
        set.some((id) => !byId.has(id)))) throw new Error('Invalid DCQL claim sets');
  return query.claim_sets.map((set) => set.map((id) => byId.get(id))).find((set) => set.every((claim) => claim.item));
}

function selectCredentials(dcql, record, candidates) {
  const queries = dcql?.credentials;
  if (!Array.isArray(queries) || !queries.length || queries.length > 16 ||
      queries.some((query) => !object(query) || typeof query.id !== 'string' || !/^[\w-]{1,128}$/.test(query.id)) ||
      new Set(queries.map((query) => query.id)).size !== queries.length) {
    throw new Error('Invalid DCQL credential queries');
  }
  const matches = new Map(queries.map((query) => {
    if (query.format === 'mso_mdoc' && query.meta?.doctype_value === record.docType) {
      for (const candidate of candidates) {
        if (query.trusted_authorities !== undefined &&
            (!Array.isArray(query.trusted_authorities) ||
              !query.trusted_authorities.some((entry) => entry?.type === 'aki' &&
                Array.isArray(entry.values) && entry.values.includes(candidate.aki)))) continue;
        const claims = selectClaims(query, candidate.items);
        if (claims) return [query.id, { ...candidate, claims }];
      }
    }
    return [query.id, undefined];
  }));
  const sets = dcql.credential_sets ?? [{ options: [[...matches.keys()]] }];
  if (!Array.isArray(sets) || !sets.length || sets.length > 16) throw new Error('Invalid DCQL credential sets');
  const selections = new Map();
  for (const set of sets) {
    if (!Array.isArray(set?.options) || !set.options.length || set.options.length > 32 ||
        (set.required !== undefined && typeof set.required !== 'boolean') ||
        set.options.some((option) => !Array.isArray(option) || !option.length || new Set(option).size !== option.length ||
          option.some((id) => !matches.has(id)))) throw new Error('Invalid DCQL credential set');
    const option = set.options.find((ids) => ids.every((id) => matches.get(id)));
    if (!option && set.required !== false) return undefined;
    for (const id of option ?? []) selections.set(id, matches.get(id));
  }
  if (!selections.size) return undefined;
  return selections;
}

function deviceResponse({ issuerSigned, holder, claims }, transcript, docType) {
  const namespaces = new Map();
  for (const { namespace, item } of claims) {
    if (!namespaces.has(namespace)) namespaces.set(namespace, []);
    if (!namespaces.get(namespace).includes(item)) namespaces.get(namespace).push(item);
  }
  const selective = new Map([['issuerAuth', issuerSigned.get('issuerAuth')]]);
  if (namespaces.size) selective.set('nameSpaces', namespaces);
  const deviceNamespaces = new CborTag(24, encodeMdocCbor(new Map()));
  const deviceAuthentication = new CborTag(24,
    encodeMdocCbor(['DeviceAuthentication', decodeMdocCborExact(transcript), docType, deviceNamespaces]));
  const protectedHeaders = encodeMdocCbor(new Map([[1, -7]]));
  const signature = sign('sha256',
    encodeMdocCbor(['Signature1', protectedHeaders, new Uint8Array(), encodeMdocCbor(deviceAuthentication)]),
    { key: holder, dsaEncoding: 'ieee-p1363' });
  const document = new Map([
    ['docType', docType], ['issuerSigned', selective],
    ['deviceSigned', new Map([
      ['nameSpaces', deviceNamespaces],
      ['deviceAuth', new Map([['deviceSignature', [protectedHeaders, new Map(), null, signature]]])],
    ])],
  ]);
  return Buffer.from(encodeMdocCbor(new Map([
    ['version', '1.0'], ['status', 0], ['documents', [document]],
  ]))).toString('base64url');
}

/** Prepare a response for a trusted Reader and an explicitly selected vault record. */
export async function prepareMdocPresentation({
  link, verifierOrigin, readerRoots, issuerRoots, record, vault, offlineFallback = false, transport = httpsTransport(),
}) {
  const origin = new URL(verifierOrigin).origin;
  if (origin !== verifierOrigin) throw new Error('Configure an exact HTTPS Verifier origin');
  const request = await readRequest(link, origin, readerRoots, transport);
  const responseUri = verifierUrl(request.response_uri, origin);
  if (responseUri.search) throw new Error('Invalid OID4VP response_uri');
  const encryption = await responseEncryption(request.client_metadata);
  const entries = record?.credentials;
  if (!Array.isArray(entries) || !entries.length || entries.length > 32 || typeof record.docType !== 'string') {
    throw new Error('Invalid mdoc vault record');
  }
  const policy = record.reusePolicy;
  if (policy && !['once_only', 'limited_time'].includes(policy.method)) throw new Error('Unknown stored reuse policy');
  const onceOnly = policy?.method === 'once_only';
  if (onceOnly && (!vault?.isUsed || !vault?.reserveOnce)) throw new Error('Once-only credentials require a persistent vault ledger');
  const candidates = [];
  const previouslyUsed = [];
  for (const entry of entries) {
    const encoded = bytes(entry.credential);
    const holder = createPrivateKey(entry.holderKey);
    const holderJwk = holder.export({ format: 'jwk' });
    let verified;
    try {
      verified = await verifyIssuedMdoc(encoded, record.docType, issuerRoots, seconds());
    } catch (error) {
      if (policy && error.message === 'mdoc expired') continue;
      throw error;
    }
    if (await jwkThumbprintSha256(verified.device_key_jwk) !== await jwkThumbprintSha256(holderJwk)) {
      throw new Error('Vault holder key does not match the credential');
    }
    const chain = verified.issuer_cert_chain_der;
    const issuerRoot = await Promise.any(issuerRoots.map(async (root) => {
      await verifyX5chainAndExtractLeafP256Jwk(chain, [root], seconds(), 'mdoc-document');
      return root;
    }));
    const issuerSigned = decodeMdocCborExact(encoded);
    const candidate = {
      issuerSigned, holder, items: mdocItems(issuerSigned), aki: mdocAuthorityKeyIdentifier(issuerRoot),
      credential: entry.credential, validUntil: Date.parse(verified.valid_until),
    };
    if (onceOnly && await vault.isUsed(entry.credential)) previouslyUsed.push(candidate);
    else candidates.push(candidate);
  }
  const reusing = onceOnly && offlineFallback && !candidates.length && previouslyUsed.length > 0;
  const selected = selectCredentials(request.dcql_query, record, reusing ? previouslyUsed : candidates);
  const reserved = new Map(Array.from(selected?.values() ?? [], (item) => [item.credential, item]));
  const remaining = candidates.length - (reusing ? 0 : reserved.size);
  const renewalSuggested = onceOnly ? remaining <= policy.renewBelow :
    policy?.method === 'limited_time' && (!candidates.length ||
      candidates.every((item) => item.validUntil - Date.now() <= policy.renewBefore * 1000));
  const disclosure = selected && Array.from(selected, ([id, item]) => ({
    id, docType: record.docType, claims: item.claims.map(({ namespace, name }) => [namespace, name]),
  }));
  let used = false;
  return {
    disclosure,
    reusing,
    renewalSuggested,
    async submit(approved) {
      if (typeof approved !== 'boolean' || used || (request.exp !== undefined && request.exp <= seconds())) {
        throw new Error('Invalid, expired or already used confirmation');
      }
      used = true;
      const payload = request.state === undefined ? {} : { state: request.state };
      if (!approved || !selected) {
        payload.error = 'access_denied';
      } else {
        if ([...reserved.values()].some((item) => item.validUntil <= Date.now())) throw new Error('Credential expired before approval');
        if (onceOnly && !reusing) {
          // Complete durable reservation before any of the selected credentials leave the Wallet.
          for (const credential of reserved.keys()) await vault.reserveOnce(credential);
        }
        const transcript = await buildOid4vpRedirectTranscript(request.client_id, request.nonce, encryption.key, responseUri.href);
        const entries = [];
        for (const [id, item] of selected) entries.push([id, [deviceResponse(item, transcript, record.docType)]]);
        payload.vp_token = Object.fromEntries(entries);
      }
      const response = await encryptJweCompactEcdhEs(encryption.key, Buffer.from(JSON.stringify(payload)), encryption.enc);
      const result = await transport(responseUri, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ response }).toString(),
      });
      if (result.status !== 200 && result.status !== 204) throw new Error('Verifier rejected the response');
      const redirect = result.body ? JSON.parse(result.body)?.redirect_uri : undefined;
      return redirect === undefined ? undefined : verifierUrl(redirect, origin, { allowFragment: true }).href;
    },
  };
}
