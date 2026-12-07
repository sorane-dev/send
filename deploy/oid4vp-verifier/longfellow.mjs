// SPDX-License-Identifier: MIT OR Apache-2.0
import { X509Certificate } from 'node:crypto';
import { CborTag, decodeMdocCborExact, verifyX5chainAndExtractLeafP256Jwk } from '../../protocol/oid4vp-mdoc.js';

// Longfellow v0.9, kZkSpecs, circuit version 7 for one disclosed claim.
const circuitHash = '8d079211715200ff06c5109639245502bfe94aa869908d31176aae4016182121';
export const longfellowAgeCircuit = Object.freeze({
  id: circuitHash, system: 'longfellow-libzk-v1', circuit_hash: circuitHash,
  num_attributes: 1, version: 7, block_enc_hash: 4151, block_enc_sig: 4096,
});

export function longfellowVerifierUrl(value) {
  if (typeof value !== 'string') throw new Error('Configure a loopback Longfellow verifier URL');
  const endpoint = new URL(value);
  if (endpoint.origin !== `http://127.0.0.1:${endpoint.port}` ||
      !endpoint.port || endpoint.href !== `${endpoint.origin}/zkverify`) {
    throw new Error('Configure the local Longfellow /zkverify endpoint on 127.0.0.1');
  }
  return endpoint;
}

function readChain(value) {
  if (Array.isArray(value)) {
    if (!value.length || value.length > 8 || value.some((item) => !(item instanceof Uint8Array))) {
      throw new Error('Invalid Longfellow issuer chain');
    }
    return value;
  }
  if (!(value instanceof Uint8Array) || !value.length) throw new Error('Missing Longfellow issuer chain');
  const chain = [];
  let remaining = Buffer.from(value);
  while (remaining.length && chain.length < 8) {
    const { raw } = new X509Certificate(remaining);
    if (!remaining.subarray(0, raw.length).equals(raw)) throw new Error('Invalid DER chain');
    chain.push(raw);
    remaining = remaining.subarray(raw.length);
  }
  if (remaining.length) throw new Error('Longfellow issuer chain is too long');
  return chain;
}

export async function verifyLongfellowAge({
  bytes, transcript, docType, namespace, roots, endpoint, nowSec = Math.floor(Date.now() / 1000),
}) {
  const response = decodeMdocCborExact(bytes);
  const documents = response instanceof Map && response.get('zkDocuments');
  if (response?.get?.('version') !== '1.0' || response.get('status') !== 0 ||
      response.has('documents') || response.has('documentErrors') || !Array.isArray(documents) || documents.length !== 1) {
    throw new Error('Expected a single Longfellow ZK document');
  }
  const document = documents[0];
  const documentData = document?.get?.('documentData');
  const rawData = documentData instanceof CborTag && documentData.tag === 24 ? documentData.value : documentData;
  if (!(rawData instanceof Uint8Array) || !(document.get('proof') instanceof Uint8Array) || !document.get('proof').length) {
    throw new Error('Invalid Longfellow presentation');
  }
  const data = decodeMdocCborExact(rawData);
  if (!(data instanceof Map) || data.get('docType') !== docType ||
      data.get('zkSystemId') !== circuitHash) throw new Error('Unexpected Longfellow document or circuit');
  const timestamp = data.get('timestamp');
  const time = timestamp instanceof CborTag && timestamp.tag === 0 && typeof timestamp.value === 'string'
    ? Date.parse(timestamp.value) / 1000 : NaN;
  if (!Number.isSafeInteger(time) || time > nowSec + 30 || time < nowSec - 300) {
    throw new Error('Longfellow proof timestamp is outside the verification window');
  }
  const signed = data.get('issuerSigned');
  const attributes = signed instanceof Map && signed.size === 1 && signed.get(namespace);
  const claim = Array.isArray(attributes) && attributes.length === 1 && attributes[0];
  if (!(claim instanceof Map) || claim.size !== 2 || claim.get('elementIdentifier') !== 'age_over_18' ||
      claim.get('elementValue') !== true) throw new Error('Longfellow presentation does not disclose exactly age_over_18=true');
  const chain = readChain(data.get('msoX5chain'));
  if (new X509Certificate(chain[0]).ca) throw new Error('Expected a Longfellow document signer certificate');
  await verifyX5chainAndExtractLeafP256Jwk(chain, roots, nowSec, 'mdoc-document');

  const result = await fetch(longfellowVerifierUrl(endpoint.toString()), {
    method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      Transcript: Buffer.from(transcript).toString('base64'),
      ZKDeviceResponseCBOR: Buffer.from(bytes).toString('base64'),
    }),
  });
  if (!result.ok || !result.headers.get('content-type')?.startsWith('application/json')) {
    throw new Error('Longfellow verification service rejected the proof');
  }
  const reader = result.body.getReader();
  const parts = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.length;
      if (size > 8192) throw new Error('Longfellow response too large');
      parts.push(value);
    }
  } finally { await reader.cancel(); }
  const verified = JSON.parse(Buffer.concat(parts));
  const claims = verified.Claims?.[namespace];
  if (verified.Status !== true || Object.keys(verified.Claims ?? {}).length !== 1 ||
      !Array.isArray(claims) || claims.length !== 1 ||
      claims[0].ElementIdentifier !== 'age_over_18' || claims[0].ElementValue !== '9Q==') {
    throw new Error('Longfellow did not verify the age condition');
  }
}
