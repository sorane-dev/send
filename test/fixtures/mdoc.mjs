// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createPrivateKey, randomBytes, X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { base64UrlDecode, toArrayBuffer } from '../../protocol/cose-envelope.js';
import {
  CborTag, decodeMdocCborExact, encodeMdocCbor, buildOid4vpDcApiTranscript, encryptJweCompactEcdhEs,
} from '../../protocol/oid4vp-mdoc.js';

export async function presentTestMdoc(jwt, origin, pki, disclosedClaims) {
  const jar = JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url'));
  const enc = jar.client_metadata.jwks.keys[0];
  const credential = jar.dcql_query.credentials[0];
  const device = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const cbor = await buildSignedMdocDeviceResponse({
    docType: credential.meta.doctype_value, namespace: credential.claims[0].path[0], disclosedClaims,
    sessionTranscriptCbor: await buildOid4vpDcApiTranscript(origin, jar.nonce, enc),
    issuerPrivateJwk: pki.dsPrivateJwk, x5chainDer: [pki.dsCertDer],
    devicePrivateJwk: await crypto.subtle.exportKey('jwk', device.privateKey),
    devicePublicJwk: await crypto.subtle.exportKey('jwk', device.publicKey),
  });
  const response = await encryptJweCompactEcdhEs(enc, Buffer.from(JSON.stringify({
    vp_token: { [credential.id]: [Buffer.from(cbor).toString('base64url')] },
  })));
  return { protocol: 'openid4vp-v1-signed', data: { response } };
}

export function generateTestIacaAndDsCerts(workDir) {
  const rootKeyPath = join(workDir, 'iaca-root.key.pem');
  const rootCertPath = join(workDir, 'iaca-root.cert.pem');
  const dsKeyPath = join(workDir, 'ds-leaf.key.pem');
  const dsCsrPath = join(workDir, 'ds-leaf.csr.pem');
  const dsCertPemPath = join(workDir, 'ds-leaf.cert.pem');
  const dsCertDerPath = join(workDir, 'ds-leaf.cert.der');
  const rootCertDerPath = join(workDir, 'iaca-root.cert.der');
  const extPath = join(workDir, 'v3-root.ext');

  writeFileSync(
    extPath,
    'basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n',
  );
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', rootKeyPath]);
  execFileSync('openssl', [
    'req', '-x509', '-new', '-key', rootKeyPath, '-sha256', '-days', '30',
    '-subj', '/C=JP/O=Sorane Test IACA/CN=Test IACA Root',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-out', rootCertPath,
  ]);
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', dsKeyPath]);
  execFileSync('openssl', [
    'req', '-new', '-key', dsKeyPath,
    '-subj', '/C=JP/O=Sorane Test Issuer/CN=Test Document Signer',
    '-out', dsCsrPath,
  ]);
  execFileSync('openssl', [
    'x509', '-req', '-in', dsCsrPath, '-CA', rootCertPath, '-CAkey', rootKeyPath,
    '-CAcreateserial', '-out', dsCertPemPath, '-days', '15', '-sha256',
  ]);
  execFileSync('openssl', ['x509', '-in', dsCertPemPath, '-outform', 'DER', '-out', dsCertDerPath]);
  execFileSync('openssl', ['x509', '-in', rootCertPath, '-outform', 'DER', '-out', rootCertDerPath]);

  const dsPrivKeyObj = createPrivateKey(readFileSync(dsKeyPath, 'utf8'));
  const dsPrivJwk = dsPrivKeyObj.export({ format: 'jwk' });
  const rootCertPem = readFileSync(rootCertPath, 'utf8');
  const dsCertDer = new Uint8Array(readFileSync(dsCertDerPath));
  const rootCertDer = new Uint8Array(readFileSync(rootCertDerPath));

  // Also generate an unrelated rogue root cert for negative trust anchor testing
  const rogueKeyPath = join(workDir, 'rogue-root.key.pem');
  const rogueCertPath = join(workDir, 'rogue-root.cert.pem');
  execFileSync('openssl', ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', rogueKeyPath]);
  execFileSync('openssl', [
    'req', '-x509', '-new', '-key', rogueKeyPath, '-sha256', '-days', '30',
    '-subj', '/C=JP/O=Untrusted CA/CN=Rogue Root',
    '-addext', 'basicConstraints=critical,CA:TRUE',
    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    '-out', rogueCertPath,
  ]);
  const rogueRootPem = readFileSync(rogueCertPath, 'utf8');

  // Sanity check with Node X509Certificate
  assert.ok(new X509Certificate(dsCertDer).verify(new X509Certificate(rootCertPem).publicKey));

  return {
    rootCertPem,
    rogueRootPem,
    dsCertDer,
    rootCertDer,
    dsPrivateJwk: {
      kty: 'EC',
      crv: 'P-256',
      x: dsPrivJwk.x,
      y: dsPrivJwk.y,
      d: dsPrivJwk.d,
    },
  };
}

function p256PublicJwkToCoseKeyMap(jwk) {
  return new Map([
    [1, 2],
    [-1, 1],
    [-2, base64UrlDecode(jwk.x)],
    [-3, base64UrlDecode(jwk.y)],
  ]);
}

async function signCoseSign1Es256({ privateJwk, payload, detachedPayload, unprotected }) {
  const prot = encodeMdocCbor(new Map([[1, -7]]));
  const toSign = payload ?? detachedPayload;
  const sigStruct = encodeMdocCbor(['Signature1', prot, new Uint8Array(0), toSign]);
  const key = await crypto.subtle.importKey(
    'jwk',
    { kty: 'EC', crv: 'P-256', x: privateJwk.x, y: privateJwk.y, d: privateJwk.d },
    { name: 'ECDSA', namedCurve: 'P-256' },
    false,
    ['sign'],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, toArrayBuffer(sigStruct)),
  );
  return new CborTag(18, [prot, unprotected ?? new Map(), payload ?? null, sig]);
}

export async function buildSignedMdocDeviceResponse({
  docType,
  namespace,
  disclosedClaims,
  issuerPrivateJwk,
  x5chainDer,
  devicePrivateJwk,
  devicePublicJwk,
  sessionTranscriptCbor,
  validFrom = '2025-01-01T00:00:00Z',
  validUntil = '2035-01-01T00:00:00Z',
}) {
  const taggedItems = [];
  const nsDigestMap = new Map();
  let digestId = 0;
  for (const [k, v] of Object.entries(disclosedClaims)) {
    const itemInner = encodeMdocCbor(
      new Map([
        ['digestID', digestId],
        ['random', randomBytes(16)],
        ['elementIdentifier', k],
        ['elementValue', v],
      ]),
    );
    const tagged = new CborTag(24, itemInner);
    const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor(tagged))));
    nsDigestMap.set(digestId, digest);
    taggedItems.push(tagged);
    digestId++;
  }

  const msoBytes = encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['digestAlgorithm', 'SHA-256'],
      ['valueDigests', new Map([[namespace, nsDigestMap]])],
      ['deviceKeyInfo', new Map([['deviceKey', p256PublicJwkToCoseKeyMap(devicePublicJwk)]])],
      ['docType', docType],
      [
        'validityInfo',
        new Map([
          ['signed', new CborTag(0, validFrom)],
          ['validFrom', new CborTag(0, validFrom)],
          ['validUntil', new CborTag(0, validUntil)],
        ]),
      ],
    ]),
  );
  const msoTaggedBytes = encodeMdocCbor(new CborTag(24, msoBytes));
  const issuerUnprot = new Map([[33, x5chainDer]]);
  const issuerAuth = await signCoseSign1Es256({
    privateJwk: issuerPrivateJwk,
    payload: msoTaggedBytes,
    unprotected: issuerUnprot,
  });

  const deviceNs = new CborTag(24, encodeMdocCbor(new Map()));
  const transcriptVal = decodeMdocTranscriptForFixture(sessionTranscriptCbor);
  const deviceAuthInner = encodeMdocCbor(['DeviceAuthentication', transcriptVal, docType, deviceNs]);
  const deviceAuthBytes = encodeMdocCbor(new CborTag(24, deviceAuthInner));
  const deviceSignature = await signCoseSign1Es256({
    privateJwk: devicePrivateJwk,
    payload: null,
    detachedPayload: deviceAuthBytes,
  });

  const doc = new Map([
    ['docType', docType],
    [
      'issuerSigned',
      new Map([
        ['nameSpaces', new Map([[namespace, taggedItems]])],
        ['issuerAuth', issuerAuth],
      ]),
    ],
    [
      'deviceSigned',
      new Map([
        ['nameSpaces', deviceNs],
        ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
      ]),
    ],
  ]);

  return encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['documents', [doc]],
      ['status', 0],
    ]),
  );
}

function decodeMdocTranscriptForFixture(bytes) {
  return decodeMdocCborExact(bytes);
}
