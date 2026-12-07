import test from 'node:test';
import assert from 'node:assert/strict';
import {
  validateSafeHttpsUrl,
  validateSafeHttpsUrlWithDns,
} from '../protocol/delivery-client.js';
import {
  CborTag,
  buildDigitalCredentialRequest,
  buildOid4vpSessionTranscript,
  buildStrictDcqlQuery,
  createOid4vpVerifierSession,
  decryptJweCompactEcdhEs,
  encodeMdocCbor,
  encryptJweCompactEcdhEs,
  generateEphemeralP256JweKey,
  isIndividualNumberClaim,
  jwkThumbprintSha256,
  validateDcqlPolicy,
  verifyAndConsumeOid4vpSessionWithIacaRoots,
  verifyX5chainAndExtractLeafP256Jwk,
} from '../protocol/oid4vp-mdoc.js';
import { base64UrlDecode, base64UrlEncode, concatBytes, toArrayBuffer } from '../protocol/cose-envelope.js';

function derWrap(tag, content) {
  const len = content.length;
  let hdr;
  if (len < 128) hdr = new Uint8Array([tag, len]);
  else if (len < 256) hdr = new Uint8Array([tag, 0x81, len]);
  else hdr = new Uint8Array([tag, 0x82, (len >> 8) & 0xff, len & 0xff]);
  return concatBytes(hdr, content);
}

function rawSig64ToDer(raw64) {
  const encodeInt = (bytes32) => {
    let i = 0;
    while (i < bytes32.length - 1 && bytes32[i] === 0) i++;
    let slice = bytes32.slice(i);
    if (slice[0] & 0x80) slice = concatBytes(new Uint8Array([0]), slice);
    return derWrap(0x02, slice);
  };
  return derWrap(0x30, concatBytes(encodeInt(raw64.slice(0, 32)), encodeInt(raw64.slice(32, 64))));
}

async function issueTestP256Cert({ subjectCn, issuerCn, subjectPubJwk, issuerPrivKey, isCa, notBefore, notAfter, extendedKeyUsage }) {
  const enc = new TextEncoder();
  const derCn = (cn) =>
    derWrap(
      0x30,
      derWrap(0x31, derWrap(0x30, concatBytes(derWrap(0x06, new Uint8Array([0x55, 0x04, 0x03])), derWrap(0x0c, enc.encode(cn))))),
    );
  const oidEcdsaSha256 = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
  const oidEcPub = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]);
  const oidP256 = new Uint8Array([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
  const oidBc = new Uint8Array([0x55, 0x1d, 0x13]);
  const oidKu = new Uint8Array([0x55, 0x1d, 0x0f]);

  const version = derWrap(0xa0, derWrap(0x02, new Uint8Array([0x02])));
  const serial = derWrap(0x02, new Uint8Array([0x01, 0x02, 0x03]));
  const sigAlg = derWrap(0x30, derWrap(0x06, oidEcdsaSha256));
  const issuer = derCn(issuerCn);
  const validity = derWrap(0x30, concatBytes(derWrap(0x17, enc.encode(notBefore)), derWrap(0x17, enc.encode(notAfter))));
  const subject = derCn(subjectCn);
  const x = base64UrlDecode(subjectPubJwk.x);
  const y = base64UrlDecode(subjectPubJwk.y);
  const spki = derWrap(
    0x30,
    concatBytes(
      derWrap(0x30, concatBytes(derWrap(0x06, oidEcPub), derWrap(0x06, oidP256))),
      derWrap(0x03, concatBytes(new Uint8Array([0x00, 0x04]), x, y)),
    ),
  );
  const bcInner = isCa ? derWrap(0x30, derWrap(0x01, new Uint8Array([0xff]))) : derWrap(0x30, new Uint8Array([]));
  const bcExt = derWrap(0x30, concatBytes(derWrap(0x06, oidBc), derWrap(0x01, new Uint8Array([0xff])), derWrap(0x04, bcInner)));
  let extsBody = bcExt;
  if (isCa) {
    const kuExt = derWrap(
      0x30,
      concatBytes(derWrap(0x06, oidKu), derWrap(0x01, new Uint8Array([0xff])), derWrap(0x04, derWrap(0x03, new Uint8Array([0x02, 0x04])))),
    );
    extsBody = concatBytes(extsBody, kuExt);
  }
  if (extendedKeyUsage) {
    const ekuExt = derWrap(0x30, concatBytes(
      derWrap(0x06, new Uint8Array([0x55, 0x1d, 0x25])),
      derWrap(0x01, new Uint8Array([0xff])),
      derWrap(0x04, derWrap(0x30, derWrap(0x06, extendedKeyUsage))),
    ));
    extsBody = concatBytes(extsBody, ekuExt);
  }
  const exts = derWrap(0xa3, derWrap(0x30, extsBody));
  const tbs = derWrap(0x30, concatBytes(version, serial, sigAlg, issuer, validity, subject, spki, exts));

  const rawSig = new Uint8Array(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, issuerPrivKey, toArrayBuffer(tbs)),
  );
  const sigDer = rawSig64ToDer(rawSig);
  return derWrap(0x30, concatBytes(tbs, sigAlg, derWrap(0x03, concatBytes(new Uint8Array([0x00]), sigDer))));
}

test('SSRF guard enforces port 443, blocks .local/.internal, and validates DNS resolution', async () => {
  assert.throws(() => validateSafeHttpsUrl('http://example.com/a'));
  assert.throws(() => validateSafeHttpsUrl('https://example.com:8443/a'));
  assert.throws(() => validateSafeHttpsUrl('https://printer.local/a'));
  assert.throws(() => validateSafeHttpsUrl('https://metadata.google.internal/a'));
  assert.throws(() => validateSafeHttpsUrl('https://100.64.0.1/a'));
  assert.throws(() => validateSafeHttpsUrl('https://[ff02::1]/a'));

  assert.equal(validateSafeHttpsUrl('https://example.com:443/a').hostname, 'example.com');

  await assert.rejects(
    validateSafeHttpsUrlWithDns('https://rebind.example.com/blob', {
      dnsLookup: async () => [{ address: '127.0.0.1' }],
    }),
    /Resolved private or loopback IP rejected/,
  );
  await assert.rejects(
    validateSafeHttpsUrlWithDns('https://rebind.example.com/blob', {
      dnsLookup: async () => [{ address: '100.64.1.5' }],
    }),
    /Resolved private or loopback IP rejected/,
  );
  await assert.rejects(
    validateSafeHttpsUrlWithDns('https://rebind.example.com/blob', {
      dnsLookup: async () => [{ address: 'fd00::1' }],
    }),
    /Resolved private or loopback IP rejected/,
  );
  const ok = await validateSafeHttpsUrlWithDns('https://public.example.com/blob', {
    dnsLookup: async () => [{ address: '93.184.216.34' }],
  });
  assert.deepEqual(ok.addresses, ['93.184.216.34']);
});

test('OID4VP DCQL policy enforces My Number statutory basis and data minimization', () => {
  assert.equal(isIndividualNumberClaim('individual_number'), true);
  assert.equal(isIndividualNumberClaim('jp:kojin-bango'), true);
  assert.equal(isIndividualNumberClaim('family_name'), false);

  const minimal = [{ namespace: 'org.iso.18013.5.1.jp', claim_name: 'family_name' }];
  const withMyNum = [...minimal, { namespace: 'org.iso.18013.5.1.jp', claim_name: 'individual_number' }];

  assert.throws(() => buildStrictDcqlQuery('id1', 'org.iso.18013.5.1.jp.MyNumberCard', withMyNum));
  assert.throws(() => buildStrictDcqlQuery('id1', 'org.iso.18013.5.1.jp.MyNumberCard', []));

  const basis = {
    law_name: '番号法',
    provision: '第9条',
    purpose: '税務手続',
    authorized_verifier_id: 'jp:gov:nta',
  };
  const dcql = buildStrictDcqlQuery('id1', 'org.iso.18013.5.1.jp.MyNumberCard', withMyNum, basis);
  assert.throws(() => validateDcqlPolicy(dcql, false, basis));
  assert.throws(() =>
    buildDigitalCredentialRequest({
      protocol: 'openid4vp-v1-unsigned',
      nonce: 'n1',
      client_id: 'https://verifier.example.jp',
      dcql_query_json: dcql,
      statutory_basis: basis,
    }),
  );
  const validated = validateDcqlPolicy(dcql, true, basis);
  assert.equal(validated.length, 2);
});

test('OID4VP JWE + x5chain PKIX + mDOC DeviceResponse + one-time Verifier session E2E', async () => {
  // JWE roundtrip
  const eph = await generateEphemeralP256JweKey('eph-ts-1');
  const jwe = await encryptJweCompactEcdhEs(eph.publicJwk, new TextEncoder().encode('hello-jwe'));
  const plain = await decryptJweCompactEcdhEs(eph.privateJwk, jwe);
  assert.equal(new TextDecoder().decode(plain), 'hello-jwe');

  // Generate IACA root, DS leaf, and Holder device P-256 keys
  const iacaKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const dsKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const devKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const rogueKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);

  const iacaPub = await crypto.subtle.exportKey('jwk', iacaKp.publicKey);
  const dsPub = await crypto.subtle.exportKey('jwk', dsKp.publicKey);
  const devPub = await crypto.subtle.exportKey('jwk', devKp.publicKey);
  const roguePub = await crypto.subtle.exportKey('jwk', rogueKp.publicKey);

  const iacaDer = await issueTestP256Cert({
    subjectCn: 'JP-IACA-Root',
    issuerCn: 'JP-IACA-Root',
    subjectPubJwk: iacaPub,
    issuerPrivKey: iacaKp.privateKey,
    isCa: true,
    notBefore: '260101000000Z',
    notAfter: '300101000000Z',
  });
  const dsCertificate = {
    subjectCn: 'JP-DS-Leaf',
    issuerCn: 'JP-IACA-Root',
    subjectPubJwk: dsPub,
    issuerPrivKey: iacaKp.privateKey,
    isCa: false,
    notBefore: '260101000000Z',
    notAfter: '300101000000Z',
  };
  const dsDer = await issueTestP256Cert({
    ...dsCertificate,
    extendedKeyUsage: new Uint8Array([0x28, 0x81, 0x8c, 0x5d, 0x05, 0x01, 0x02]), // mdlDS
  });
  const wrongPurposeDer = await issueTestP256Cert({
    ...dsCertificate,
    extendedKeyUsage: new Uint8Array([0x28, 0x81, 0x8c, 0x5d, 0x05, 0x01, 0x06]), // mdlReaderAuth
  });
  const rogueDer = await issueTestP256Cert({
    subjectCn: 'Rogue-IACA',
    issuerCn: 'Rogue-IACA',
    subjectPubJwk: roguePub,
    issuerPrivKey: rogueKp.privateKey,
    isCa: true,
    notBefore: '260101000000Z',
    notAfter: '300101000000Z',
  });

  const nowSec = Math.floor(Date.parse('2026-06-01T12:00:00Z') / 1000);
  const leafJwk = await verifyX5chainAndExtractLeafP256Jwk([dsDer], [iacaDer], nowSec, 'mdoc-document');
  assert.equal(leafJwk.x, dsPub.x);
  await assert.rejects(verifyX5chainAndExtractLeafP256Jwk([dsDer], [rogueDer], nowSec, 'mdoc-document'), /not anchored/);
  await assert.rejects(verifyX5chainAndExtractLeafP256Jwk([dsDer], [iacaDer], nowSec, 'mdoc-status'), /ExtendedKeyUsage/);
  await assert.rejects(verifyX5chainAndExtractLeafP256Jwk([wrongPurposeDer], [iacaDer], nowSec, 'mdoc-document'), /ExtendedKeyUsage/);

  // Create Verifier session
  const session = await createOid4vpVerifierSession({
    sessionId: 'sess-ts-1',
    verifierDid: 'did:jwk:verifier',
    expectedHolderDid: 'did:jwk:holder',
    expectedOrigin: 'https://verifier.example.jp',
    clientId: 'https://verifier.example.jp',
    saltHex: 'cafebabe',
    allowedClaims: [{ namespace: 'org.iso.18013.5.1.jp', claim_name: 'family_name' }],
    expiresAtSec: nowSec + 600,
  });

  // Build mDOC DeviceResponse CBOR
  const itemBytes = encodeMdocCbor(
    new Map([
      ['digestID', 0],
      ['random', new Uint8Array(16)],
      ['elementIdentifier', 'family_name'],
      ['elementValue', 'Sato'],
    ]),
  );
  const taggedItem = new CborTag(24, itemBytes);
  const itemDigest = new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor(taggedItem))));

  const msoBytes = encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      ['digestAlgorithm', 'SHA-256'],
      ['docType', 'org.iso.18013.5.1.jp.MyNumberCard'],
      ['valueDigests', new Map([['org.iso.18013.5.1.jp', new Map([[0, itemDigest]])]])],
      [
        'deviceKeyInfo',
        new Map([
          [
            'deviceKey',
            new Map([
              [1, 2],
              [-1, 1],
              [-2, base64UrlDecode(devPub.x)],
              [-3, base64UrlDecode(devPub.y)],
            ]),
          ],
        ]),
      ],
      [
        'validityInfo',
        new Map([
          ['validFrom', new CborTag(0, '2026-01-01T00:00:00Z')],
          ['validUntil', new CborTag(0, '2030-01-01T00:00:00Z')],
        ]),
      ],
    ]),
  );
  const msoTagged = encodeMdocCbor(new CborTag(24, msoBytes));
  const prot = encodeMdocCbor(new Map([[1, -7]]));
  const issuerSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      dsKp.privateKey,
      toArrayBuffer(encodeMdocCbor(['Signature1', prot, new Uint8Array(0), msoTagged])),
    ),
  );
  const issuerAuth = new CborTag(18, [prot, new Map([[33, dsDer]]), msoTagged, issuerSig]);

  const jwkThumbprint = await jwkThumbprintSha256(session.ephemeral_jwe_key.publicJwk);
  const transcript = await buildOid4vpSessionTranscript(
    session.client_id,
    session.bound_nonce,
    jwkThumbprint,
    session.expected_origin,
  );
  const devNs = new CborTag(24, encodeMdocCbor(new Map()));
  const transcriptVal = [null, null, ['OpenID4VPHandover', new Uint8Array(await crypto.subtle.digest('SHA-256', toArrayBuffer(encodeMdocCbor([session.client_id, session.bound_nonce, jwkThumbprint, session.expected_origin]))))]];
  void transcript;
  const devAuthBytes = encodeMdocCbor(
    new CborTag(24, encodeMdocCbor(['DeviceAuthentication', transcriptVal, 'org.iso.18013.5.1.jp.MyNumberCard', devNs])),
  );
  const devSig = new Uint8Array(
    await crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      devKp.privateKey,
      toArrayBuffer(encodeMdocCbor(['Signature1', prot, new Uint8Array(0), devAuthBytes])),
    ),
  );
  const deviceSignature = new CborTag(18, [prot, new Map(), null, devSig]);

  const drCbor = encodeMdocCbor(
    new Map([
      ['version', '1.0'],
      [
        'documents',
        [
          new Map([
            ['docType', 'org.iso.18013.5.1.jp.MyNumberCard'],
            [
              'issuerSigned',
              new Map([
                ['nameSpaces', new Map([['org.iso.18013.5.1.jp', [taggedItem]]])],
                ['issuerAuth', issuerAuth],
              ]),
            ],
            [
              'deviceSigned',
              new Map([
                ['nameSpaces', devNs],
                ['deviceAuth', new Map([['deviceSignature', deviceSignature]])],
              ]),
            ],
          ]),
        ],
      ],
      ['status', 0],
    ]),
  );

  const encVp = await encryptJweCompactEcdhEs(
    session.ephemeral_jwe_key.publicJwk,
    new TextEncoder().encode(JSON.stringify({ vp_token: { id1: [base64UrlEncode(drCbor)] } })),
  );
  const credentialJson = JSON.stringify({ protocol: 'openid4vp-v1-signed', data: { response: encVp } });

  const docs = await verifyAndConsumeOid4vpSessionWithIacaRoots(session, {
    actualSenderDid: 'did:jwk:holder',
    credentialJson,
    trustedIacaRootsDer: [iacaDer],
    queryId: 'id1',
    nowEpochSec: nowSec,
    nowRfc3339: '2026-06-01T12:00:00Z',
  });
  assert.equal(docs.length, 1);
  assert.equal(docs[0].claims['org.iso.18013.5.1.jp'].family_name, 'Sato');

  // Replay must be rejected
  await assert.rejects(
    verifyAndConsumeOid4vpSessionWithIacaRoots(session, {
      actualSenderDid: 'did:jwk:holder',
      credentialJson,
      trustedIacaRootsDer: [iacaDer],
      queryId: 'id1',
      nowEpochSec: nowSec,
    }),
    /already consumed/,
  );
});
