// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import test from 'node:test';

import { generateSigningKeyPair, didJwkFromPublicJwk } from '../protocol/delivery-envelope.js';
import {
  attachPqcTimestampToReceipt,
  buildRfc3161TimeStampReq,
  computeReceiptCanonicalDigest,
  issueDeliveryReceiptCredential,
  issuePqcTimestampToken,
  verifyDeliveryReceiptCredential,
  verifyPqcTimestampToken,
  verifyReceiptTimestampEvidence,
} from '../protocol/delivery-receipt.js';
import { encodeCbor } from '../protocol/cose-envelope.js';
import {
  inspectC2paAttachment,
  inspectMdocAttachment,
  inspectSdJwtAttachment,
} from '../protocol/sandbox-artifacts.js';

test('CA-KEY-08 RFC 3161 DER TimeStampReq & ML-DSA PQC timestamp evidence verify on delivery receipts', async () => {
  const issuer = await generateSigningKeyPair('ML-DSA-65');
  const tsa = await generateSigningKeyPair('ML-DSA-87');
  const subject = {
    id: issuer.did,
    envelope_id: 'a'.repeat(64),
    recipient_bucket: 'b'.repeat(64),
    submitted_at: 1770000000000,
    relay_url: 'https://relay.example.jp/api/delivery/v1',
  };
  const validFrom = new Date(1770000000000).toISOString();
  const digest = await computeReceiptCanonicalDigest(
    {
      '@context': ['https://www.w3.org/ns/credentials/v2'],
      type: ['VerifiableCredential', 'SubmissionReceiptCredential'],
      issuer: issuer.did,
      validFrom,
      credentialSubject: subject,
    },
    'sha-384',
  );
  assert.equal(digest.byteLength, 48);

  const tsReqDer = buildRfc3161TimeStampReq(digest, 'sha-384', new Uint8Array([0x01, 0x02, 0x03]));
  assert.equal(tsReqDer[0], 0x30); // ASN.1 SEQUENCE

  const tsEvidence = await issuePqcTimestampToken({
    messageImprint: digest,
    hashAlg: 'sha-384',
    tsaPrivateJwk: tsa.privateJwk,
    tsaPublicJwk: tsa.publicJwk,
    genTimeIso: '2026-12-19T00:00:01.000Z',
    policyOid: '1.3.6.1.4.1.99999.2',
  });
  const tokenCheck = await verifyPqcTimestampToken(tsEvidence, digest, tsa.did);
  assert.equal(tokenCheck.valid, true);
  assert.equal((await verifyPqcTimestampToken(tsEvidence, digest)).valid, false);
  await assert.rejects(issuePqcTimestampToken({
    messageImprint: digest, tsaPrivateJwk: tsa.privateJwk, tsaPublicJwk: tsa.publicJwk,
    genTimeIso: '2026-02-30T00:00:00Z',
  }), /Invalid TSA time/);

  // Include pqc_timestamp evidence at issuance so BOTH VC COSE proof and TSA evidence verify together
  const vcWithTs = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject,
    issuerPrivateJwk: issuer.privateJwk,
    issuerPublicJwk: issuer.publicJwk,
    issuedAtMs: 1770000000000,
    evidence: { pqc_timestamp: tsEvidence },
  });
  const vcCheck = await verifyDeliveryReceiptCredential(vcWithTs, issuer.did);
  assert.equal(vcCheck.valid, true);
  const tsCheck = await verifyReceiptTimestampEvidence(vcWithTs, tsa.did);
  assert.equal(tsCheck.valid, true);

  // Mutated digest or wrong TSA DID fails
  const badDigest = new Uint8Array(digest);
  badDigest[0] ^= 0xff;
  const badVerify = await verifyPqcTimestampToken(tsEvidence, badDigest, tsa.did);
  assert.equal(badVerify.valid, false);
  const wrongTsa = await verifyReceiptTimestampEvidence(vcWithTs, didJwkFromPublicJwk(issuer.publicJwk));
  assert.equal(wrongTsa.valid, false);

  for (const change of [{ policy_oid: '1.2.3' }, { rfc3161_req_b64u: 'invalid' }, { hash_alg: 'unknown' }]) {
    assert.equal((await verifyPqcTimestampToken({ ...tsEvidence, ...change }, digest, tsa.did)).valid, false);
  }
  await assert.rejects(computeReceiptCanonicalDigest(vcWithTs, 'unknown'));
  // Attaching evidence must preserve both proofs.
  const baseVc = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential',
    subject,
    issuerPrivateJwk: issuer.privateJwk,
    issuerPublicJwk: issuer.publicJwk,
    issuedAtMs: 1770000000000,
  });
  const attached = await attachPqcTimestampToReceipt(baseVc, {
    issuerPrivateJwk: issuer.privateJwk, issuerPublicJwk: issuer.publicJwk,
    hashAlg: 'sha-256',
    tsaPrivateJwk: tsa.privateJwk,
    tsaPublicJwk: tsa.publicJwk,
    genTimeIso: '2026-12-19T00:00:02.000Z',
  });
  assert.equal((await verifyDeliveryReceiptCredential(attached, issuer.did)).valid, true);
  assert.equal((await verifyReceiptTimestampEvidence(attached, tsa.did, issuer.did)).valid, true);

  // Under gov-pqc-2027, sha-256 digest and ES256 TSA signing downgrades must be rejected
  const { GOV_PQC_2027_PROFILE, toAgilityPolicy } = await import('../protocol/ds5x1-profile.js');
  const govPolicy = toAgilityPolicy(GOV_PQC_2027_PROFILE);
  assert.equal((await verifyReceiptTimestampEvidence(vcWithTs, tsa.did, issuer.did, govPolicy)).valid, true);
  assert.equal((await verifyReceiptTimestampEvidence(attached, tsa.did, issuer.did, govPolicy)).valid, false);
  const esTsa = await generateSigningKeyPair('ES256');
  const esTs = await issuePqcTimestampToken({
    messageImprint: digest, hashAlg: 'sha-384',
    tsaPrivateJwk: esTsa.privateJwk, tsaPublicJwk: esTsa.publicJwk,
    genTimeIso: '2026-12-19T00:00:01.000Z',
  });
  assert.equal((await verifyPqcTimestampToken(esTs, digest, esTsa.did, govPolicy)).valid, false);

  // Timestamp gen_time predating receipt validFrom must be rejected
  const earlyTs = await issuePqcTimestampToken({
    messageImprint: digest, hashAlg: 'sha-384',
    tsaPrivateJwk: tsa.privateJwk, tsaPublicJwk: tsa.publicJwk,
    genTimeIso: '2026-01-01T00:00:00.000Z',
  });
  const earlyVc = await issueDeliveryReceiptCredential({
    receiptType: 'SubmissionReceiptCredential', subject,
    issuerPrivateJwk: issuer.privateJwk, issuerPublicJwk: issuer.publicJwk,
    issuedAtMs: 1770000000000, evidence: { pqc_timestamp: earlyTs },
  });
  assert.equal((await verifyReceiptTimestampEvidence(earlyVc, tsa.did, issuer.did, govPolicy)).valid, false);
});

test('Sandbox Stage 2 artifact inspectors detect C2PA OOXML, PQC SD-JWT VC, and PQC mdoc metadata', async () => {
  // 1. C2PA-annotated synthetic OOXML ZIP container
  const ooxmlC2paBytes = new TextEncoder().encode(
    'PK\x03\x04...[Content_Types].xml...word/document.xml...jumb...c2pa.manifest...end',
  );
  const c2paInfo = await inspectC2paAttachment(ooxmlC2paBytes, 'policy-signed.docx');
  assert.equal(c2paInfo.kind, 'c2pa_ooxml');
  assert.equal(c2paInfo.isZipContainer, true);
  assert.equal(c2paInfo.hasOoxmlStructure, true);
  assert.equal(c2paInfo.hasC2paManifest, true);
  assert.match(c2paInfo.sha384, /^[0-9a-f]{96}$/);

  // 2. PQC SD-JWT VC inspection (ML-DSA-65 vs ES256)
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const sdJwtPqc = `${b64u({ alg: 'ML-DSA-65', typ: 'vc+sd-jwt', kid: 'k1' })}.${b64u({ iss: 'https://issuer.go.jp', vct: 'urn:jp:qual' })}.sig~disc1~disc2~kbHdr.kbPay.kbSig`;
  const sdInfo = inspectSdJwtAttachment(sdJwtPqc);
  assert.equal(sdInfo.alg, 'ML-DSA-65');
  assert.equal(sdInfo.pqcReady, true);
  assert.equal(sdInfo.disclosureCount, 2);
  assert.equal(sdInfo.hasKeyBindingJwt, true);

  const sdJwtEs256 = `${b64u({ alg: 'ES256', typ: 'vc+sd-jwt' })}.${b64u({ iss: 'https://legacy.example' })}.sig~disc1`;
  assert.equal(inspectSdJwtAttachment(sdJwtEs256).pqcReady, false);

  // 3. ISO 18013-5 mdoc inspection with COSE ML-DSA-65 (-49)
  const protHdr = encodeCbor(new Map([[1, -49]]));
  const mdocCbor = encodeCbor(
    new Map([
      ['version', '1.0'],
      [
        'documents',
        [
          new Map([
            ['docType', 'org.iso.18013.5.1.mDL'],
            [
              'issuerSigned',
              new Map([
                ['issuerAuth', [protHdr, new Map(), new Uint8Array([1, 2]), new Uint8Array([3, 4])]],
              ]),
            ],
          ]),
        ],
      ],
    ]),
  );
  const mdocInfo = inspectMdocAttachment(mdocCbor);
  assert.equal(mdocInfo.coseAlgId, -49);
  assert.equal(mdocInfo.algName, 'ML-DSA-65');
  assert.equal(mdocInfo.pqcReady, true);
  assert.deepEqual(mdocInfo.docTypes, ['org.iso.18013.5.1.mDL']);
});
