// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../protocol/procedure-template.js';
import {
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  readSpotRosterRowV2,
} from '../protocol/spot-intake.js';
import {
  compareIdentityClaimValue,
  createSpotOid4vpConfig,
  parseIacaCertificateInput,
  verifySpotOid4vpRequest,
  verifySpotResponseIdentity,
} from '../protocol/spot-oid4vp.js';
import { generateTestIacaAndDsCerts, presentTestMdoc } from './fixtures/mdoc.mjs';

const ORIGIN = 'https://send.example.test';
const RELAY = `${ORIGIN}/api/delivery/v1`;

async function makeOrganizerFixtures(templateFile) {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair('#enc', 'X-Wing');
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ url: RELAY, provider: 'custom', priority: 1 }],
  });
  const md = readFileSync(new URL(`../docs/templates/${templateFile}`, import.meta.url), 'utf8');
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: did,
    relayUrl: RELAY,
    includeIdentityVerification: true,
  });
  return { signing, encryption, did, manifest, compiled };
}

test('parseIacaCertificateInput accepts raw DER and PEM, and rejects invalid inputs', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-spot-iaca-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const pem = readFileSync(join(dir, 'iaca-root.cert.pem'), 'utf8');

  const parsedDer = parseIacaCertificateInput(pki.rootCertDer);
  const parsedPem = parseIacaCertificateInput(pem);
  const parsedPemBytes = parseIacaCertificateInput(new TextEncoder().encode(pem));

  assert.deepEqual(parsedDer, pki.rootCertDer);
  assert.deepEqual(parsedPem, pki.rootCertDer);
  assert.deepEqual(parsedPemBytes, pki.rootCertDer);

  assert.throws(() => parseIacaCertificateInput(new Uint8Array()), /non-empty/);
  assert.throws(() => parseIacaCertificateInput('not a cert'), /PEM certificate block/);
  assert.throws(() => parseIacaCertificateInput('-----BEGIN CERTIFICATE-----\n@@@\n-----END CERTIFICATE-----'), /Malformed PEM/);
  assert.throws(() => parseIacaCertificateInput(new Uint8Array([0x30, 0x03, 0x01, 0x02, 0x03])));
});

test('createSpotOid4vpConfig and verifySpotOid4vpRequest sign and strictly validate origin, key, and DCQL', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-spot-jar-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const pki = generateTestIacaAndDsCerts(dir);
  const org = await makeOrganizerFixtures('risai-shomei-field.procedure.md');

  const cfg = await createSpotOid4vpConfig({
    signing: org.signing,
    verifierDid: org.did,
    expectedOrigin: ORIGIN,
    formId: org.compiled.spotFormV2.id,
    rosterId: org.compiled.spotFormV2.rosterId,
    identityVerification: org.compiled.spotFormV2.identityVerification,
    trustedIacaRootsDer: [pki.rootCertDer],
  });

  const form = {
    receiverDid: org.did,
    identityVerification: {
      ...org.compiled.spotFormV2.identityVerification,
      oid4vp_request: cfg.oid4vpRequest,
      expected_origin: cfg.expectedOrigin,
      query_id: cfg.queryId,
    },
  };

  const verifiedReq = await verifySpotOid4vpRequest(form, ORIGIN);
  assert.equal(verifiedReq.protocol, 'openid4vp-v1-signed');
  assert.equal(verifiedReq.client_id, `decentralized_identifier:${org.did}`);

  // Origin mismatch rejected
  await assert.rejects(() => verifySpotOid4vpRequest(form, 'https://evil.example.test'), /browser origin/);

  // Tampered outer DCQL rejected
  const tamperedForm = {
    ...form,
    identityVerification: {
      ...form.identityVerification,
      oid4vp_request: {
        ...cfg.oid4vpRequest,
        dcql_query_json: JSON.stringify({ credentials: [] }),
      },
    },
  };
  await assert.rejects(() => verifySpotOid4vpRequest(tamperedForm, ORIGIN), /query or browser origin/);

  // Wrong client_id rejected
  await assert.rejects(
    () => verifySpotOid4vpRequest({
      ...form,
      identityVerification: {
        ...form.identityVerification,
        oid4vp_request: { ...cfg.oid4vpRequest, client_id: 'decentralized_identifier:did:jwk:other' },
      },
    }, ORIGIN),
    /client_id/,
  );

  // Missing IACA root rejected
  await assert.rejects(
    () => createSpotOid4vpConfig({
      signing: org.signing,
      verifierDid: org.did,
      expectedOrigin: ORIGIN,
      formId: 'f1',
      rosterId: 'r1',
      identityVerification: org.compiled.spotFormV2.identityVerification,
      trustedIacaRootsDer: [],
    }),
    /trusted IACA root/,
  );

  // Non-EC signing key rejected
  await assert.rejects(
    () => createSpotOid4vpConfig({
      signing: { publicJwk: { kty: 'AKP' }, privateJwk: { kty: 'AKP', d: '' } },
      verifierDid: org.did,
      expectedOrigin: ORIGIN,
      formId: 'f1',
      rosterId: 'r1',
      identityVerification: org.compiled.spotFormV2.identityVerification,
      trustedIacaRootsDer: [pki.rootCertDer],
    }),
    /P-256/,
  );

  // Missing statutory_basis for Individual Number claim rejected
  await assert.rejects(
    () => createSpotOid4vpConfig({
      signing: org.signing,
      verifierDid: org.did,
      expectedOrigin: ORIGIN,
      formId: 'f_mynum',
      rosterId: 'r_mynum',
      identityVerification: {
        required: true,
        accepted_documents: ['my_number_card'],
        require_identity_match: true,
        claims: [{
          id: 'my_number',
          doctype: 'jp.go.digital.jpki.1',
          namespace: 'jp.go.digital.jpki.1',
          element: 'individual_number',
          required: true,
          field_ids: ['individual_number'],
        }],
      },
      trustedIacaRootsDer: [pki.rootCertDer],
    }),
    /statutory_basis/,
  );
});

test('compareIdentityClaimValue enforces exact, whitespace, GJS/IVS HITL review, and mismatch', () => {
  assert.equal(compareIdentityClaimValue('葛飾 太郎', '葛飾太郎'), 'exact');
  assert.equal(compareIdentityClaimValue('葛飾\u3000太郎', '葛飾 太郎'), 'exact');
  assert.equal(compareIdentityClaimValue('高橋 太郎', '髙橋 太郎'), 'hitl_review_required');
  assert.equal(compareIdentityClaimValue('崎山 花子', '﨑山 花子'), 'hitl_review_required');
  assert.equal(compareIdentityClaimValue('葛飾 太郎', '葛\u{E0102}飾 太郎'), 'hitl_review_required');
  assert.equal(compareIdentityClaimValue('東京都葛飾区1ー2ー3', '東京都葛飾区1-2-3'), 'hitl_review_required');
  assert.equal(compareIdentityClaimValue('偽造 別人', '葛飾 太郎'), 'mismatch');
});

test('Spot v2 OID4VP end-to-end: auto-transcription, exact match, HITL variant, mismatch, replay, wrong IACA, and missing presentation', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'send-spot-e2e-'));
  const otherDir = await mkdtemp(join(tmpdir(), 'send-spot-other-'));
  t.after(async () => {
    await rm(dir, { recursive: true, force: true });
    await rm(otherDir, { recursive: true, force: true });
  });
  const pki = generateTestIacaAndDsCerts(dir);
  const wrongPki = generateTestIacaAndDsCerts(otherDir);
  const org = await makeOrganizerFixtures('risai-shomei-field.procedure.md');

  const cfg = await createSpotOid4vpConfig({
    signing: org.signing,
    verifierDid: org.did,
    expectedOrigin: ORIGIN,
    formId: org.compiled.spotFormV2.id,
    rosterId: org.compiled.spotFormV2.rosterId,
    identityVerification: org.compiled.spotFormV2.identityVerification,
    trustedIacaRootsDer: [pki.rootCertDer],
  });
  const formDef = {
    ...org.compiled.spotFormV2,
    identityVerification: {
      ...org.compiled.spotFormV2.identityVerification,
      oid4vp_request: cfg.oid4vpRequest,
      expected_origin: cfg.expectedOrigin,
      query_id: cfg.queryId,
    },
  };
  const signed = await createSignedSpotFormV2(formDef, org.signing);
  const openForm = { form: signed.form, formSha256: signed.formSha256, manifest: org.manifest };

  const baseAnswers = {
    applicant_type: '本人（世帯主）',
    disaster_name: '令和8年テスト水害',
    disaster_date: '2026-10-01',
    assessment_method: '現地調査を希望',
  };

  // 1. Missing presentation rejected by prepareSpotResponseV2
  await assert.rejects(
    () => prepareSpotResponseV2(openForm, baseAnswers),
    /OID4VP identity verification presentation is required/,
  );

  // Build synthetic OS wallet mdoc presentation
  const presented = await presentTestMdoc(cfg.oid4vpRequest.signed_request_jwt, ORIGIN, pki, {
    family_name: '髙橋 太郎',
    birth_date: '1985-04-12',
    resident_address: '東京都葛飾区立石1-1-1',
  });
  const oid4vpPresentation = {
    protocol: presented.protocol,
    credential_json: JSON.stringify(presented),
  };

  // 2. Auto-transcription when from_id_claim fields are omitted by applicant
  const preparedAuto = await prepareSpotResponseV2(openForm, baseAnswers, { oid4vpPresentation });
  const openedAuto = await openDeliveryEnvelope(preparedAuto.envelope, {
    recipientPrivateJwk: org.encryption.privateJwk,
    recipientDid: org.did,
  });
  const rowAuto = readSpotRosterRowV2(openForm, openedAuto);
  assert.equal(rowAuto.trustLevel, 'self_asserted'); // synchronous row parser never self-trusts
  const verifiedAuto = await verifySpotResponseIdentity({
    form: openForm.form,
    generalValues: rowAuto.generalValues,
    oid4vpPresentation: rowAuto.oid4vpPresentation,
    verifierState: cfg.verifierState,
  });
  assert.equal(verifiedAuto.decision, 'exact');
  assert.equal(verifiedAuto.trustLevel, 'vc_attested');
  assert.equal(verifiedAuto.mergedGeneralValues.full_name, '髙橋 太郎');
  assert.equal(verifiedAuto.mergedGeneralValues.birth_date, '1985-04-12');
  assert.equal(verifiedAuto.mergedGeneralValues.pre_disaster_address, '東京都葛飾区立石1-1-1');
  assert.deepEqual(
    verifiedAuto.autoTranscribedFields.sort(),
    ['birth_date', 'full_name', 'pre_disaster_address'],
  );

  // 3. Replay detection rejects already-consumed presentation digest
  await assert.rejects(
    () => verifySpotResponseIdentity({
      form: openForm.form,
      generalValues: rowAuto.generalValues,
      oid4vpPresentation: rowAuto.oid4vpPresentation,
      verifierState: cfg.verifierState,
      consumedVpDigests: [verifiedAuto.deviceResponseDigest],
    }),
    /replay detected/,
  );

  // 4. Exact match with whitespace difference -> vc_attested
  const verifiedExact = await verifySpotResponseIdentity({
    form: openForm.form,
    generalValues: {
      ...baseAnswers,
      full_name: '髙橋　太郎',
      birth_date: '1985-04-12',
      pre_disaster_address: '東京都葛飾区立石1-1-1',
    },
    oid4vpPresentation,
    verifierState: cfg.verifierState,
  });
  assert.equal(verifiedExact.decision, 'exact');
  assert.equal(verifiedExact.trustLevel, 'vc_attested');
  assert.equal(verifiedExact.matchedFields.length, 3);

  // 5. GJS kanji variant (高橋 vs 髙橋) -> fail-closed hitl_review_required
  const verifiedHitl = await verifySpotResponseIdentity({
    form: openForm.form,
    generalValues: {
      ...baseAnswers,
      full_name: '高橋 太郎',
      birth_date: '1985-04-12',
      pre_disaster_address: '東京都葛飾区立石1-1-1',
    },
    oid4vpPresentation,
    verifierState: cfg.verifierState,
  });
  assert.equal(verifiedHitl.decision, 'hitl_review_required');
  assert.equal(verifiedHitl.trustLevel, 'self_asserted');
  assert.equal(verifiedHitl.hitlFields[0].fieldId, 'full_name');
  assert.equal(verifiedHitl.vcAttestedFields.includes('full_name'), false);

  // 6. Identity spoofing mismatch -> decision: mismatch
  const verifiedMismatch = await verifySpotResponseIdentity({
    form: openForm.form,
    generalValues: {
      ...baseAnswers,
      full_name: '別人 次郎',
      birth_date: '1985-04-12',
      pre_disaster_address: '東京都葛飾区立石1-1-1',
    },
    oid4vpPresentation,
    verifierState: cfg.verifierState,
  });
  assert.equal(verifiedMismatch.decision, 'mismatch');
  assert.equal(verifiedMismatch.trustLevel, 'self_asserted');
  assert.equal(verifiedMismatch.mismatchedFields[0].fieldId, 'full_name');

  // 7. Wrong IACA root rejects presentation
  const wrongPresented = await presentTestMdoc(cfg.oid4vpRequest.signed_request_jwt, ORIGIN, wrongPki, {
    family_name: '髙橋 太郎',
    birth_date: '1985-04-12',
    resident_address: '東京都葛飾区立石1-1-1',
  });
  await assert.rejects(
    () => verifySpotResponseIdentity({
      form: openForm.form,
      generalValues: baseAnswers,
      oid4vpPresentation: { protocol: wrongPresented.protocol, credential_json: JSON.stringify(wrongPresented) },
      verifierState: cfg.verifierState,
    }),
  );

  // 8. Excess undisclosed claim rejected
  const excessPresented = await presentTestMdoc(cfg.oid4vpRequest.signed_request_jwt, ORIGIN, pki, {
    family_name: '髙橋 太郎',
    birth_date: '1985-04-12',
    resident_address: '東京都葛飾区立石1-1-1',
    height: 175,
  });
  await assert.rejects(
    () => verifySpotResponseIdentity({
      form: openForm.form,
      generalValues: baseAnswers,
      oid4vpPresentation: { protocol: excessPresented.protocol, credential_json: JSON.stringify(excessPresented) },
      verifierState: cfg.verifierState,
    }),
    /Excess claim/,
  );
});
