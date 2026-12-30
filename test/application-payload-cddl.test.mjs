// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';

import {
  APPLICATION_PAYLOAD_SCHEMA,
  CborTag,
  applicationPayloadFromSpotValues,
  bytesToHex,
  canonicalizeCddlText,
  cborDateTime,
  cborDecimalFraction,
  cborFullDate,
  compileProcedureToCddl,
  computeCddlSha256,
  createBinaryFileAttachment,
  createStructuredCborAttachment,
  createXmlDocumentAttachment,
  decodeApplicationPayloadCbor,
  decodeDeterministicCbor,
  encodeApplicationPayloadCbor,
  encodeDeterministicCbor,
  sha256Bytes,
  signApplicationPayloadCbor,
  verifyApplicationPayloadCbor,
} from '../protocol/application-payload.js';
import { didJwkFromPublicJwk, generateSigningKeyPair } from '../protocol/delivery-envelope.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../protocol/procedure-template.js';

test('dCBOR (RFC 8949 Section 4.2) matches cross-runtime Rust canonical byte vector and rejects non-canonical inputs', () => {
  // Different key insertion orders MUST produce identical bytes
  const a = {
    aa: 1,
    z: 2,
    date: cborFullDate('2026-10-01'),
    ok: true,
  };
  const b = {
    ok: true,
    date: cborFullDate('2026-10-01'),
    z: 2,
    aa: 1,
  };
  const encA = encodeDeterministicCbor(a);
  const encB = encodeDeterministicCbor(b);
  assert.deepEqual(encA, encB);

  // Exact byte sequence verified identically in crates/send-crypto/src/cbor.rs:
  // a4 61 'z' 02 62 'a''a' 01 62 'o''k' f5 64 'd''a''t''e' d9 03ec 6a "2026-10-01"
  const expectedHex = 'a4617a0262616101626f6bf56464617465d903ec6a323032362d31302d3031';
  assert.equal(bytesToHex(encA), expectedHex);

  const dec = decodeDeterministicCbor(encA);
  assert.equal(dec.z, 2);
  assert.equal(dec.aa, 1);
  assert.equal(dec.ok, true);
  assert.ok(dec.date instanceof CborTag);
  assert.equal(dec.date.tag, 1004);
  assert.equal(dec.date.value, '2026-10-01');

  // Exact decimal fraction Tag 4 and UTC timestamp Tag 0 round-trip
  const exact = {
    ts: cborDateTime('2026-10-01T09:00:00Z'),
    rate: cborDecimalFraction(-2, 1050), // 10.50 without float ambiguity
    neg: -1000,
    empty: null,
  };
  const round = decodeDeterministicCbor(encodeDeterministicCbor(exact));
  assert.equal(round.ts.tag, 0);
  assert.equal(round.rate.tag, 4);
  assert.deepEqual(round.rate.value, [-2, 1050]);
  assert.equal(round.neg, -1000);
  assert.equal(round.empty, null);

  // Fail-closed rejections:
  // 1. Floats forbidden
  assert.throws(() => encodeDeterministicCbor({ amount: 12.5 }), /forbids floating-point/);
  assert.throws(() => decodeDeterministicCbor(new Uint8Array([0xf9, 0x3c, 0x00])), /forbids IEEE 754/);
  // 2. Non-canonical 1-byte int (0x18 0x01 instead of 0x01)
  assert.throws(() => decodeDeterministicCbor(new Uint8Array([0x18, 0x01])), /non-canonical/);
  // 3. Unsorted map keys: {"aa": 1, "z": 2}
  assert.throws(
    () => decodeDeterministicCbor(new Uint8Array([0xa2, 0x62, 0x61, 0x61, 0x01, 0x61, 0x7a, 0x02])),
    /canonical order/,
  );
  // 4. Duplicate map key
  assert.throws(
    () => decodeDeterministicCbor(new Uint8Array([0xa2, 0x61, 0x61, 0x01, 0x61, 0x61, 0x02])),
    /duplicate map key/,
  );
  // 5. Indefinite-length array
  assert.throws(() => decodeDeterministicCbor(new Uint8Array([0x9f, 0xff])), /indefinite-length/);
  // 6. Trailing bytes
  assert.throws(() => decodeDeterministicCbor(new Uint8Array([0x01, 0x00])), /trailing bytes/);
});

test('Child Allowance (児童手当) dCBOR payload with structured attachment, lossless XML, VC presentation, and COSE_Sign1 verification', async () => {
  const childAllowanceCddl = await readFile(
    new URL('../docs/schemas/examples/child-allowance-v1.cddl', import.meta.url),
    'utf8',
  );
  const cddlSha256 = await computeCddlSha256(childAllowanceCddl);
  assert.equal(cddlSha256.length, 32);

  // Comment-only changes must not change canonical CDDL digest
  assert.deepEqual(
    await computeCddlSha256(`; extra comment\n${childAllowanceCddl}\n; tail`),
    cddlSha256,
  );
  assert.ok(canonicalizeCddlText(childAllowanceCddl).includes('ChildAllowanceApplicationV1'));

  // 1. Structured dCBOR attachment: 監護相当・生計費の負担についての確認書
  const custodyAttachment = await createStructuredCborAttachment({
    slotId: 'custody_confirmation',
    documentType: 'jp.child_allowance.custody_confirmation',
    title: '監護相当・生計費の負担についての確認書',
    statutoryBasis: '児童手当法施行規則第1条の4',
    issuedDate: '2026-10-01',
    schemaUri: 'https://send.sorane.dev/schemas/jp-child-allowance/custody-confirmation/v1',
    schemaVersion: '1.0.0',
    cddlText: childAllowanceCddl,
    body: {
      schema: 'sorane.jp.child_allowance.custody_confirmation.v1',
      confirmed_date: cborFullDate('2026-10-01'),
      claimant_name: { kanji: '髙橋 太郎', kana: 'タカハシ タロウ' },
      dependents: [
        {
          dependent_seq: 1,
          name: { kanji: '髙橋 一郎', kana: 'タカハシ イチロウ' },
          birth_date: cborFullDate('2006-05-12'),
          occupation_status: 'student',
          expected_graduation_ym: '2029-03',
          cohabiting: false,
          separate_address: {
            postal_code: '0600001',
            prefecture: '北海道',
            municipality: '札幌市中央区',
            street: '北1条西2丁目',
          },
          custody_equivalent: true,
          living_expense_burden: true,
        },
      ],
      annual_support_note: '毎月仕送り10万円および学費全額を負担。',
      declaration_confirmed: true,
    },
  });

  // 2. Lossless XML attachment (existing municipal/Mynaportal XML interoperability)
  const xmlText = `<?xml version="1.0" encoding="UTF-8"?>
<PensionEnrollmentProof xmlns="urn:jp:go:digital:child-allowance:pension:v1">
  <InsuredName>髙橋 太郎</InsuredName>
  <PensionCategory>employees_pension</PensionCategory>
  <CorporateNumber>0123456789012</CorporateNumber>
</PensionEnrollmentProof>`;
  const xmlAttachment = await createXmlDocumentAttachment({
    slotId: 'pension_proof_xml',
    documentType: 'jp.child_allowance.pension_proof',
    title: '年金加入証明書（XML原本）',
    filename: 'pension-proof.xml',
    namespace: 'urn:jp:go:digital:child-allowance:pension:v1',
    rootElement: 'PensionEnrollmentProof',
    standardRef: 'デジタル庁 児童手当システム標準仕様書',
    xml: xmlText,
  });

  // XXE protection: DOCTYPE / ENTITY MUST be rejected fail-closed
  await assert.rejects(
    () => createXmlDocumentAttachment({
      slotId: 'bad_xml',
      filename: 'xxe.xml',
      namespace: 'urn:example:test',
      rootElement: 'Root',
      xml: '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><Root>&xxe;</Root>',
    }),
    /XXE protection/,
  );

  // 3. Inline binary PDF proof
  const pdfStub = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31, 0x2e, 0x37]);
  const binaryAttachment = await createBinaryFileAttachment({
    slotId: 'enrollment_certificate_pdf',
    title: '在学証明書.pdf',
    filename: 'enrollment.pdf',
    mime: 'application/pdf',
    bytes: pdfStub,
  });

  const signer = await generateSigningKeyPair();
  const organizerDid = didJwkFromPublicJwk(signer.publicJwk);

  const payload = {
    schema: APPLICATION_PAYLOAD_SCHEMA,
    schema_uri: 'https://send.sorane.dev/schemas/jp-child-allowance/v1',
    schema_version: '1.0.0',
    cddl_sha256: cddlSha256,
    procedure_id: 'jp-child-allowance-initial-claim-v1',
    submission_id: 'sub-20261001-0001',
    submitted_at: 1790816400,
    organizer_did: organizerDid,
    xml_interop: {
      namespace: 'urn:jp:go:digital:child-allowance:v1',
      root_element: 'ChildAllowanceApplication',
      standard_ref: '自治体システム標準化 児童手当システム標準仕様書',
    },
    fields: {
      application_kind: 'initial_claim',
      municipality_code: '011002', // leading zero preserved as tstr
      claim_date: cborFullDate('2026-10-01'),
      claimant: {
        name: { kanji: '髙橋 太郎', kana: 'タカハシ タロウ' },
        birth_date: cborFullDate('1982-04-15'),
        address: {
          postal_code: '0010001',
          prefecture: '北海道',
          municipality: '札幌市北区',
          street: '北1条西1-1',
        },
        dv_protection_flag: false,
      },
      payout_account: {
        kind: 'domestic_bank',
        bank_code: '0001',
        bank_name: 'みずほ銀行',
        branch_code: '005',
        branch_name: '本店',
        account_type: 'ordinary',
        account_number: '0123456',
        holder_kana: 'タカハシ タロウ',
      },
      eligible_children: [
        {
          child_seq: 1,
          name: { kanji: '髙橋 花子', kana: 'タカハシ ハナコ' },
          birth_date: cborFullDate('2020-07-07'),
          relationship: 'child',
          cohabiting: true,
          custody_flag: true,
          livelihood_relation: 'same_livelihood',
        },
      ],
      pension_category: 'employees_pension',
      declaration_confirmed: true,
    },
    attachments: [custodyAttachment, xmlAttachment, binaryAttachment],
    restricted_blocks: {
      my_number_officer: {
        role: 'my_number_officer',
        key_id: 'did:jwk:example#my-number-enc',
        cose_encrypt: new Uint8Array([0xd8, 0x10, 0x83, 0x40, 0xa0, 0x41, 0xaa]),
        field_ids: ['claimant_individual_number', 'child_1_individual_number'],
      },
    },
  };

  const signed = await signApplicationPayloadCbor(payload, signer.privateJwk, {
    kid: `${organizerDid}#root`,
  });
  assert.ok(signed.cborBytes.length > 0);
  assert.equal(signed.payloadSha256Hex.length, 64);

  const verified = await verifyApplicationPayloadCbor(signed.coseSign1, signer.publicJwk, {
    schemaUri: payload.schema_uri,
    schemaVersion: payload.schema_version,
    cddlSha256,
    procedureId: payload.procedure_id,
  });
  assert.equal(verified.payload.fields.municipality_code, '011002');
  assert.equal(verified.payload.fields.payout_account.bank_code, '0001');
  assert.equal(verified.payload.fields.claimant.name.kanji, '髙橋 太郎');
  assert.equal(verified.payload.attachments.length, 3);

  // Decode inner structured CBOR attachment
  const innerCustody = decodeDeterministicCbor(verified.payload.attachments[0].cbor_body);
  assert.equal(innerCustody.dependents[0].occupation_status, 'student');

  // Wrong schema / CDDL digest in External AAD MUST fail verification
  await assert.rejects(
    () => verifyApplicationPayloadCbor(signed.coseSign1, signer.publicJwk, {
      schemaUri: payload.schema_uri,
      schemaVersion: payload.schema_version,
      cddlSha256: new Uint8Array(32).fill(0xff),
      procedureId: payload.procedure_id,
    }),
  );

  // Plaintext My Number inside fields MUST be rejected fail-closed
  const badPayload = {
    ...payload,
    fields: { ...payload.fields, individual_number: '123456789012' },
  };
  await assert.rejects(() => encodeApplicationPayloadCbor(badPayload), /Plaintext My Number/);
});

test('compileProcedureToCddl and applicationPayloadFromSpotValues compile .procedure.md deterministically', async () => {
  const md = await readFile(
    new URL('../docs/templates/risai-shomei-field.procedure.md', import.meta.url),
    'utf8',
  );
  const parsed = parseProcedureTemplateMarkdown(md);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: 'did:jwk:example-municipality',
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });

  const cddl1 = await compileProcedureToCddl(compiled);
  const cddl2 = await compileProcedureToCddl(compiled);
  assert.equal(cddl1.cddl, cddl2.cddl);
  assert.equal(cddl1.cddlSha256Hex, cddl2.cddlSha256Hex);
  assert.ok(cddl1.cddl.includes('ProcedureFields = {'));
  assert.ok(cddl1.cddl.includes('full-date = #6.1004'));

  const credSha = bytesToHex(await sha256Bytes(new TextEncoder().encode('eyJ.stub~')));
  const built = await applicationPayloadFromSpotValues(
    compiled,
    {
      full_name: '山田 太郎',
      birth_date: '1985-04-01',
      pre_disaster_address: '架空モデル市中央1-2-3',
      assessment_method: 'self_assessment',
      damage_photos: [
        {
          kind: 'credential_presentation',
          format: 'dc+sd-jwt',
          vct: 'https://send.sorane.dev/vct/disaster-certificate/v1',
          disclosed_claims: { damage_level: '一部損壊' },
          presentation_token: 'eyJ.stub~',
          presented_at: 1790816400,
          sha256: credSha,
        },
      ],
    },
    { submittedAt: 1790816400 },
  );

  const decoded = await decodeApplicationPayloadCbor(built.cborBytes, {
    expectedSchemaUri: built.compiledCddl.schemaUri,
    expectedCddlSha256: built.compiledCddl.cddlSha256,
  });
  assert.equal(decoded.procedure_id, compiled.template.id);
  assert.ok(decoded.fields.birth_date instanceof CborTag);
  assert.equal(decoded.fields.birth_date.tag, 1004);
  assert.equal(decoded.fields.birth_date.value, '1985-04-01');
  assert.equal(decoded.attachments.length, 1);
  assert.equal(decoded.attachments[0].kind, 'credential_presentation');
});
