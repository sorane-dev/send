// SPDX-License-Identifier: MIT OR Apache-2.0
// End-to-end protocol & CLI pipeline tests for deterministic CBOR (dCBOR / RFC 8949 §4.2),
// RFC 8610 CDDL digest pinning, Child Allowance (.procedure.md), lossless XML attachments,
// XXE/DTD fail-closed rejection, restricted My Number / bank exclusion, and XML export.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { promisify } from 'node:util';
import {
  applicationPayloadFromSpotFormV2,
  bytesToHex,
  CborTag,
  CBOR_TAG_FULL_DATE,
  compileProcedureToCddl,
  compileSpotFormToCddl,
  decodeApplicationPayloadCbor,
  encodeDeterministicCbor,
  exportApplicationPayloadToXml,
  signApplicationPayloadCbor,
  verifyApplicationPayloadCbor,
} from '../protocol/application-payload.js';
import { base64UrlEncode } from '../protocol/cose-envelope.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
} from '../protocol/delivery-envelope.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../protocol/procedure-template.js';
import { inspectProcedureReadiness } from '../protocol/eapp-suite.js';
import { sha256Hex } from '../protocol/cose-envelope.js';
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  verifySpotRowApplicationPayload,
} from '../protocol/spot-intake.js';

const execFileAsync = promisify(execFile);
const CHILD_ALLOWANCE_PATH = resolve('docs/templates/child-allowance.procedure.md');
const CLI_PATH = resolve('scripts/application-payload-cli.mjs');

async function makeFileValue(name, mimeType, bytes) {
  const buf = typeof bytes === 'string' ? new TextEncoder().encode(bytes) : bytes;
  return {
    name,
    mime_type: mimeType,
    size: buf.length,
    sha256: await sha256Hex(buf),
    data_b64u: base64UrlEncode(buf),
  };
}

const SEPARATE_CUSTODY_XML = `<?xml version="1.0" encoding="UTF-8"?>
<SeparateCustodyStatement xmlns="urn:jp:gov:cfa:child-allowance:separate-custody:v1">
  <StatementDate>2026-12-30</StatementDate>
  <ClaimantName>髙橋 𠮷野</ClaimantName>
  <ChildName>髙橋 陽葵</ChildName>
  <ReasonCategory>schooling</ReasonCategory>
  <ReasonDetail>進学に伴う寮生活のため別居（仕送り・月2回帰省）</ReasonDetail>
</SeparateCustodyStatement>`;

test('child-allowance.procedure.md compiles cleanly with identical CDDL hash across template and SpotFormV2', async () => {
  const md = readFileSync(CHILD_ALLOWANCE_PATH, 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ',
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });

  const readiness = inspectProcedureReadiness(parsed, {
    configuredRoles: ['my_number_officer', 'welfare_finance_officer'],
  });
  assert.equal(readiness.ready_for_intake, true, JSON.stringify(readiness));
  assert.deepEqual(readiness.vc_restricted_leak_fields, []);

  // Restricted fields must never leak into generated VC claims
  const vcClaimSources = new Set((compiled.template.credential?.claims ?? []).map((c) => c.source_field));
  assert.equal(vcClaimSources.has('individual_number'), false);
  assert.equal(vcClaimSources.has('payout_bank_details'), false);

  const fromTemplate = await compileProcedureToCddl(compiled);
  const fromSpot = await compileSpotFormToCddl(compiled.spotFormV2);

  assert.equal(fromTemplate.schemaUri, fromSpot.schemaUri);
  assert.equal(fromTemplate.schemaVersion, fromSpot.schemaVersion);
  assert.equal(fromTemplate.cddlSha256Hex, fromSpot.cddlSha256Hex);
  assert.match(fromTemplate.cddl, /eligible_children:/);
  assert.match(fromTemplate.cddl, /child_birth_date: full-date/);
  assert.match(fromTemplate.cddl, /RestrictedFieldIds = "payout_bank_details" \/ "individual_number"/);
  assert.equal(fromTemplate.cddl.includes('individual_number:'), false);
});

test('Spot v2 encrypted round-trip embeds canonical dCBOR with repeatable children, lossless XML, SD-JWT VC, and strips restricted secrets', async () => {
  const md = readFileSync(CHILD_ALLOWANCE_PATH, 'utf8');
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair();
  const receiverDid = didJwkFromPublicJwk(signing.publicJwk);
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: receiverDid,
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk },
      { id: `${encryption.id}-mynum`, alg: encryption.alg, publicKeyJwk: encryption.publicJwk, role: 'my_number_officer' },
      { id: `${encryption.id}-fin`, alg: encryption.alg, publicKeyJwk: encryption.publicJwk, role: 'welfare_finance_officer' },
    ],
    relays: [{ url: 'https://send.sorane.dev/api/delivery/v1', provider: 'custom', priority: 1 }],
  });

  const created = await createSignedSpotFormV2(compiled.spotFormV2, signing);
  const opened = { form: created.form, formSha256: created.formSha256, manifest };

  const xmlFile = await makeFileValue('別居監護申立書.xml', 'application/xml', SEPARATE_CUSTODY_XML);
  const extraDcbor = encodeDeterministicCbor({ doc: 'custody_note', year: 2026 });
  const cborFile = await makeFileValue('確認メモ.cbor', 'application/cbor', extraDcbor);
  const presentationToken = 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJodHRwczovL3NlbmQuc29yYW5lLmRldi92Y3QvcGVuc2lvbi1lbnJvbGxtZW50L3YxIn0.sig~disc~';
  const vcAttachment = {
    kind: 'credential_presentation',
    label: '年金加入証明書（VC）',
    format: 'dc+sd-jwt',
    vct: 'https://send.sorane.dev/vct/pension-enrollment/v1',
    presented_at: 1798600000,
    sha256: await sha256Hex(new TextEncoder().encode(presentationToken)),
    disclosed_claims: {
      pension_system: 'employees_pension',
      employer_name: '株式会社そらねサンプル',
    },
    presentation_token: presentationToken,
  };

  const values = {
    application_kind: 'initial_claim',
    full_name: '髙橋 𠮷野', // IVS/variant kanji must round-trip verbatim
    full_name_kana: 'タカハシ ヨシノ',
    birth_date: '1988-04-12',
    resident_address: 'モデル市中央区1-2-3',
    contact_phone: '090-1234-5678',
    pension_category: 'employees_pension',
    eligible_children: [
      {
        child_name: '髙橋 陽葵',
        child_name_kana: 'タカハシ ヒマリ',
        child_birth_date: '2011-05-01',
        relationship: 'child',
        cohabiting: 'separate',
      },
      {
        child_name: '髙橋 蒼太',
        child_name_kana: 'タカハシ ソウタ',
        child_birth_date: '2018-09-20',
        relationship: 'child',
        cohabiting: 'cohabiting',
      },
    ],
    has_college_age_dependents: true,
    custody_expense_confirmation: [cborFile],
    has_separate_residence_child: true,
    separate_custody_statement: [xmlFile],
    pension_proof: [vcAttachment],
    payout_bank_details: '0001 みずほ銀行 001 本店 普通 1234567 タカハシ ヨシノ',
    individual_number: '123456789012',
  };

  const prepared = await prepareSpotResponseV2(opened, values);
  const collected = await collectSpotRosterV2(
    opened,
    { signing, encryption: encryption.privateJwk },
    [prepared.envelope],
    { offlineOnly: true },
  );
  assert.equal(collected.rejected, 0);
  assert.equal(collected.rows.length, 1);

  const row = collected.rows[0];
  assert.ok(row.applicationPayload?.cbor_b64u, 'Embedded dCBOR payload pin must be present');

  const verified = await verifySpotRowApplicationPayload(opened.form, row);
  assert.equal(verified.payload.procedure_id, 'child-allowance-claim-v1');
  assert.equal(verified.payload.fields.full_name, '髙橋 𠮷野');
  assert.ok(verified.payload.fields.birth_date instanceof CborTag);
  assert.equal(verified.payload.fields.birth_date.tag, CBOR_TAG_FULL_DATE);
  assert.equal(verified.payload.fields.birth_date.value, '1988-04-12');

  const children = verified.payload.fields.eligible_children;
  assert.ok(Array.isArray(children) && children.length === 2);
  assert.equal(children[0].child_name, '髙橋 陽葵');
  assert.ok(children[0].child_birth_date instanceof CborTag);
  assert.equal(children[0].child_birth_date.value, '2011-05-01');
  assert.equal(children[1].child_name, '髙橋 蒼太');

  // Restricted fields MUST NOT exist in plaintext dCBOR fields
  assert.equal(Object.hasOwn(verified.payload.fields, 'individual_number'), false);
  assert.equal(Object.hasOwn(verified.payload.fields, 'payout_bank_details'), false);
  assert.equal(bytesToHex(verified.cborBytes).includes(bytesToHex(new TextEncoder().encode('123456789012'))), false);

  // Attachments: XML (lossless), dCBOR binary, SD-JWT VC
  const atts = verified.payload.attachments ?? [];
  const xmlAtt = atts.find((a) => a.slot_id === 'separate_custody_statement');
  assert.ok(xmlAtt && xmlAtt.kind === 'xml_document');
  assert.equal(xmlAtt.namespace, 'urn:jp:gov:cfa:child-allowance:separate-custody:v1');
  assert.equal(xmlAtt.root_element, 'SeparateCustodyStatement');
  assert.equal(new TextDecoder().decode(xmlAtt.xml_bytes), SEPARATE_CUSTODY_XML);

  const cborAtt = atts.find((a) => a.slot_id === 'custody_expense_confirmation');
  assert.ok(cborAtt && cborAtt.kind === 'binary_file' && cborAtt.mime === 'application/cbor');

  const vcAtt = atts.find((a) => a.slot_id === 'pension_proof');
  assert.ok(vcAtt && vcAtt.kind === 'credential_presentation');
  assert.equal(vcAtt.vct, 'https://send.sorane.dev/vct/pension-enrollment/v1');

  // COSE_Sign1 wrapper round-trip verification
  const signed = await signApplicationPayloadCbor(verified.payload, signing.privateJwk, { kid: receiverDid });
  const verifiedCose = await verifyApplicationPayloadCbor(signed.coseSign1, signing.publicJwk, {
    schemaUri: verified.compiledCddl.schemaUri,
    schemaVersion: verified.compiledCddl.schemaVersion,
    cddlSha256: verified.compiledCddl.cddlSha256,
    procedureId: 'child-allowance-claim-v1',
  });
  assert.equal(verifiedCose.payloadSha256Hex, signed.payloadSha256Hex);

  // Compatible XML export preserves IVS kanji, full-date tags, and attachment digests with zero DTD/ENTITY
  const exportedXml = exportApplicationPayloadToXml(verified.payload);
  assert.match(exportedXml, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
  assert.match(exportedXml, /xmlns="urn:sorane:application:payload:v1"/);
  assert.match(exportedXml, /髙橋 𠮷野/);
  assert.match(exportedXml, /type="full-date">1988-04-12</);
  assert.match(exportedXml, /slot_id="separate_custody_statement" kind="xml_document"/);
  assert.equal(/<!\s*(?:DOCTYPE|ENTITY)\b/i.test(exportedXml), false);
});

test('XXE / DOCTYPE XML and non-canonical CBOR attachments are rejected fail-closed', async () => {
  const compiled = compileProcedureTemplate(
    parseProcedureTemplateMarkdown(readFileSync(CHILD_ALLOWANCE_PATH, 'utf8')),
    {
      ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ',
      relayUrl: 'https://send.sorane.dev/api/delivery/v1',
    },
  );

  const xxeXml = `<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root>&xxe;</root>`;
  const xxeFile = await makeFileValue('evil.xml', 'application/xml', xxeXml);

  await assert.rejects(
    () => applicationPayloadFromSpotFormV2(compiled.spotFormV2, {
      application_kind: 'initial_claim',
      full_name: 'テスト',
      full_name_kana: 'テスト',
      birth_date: '1990-01-01',
      resident_address: 'テスト市1-1',
      contact_phone: '03-0000-0000',
      pension_category: 'national_pension',
      has_separate_residence_child: true,
      separate_custody_statement: [xxeFile],
    }),
    /DOCTYPE|ENTITY|XXE/i,
  );

  // Non-canonical CBOR: integer 1 encoded with 1-byte length prefix (0x18 0x01 instead of 0x01)
  const badCborFile = await makeFileValue('non-canonical.cbor', 'application/cbor', new Uint8Array([0x18, 0x01]));
  await assert.rejects(
    () => applicationPayloadFromSpotFormV2(compiled.spotFormV2, {
      application_kind: 'initial_claim',
      full_name: 'テスト',
      full_name_kana: 'テスト',
      birth_date: '1990-01-01',
      resident_address: 'テスト市1-1',
      contact_phone: '03-0000-0000',
      pension_category: 'national_pension',
      has_college_age_dependents: true,
      custody_expense_confirmation: [badCborFile],
    }),
    /dCBOR|canonical|shortest/i,
  );
});

test('application-payload-cli.mjs supports compile-cddl, pack (dCBOR + XML), and fail-closed verify', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-dcbor-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const cddlOut = join(dir, 'child-allowance.cddl');
  const valuesPath = join(dir, 'values.json');
  const cborOut = join(dir, 'payload.cbor');
  const xmlOut = join(dir, 'payload.xml');

  const xmlFile = await makeFileValue('separate.xml', 'text/xml', SEPARATE_CUSTODY_XML);
  writeFileSync(valuesPath, JSON.stringify({
    application_kind: 'initial_claim',
    full_name: '佐藤 花子',
    full_name_kana: 'サトウ ハナコ',
    birth_date: '1992-07-08',
    resident_address: 'モデル市南2-3-4',
    contact_phone: '080-1111-2222',
    pension_category: 'national_pension',
    has_separate_residence_child: true,
    separate_custody_statement: [xmlFile],
    eligible_children: [
      {
        child_name: '佐藤 湊',
        child_birth_date: '2020-03-15',
        relationship: 'child',
        cohabiting: 'cohabiting',
      },
    ],
    individual_number: '999988887777',
  }), 'utf8');

  const { stdout: compileOut } = await execFileAsync(process.execPath, [
    CLI_PATH, 'compile-cddl', CHILD_ALLOWANCE_PATH, '--out', cddlOut,
  ]);
  const compileJson = JSON.parse(compileOut);
  assert.equal(compileJson.ok, true);
  assert.match(compileJson.cddl_sha256, /^[0-9a-f]{64}$/);

  const { stdout: packOut } = await execFileAsync(process.execPath, [
    CLI_PATH, 'pack', CHILD_ALLOWANCE_PATH, valuesPath,
    '--out', cborOut, '--xml-out', xmlOut, '--submitted-at', '1798600000',
  ]);
  const packJson = JSON.parse(packOut);
  assert.equal(packJson.ok, true);
  assert.equal(packJson.cddl_sha256, compileJson.cddl_sha256);
  assert.equal(packJson.attachments, 1);

  const { stdout: verifyOut } = await execFileAsync(process.execPath, [
    CLI_PATH, 'verify', cborOut, '--template', CHILD_ALLOWANCE_PATH,
  ]);
  const verifyJson = JSON.parse(verifyOut);
  assert.equal(verifyJson.ok, true);
  assert.equal(verifyJson.payload_sha256, packJson.payload_sha256);
  assert.equal(verifyJson.attachment_count, 1);

  const xmlText = readFileSync(xmlOut, 'utf8');
  assert.match(xmlText, /佐藤 花子/);
  assert.equal(xmlText.includes('999988887777'), false);

  // Confirm decoded bytes match direct library decode
  const decoded = await decodeApplicationPayloadCbor(new Uint8Array(readFileSync(cborOut)));
  assert.equal(decoded.procedure_id, 'child-allowance-claim-v1');
  assert.equal(Object.hasOwn(decoded.fields, 'individual_number'), false);

  // Fail-closed: mismatched template must fail verification
  await assert.rejects(() => execFileAsync(process.execPath, [
    CLI_PATH, 'verify', cborOut, '--template', resolve('docs/templates/risai-shomei-field.procedure.md'),
  ]));
});
