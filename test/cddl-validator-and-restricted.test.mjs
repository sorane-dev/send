// SPDX-License-Identifier: MIT OR Apache-2.0
// Tests for:
//  1. Role-isolated `restricted_blocks` embedded in Spot v2 dCBOR payloads & cross-role denial
//  2. Runtime RFC 8610 CDDL subset validation against handwritten `child-allowance-v1.cddl`
//  3. Template validation (`validateApplicationPayloadAgainstTemplate`) incl. `visible_when`
//  4. CLI `verify`, `validate-cddl`, and `decrypt-block` subcommands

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
  cborFullDate,
  encodeDeterministicCbor,
  openApplicationPayloadRestrictedBlock,
  validateApplicationPayloadAgainstTemplate,
  validateDcborAgainstCddl,
} from '../protocol/application-payload.js';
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
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  verifySpotRowApplicationPayload,
} from '../protocol/spot-intake.js';

const execFileAsync = promisify(execFile);
const CHILD_ALLOWANCE_MD_PATH = resolve('docs/templates/child-allowance.procedure.md');
const CHILD_ALLOWANCE_CDDL_PATH = resolve('docs/schemas/examples/child-allowance-v1.cddl');
const CLI_PATH = resolve('scripts/application-payload-cli.mjs');

function makeValidChildAllowanceExample(payoutAccount) {
  return {
    application_kind: 'initial_claim',
    municipality_code: '131016',
    claim_date: cborFullDate('2026-12-30'),
    claimant: {
      name: { kanji: '髙橋 𠮷野', kana: 'タカハシ ヨシノ' },
      birth_date: cborFullDate('1988-04-12'),
      address: {
        postal_code: '1000001',
        prefecture: '東京都',
        municipality: '千代田区',
        street: '千代田1-1',
      },
      phone: '090-1234-5678',
    },
    payout_account: payoutAccount,
    eligible_children: [
      {
        child_seq: 1,
        name: { kanji: '髙橋 陽葵', kana: 'タカハシ ヒマリ' },
        birth_date: cborFullDate('2018-09-20'),
        relationship: 'child',
        cohabiting: true,
        custody_flag: true,
        livelihood_relation: 'same_livelihood',
      },
    ],
    pension_category: 'employees_pension',
    declaration_confirmed: true,
  };
}

test('Spot v2 dCBOR embeds pairwise role-isolated restricted_blocks and CLI decrypt-block enforces key separation', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-restricted-dcbor-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const orgSigning = await generateSigningKeyPair();
  const generalEnc = await generateEncryptionKeyPair('#enc-general');
  const myNumEnc = await generateEncryptionKeyPair('#enc-mynum');
  const financeEnc = await generateEncryptionKeyPair('#enc-finance');
  const orgDid = didJwkFromPublicJwk(orgSigning.publicJwk);

  const md = readFileSync(CHILD_ALLOWANCE_MD_PATH, 'utf8');
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: orgDid,
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });

  const manifest = await createSignedManifest({
    rootPrivateJwk: orgSigning.privateJwk,
    rootPublicJwk: orgSigning.publicJwk,
    seq: 1,
    encryptionKeys: [
      { id: generalEnc.id, alg: generalEnc.alg, publicKeyJwk: generalEnc.publicJwk },
      { id: myNumEnc.id, alg: myNumEnc.alg, publicKeyJwk: myNumEnc.publicJwk, role: 'my_number_officer' },
      { id: financeEnc.id, alg: financeEnc.alg, publicKeyJwk: financeEnc.publicJwk, role: 'welfare_finance_officer' },
    ],
    relays: [{ url: 'https://send.sorane.dev/api/delivery/v1', provider: 'custom', priority: 1 }],
  });

  const created = await createSignedSpotFormV2(compiled.spotFormV2, orgSigning);
  const opened = { form: created.form, formSha256: created.formSha256, manifest };

  const prepared = await prepareSpotResponseV2(opened, {
    application_kind: 'initial_claim',
    full_name: '髙橋 𠮷野',
    full_name_kana: 'タカハシ ヨシノ',
    birth_date: '1988-04-12',
    resident_address: 'モデル市中央区1-2-3',
    contact_phone: '090-1234-5678',
    pension_category: 'employees_pension',
    eligible_children: [
      {
        child_name: '髙橋 陽葵',
        child_birth_date: '2018-09-20',
        relationship: 'child',
        cohabiting: 'cohabiting',
      },
    ],
    has_college_age_dependents: false,
    has_separate_residence_child: false,
    payout_bank_details: '0001 001 普通 1234567 タカハシ ヨシノ',
    individual_number: '123456789012',
  });

  const collected = await collectSpotRosterV2(
    opened,
    { signing: orgSigning, encryption: generalEnc.privateJwk },
    [prepared.envelope],
    { offlineOnly: true },
  );
  assert.equal(collected.rejected, 0);
  const row = collected.rows[0];
  const verified = await verifySpotRowApplicationPayload(opened.form, row);

  // Plaintext secrets MUST NOT appear anywhere inside the dCBOR bytes
  const hex = bytesToHex(verified.cborBytes);
  assert.equal(hex.includes(bytesToHex(new TextEncoder().encode('123456789012'))), false);
  assert.equal(hex.includes(bytesToHex(new TextEncoder().encode('1234567'))), false);
  assert.deepEqual(Object.keys(verified.payload.restricted_blocks ?? {}).sort(), ['my_number_officer', 'welfare_finance_officer']);
  assert.deepEqual(verified.payload.restricted_blocks.my_number_officer.field_ids, ['individual_number']);
  assert.deepEqual(verified.payload.restricted_blocks.welfare_finance_officer.field_ids, ['payout_bank_details']);

  // Authorized role keys succeed
  const myNumOpened = await openApplicationPayloadRestrictedBlock(verified.payload, {
    role: 'my_number_officer',
    recipientPrivateJwk: myNumEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: created.form.rosterId,
    expectedEntryId: row.entryId,
  });
  assert.equal(myNumOpened.values.individual_number, '123456789012');

  const finOpened = await openApplicationPayloadRestrictedBlock(verified.payload, {
    role: 'welfare_finance_officer',
    recipientPrivateJwk: financeEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: created.form.rosterId,
    expectedEntryId: row.entryId,
  });
  assert.equal(finOpened.values.payout_bank_details, '0001 001 普通 1234567 タカハシ ヨシノ');

  // Cross-role key substitution MUST fail closed
  await assert.rejects(() => openApplicationPayloadRestrictedBlock(verified.payload, {
    role: 'my_number_officer',
    recipientPrivateJwk: financeEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: created.form.rosterId,
    expectedEntryId: row.entryId,
  }));
  await assert.rejects(() => openApplicationPayloadRestrictedBlock(verified.payload, {
    role: 'welfare_finance_officer',
    recipientPrivateJwk: myNumEnc.privateJwk,
    recipientDid: orgDid,
    expectedRosterId: created.form.rosterId,
    expectedEntryId: row.entryId,
  }));

  // CLI decrypt-block & verify
  const cborPath = join(dir, 'payload.cbor');
  const myNumKeyPath = join(dir, 'mynum-key.json');
  const finKeyPath = join(dir, 'fin-key.json');
  writeFileSync(cborPath, verified.cborBytes);
  writeFileSync(myNumKeyPath, JSON.stringify({ privateJwk: myNumEnc.privateJwk }));
  writeFileSync(finKeyPath, JSON.stringify({ privateJwk: financeEnc.privateJwk }));

  const { stdout: verifyOut } = await execFileAsync(process.execPath, [
    CLI_PATH, 'verify', cborPath, '--template', CHILD_ALLOWANCE_MD_PATH,
  ]);
  const verifyJson = JSON.parse(verifyOut);
  assert.equal(verifyJson.ok, true);
  assert.equal(verifyJson.cddl_validated, true);
  assert.deepEqual(verifyJson.restricted_block_roles.sort(), ['my_number_officer', 'welfare_finance_officer']);

  const { stdout: decOut } = await execFileAsync(process.execPath, [
    CLI_PATH, 'decrypt-block', cborPath,
    '--role', 'my_number_officer',
    '--key', myNumKeyPath,
    '--did', orgDid,
    '--roster-id', created.form.rosterId,
    '--entry-id', row.entryId,
  ]);
  const decJson = JSON.parse(decOut);
  assert.equal(decJson.ok, true);
  assert.equal(decJson.values.individual_number, '123456789012');

  await assert.rejects(() => execFileAsync(process.execPath, [
    CLI_PATH, 'decrypt-block', cborPath,
    '--role', 'my_number_officer',
    '--key', finKeyPath,
    '--did', orgDid,
    '--roster-id', created.form.rosterId,
    '--entry-id', row.entryId,
  ]));
});

test('validateDcborAgainstCddl validates handwritten child-allowance-v1.cddl (choice, regexp, range, tags, unknown keys)', async (t) => {
  const cddlText = readFileSync(CHILD_ALLOWANCE_CDDL_PATH, 'utf8');

  // Valid domestic bank account
  const domestic = makeValidChildAllowanceExample({
    kind: 'domestic_bank',
    bank_code: '0001',
    bank_name: 'みずほ銀行',
    branch_code: '001',
    branch_name: '東京営業部',
    account_type: 'ordinary',
    account_number: '1234567',
    holder_kana: 'タカハシ ヨシノ',
  });
  const domesticRes = validateDcborAgainstCddl(domestic, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(domesticRes.valid, true, JSON.stringify(domesticRes.issues));

  // Valid Yucho account (xs:choice alternative)
  const yucho = makeValidChildAllowanceExample({
    kind: 'yucho',
    symbol: '10120',
    number: '12345678',
    holder_kana: 'タカハシ ヨシノ',
  });
  const yuchoRes = validateDcborAgainstCddl(yucho, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(yuchoRes.valid, true, JSON.stringify(yuchoRes.issues));

  // Invalid postal code (.regexp)
  const badPostal = structuredClone(domestic);
  badPostal.claimant.address.postal_code = '100-0001';
  const badPostalRes = validateDcborAgainstCddl(badPostal, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(badPostalRes.valid, false);
  assert.ok(badPostalRes.issues.some((i) => i.path.includes('postal_code')));

  // Invalid child_seq (.ge 1)
  const badSeq = structuredClone(domestic);
  badSeq.eligible_children[0].child_seq = 0;
  const badSeqRes = validateDcborAgainstCddl(badSeq, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(badSeqRes.valid, false);
  assert.ok(badSeqRes.issues.some((i) => i.path.includes('child_seq')));

  // Empty eligible_children ([1*20 ...])
  const noChild = structuredClone(domestic);
  noChild.eligible_children = [];
  const noChildRes = validateDcborAgainstCddl(noChild, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(noChildRes.valid, false);
  assert.ok(noChildRes.issues.some((i) => i.path.includes('eligible_children')));

  // Unexpected extra field & wrong enum
  const badEnum = structuredClone(domestic);
  badEnum.application_kind = 'invalid_kind';
  badEnum.unexpected_field = 'nope';
  const badEnumRes = validateDcborAgainstCddl(badEnum, cddlText, 'ChildAllowanceApplicationV1');
  assert.equal(badEnumRes.valid, false);
  assert.ok(badEnumRes.issues.some((i) => i.path.endsWith('application_kind')));
  assert.ok(badEnumRes.issues.some((i) => i.path.endsWith('unexpected_field')));

  // CLI validate-cddl round-trip (pass and fail)
  const dir = mkdtempSync(join(tmpdir(), 'sorane-cddl-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const validPath = join(dir, 'domestic.cbor');
  const invalidPath = join(dir, 'invalid.cbor');
  writeFileSync(validPath, encodeDeterministicCbor(domestic));
  writeFileSync(invalidPath, encodeDeterministicCbor(badPostal));

  const { stdout } = await execFileAsync(process.execPath, [
    CLI_PATH, 'validate-cddl', validPath,
    '--cddl', CHILD_ALLOWANCE_CDDL_PATH,
    '--root', 'ChildAllowanceApplicationV1',
  ]);
  assert.equal(JSON.parse(stdout).ok, true);

  await assert.rejects(() => execFileAsync(process.execPath, [
    CLI_PATH, 'validate-cddl', invalidPath,
    '--cddl', CHILD_ALLOWANCE_CDDL_PATH,
    '--root', 'ChildAllowanceApplicationV1',
  ]));
});

test('validateApplicationPayloadAgainstTemplate rejects invalid enum and unauthorized restricted_blocks field claim', async () => {
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(readFileSync(CHILD_ALLOWANCE_MD_PATH, 'utf8')), {
    ownerAnchorDid: 'did:jwk:eyJrdHkiOiJPS1AiLCJjcnYiOiJFZDI1NTE5IiwieCI6IkFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUEifQ',
    relayUrl: 'https://send.sorane.dev/api/delivery/v1',
  });
  const built = await applicationPayloadFromSpotFormV2(compiled.spotFormV2, {
    application_kind: 'initial_claim',
    full_name: '鈴木 次郎',
    full_name_kana: 'スズキ ジロウ',
    birth_date: '1990-02-03',
    resident_address: 'モデル市1-2',
    contact_phone: '03-1111-2222',
    pension_category: 'national_pension',
  });

  const okRes = await validateApplicationPayloadAgainstTemplate(built.payload, compiled);
  assert.equal(okRes.valid, true, JSON.stringify(okRes.issues));

  const badEnumPayload = {
    ...built.payload,
    fields: { ...built.payload.fields, pension_category: 'bogus_pension' },
  };
  const badEnumRes = await validateApplicationPayloadAgainstTemplate(badEnumPayload, compiled);
  assert.equal(badEnumRes.valid, false);
  assert.ok(badEnumRes.issues.some((i) => i.path === '$.pension_category'));

  const badRolePayload = {
    ...built.payload,
    restricted_blocks: {
      my_number_officer: {
        role: 'my_number_officer',
        key_id: 'enc-1',
        cose_encrypt: new Uint8Array([1, 2, 3]),
        field_ids: ['payout_bank_details'], // belongs to welfare_finance_officer!
      },
    },
  };
  const badRoleRes = await validateApplicationPayloadAgainstTemplate(badRolePayload, compiled);
  assert.equal(badRoleRes.valid, false);
  assert.ok(badRoleRes.issues.some((i) => i.rule === 'restricted_blocks'));
});
