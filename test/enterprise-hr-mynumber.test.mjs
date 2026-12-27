// SPDX-License-Identifier: MIT OR Apache-2.0
// Domain 2 E2E & unit tests: Enterprise HR & Japanese My Number collection suite.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { base64UrlDecode, base64UrlEncode, sha256Hex } from '../protocol/cose-envelope.js';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  signCoseSign1,
} from '../protocol/delivery-envelope.js';
import {
  MY_NUMBER_AUDIT_BUNDLE_SCHEMA,
  MY_NUMBER_AUDIT_GENESIS_HASH,
  MY_NUMBER_OFFICER_ROLE,
  PAYROLL_OFFICER_ROLE,
  assertNoPlaintextMyNumber,
  buildHrRecipientManifest,
  buildMyNumberAuditChain,
  computeMyNumberCheckDigit,
  computeRetentionDeadline,
  createCryptoShreddingEvents,
  escapeCsvCell,
  evaluateEntryRetention,
  exportAuthorizedMyNumberCsv,
  formatMyNumberAuditNdjson,
  maskMyNumber,
  normalizeMyNumberDigits,
  openMyNumberRestrictedEnvelope,
  purgeShreddedRestrictedEnvelopes,
  validateMyNumberCheckDigit,
  verifyMyNumberAuditChain,
} from '../protocol/mynumber-compliance.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
} from '../protocol/procedure-template.js';
import {
  createSignedRosterEvent,
  exportEncryptedRosterEventsBundle,
  isRosterFieldVisible,
  materializeRosterEntries,
  openRestrictedRosterFields,
  sealRestrictedRosterFields,
} from '../protocol/roster.js';
import {
  collectSpotRosterV2,
  createSpotInvitationV2,
  downloadSpotAttachmentBlob,
  loadSpotFormV2,
  prepareSpotResponseV2,
  spotRowV2ToRosterCreatedEvent,
  submitSpotResponseV2,
  uploadSpotAttachmentBlob,
} from '../protocol/spot-intake.js';

const execFileAsync = promisify(execFile);
const RELAY_BASE = 'https://hr.example.co.jp/api/delivery/v1';

/** Deterministically constructs a valid synthetic 12-digit My Number from an 11-digit base. */
function makeValidMyNumber(elevenDigits) {
  return `${elevenDigits}${computeMyNumberCheckDigit(elevenDigits)}`;
}

/** Finds an 11-digit base whose weighted sum mod 11 equals the target remainder (0..10). */
function findBaseWithRemainder(targetRem) {
  for (let i = 10000000000; i < 10000001000; i++) {
    const base = String(i);
    let sum = 0;
    for (let n = 1; n <= 11; n++) {
      const p = Number(base[11 - n]);
      const q = n <= 6 ? n + 1 : n - 5;
      sum += p * q;
    }
    if (sum % 11 === targetRem) return base;
  }
  throw new Error(`Could not find base for remainder ${targetRem}`);
}

function createFakeJpegBytes(sizeBytes, markerText) {
  const bytes = new Uint8Array(sizeBytes);
  bytes.set([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01], 0);
  const marker = new TextEncoder().encode(markerText);
  bytes.set(marker, 32);
  for (let i = 32 + marker.length; i < sizeBytes - 2; i++) {
    bytes[i] = (i * 29 + 13) & 0xff;
  }
  bytes[sizeBytes - 2] = 0xff;
  bytes[sizeBytes - 1] = 0xd9;
  return bytes;
}

function createInMemoryRelayFetch(manifest, hostedForms = new Map()) {
  const blobs = new Map();
  const inbox = [];
  const receiverBucketPromise = keyHashFromDid(manifest.subject_did);

  const fetchImpl = async (input, init = {}) => {
    const url = new URL(typeof input === 'string' ? input : input.url);
    const method = (init.method || 'GET').toUpperCase();
    const path = url.pathname;

    if (hostedForms.has(url.href) && method === 'GET') {
      return new Response(hostedForms.get(url.href), { status: 200, headers: { 'content-type': 'text/plain' } });
    }
    if (path.endsWith('/challenge') && method === 'GET') {
      return new Response(JSON.stringify({
        nonce: `nc_${base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)))}`,
      }), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (path.includes('/manifests/') && method === 'GET') {
      return new Response(JSON.stringify(manifest), { status: 200, headers: { 'content-type': 'application/json' } });
    }
    if (path.endsWith('/blobs/presign-upload') && method === 'POST') {
      return new Response(JSON.stringify({ error: 'presign_not_configured' }), { status: 501 });
    }
    const blobMatch = /\/blobs\/([0-9a-f]{64})$/.exec(path);
    if (blobMatch) {
      const blobId = blobMatch[1];
      if (method === 'PUT') {
        const buf = init.body instanceof ArrayBuffer
          ? new Uint8Array(init.body)
          : ArrayBuffer.isView(init.body)
            ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
            : new Uint8Array();
        blobs.set(blobId, { bytes: new Uint8Array(buf) });
        return new Response(JSON.stringify({ ok: true, blob_id: blobId }), { status: 201 });
      }
      if (method === 'GET') {
        const rec = blobs.get(blobId);
        if (!rec) return new Response('not found', { status: 404 });
        return new Response(rec.bytes, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
      }
    }
    if (/\/blobs\/([0-9a-f]{64})\/presign-download$/.test(path) && method === 'POST') {
      return new Response(JSON.stringify({ error: 'presign_not_configured' }), { status: 501 });
    }
    if (path.endsWith('/submit') && method === 'POST') {
      const bodyBytes = init.body instanceof ArrayBuffer
        ? new Uint8Array(init.body)
        : ArrayBuffer.isView(init.body)
          ? new Uint8Array(init.body.buffer, init.body.byteOffset, init.body.byteLength)
          : new TextEncoder().encode(String(init.body ?? ''));
      const envelopeId = await sha256Hex(bodyBytes);
      inbox.push({ envelope_id: envelopeId, envelope: `sdd1:${base64UrlEncode(bodyBytes)}` });
      return new Response(JSON.stringify({ envelope_id: envelopeId }), { status: 201 });
    }
    if (path.includes('/inbox') && method === 'GET') {
      const bucket = await receiverBucketPromise;
      return new Response(JSON.stringify({ bucket, items: inbox }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(`Unexpected mock request: ${method} ${url.href}`, { status: 404 });
  };

  return { fetchImpl, blobs, inbox };
}

async function createHrTestContext() {
  const rootSigning = await generateSigningKeyPair();
  const hrGeneralKey = await generateEncryptionKeyPair('#hr_general', 'X-Wing');
  const payrollKey = await generateEncryptionKeyPair('#payroll_officer', 'X-Wing');
  const myNumberKey = await generateEncryptionKeyPair('#my_number_officer', 'X-Wing');
  const hqEscrowKey = await generateEncryptionKeyPair('#hq_escrow', 'X-Wing');

  const manifest = await buildHrRecipientManifest({
    rootSigning,
    hrGeneralKey: { id: hrGeneralKey.id, alg: hrGeneralKey.alg, publicKeyJwk: hrGeneralKey.publicJwk },
    payrollOfficerKey: { id: payrollKey.id, alg: payrollKey.alg, publicKeyJwk: payrollKey.publicJwk },
    myNumberOfficerKey: { id: myNumberKey.id, alg: myNumberKey.alg, publicKeyJwk: myNumberKey.publicJwk },
    hqEscrowKey: { id: hqEscrowKey.id, alg: hqEscrowKey.alg, publicKeyJwk: hqEscrowKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });

  const ownerDid = didJwkFromPublicJwk(rootSigning.publicJwk);
  return { rootSigning, hrGeneralKey, payrollKey, myNumberKey, hqEscrowKey, manifest, ownerDid };
}

function flipSignatureByte(coseBase64Url) {
  // COSE_Sign1 ends with the 64-byte ES256 signature; flip one signature byte deterministically.
  const bytes = new Uint8Array(base64UrlDecode(coseBase64Url));
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

// ============================================================================
// Group 1: My Number check-digit validation, masking & leak guard
// ============================================================================

test('Group 1: check-digit validation, normalization, masking, and leak guard', async () => {
  const baseRem0 = findBaseWithRemainder(0);
  const baseRem1 = findBaseWithRemainder(1);
  const baseRem5 = findBaseWithRemainder(5);

  assert.equal(computeMyNumberCheckDigit(baseRem0), 0);
  assert.equal(computeMyNumberCheckDigit(baseRem1), 0);
  assert.equal(computeMyNumberCheckDigit(baseRem5), 6);

  assert.throws(() => computeMyNumberCheckDigit('12345'), /11 numeric digits/);
  assert.throws(() => computeMyNumberCheckDigit('1234567890a'), /11 numeric digits/);

  const valid0 = makeValidMyNumber(baseRem0);
  const valid1 = makeValidMyNumber(baseRem1);
  const valid5 = makeValidMyNumber(baseRem5);

  // Valid cases including full-width digits and hyphens
  const fullWidth = valid5
    .split('')
    .map((d) => String.fromCharCode(d.charCodeAt(0) + 0xfee0))
    .join('');
  assert.equal(normalizeMyNumberDigits(` ${fullWidth.slice(0, 4)}－${fullWidth.slice(4, 8)}-${fullWidth.slice(8)} `), valid5);
  assert.deepEqual(validateMyNumberCheckDigit(valid0), {
    valid: true,
    normalized: valid0,
    masked: `********${valid0.slice(-4)}`,
  });
  assert.equal(validateMyNumberCheckDigit(valid1).valid, true);
  assert.deepEqual(validateMyNumberCheckDigit(`${fullWidth.slice(0, 4)}ー${fullWidth.slice(4, 8)} ${fullWidth.slice(8)}`), {
    valid: true,
    normalized: valid5,
    masked: `********${valid5.slice(-4)}`,
  });

  // Invalid cases
  assert.deepEqual(validateMyNumberCheckDigit(''), { valid: false, reason: 'empty' });
  assert.deepEqual(validateMyNumberCheckDigit('   '), { valid: false, reason: 'empty' });
  assert.deepEqual(validateMyNumberCheckDigit(123456789012), { valid: false, reason: 'empty' });
  assert.deepEqual(validateMyNumberCheckDigit('12345678901'), { valid: false, reason: 'invalid_format' });
  assert.deepEqual(validateMyNumberCheckDigit('12345678901a'), { valid: false, reason: 'invalid_format' });

  const badDigit = `${baseRem5}${(computeMyNumberCheckDigit(baseRem5) + 1) % 10}`;
  assert.deepEqual(validateMyNumberCheckDigit(badDigit), { valid: false, reason: 'invalid_check_digit' });

  // Masking edge cases
  assert.equal(maskMyNumber(valid5), `********${valid5.slice(-4)}`);
  assert.equal(maskMyNumber('123'), '************');
  assert.equal(maskMyNumber('abcd'), '************');

  // Leak guard: ignores 64-char SHA-256 hex digests, 13-digit epoch ms timestamps, and invalid 12-digit numbers
  const sha = await sha256Hex(new TextEncoder().encode('safe'));
  assert.doesNotThrow(() => assertNoPlaintextMyNumber(`hash=${sha} ts=1766700000000 invalid=${badDigit}`));
  // Detects valid standalone 12-digit My Number
  assert.throws(() => assertNoPlaintextMyNumber(`leaked:${valid5}:ok`), /Plaintext My Number detected/);
  // Detects explicitly forbidden number
  assert.throws(() => assertNoPlaintextMyNumber(`prefix ${badDigit} suffix`, [badDigit]), /Plaintext My Number detected/);
  // Does not throw when forbidden number is absent
  assert.doesNotThrow(() => assertNoPlaintextMyNumber('clean log line', [valid5]));
});

// ============================================================================
// Group 2: hr-mynumber-onboarding.procedure.md compilation & VC isolation
// ============================================================================

test('Group 2: hr-mynumber-onboarding.procedure.md compiles with 3-tier roles and excludes My Number from VC', async () => {
  const md = await readFile(new URL('../docs/templates/hr-mynumber-onboarding.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  assert.equal(parsed.id, 'hr-mynumber-onboarding-v1');
  assert.equal(parsed.category, 'hr_onboarding');

  const signing = await generateSigningKeyPair();
  const ownerDid = didJwkFromPublicJwk(signing.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: ownerDid, relayUrl: RELAY_BASE });

  const fields = new Map(compiled.roster.fields.map((f) => [f.id, f]));
  assert.equal(fields.get('bank_account_number')?.sensitivity, 'restricted');
  assert.deepEqual(fields.get('bank_account_number')?.allowed_roles, [PAYROLL_OFFICER_ROLE]);
  assert.equal(fields.get('individual_number')?.sensitivity, 'restricted');
  assert.deepEqual(fields.get('individual_number')?.allowed_roles, [MY_NUMBER_OFFICER_ROLE]);
  assert.equal(fields.get('number_verification_doc')?.storage_mode, 'blob');
  assert.equal(fields.get('dependents_my_numbers')?.type, 'repeatable_group');
  assert.equal(fields.get('dependents_my_numbers')?.sensitivity, 'restricted');
  assert.deepEqual(fields.get('dependents_my_numbers')?.allowed_roles, [MY_NUMBER_OFFICER_ROLE]);

  // visible_when evaluation checks
  assert.equal(isRosterFieldVisible(fields.get('commute_route'), { commute_method: '公共交通機関' }), true);
  assert.equal(isRosterFieldVisible(fields.get('commute_route'), { commute_method: 'フルリモート' }), false);
  assert.equal(isRosterFieldVisible(fields.get('residence_card_doc'), { foreign_national: '該当する（在留カード所持）' }), true);
  assert.equal(isRosterFieldVisible(fields.get('residence_card_doc'), { foreign_national: '該当しない' }), false);
  assert.equal(isRosterFieldVisible(fields.get('dependents_my_numbers'), { has_dependents: 'あり' }), true);
  assert.equal(isRosterFieldVisible(fields.get('dependents_my_numbers'), { has_dependents: 'なし' }), false);

  // Employee ID VC MUST NOT contain individual_number or bank account claims
  const vcSources = compiled.template.credential.claims.map((c) => c.source_field);
  assert.ok(!vcSources.includes('individual_number'));
  assert.ok(!vcSources.includes('dependents_my_numbers'));
  assert.ok(!vcSources.includes('bank_account_number'));
  assert.deepEqual(vcSources, ['employee_no', 'full_name', 'department', 'job_title', 'hire_date']);
});

// ============================================================================
// Group 3: 3-tier role isolation & E2EE blob upload/download E2E
// ============================================================================

test('Group 3: 3-tier role isolation, key-reuse rejection, and E2EE ID document blobs', async () => {
  const ctx = await createHrTestContext();

  // Key-isolation fail-closed checks
  await assert.rejects(buildHrRecipientManifest({
    rootSigning: ctx.rootSigning,
    hrGeneralKey: { id: '#dup', alg: ctx.hrGeneralKey.alg, publicKeyJwk: ctx.hrGeneralKey.publicJwk },
    myNumberOfficerKey: { id: '#dup', alg: ctx.myNumberKey.alg, publicKeyJwk: ctx.myNumberKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  }), /id collision/);

  await assert.rejects(buildHrRecipientManifest({
    rootSigning: ctx.rootSigning,
    hrGeneralKey: { id: '#hr', alg: ctx.hrGeneralKey.alg, publicKeyJwk: ctx.hrGeneralKey.publicJwk },
    myNumberOfficerKey: { id: '#mn', alg: ctx.hrGeneralKey.alg, publicKeyJwk: ctx.hrGeneralKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  }), /must be isolated/);

  await assert.rejects(buildHrRecipientManifest({
    rootSigning: ctx.rootSigning,
    hrGeneralKey: { id: '#hr', alg: ctx.hrGeneralKey.alg, publicKeyJwk: ctx.hrGeneralKey.publicJwk },
    payrollOfficerKey: { id: '#pay', alg: ctx.payrollKey.alg, publicKeyJwk: ctx.payrollKey.publicJwk },
    myNumberOfficerKey: { id: '#mn', alg: ctx.myNumberKey.alg, publicKeyJwk: ctx.myNumberKey.publicJwk },
    hqEscrowKey: { id: '#hq', alg: ctx.payrollKey.alg, publicKeyJwk: ctx.payrollKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  }), /must be isolated/);

  // Compile procedure & host Spot v2 form
  const md = await readFile(new URL('../docs/templates/hr-mynumber-onboarding.procedure.md', import.meta.url), 'utf8');
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: ctx.ownerDid,
    relayUrl: RELAY_BASE,
  });
  const formUrl = 'https://hr.example.co.jp/forms/onboarding.json';
  const invite = await createSpotInvitationV2(compiled.spotFormV2, ctx.rootSigning, {
    formUrl,
    forceReference: true,
  });
  const hostedForms = new Map([[formUrl, invite.signedFormToken]]);
  const relay = createInMemoryRelayFetch(ctx.manifest, hostedForms);

  const openForm = await loadSpotFormV2(invite.invitation, ctx.ownerDid, relay.fetchImpl);

  // Applicant uploads E2EE verification document blobs
  const numDocBytes = createFakeJpegBytes(32 * 1024, 'PLAINTEXT_NUMBER_CARD_BACK');
  const idDocBytes = createFakeJpegBytes(32 * 1024, 'PLAINTEXT_DRIVERS_LICENSE_FRONT');
  const numBlob = await uploadSpotAttachmentBlob(openForm, {
    name: 'number_card_back.jpg',
    mimeType: 'image/jpeg',
    bytes: numDocBytes,
  }, { fetchImpl: relay.fetchImpl });
  const idBlob = await uploadSpotAttachmentBlob(openForm, {
    name: 'license_front.jpg',
    mimeType: 'image/jpeg',
    bytes: idDocBytes,
  }, { fetchImpl: relay.fetchImpl });

  const empMyNum = makeValidMyNumber(findBaseWithRemainder(3));
  const depMyNum = makeValidMyNumber(findBaseWithRemainder(7));

  const response = await prepareSpotResponseV2(openForm, {
    full_name: '山田 太郎',
    name_kana: 'ヤマダ タロウ',
    birth_date: '1990-05-12',
    resident_address: '東京都渋谷区架空1-2-3',
    hire_date: '2026-04-01',
    employment_type: '正社員',
    commute_method: '公共交通機関',
    commute_route: '新宿-渋谷',
    commute_fare_yen: 170,
    has_dependents: 'あり',
    foreign_national: '該当しない',
    bank_name: '架空銀行',
    bank_branch_name: '本店',
    bank_account_type: '普通',
    bank_account_number: '1234567',
    bank_account_holder_kana: 'ヤマダ タロウ',
    individual_number: empMyNum,
    number_verification_doc: [numBlob],
    identity_verification_doc: [idBlob],
    dependents_my_numbers: [
      {
        dep_name: '山田 花子',
        dep_relationship: '配偶者',
        dep_birth_date: '1991-08-20',
        dep_individual_number: depMyNum,
        dep_cohabitation: '同居',
      },
    ],
  });
  await submitSpotResponseV2(openForm, response.envelope, relay.fetchImpl);

  // HR general staff collects outer envelope (sees general values ONLY)
  const collected = await collectSpotRosterV2(
    openForm,
    { signing: ctx.rootSigning, encryption: ctx.hrGeneralKey.privateJwk },
    [],
    { fetchImpl: relay.fetchImpl },
  );
  assert.equal(collected.rows.length, 1);
  const row = collected.rows[0];
  assert.equal(row.generalValues.full_name, '山田 太郎');
  assert.equal(row.generalValues.individual_number, undefined);
  assert.equal(row.generalValues.bank_account_number, undefined);
  assert.ok(row.restrictedEnvelopes[PAYROLL_OFFICER_ROLE]);
  assert.ok(row.restrictedEnvelopes[MY_NUMBER_OFFICER_ROLE]);

  // 1) HR general staff CANNOT decrypt payroll or My Number envelopes
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[PAYROLL_OFFICER_ROLE],
    recipientPrivateJwk: ctx.hrGeneralKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[MY_NUMBER_OFFICER_ROLE],
    recipientPrivateJwk: ctx.hrGeneralKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));

  // 2) Payroll officer CAN decrypt bank account, CANNOT decrypt My Number
  const payOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[PAYROLL_OFFICER_ROLE],
    recipientPrivateJwk: ctx.payrollKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(payOpened.values.bank_account_number, '1234567');
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[MY_NUMBER_OFFICER_ROLE],
    recipientPrivateJwk: ctx.payrollKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));

  // 3) My Number officer CAN decrypt My Number + dependent + download/decrypt ID blobs
  const mnOpened = await openMyNumberRestrictedEnvelope({
    envelope: row.restrictedEnvelopes[MY_NUMBER_OFFICER_ROLE],
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
    statutoryPurpose: 'withholding_tax',
    reason: '入社時の番号・本人確認',
  });
  assert.equal(mnOpened.validation.employee?.valid, true);
  assert.equal(mnOpened.validation.dependents.length, 1);
  assert.equal(mnOpened.validation.dependents[0].result.valid, true);
  assert.equal(mnOpened.auditRecord.action, 'mynumber.accessed');
  assertNoPlaintextMyNumber(JSON.stringify(mnOpened.auditRecord), [empMyNum, depMyNum]);

  const auth = { rootPrivateJwk: ctx.rootSigning.privateJwk, rootPublicJwk: ctx.rootSigning.publicJwk };
  const dlNum = await downloadSpotAttachmentBlob(
    ctx.manifest.relays,
    mnOpened.values.number_verification_doc[0],
    auth,
    { fetchImpl: relay.fetchImpl },
  );
  assert.deepEqual(dlNum.bytes, numDocBytes);
  const dlId = await downloadSpotAttachmentBlob(
    ctx.manifest.relays,
    mnOpened.values.identity_verification_doc[0],
    auth,
    { fetchImpl: relay.fetchImpl },
  );
  assert.deepEqual(dlId.bytes, idDocBytes);

  // 4) HQ escrow CAN recover My Number envelope
  const escrowOpened = await openMyNumberRestrictedEnvelope({
    envelope: row.restrictedEnvelopes[MY_NUMBER_OFFICER_ROLE],
    recipientPrivateJwk: ctx.hqEscrowKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
    statutoryPurpose: 'health_pension_insurance',
    reason: '災害復旧エスクロー復元',
  });
  assert.equal(escrowOpened.values.individual_number, empMyNum);

  // Ensure spotRowV2ToRosterCreatedEvent works cleanly
  const created = await spotRowV2ToRosterCreatedEvent(compiled.roster, row, ctx.rootSigning, {
    initialStatus: 'active',
  });
  assert.equal(created.body.kind, 'entry.created');
});

// ============================================================================
// Group 4: Purpose-bound guard & tamper-evident 特定個人情報取扱記録簿
// ============================================================================

test('Group 4: purpose-bound access errors and hash-chained audit verification/tamper detection', async () => {
  const ctx = await createHrTestContext();
  const auditor = await generateSigningKeyPair();
  const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
  const empMyNum = makeValidMyNumber(findBaseWithRemainder(2));

  const env = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    allowedRoles: [MY_NUMBER_OFFICER_ROLE],
    includeHqEscrow: true,
    values: { individual_number: empMyNum },
  });

  // Invalid purpose / blank reason rejected
  await assert.rejects(openMyNumberRestrictedEnvelope({
    envelope: env,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: 'rst_audit',
    expectedEntryId: 'ent_1',
    statutoryPurpose: 'marketing',
    reason: 'invalid purpose test',
  }), /Invalid statutory_purpose/);

  await assert.rejects(openMyNumberRestrictedEnvelope({
    envelope: env,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: 'rst_audit',
    expectedEntryId: 'ent_1',
    statutoryPurpose: 'withholding_tax',
    reason: '   ',
  }), /Non-empty access reason/);

  // Build signed events across kinds
  const evCreated = await createSignedRosterEvent({
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    actorSigning: ctx.rootSigning,
    hlc: 1000,
    body: {
      kind: 'entry.created',
      trust_level: 'staff_verified',
      general_values: { employee_no: 'E001', full_name: '鈴木 一郎' },
      restricted_envelopes: { [MY_NUMBER_OFFICER_ROLE]: env },
    },
  });
  const evUpdated = await createSignedRosterEvent({
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    actorSigning: ctx.rootSigning,
    hlc: 1010,
    body: {
      kind: 'entry.updated',
      trust_level: 'vc_attested',
      general_values: { department: '人事部' },
    },
  });
  const evStatus = await createSignedRosterEvent({
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    actorSigning: ctx.rootSigning,
    hlc: 1020,
    body: { kind: 'entry.status_changed', status: 'active' },
  });
  const evIssued = await createSignedRosterEvent({
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    actorSigning: ctx.rootSigning,
    hlc: 1030,
    body: {
      kind: 'entry.credential_issued',
      credential: {
        credential_id: 'cred_1',
        template_id: 'hr-employee-id-v1',
        format: 'dc+sd-jwt',
        issued_at: 1030,
      },
    },
  });
  const evRevoked = await createSignedRosterEvent({
    rosterId: 'rst_audit',
    entryId: 'ent_1',
    actorSigning: ctx.rootSigning,
    hlc: 1040,
    body: { kind: 'entry.credential_revoked', credential_id: 'cred_1', reason: 'retired' },
  });

  const opened = await openMyNumberRestrictedEnvelope({
    envelope: env,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: 'rst_audit',
    expectedEntryId: 'ent_1',
    statutoryPurpose: 'withholding_tax',
    reason: '源泉徴収票作成',
    occurredAt: 1050,
  });

  const chain1 = await buildMyNumberAuditChain({
    roster: { roster_id: 'rst_audit', title: 'Audit Test' },
    events: [evRevoked, evCreated, evIssued, evStatus, evUpdated],
    handlingRecords: [opened.auditRecord],
    actorSigning: auditor,
    generatedAt: 2000,
  });
  assert.equal(chain1.schema, MY_NUMBER_AUDIT_BUNDLE_SCHEMA);
  assert.equal(chain1.genesis_hash, MY_NUMBER_AUDIT_GENESIS_HASH);
  assert.equal(chain1.record_count, 6);

  // Chained bundle using previousHeadHash
  const chain2 = await buildMyNumberAuditChain({
    roster: { roster_id: 'rst_audit', title: 'Audit Test' },
    handlingRecords: [{
      action: 'mynumber.verified',
      entry_id: 'ent_1',
      operator_did: auditorDid,
      statutory_purpose: 'withholding_tax',
      reason: '年次監査確認',
      accessed_field_ids: ['individual_number'],
    }],
    actorSigning: auditor,
    previousHeadHash: chain1.chain_head_hash,
    generatedAt: 3000,
  });
  assert.equal(chain2.genesis_hash, chain1.chain_head_hash);

  const verified1 = await verifyMyNumberAuditChain(chain1, auditorDid);
  assert.equal(verified1.valid, true);
  assert.equal(verified1.recordCount, 6);
  const verified2 = await verifyMyNumberAuditChain(chain2, auditorDid);
  assert.equal(verified2.valid, true);

  const ndjson = formatMyNumberAuditNdjson(chain1);
  assert.equal(ndjson.trim().split('\n').length, 7);
  assertNoPlaintextMyNumber(JSON.stringify(chain1), [empMyNum]);
  assertNoPlaintextMyNumber(ndjson, [empMyNum]);

  // Build error paths
  await assert.rejects(buildMyNumberAuditChain({
    roster: { roster_id: 'rst_audit', title: 'Bad Genesis' },
    actorSigning: auditor,
    previousHeadHash: 'not-a-hash',
  }), /64-character/);

  await assert.rejects(buildMyNumberAuditChain({
    roster: { roster_id: 'rst_audit', title: 'Bad Event' },
    events: [{ ...evCreated, proof: flipSignatureByte(evCreated.proof) }],
    actorSigning: auditor,
  }), /Invalid signature/);

  // Plaintext My Number leak in audit record fails closed!
  await assert.rejects(buildMyNumberAuditChain({
    roster: { roster_id: 'rst_audit', title: 'Leak' },
    handlingRecords: [{
      action: 'mynumber.verified',
      entry_id: 'ent_1',
      operator_did: auditorDid,
      reason: `確認済 ${empMyNum}`,
    }],
    actorSigning: auditor,
  }), /Plaintext My Number detected/);

  // Verify error paths
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, schema: 'bad' }, auditorDid), /schema/);
  await assert.rejects(verifyMyNumberAuditChain(chain1, ctx.ownerDid), /signer_did/);
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, record_count: 99 }, auditorDid), /record_count/);
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, genesis_hash: 'xyz' }, auditorDid), /Invalid hash/);
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, proof: flipSignatureByte(chain1.proof) }, auditorDid));

  // Wrong kid in COSE_Sign1 proof
  const wrongKidProof = base64UrlEncode(await signCoseSign1(
    new TextEncoder().encode('{}'),
    auditor.privateJwk,
    { kid: `${auditorDid}#other` },
  ));
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, proof: wrongKidProof }, auditorDid), /kid mismatch/);

  // Valid signature but mismatched summary payload
  const wrongPayloadProof = base64UrlEncode(await signCoseSign1(
    new TextEncoder().encode('{"tampered":true}'),
    auditor.privateJwk,
    { kid: `${auditorDid}#root` },
  ));
  await assert.rejects(verifyMyNumberAuditChain({ ...chain1, proof: wrongPayloadProof }, auditorDid), /payload does not match/);

  // Re-sign helper for testing record-level chain checks
  async function reSign(bundle) {
    const summary = {
      schema: bundle.schema,
      roster_id: bundle.roster_id,
      roster_title: bundle.roster_title,
      generated_at: bundle.generated_at,
      signer_did: bundle.signer_did,
      genesis_hash: bundle.genesis_hash,
      chain_head_hash: bundle.chain_head_hash,
      record_count: bundle.record_count,
    };
    const sorted = Object.fromEntries(Object.keys(summary).sort().map((k) => [k, summary[k]]));
    const proof = base64UrlEncode(await signCoseSign1(
      new TextEncoder().encode(JSON.stringify(sorted)),
      auditor.privateJwk,
      { kid: `${auditorDid}#root` },
    ));
    return { ...bundle, proof };
  }

  const badSeq = structuredClone(chain1);
  badSeq.records[0].seq = 9;
  await assert.rejects(verifyMyNumberAuditChain(badSeq, auditorDid), /sequence mismatch/);

  const badPrev = structuredClone(chain1);
  badPrev.records[1].prev_hash = 'f'.repeat(64);
  await assert.rejects(verifyMyNumberAuditChain(badPrev, auditorDid), /prev_hash/);

  const badEntryHash = structuredClone(chain1);
  badEntryHash.records[0].reason = 'tampered';
  await assert.rejects(verifyMyNumberAuditChain(badEntryHash, auditorDid), /entry_hash/);

  const badHead = await reSign({ ...chain1, chain_head_hash: 'a'.repeat(64) });
  await assert.rejects(verifyMyNumberAuditChain(badHead, auditorDid), /head hash mismatch/);
});

// ============================================================================
// Group 5: Retention calculation, crypto-shredding & CSV formula neutralization
// ============================================================================

test('Group 5: statutory retention, crypto-shredding, ciphertext purge, and formula-safe CSV export', async () => {
  // Tax 7y rule: (year + 8)-01-11
  assert.deepEqual(
    computeRetentionDeadline({ baseDate: '2026-03-31', purposes: ['health_pension_insurance', 'withholding_tax'] }),
    { retention_until: '2034-01-11', max_years: 7, governing_purpose: 'withholding_tax' },
  );
  // Employment insurance 4y rule
  assert.deepEqual(
    computeRetentionDeadline({ baseDate: '2026-06-15', purposes: ['employment_insurance', 'health_pension_insurance'] }),
    { retention_until: '2030-06-15', max_years: 4, governing_purpose: 'employment_insurance' },
  );
  // Health/pension 2y rule with leap-year Feb 29 -> Feb 28
  assert.deepEqual(
    computeRetentionDeadline({ baseDate: '2024-02-29', purposes: ['health_pension_insurance'] }),
    { retention_until: '2026-02-28', max_years: 2, governing_purpose: 'health_pension_insurance' },
  );

  // Validation errors
  assert.throws(() => computeRetentionDeadline({ baseDate: '2026-13-01', purposes: ['withholding_tax'] }), /Invalid calendar date/);
  assert.throws(() => computeRetentionDeadline({ baseDate: '2026/01/01', purposes: ['withholding_tax'] }), /YYYY-MM-DD/);
  assert.throws(() => computeRetentionDeadline({ baseDate: '2026-01-01', purposes: [] }), /At least one/);
  assert.throws(() => computeRetentionDeadline({ baseDate: '2026-01-01', purposes: ['bogus'] }), /Unknown statutory purpose/);

  // Create entries covering all 4 retention states
  const ctx = await createHrTestContext();
  const emp1Num = makeValidMyNumber(findBaseWithRemainder(4));
  const emp2Num = makeValidMyNumber(findBaseWithRemainder(8));
  const dep2Num = makeValidMyNumber(findBaseWithRemainder(9));

  const env1 = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_ret',
    entryId: 'ent_due',
    allowedRoles: [MY_NUMBER_OFFICER_ROLE],
    values: { individual_number: emp1Num },
  });
  const env2 = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_ret',
    entryId: 'ent_active',
    allowedRoles: [MY_NUMBER_OFFICER_ROLE],
    values: {
      individual_number: emp2Num,
      dependents_my_numbers: [
        { dep_name: '+Formula', dep_relationship: '配偶者', dep_individual_number: dep2Num },
      ],
    },
  });

  const events = [
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_due',
      actorSigning: ctx.rootSigning,
      hlc: 100,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'checked_out',
        general_values: {
          employee_no: 'E100',
          full_name: '=CMD|calc',
          birth_date: '1985-01-01',
          termination_date: '2020-03-31',
          statutory_purposes: ['健康保険・厚生年金届出', '雇用保険届出'],
        },
        restricted_envelopes: { [MY_NUMBER_OFFICER_ROLE]: env1 },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_due',
      actorSigning: ctx.rootSigning,
      hlc: 110,
      body: {
        kind: 'entry.credential_issued',
        credential: { credential_id: 'cred_due_1', template_id: 'hr-employee-id-v1', format: 'dc+sd-jwt', issued_at: 110 },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_active',
      actorSigning: ctx.rootSigning,
      hlc: 120,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: {
          employee_no: 'E200',
          full_name: '佐藤 花子',
          birth_date: '1992-11-05',
        },
        restricted_envelopes: { [MY_NUMBER_OFFICER_ROLE]: env2 },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_retained',
      actorSigning: ctx.rootSigning,
      hlc: 130,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'checked_out',
        general_values: {
          employee_no: 'E300',
          full_name: '田中 次郎',
          termination_date: '2025-12-31',
          statutory_purposes: 'withholding_tax',
        },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_shredded',
      actorSigning: ctx.rootSigning,
      hlc: 140,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { employee_no: 'E400', full_name: '高橋 三郎' },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_ret',
      entryId: 'ent_shredded',
      actorSigning: ctx.rootSigning,
      hlc: 150,
      body: { kind: 'entry.removed', reason: 'already_shredded' },
    }),
  ];

  const entries = materializeRosterEntries({ roster_id: 'rst_ret' }, events);
  const evaluation = evaluateEntryRetention(entries, { asOfDate: '2026-12-26' });
  assert.deepEqual(evaluation.summary, {
    total: 4,
    active: 1,
    retained: 1,
    due_for_shredding: 1,
    shredded: 1,
  });

  // CSV formula neutralization unit checks
  assert.equal(escapeCsvCell('=1+1'), "'=1+1");
  assert.equal(escapeCsvCell('+123'), "'+123");
  assert.equal(escapeCsvCell('-123'), "'-123");
  assert.equal(escapeCsvCell('@SUM'), "'@SUM");
  assert.equal(escapeCsvCell('a,"b"'), '"a,""b"""');
  assert.equal(escapeCsvCell(null), '');

  // Export authorized CSV (masked)
  const maskedExport = await exportAuthorizedMyNumberCsv({
    roster: { roster_id: 'rst_ret' },
    entries,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    statutoryPurpose: 'withholding_tax',
    reason: '源泉徴収確認（マスク）',
    mask: true,
  });
  assert.equal(maskedExport.exportedCount, 2);
  assert.equal(maskedExport.skippedRemovedCount, 1);
  assert.ok(maskedExport.csv.includes("'=CMD|calc"));
  assert.ok(maskedExport.csv.includes("'+Formula"));
  assert.ok(maskedExport.csv.includes(maskMyNumber(emp1Num)));
  assertNoPlaintextMyNumber(maskedExport.csv, [emp1Num, emp2Num, dep2Num]);
  assert.equal(maskedExport.auditRecords.at(-1)?.action, 'mynumber.exported');

  // Export error paths
  await assert.rejects(exportAuthorizedMyNumberCsv({
    roster: { roster_id: 'rst_ret' },
    entries,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    statutoryPurpose: 'invalid',
    reason: 'test',
  }), /Invalid statutory_purpose/);
  await assert.rejects(exportAuthorizedMyNumberCsv({
    roster: { roster_id: 'rst_ret' },
    entries,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    statutoryPurpose: 'withholding_tax',
    reason: '',
  }), /Non-empty reason/);

  // Invalid My Number check digit rejected without leaking plaintext
  const badEmpNum = `${findBaseWithRemainder(5)}0`;
  const badEnv = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_bad',
    entryId: 'ent_bad',
    allowedRoles: [MY_NUMBER_OFFICER_ROLE],
    values: { individual_number: badEmpNum },
  });
  const badEntries = materializeRosterEntries({ roster_id: 'rst_bad' }, [
    await createSignedRosterEvent({
      rosterId: 'rst_bad',
      entryId: 'ent_bad',
      actorSigning: ctx.rootSigning,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        general_values: { full_name: 'Bad' },
        restricted_envelopes: { [MY_NUMBER_OFFICER_ROLE]: badEnv },
      },
    }),
  ]);
  await assert.rejects(exportAuthorizedMyNumberCsv({
    roster: { roster_id: 'rst_bad' },
    entries: badEntries,
    recipientPrivateJwk: ctx.myNumberKey.privateJwk,
    recipientDid: ctx.ownerDid,
    statutoryPurpose: 'withholding_tax',
    reason: 'test invalid',
  }), (err) => {
    assert.match(err.message, /Invalid employee My Number check digit/);
    assert.ok(!err.message.includes(badEmpNum));
    return true;
  });

  // Crypto-shredding error paths
  await assert.rejects(createCryptoShreddingEvents({
    roster: { roster_id: 'rst_ret', retention_policy: { crypto_shred_key_id: 'dek_1' } },
    entries,
    entryIdsToShred: [],
    actorSigning: ctx.rootSigning,
  }), /No entry IDs/);
  await assert.rejects(createCryptoShreddingEvents({
    roster: { roster_id: 'rst_ret', retention_policy: { crypto_shred_key_id: 'dek_1' } },
    entries,
    entryIdsToShred: ['ent_missing'],
    actorSigning: ctx.rootSigning,
  }), /not found/);

  // Crypto-shredding emits credential revocation + entry.removed + Destruction Certificate
  const shred = await createCryptoShreddingEvents({
    roster: { roster_id: 'rst_ret', retention_policy: { crypto_shred_key_id: 'dek_hr_2026' } },
    entries,
    entryIdsToShred: ['ent_due'],
    actorSigning: ctx.rootSigning,
    hlcStart: 500,
  });
  assert.equal(shred.revokedCredentialCount, 1);
  assert.deepEqual(shred.shreddedEntryIds, ['ent_due']);
  assert.equal(shred.destructionAuditRecord.action, 'mynumber.crypto_shredded');
  assert.equal(shred.destructionAuditRecord.destroyed_key_id, 'dek_hr_2026');

  // Purge removes restricted_envelopes ciphertext only from shredded entry
  const purgedEvents = purgeShreddedRestrictedEnvelopes([...events, ...shred.events], ['ent_due']);
  const purgedDue = purgedEvents.find((e) => e.entry_id === 'ent_due' && e.body.kind === 'entry.created');
  const purgedActive = purgedEvents.find((e) => e.entry_id === 'ent_active' && e.body.kind === 'entry.created');
  assert.equal(purgedDue.body.restricted_envelopes, undefined);
  assert.ok(purgedActive.body.restricted_envelopes[MY_NUMBER_OFFICER_ROLE]);
});

// ============================================================================
// Group 6: Offline CLI scripts/hr-mynumber-ops.mjs E2E
// ============================================================================

test('Group 6: scripts/hr-mynumber-ops.mjs export, check-retention, shred-expired, and verify-audit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sorane-hr-cli-'));
  try {
    const ctx = await createHrTestContext();
    const auditor = await generateSigningKeyPair();
    const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
    const empMyNum = makeValidMyNumber(findBaseWithRemainder(6));

    const env = await sealRestrictedRosterFields({
      senderPrivateJwk: ctx.rootSigning.privateJwk,
      senderPublicJwk: ctx.rootSigning.publicJwk,
      recipientManifest: ctx.manifest,
      rosterId: 'rst_cli',
      entryId: 'ent_cli_1',
      allowedRoles: [MY_NUMBER_OFFICER_ROLE],
      includeHqEscrow: true,
      values: { individual_number: empMyNum },
    });
    const ev = await createSignedRosterEvent({
      rosterId: 'rst_cli',
      entryId: 'ent_cli_1',
      actorSigning: ctx.rootSigning,
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'checked_out',
        general_values: {
          employee_no: 'E900',
          full_name: '伊藤 誠',
          birth_date: '1988-02-14',
          termination_date: '2018-03-31',
          statutory_purposes: ['源泉徴収票作成'],
        },
        restricted_envelopes: { [MY_NUMBER_OFFICER_ROLE]: env },
      },
    });

    const bundleText = await exportEncryptedRosterEventsBundle({
      rosterId: 'rst_cli',
      events: [ev],
      senderSigning: ctx.rootSigning,
      recipientManifest: ctx.manifest,
      allowedRoles: [MY_NUMBER_OFFICER_ROLE, 'hq_escrow'],
    });

    const bundlePath = join(dir, 'roster.sroster.cose');
    const signKeyPath = join(dir, 'auditor-sign.json');
    const myNumKeyPath = join(dir, 'mynumber-key.json');
    const csvPath = join(dir, 'export.csv');
    const auditExportJson = join(dir, 'audit-export.json');
    const auditExportNdjson = join(dir, 'audit-export.ndjson');
    const purgedEventsPath = join(dir, 'purged-events.json');
    const auditShredJson = join(dir, 'audit-shred.json');
    const auditShredNdjson = join(dir, 'audit-shred.ndjson');

    await writeFile(bundlePath, bundleText, 'utf8');
    await writeFile(signKeyPath, JSON.stringify(auditor), 'utf8');
    await writeFile(myNumKeyPath, JSON.stringify(ctx.myNumberKey.privateJwk), 'utf8');

    const cli = new URL('../scripts/hr-mynumber-ops.mjs', import.meta.url).pathname;

    // 1) --mode export (masked)
    const expOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'export',
      '--bundle', bundlePath,
      '--roster-id', 'rst_cli',
      '--roster-title', 'CLI HR Roster',
      '--sign-key', signKeyPath,
      '--mynumber-key', myNumKeyPath,
      '--recipient-did', ctx.ownerDid,
      '--purpose', 'withholding_tax',
      '--reason', '令和8年分 源泉徴収票出力',
      '--mask',
      '--out-csv', csvPath,
      '--out-audit-json', auditExportJson,
      '--out-audit-ndjson', auditExportNdjson,
    ]);
    const expSummary = JSON.parse(expOut.stdout);
    assert.equal(expSummary.exported_count, 1);
    assert.equal(expSummary.bundle_encrypted, true);
    const csvContent = await readFile(csvPath, 'utf8');
    assert.ok(csvContent.includes(maskMyNumber(empMyNum)));
    assertNoPlaintextMyNumber(csvContent, [empMyNum]);

    // 2) --mode check-retention (past 2026-01-11 deadline -> due_for_shredding)
    const retOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'check-retention',
      '--bundle', bundlePath,
      '--roster-id', 'rst_cli',
      '--as-of', '2026-12-26',
      '--enc-key', myNumKeyPath,
      '--recipient-did', ctx.ownerDid,
    ]);
    const retSummary = JSON.parse(retOut.stdout);
    assert.equal(retSummary.summary.due_for_shredding, 1);

    // 3) --mode shred-expired chained via --prev-audit
    const shredOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'shred-expired',
      '--bundle', bundlePath,
      '--roster-id', 'rst_cli',
      '--roster-title', 'CLI HR Roster',
      '--sign-key', signKeyPath,
      '--as-of', '2026-12-26',
      '--enc-key', myNumKeyPath,
      '--recipient-did', ctx.ownerDid,
      '--dek-id', 'dek_cli_2026',
      '--prev-audit', auditExportJson,
      '--out-events', purgedEventsPath,
      '--out-audit-json', auditShredJson,
      '--out-audit-ndjson', auditShredNdjson,
    ]);
    const shredSummary = JSON.parse(shredOut.stdout);
    assert.deepEqual(shredSummary.shredded_entry_ids, ['ent_cli_1']);
    assert.equal(shredSummary.destroyed_key_id, 'dek_cli_2026');

    const purgedBundle = JSON.parse(await readFile(purgedEventsPath, 'utf8'));
    assert.equal(purgedBundle.events[0].body.restricted_envelopes, undefined);

    // 4) --mode verify-audit
    const verOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'verify-audit',
      '--verify', auditShredJson,
      '--signer-did', auditorDid,
    ]);
    assert.equal(JSON.parse(verOut.stdout).verified, true);

    // 5) Error exit codes: missing mode, unknown mode, tampered audit
    await assert.rejects(execFileAsync(process.execPath, [cli]));
    await assert.rejects(execFileAsync(process.execPath, [cli, '--mode', 'unknown', '--bundle', bundlePath, '--roster-id', 'rst_cli']));

    const tamperedAudit = JSON.parse(await readFile(auditShredJson, 'utf8'));
    tamperedAudit.records[0].reason = 'tampered';
    const tamperedPath = join(dir, 'audit-tampered.json');
    await writeFile(tamperedPath, JSON.stringify(tamperedAudit), 'utf8');
    await assert.rejects(execFileAsync(process.execPath, [
      cli,
      '--mode', 'verify-audit',
      '--verify', tamperedPath,
      '--signer-did', auditorDid,
    ]));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
