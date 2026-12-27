// SPDX-License-Identifier: MIT OR Apache-2.0
// Domain 3 E2E & unit tests: B2B high-confidentiality vendor screening & procurement suite.

import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';

import { base64UrlDecode, base64UrlEncode, sha256Hex } from '../protocol/cose-envelope.js';
import {
  B2B_APPROVAL_SCHEMA,
  B2B_AUDIT_BUNDLE_SCHEMA,
  B2B_AUDIT_GENESIS_HASH,
  COMPLIANCE_OFFICER_ROLE,
  FINANCE_OFFICER_ROLE,
  buildB2bAuditChain,
  buildB2bRecipientManifest,
  computeVendorReviewDigest,
  createVendorApprovalAttestation,
  createVendorRevocationEvents,
  evaluateVendorReviewExpiry,
  exportB2bVendorMasterCsv,
  formatB2bAuditNdjson,
  screenVendorAgainstWatchlist,
  validateBeneficialOwners,
  validateCorporateNumberField,
  validateInvoiceRegistrationNumber,
  verifyB2bAuditChain,
  verifyDualVendorApproval,
  verifyVendorApprovalAttestation,
} from '../protocol/b2b-vendor-screening.js';
import {
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  signCoseSign1,
} from '../protocol/delivery-envelope.js';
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
import { createLocalWebCryptoSdJwtSigner } from '../protocol/sdjwt-issuer.js';
import { buildRosterStatusListJwt, verifyStatusListJwt } from '../protocol/status-list.js';

const execFileAsync = promisify(execFile);
const RELAY_BASE = 'https://procurement.example.co.jp/api/delivery/v1';

/** Builds a valid synthetic 13-digit Japanese Corporate Number from a 12-digit body. */
function makeValidCorporateNumber(twelveDigits) {
  let sum = 0;
  for (let i = 0; i < 12; i++) {
    const n = 12 - i;
    const weight = n % 2 === 1 ? 1 : 2;
    sum += Number(twelveDigits[i]) * weight;
  }
  const checkDigit = 9 - (sum % 9);
  return `${checkDigit}${twelveDigits}`;
}

function createFakePdfBytes(sizeBytes, markerText) {
  const bytes = new Uint8Array(sizeBytes);
  bytes.set(new TextEncoder().encode('%PDF-1.7\n'), 0);
  const marker = new TextEncoder().encode(markerText);
  bytes.set(marker, 16);
  bytes.set(new TextEncoder().encode('\n%%EOF\n'), sizeBytes - 7);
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

async function createB2bTestContext() {
  const rootSigning = await generateSigningKeyPair();
  const procurementKey = await generateEncryptionKeyPair('#procurement_general', 'X-Wing');
  const complianceKey = await generateEncryptionKeyPair('#compliance_officer', 'X-Wing');
  const financeKey = await generateEncryptionKeyPair('#finance_officer', 'X-Wing');
  const hqEscrowKey = await generateEncryptionKeyPair('#hq_escrow', 'X-Wing');

  const manifest = await buildB2bRecipientManifest({
    rootSigning,
    procurementGeneralKey: { id: procurementKey.id, alg: procurementKey.alg, publicKeyJwk: procurementKey.publicJwk },
    complianceOfficerKey: { id: complianceKey.id, alg: complianceKey.alg, publicKeyJwk: complianceKey.publicJwk },
    financeOfficerKey: { id: financeKey.id, alg: financeKey.alg, publicKeyJwk: financeKey.publicJwk },
    hqEscrowKey: { id: hqEscrowKey.id, alg: hqEscrowKey.alg, publicKeyJwk: hqEscrowKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  });

  const ownerDid = didJwkFromPublicJwk(rootSigning.publicJwk);
  return { rootSigning, procurementKey, complianceKey, financeKey, hqEscrowKey, manifest, ownerDid };
}

function flipSignatureByte(coseBase64Url) {
  const bytes = new Uint8Array(base64UrlDecode(coseBase64Url));
  bytes[bytes.length - 1] ^= 0x01;
  return base64UrlEncode(bytes);
}

// ============================================================================
// Group 1: Corporate Number, Qualified Invoice Number & UBO validators
// ============================================================================

test('Group 1: corporate number, invoice registration number, and UBO declaration validation', () => {
  const corp1 = makeValidCorporateNumber('123456789012');
  const corp2 = makeValidCorporateNumber('987654321098');

  assert.deepEqual(validateCorporateNumberField(corp1), {
    valid: true,
    corporate_number: corp1,
    corporate_alias: `corp:jp:${corp1}`,
  });
  assert.deepEqual(validateCorporateNumberField(''), { valid: false, reason: 'empty' });
  assert.deepEqual(validateCorporateNumberField(123), { valid: false, reason: 'empty' });
  assert.deepEqual(validateCorporateNumberField('0000000000000'), { valid: false, reason: 'invalid_corporate_number' });

  // Qualified invoice registration number
  assert.deepEqual(validateInvoiceRegistrationNumber(`ｔ${corp1}`, { expectedCorporateNumber: corp1 }), {
    valid: true,
    normalized: `T${corp1}`,
    digits: corp1,
    matches_corporate_number: true,
  });
  assert.deepEqual(validateInvoiceRegistrationNumber(`Ｔ-${corp1}`), {
    valid: true,
    normalized: `T${corp1}`,
    digits: corp1,
  });
  assert.deepEqual(validateInvoiceRegistrationNumber(`T${corp2}`, { expectedCorporateNumber: corp1 }), {
    valid: false,
    reason: 'corporate_number_mismatch',
  });
  assert.deepEqual(validateInvoiceRegistrationNumber(''), { valid: false, reason: 'empty' });
  assert.deepEqual(validateInvoiceRegistrationNumber('12345'), { valid: false, reason: 'invalid_format' });

  // UBO declarations
  const validUbos = validateBeneficialOwners([
    { ubo_name: '高橋 一郎', ubo_birth_date: '1975-04-10', ubo_ownership_pct: 60 },
    { ubo_name: '高橋 二郎', ubo_birth_date: '1978-09-20', ubo_ownership_pct: 40 },
  ]);
  assert.deepEqual(validUbos, {
    count: 2,
    total_ownership_pct: 100,
    has_over_25_pct_owner: true,
    valid: true,
    issues: [],
  });

  assert.equal(validateBeneficialOwners([]).valid, false);
  const badUbos = validateBeneficialOwners([
    null,
    { ubo_name: '', ubo_birth_date: '2026-02-30', ubo_ownership_pct: 120 },
    { ubo_name: 'A', ubo_birth_date: '1990/01/01', ubo_ownership_pct: -5 },
    { ubo_name: 'B', ubo_birth_date: '1990-01-01', ubo_ownership_pct: 60 },
    { ubo_name: 'C', ubo_birth_date: '1991-01-01', ubo_ownership_pct: 50 },
  ]);
  assert.equal(badUbos.valid, false);
  assert.ok(badUbos.issues.length >= 4);
});

// ============================================================================
// Group 2: b2b-vendor-screening.procedure.md compilation & VC isolation
// ============================================================================

test('Group 2: b2b-vendor-screening.procedure.md compiles with 4-tier roles and excludes confidential fields from VC', async () => {
  const md = await readFile(new URL('../docs/templates/b2b-vendor-screening.procedure.md', import.meta.url), 'utf8');
  const parsed = parseProcedureTemplateMarkdown(md);
  assert.equal(parsed.id, 'b2b-vendor-screening-v1');
  assert.equal(parsed.category, 'b2b_procurement');

  const signing = await generateSigningKeyPair();
  const ownerDid = didJwkFromPublicJwk(signing.publicJwk);
  const compiled = compileProcedureTemplate(parsed, { ownerAnchorDid: ownerDid, relayUrl: RELAY_BASE });

  const fields = new Map(compiled.roster.fields.map((f) => [f.id, f]));
  assert.deepEqual(fields.get('anti_social_pledge_doc')?.allowed_roles, [COMPLIANCE_OFFICER_ROLE]);
  assert.equal(fields.get('anti_social_pledge_doc')?.storage_mode, 'blob');
  assert.deepEqual(fields.get('beneficial_owners')?.allowed_roles, [COMPLIANCE_OFFICER_ROLE]);
  assert.equal(fields.get('beneficial_owners')?.type, 'repeatable_group');
  assert.deepEqual(fields.get('bank_account_number')?.allowed_roles, [FINANCE_OFFICER_ROLE]);
  assert.deepEqual(fields.get('financial_statements_doc')?.allowed_roles, [FINANCE_OFFICER_ROLE]);

  // visible_when evaluation checks
  assert.equal(
    isRosterFieldVisible(fields.get('invoice_registration_number'), { invoice_registered: '適格請求書発行事業者（登録済）' }),
    true,
  );
  assert.equal(
    isRosterFieldVisible(fields.get('invoice_registration_number'), { invoice_registered: '免税事業者・未登録' }),
    false,
  );
  assert.equal(
    isRosterFieldVisible(fields.get('subcontractors'), { subcontract_planned: 'あり（再委託先あり）' }),
    true,
  );
  assert.equal(
    isRosterFieldVisible(fields.get('subcontractors'), { subcontract_planned: 'なし' }),
    false,
  );

  // Qualified Vendor VC MUST NOT contain bank account, UBO, or financial statements
  const vcSources = compiled.template.credential.claims.map((c) => c.source_field);
  assert.ok(!vcSources.includes('bank_account_number'));
  assert.ok(!vcSources.includes('beneficial_owners'));
  assert.ok(!vcSources.includes('financial_statements_doc'));
  assert.ok(!vcSources.includes('anti_social_pledge_doc'));
  assert.deepEqual(vcSources, [
    'vendor_code',
    'corporate_number',
    'company_name',
    'invoice_registration_number',
    'risk_tier',
    'next_review_date',
  ]);
});

// ============================================================================
// Group 3: 4-tier role isolation & E2EE blob upload/download E2E
// ============================================================================

test('Group 3: 4-tier role isolation, key-reuse rejection, and E2EE document blobs', async () => {
  const ctx = await createB2bTestContext();

  // Key collision / reuse fail-closed checks
  await assert.rejects(buildB2bRecipientManifest({
    rootSigning: ctx.rootSigning,
    procurementGeneralKey: { id: '#dup', alg: ctx.procurementKey.alg, publicKeyJwk: ctx.procurementKey.publicJwk },
    complianceOfficerKey: { id: '#dup', alg: ctx.complianceKey.alg, publicKeyJwk: ctx.complianceKey.publicJwk },
    financeOfficerKey: { id: '#fin', alg: ctx.financeKey.alg, publicKeyJwk: ctx.financeKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  }), /id collision/);

  await assert.rejects(buildB2bRecipientManifest({
    rootSigning: ctx.rootSigning,
    procurementGeneralKey: { id: '#proc', alg: ctx.procurementKey.alg, publicKeyJwk: ctx.procurementKey.publicJwk },
    complianceOfficerKey: { id: '#comp', alg: ctx.complianceKey.alg, publicKeyJwk: ctx.complianceKey.publicJwk },
    financeOfficerKey: { id: '#fin', alg: ctx.complianceKey.alg, publicKeyJwk: ctx.complianceKey.publicJwk },
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
  }), /must be isolated/);

  const md = await readFile(new URL('../docs/templates/b2b-vendor-screening.procedure.md', import.meta.url), 'utf8');
  const compiled = compileProcedureTemplate(parseProcedureTemplateMarkdown(md), {
    ownerAnchorDid: ctx.ownerDid,
    relayUrl: RELAY_BASE,
  });
  const formUrl = 'https://procurement.example.co.jp/forms/vendor.json';
  const invite = await createSpotInvitationV2(compiled.spotFormV2, ctx.rootSigning, { formUrl, forceReference: true });
  const hostedForms = new Map([[formUrl, invite.signedFormToken]]);
  const relay = createInMemoryRelayFetch(ctx.manifest, hostedForms);

  const openForm = await loadSpotFormV2(invite.invitation, ctx.ownerDid, relay.fetchImpl);

  const pledgeBytes = createFakePdfBytes(4096, 'CONFIDENTIAL_ANTISOCIAL_PLEDGE');
  const registryBytes = createFakePdfBytes(4096, 'CONFIDENTIAL_REGISTRY');
  const finBytes = createFakePdfBytes(8192, 'CONFIDENTIAL_FINANCIALS');

  const pledgeBlob = await uploadSpotAttachmentBlob(openForm, {
    name: 'pledge.pdf',
    mimeType: 'application/pdf',
    bytes: pledgeBytes,
  }, { fetchImpl: relay.fetchImpl });
  const registryBlob = await uploadSpotAttachmentBlob(openForm, {
    name: 'registry.pdf',
    mimeType: 'application/pdf',
    bytes: registryBytes,
  }, { fetchImpl: relay.fetchImpl });
  const finBlob = await uploadSpotAttachmentBlob(openForm, {
    name: 'financials.pdf',
    mimeType: 'application/pdf',
    bytes: finBytes,
  }, { fetchImpl: relay.fetchImpl });

  const corpNo = makeValidCorporateNumber('223344556677');
  const response = await prepareSpotResponseV2(openForm, {
    company_name: '株式会社サンプル商事',
    corporate_number: corpNo,
    representative_name: '佐藤 健',
    headquarters_address: '東京都千代田区架空1-1-1',
    invoice_registered: '適格請求書発行事業者（登録済）',
    invoice_registration_number: `T${corpNo}`,
    contact_department: '営業部',
    contact_name: '鈴木 花子',
    contact_email: 'sales@vendor.example.co.jp',
    subcontract_planned: 'なし',
    nda_agreed: '秘密保持および反社会的勢力排除条項に同意する',
    anti_social_pledge_signed: '反社会的勢力に該当せず将来も関係しないことを誓約する',
    anti_social_pledge_doc: [pledgeBlob],
    corporate_registry_doc: [registryBlob],
    beneficial_owners: [
      {
        ubo_name: '佐藤 健',
        ubo_birth_date: '1970-05-01',
        ubo_ownership_pct: 75,
        ubo_nationality: '日本',
        ubo_role: '代表取締役・役員',
      },
    ],
    bank_name: '架空銀行',
    bank_branch_name: '東京営業部',
    bank_account_type: '当座',
    bank_account_number: '7654321',
    bank_account_holder_kana: 'カ）サンプルショウジ',
    financial_statements_doc: [finBlob],
  });
  await submitSpotResponseV2(openForm, response.envelope, relay.fetchImpl);

  const collected = await collectSpotRosterV2(
    openForm,
    { signing: ctx.rootSigning, encryption: ctx.procurementKey.privateJwk },
    [],
    { fetchImpl: relay.fetchImpl },
  );
  assert.equal(collected.rows.length, 1);
  const row = collected.rows[0];
  assert.equal(row.generalValues.company_name, '株式会社サンプル商事');
  assert.equal(row.generalValues.bank_account_number, undefined);
  assert.equal(row.generalValues.beneficial_owners, undefined);

  // Procurement general CANNOT open compliance or finance
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[COMPLIANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.procurementKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[FINANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.procurementKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));

  // Compliance opens UBOs + pledge/registry blobs, CANNOT open finance
  const compOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[COMPLIANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.complianceKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(compOpened.values.beneficial_owners[0].ubo_name, '佐藤 健');
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[FINANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.complianceKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));

  // Finance opens bank account + financials blob, CANNOT open compliance
  const finOpened = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[FINANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.financeKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(finOpened.values.bank_account_number, '7654321');
  await assert.rejects(openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[COMPLIANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.financeKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  }));

  // Download E2EE blobs & verify integrity
  const auth = { rootPrivateJwk: ctx.rootSigning.privateJwk, rootPublicJwk: ctx.rootSigning.publicJwk };
  const dlPledge = await downloadSpotAttachmentBlob(
    ctx.manifest.relays,
    compOpened.values.anti_social_pledge_doc[0],
    auth,
    { fetchImpl: relay.fetchImpl },
  );
  assert.deepEqual(dlPledge.bytes, pledgeBytes);
  const dlFin = await downloadSpotAttachmentBlob(
    ctx.manifest.relays,
    finOpened.values.financial_statements_doc[0],
    auth,
    { fetchImpl: relay.fetchImpl },
  );
  assert.deepEqual(dlFin.bytes, finBytes);

  // HQ escrow can recover both restricted envelopes
  const hqComp = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[COMPLIANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.hqEscrowKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.ok(hqComp.values.anti_social_pledge_signed);
  const hqFin = await openRestrictedRosterFields({
    envelope: row.restrictedEnvelopes[FINANCE_OFFICER_ROLE],
    recipientPrivateJwk: ctx.hqEscrowKey.privateJwk,
    recipientDid: ctx.ownerDid,
    expectedRosterId: compiled.roster.roster_id,
    expectedEntryId: row.entryId,
  });
  assert.equal(hqFin.values.bank_account_number, '7654321');

  const created = await spotRowV2ToRosterCreatedEvent(compiled.roster, row, ctx.rootSigning, {
    initialStatus: 'pending',
  });
  assert.equal(created.body.kind, 'entry.created');
});

// ============================================================================
// Group 4: Air-gapped watchlist screening (variant kanji & fail-closed HITL)
// ============================================================================

test('Group 4: air-gapped watchlist screening normalizes org/person variants and fails closed', () => {
  const blockedCorp = makeValidCorporateNumber('111122223333');
  const cleanCorp = makeValidCorporateNumber('444455556666');
  const watchlist = [
    { watchlist_id: 'WL-001', category: 'anti_social', corporate_number: blockedCorp },
    { watchlist_id: 'WL-002', category: 'debarment', org_name: '株式会社高橋商事' },
    { watchlist_id: 'WL-003', category: 'sanctions', person_name: '崎山太郎' },
  ];

  // Exact corporate number match on anti_social -> blocked
  const blocked = screenVendorAgainstWatchlist({
    entryId: 'ent_blk',
    companyName: '別名称企業',
    corporateNumber: blockedCorp,
    watchlist,
  });
  assert.equal(blocked.outcome, 'blocked');
  assert.equal(blocked.matches[0].match_kind, 'corporate_number_exact');

  // Variant kanji org name & UBO/rep name -> hitl_review_required (and NO names leaked in output)
  const hitl = screenVendorAgainstWatchlist({
    entryId: 'ent_hitl',
    companyName: '(株)髙橋商事',
    corporateNumber: cleanCorp,
    representativeName: '﨑山 太郎',
    beneficialOwners: [
      { ubo_name: '﨑山 太郎', ubo_birth_date: '1970-01-01', ubo_ownership_pct: 60 },
    ],
    watchlist,
  });
  assert.equal(hitl.outcome, 'hitl_review_required');
  assert.equal(hitl.matches.length, 3);
  assert.ok(!JSON.stringify(hitl).includes('﨑山'));
  assert.ok(!JSON.stringify(hitl).includes('髙橋'));

  // Clean vendor -> clear
  const clear = screenVendorAgainstWatchlist({
    entryId: 'ent_ok',
    companyName: '青空テクノロジー株式会社',
    corporateNumber: cleanCorp,
    representativeName: '山田 太郎',
    beneficialOwners: [
      { ubo_name: '山田 太郎', ubo_birth_date: '1980-03-03', ubo_ownership_pct: 80 },
    ],
    watchlist,
  });
  assert.equal(clear.outcome, 'clear');
  assert.equal(clear.matches.length, 0);

  // Invalid UBO declaration fails closed to hitl_review_required
  const badUbo = screenVendorAgainstWatchlist({
    entryId: 'ent_badubo',
    companyName: '青空テクノロジー株式会社',
    corporateNumber: cleanCorp,
    beneficialOwners: [],
    watchlist,
  });
  assert.equal(badUbo.outcome, 'hitl_review_required');
  assert.equal(badUbo.ubo_summary.valid, false);
});

// ============================================================================
// Group 5: 2-person dual-approval (Separation of Duties / Four-Eyes Gate)
// ============================================================================

test('Group 5: 2-person dual-approval enforces distinct approver DIDs and exact binding', async () => {
  const complianceOfficer = await generateSigningKeyPair();
  const financeOfficer = await generateSigningKeyPair();
  const corpNo = makeValidCorporateNumber('555566667777');
  const reviewSha = await computeVendorReviewDigest({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    screeningOutcome: 'clear',
    riskTier: '標準',
    watchlistMatchesCount: 0,
  });

  const attComp = await createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: COMPLIANCE_OFFICER_ROLE,
    decision: 'approved',
    approverSigning: complianceOfficer,
    note: '反社照合クリア確認',
    signedAt: 1000,
  });
  const attFin = await createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: FINANCE_OFFICER_ROLE,
    decision: 'approved',
    approverSigning: financeOfficer,
    signedAt: 2000,
  });
  assert.equal(attComp.schema, B2B_APPROVAL_SCHEMA);
  assert.equal((await verifyVendorApprovalAttestation(attComp)).valid, true);

  // Extra non-required role attestation is allowed & ignored for requiredRoles check
  const manager = await generateSigningKeyPair();
  const attMgr = await createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: 'procurement_manager',
    decision: 'approved',
    approverSigning: manager,
  });

  const dual = await verifyDualVendorApproval({
    attestations: [attComp, attFin, attMgr],
    expectedRosterId: 'rst_b2b',
    expectedEntryId: 'ent_v1',
    expectedCorporateNumber: corpNo,
    expectedReviewSha256: reviewSha,
  });
  assert.equal(dual.approved, true);
  assert.deepEqual(dual.roles, [COMPLIANCE_OFFICER_ROLE, FINANCE_OFFICER_ROLE]);

  // Self-approval (same DID for both roles) MUST fail
  const selfFin = await createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: FINANCE_OFFICER_ROLE,
    decision: 'approved',
    approverSigning: complianceOfficer,
  });
  await assert.rejects(verifyDualVendorApproval({
    attestations: [attComp, selfFin],
    expectedRosterId: 'rst_b2b',
    expectedEntryId: 'ent_v1',
    expectedCorporateNumber: corpNo,
    expectedReviewSha256: reviewSha,
  }), /Separation-of-Duties/);

  // Rejected attestation fails closed
  const rejectedFin = await createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: FINANCE_OFFICER_ROLE,
    decision: 'rejected',
    approverSigning: financeOfficer,
  });
  await assert.rejects(verifyDualVendorApproval({
    attestations: [attComp, rejectedFin],
    expectedRosterId: 'rst_b2b',
    expectedEntryId: 'ent_v1',
    expectedCorporateNumber: corpNo,
    expectedReviewSha256: reviewSha,
  }), /rejected/);

  // Missing required role fails closed
  await assert.rejects(verifyDualVendorApproval({
    attestations: [attComp],
    expectedRosterId: 'rst_b2b',
    expectedEntryId: 'ent_v1',
    expectedCorporateNumber: corpNo,
    expectedReviewSha256: reviewSha,
  }), /Missing required/);

  // Binding mismatch fails closed
  await assert.rejects(verifyDualVendorApproval({
    attestations: [attComp, attFin],
    expectedRosterId: 'rst_other',
    expectedEntryId: 'ent_v1',
    expectedCorporateNumber: corpNo,
    expectedReviewSha256: reviewSha,
  }), /binding mismatch/);

  // Creation / verification error paths
  await assert.rejects(createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: reviewSha,
    role: 'bogus',
    decision: 'approved',
    approverSigning: complianceOfficer,
  }), /Unsupported B2B approval role/);
  await assert.rejects(createVendorApprovalAttestation({
    rosterId: 'rst_b2b',
    entryId: 'ent_v1',
    corporateNumber: corpNo,
    reviewSha256: 'bad',
    role: COMPLIANCE_OFFICER_ROLE,
    decision: 'approved',
    approverSigning: complianceOfficer,
  }), /64-character/);

  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, schema: 'bad' }), /schema/);
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, role: 'bad' }), /role/);
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, decision: 'maybe' }), /decision/);
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, review_sha256: 'xyz' }), /review_sha256/);
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, proof: flipSignatureByte(attComp.proof) }));

  const compDid = didJwkFromPublicJwk(complianceOfficer.publicJwk);
  const wrongKid = base64UrlEncode(await signCoseSign1(
    new TextEncoder().encode('{}'),
    complianceOfficer.privateJwk,
    { kid: `${compDid}#other` },
  ));
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, proof: wrongKid }), /kid mismatch/);
  const wrongPayload = base64UrlEncode(await signCoseSign1(
    new TextEncoder().encode('{"bad":true}'),
    complianceOfficer.privateJwk,
    { kid: `${compDid}#root` },
  ));
  await assert.rejects(verifyVendorApprovalAttestation({ ...attComp, proof: wrongPayload }), /payload mismatch/);
});

// ============================================================================
// Group 6: Annual re-screening, VC revocation + Status List, audit chain & ERP CSV
// ============================================================================

test('Group 6: renewal expiry, VC revocation + Status List, audit chain, and formula-safe ERP CSV', async () => {
  const ctx = await createB2bTestContext();
  const auditor = await generateSigningKeyPair();
  const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
  const corp1 = makeValidCorporateNumber('777788889999');

  const compEnv = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_life',
    entryId: 'ent_valid',
    allowedRoles: [COMPLIANCE_OFFICER_ROLE],
    values: { beneficial_owners: [{ ubo_name: 'SECRET_UBO_PERSON' }] },
  });
  const finEnv = await sealRestrictedRosterFields({
    senderPrivateJwk: ctx.rootSigning.privateJwk,
    senderPublicJwk: ctx.rootSigning.publicJwk,
    recipientManifest: ctx.manifest,
    rosterId: 'rst_life',
    entryId: 'ent_valid',
    allowedRoles: [FINANCE_OFFICER_ROLE],
    values: { bank_account_number: 'SECRET_BANK_9999' },
  });

  const events = [
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_valid',
      actorSigning: ctx.rootSigning,
      hlc: 100,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: {
          vendor_code: 'V-001',
          corporate_number: corp1,
          company_name: '=HYPERLINK("https://evil.example")',
          invoice_registration_number: `T${corp1}`,
          screening_outcome: 'クリア',
          risk_tier: '標準',
          next_review_date: '2027-06-01',
        },
        restricted_envelopes: { [COMPLIANCE_OFFICER_ROLE]: compEnv, [FINANCE_OFFICER_ROLE]: finEnv },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_due',
      actorSigning: ctx.rootSigning,
      hlc: 110,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { vendor_code: 'V-002', company_name: '更新間近社', next_review_date: '2027-01-10' },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_exp',
      actorSigning: ctx.rootSigning,
      hlc: 120,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { vendor_code: 'V-003', company_name: '期限切社', next_review_date: '2026-12-01' },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_exp',
      actorSigning: ctx.rootSigning,
      hlc: 125,
      body: {
        kind: 'entry.credential_issued',
        credential: {
          credential_id: 'cred_v_exp',
          template_id: 'b2b-qualified-vendor-v1',
          format: 'dc+sd-jwt',
          issued_at: 125,
          status_list_url: 'https://procurement.example.co.jp/status/vendors/1',
          status_list_index: 3,
        },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_missing_date',
      actorSigning: ctx.rootSigning,
      hlc: 130,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: { vendor_code: 'V-004', company_name: '期日未設定社' },
      },
    }),
    await createSignedRosterEvent({
      rosterId: 'rst_life',
      entryId: 'ent_revoked',
      actorSigning: ctx.rootSigning,
      hlc: 140,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'checked_out',
        general_values: { vendor_code: 'V-005', company_name: '終了社' },
      },
    }),
  ];

  const entries = materializeRosterEntries({ roster_id: 'rst_life' }, events);
  const expiry = evaluateVendorReviewExpiry(entries, { asOfDate: '2026-12-26', warningDays: 30 });
  assert.deepEqual(expiry.summary, {
    total: 5,
    valid: 1,
    renewal_due: 1,
    expired: 2,
    revoked: 1,
  });

  // Invalid date error
  assert.throws(() => evaluateVendorReviewExpiry(entries, { asOfDate: '2026-02-31' }), /calendar date/);
  assert.throws(() => evaluateVendorReviewExpiry(entries, { asOfDate: '2026/12/26' }), /YYYY-MM-DD/);

  // Revoke expired vendor VC & publish Status List JWT
  await assert.rejects(createVendorRevocationEvents({
    roster: { roster_id: 'rst_life' },
    entries,
    entryIdsToRevoke: [],
    actorSigning: ctx.rootSigning,
  }), /No entry IDs/);
  await assert.rejects(createVendorRevocationEvents({
    roster: { roster_id: 'rst_life' },
    entries,
    entryIdsToRevoke: ['ent_nope'],
    actorSigning: ctx.rootSigning,
  }), /not found/);

  const rev = await createVendorRevocationEvents({
    roster: { roster_id: 'rst_life' },
    entries,
    entryIdsToRevoke: ['ent_exp'],
    actorSigning: ctx.rootSigning,
    hlcStart: 500,
  });
  assert.equal(rev.revokedCredentialCount, 1);
  assert.equal(rev.revocationAuditRecord.action, 'b2b.vendor_vc_revoked');

  const revTerminal = await createVendorRevocationEvents({
    roster: { roster_id: 'rst_life' },
    entries,
    entryIdsToRevoke: ['ent_due'],
    actorSigning: ctx.rootSigning,
    terminalRemove: true,
    hlcStart: 600,
  });
  assert.equal(revTerminal.events[0].body.kind, 'entry.removed');

  const postEntries = materializeRosterEntries({ roster_id: 'rst_life' }, [...events, ...rev.events]);
  const sdJwtSigner = createLocalWebCryptoSdJwtSigner(ctx.ownerDid, ctx.rootSigning.privateJwk);
  const statusListUrl = 'https://procurement.example.co.jp/status/vendors/1';
  const statusList = await buildRosterStatusListJwt({
    signer: sdJwtSigner,
    roster: {
      credential_templates: [{
        template_id: 'b2b-qualified-vendor-v1',
        auto_revoke_on_statuses: ['checked_out', 'removed'],
      }],
    },
    entries: postEntries,
    statusListUrl,
  });
  assert.deepEqual(statusList.revokedIndices, [3]);
  const verifiedSl = await verifyStatusListJwt({
    jwt: statusList.jwt,
    expectedStatusListUrl: statusListUrl,
    expectedIssuerDid: ctx.ownerDid,
    issuerPublicJwk: ctx.rootSigning.publicJwk,
    statusIndex: 3,
  });
  assert.equal(verifiedSl.valid, false);
  assert.equal(verifiedSl.statusValue, 1);

  // Formula-safe ERP Vendor Master CSV export NEVER exposes bank or UBO secrets
  await assert.rejects(exportB2bVendorMasterCsv({
    entries: postEntries,
    operatorDid: auditorDid,
    reason: '  ',
  }), /Non-empty reason/);

  const exported = await exportB2bVendorMasterCsv({
    entries: postEntries,
    operatorDid: auditorDid,
    reason: 'ERP 月次同期',
    occurredAt: 700,
  });
  assert.equal(exported.exportedCount, 3);
  assert.equal(exported.skippedCount, 2);
  assert.ok(exported.csv.includes("'=HYPERLINK"));
  assert.ok(!exported.csv.includes('SECRET_UBO_PERSON'));
  assert.ok(!exported.csv.includes('SECRET_BANK_9999'));

  // Audit chain build / verify / NDJSON / tamper checks
  const evUpd = await createSignedRosterEvent({
    rosterId: 'rst_life',
    entryId: 'ent_valid',
    actorSigning: ctx.rootSigning,
    hlc: 150,
    body: { kind: 'entry.updated', trust_level: 'vc_attested', general_values: { risk_tier: '重要委託先（情報資産取扱）' } },
  });
  const chain1 = await buildB2bAuditChain({
    roster: { roster_id: 'rst_life', title: 'B2B Audit' },
    events: [...events, evUpd, ...rev.events],
    handlingRecords: [rev.revocationAuditRecord, exported.auditRecord],
    actorSigning: auditor,
    generatedAt: 900,
  });
  assert.equal(chain1.schema, B2B_AUDIT_BUNDLE_SCHEMA);
  assert.equal(chain1.genesis_hash, B2B_AUDIT_GENESIS_HASH);
  assert.equal((await verifyB2bAuditChain(chain1, auditorDid)).valid, true);
  const ndjson = formatB2bAuditNdjson(chain1);
  assert.equal(ndjson.trim().split('\n').length, chain1.record_count + 1);
  assert.ok(!ndjson.includes('SECRET_UBO_PERSON'));
  assert.ok(!ndjson.includes('SECRET_BANK_9999'));

  // Build & verify error paths
  await assert.rejects(buildB2bAuditChain({
    roster: { roster_id: 'rst_life', title: 'Bad' },
    actorSigning: auditor,
    previousHeadHash: 'bad',
  }), /64-character/);
  await assert.rejects(buildB2bAuditChain({
    roster: { roster_id: 'rst_life', title: 'Bad Ev' },
    events: [{ ...evUpd, proof: flipSignatureByte(evUpd.proof) }],
    actorSigning: auditor,
  }), /Invalid signature/);

  await assert.rejects(verifyB2bAuditChain({ ...chain1, schema: 'bad' }, auditorDid), /schema/);
  await assert.rejects(verifyB2bAuditChain(chain1, ctx.ownerDid), /signer_did/);
  await assert.rejects(verifyB2bAuditChain({ ...chain1, record_count: 99 }, auditorDid), /record_count/);
  await assert.rejects(verifyB2bAuditChain({ ...chain1, genesis_hash: 'xyz' }, auditorDid), /Invalid hash/);
  await assert.rejects(verifyB2bAuditChain({ ...chain1, proof: flipSignatureByte(chain1.proof) }, auditorDid));

  const badKid = base64UrlEncode(await signCoseSign1(new TextEncoder().encode('{}'), auditor.privateJwk, { kid: `${auditorDid}#x` }));
  await assert.rejects(verifyB2bAuditChain({ ...chain1, proof: badKid }, auditorDid), /kid mismatch/);
  const badPayload = base64UrlEncode(await signCoseSign1(new TextEncoder().encode('{"x":1}'), auditor.privateJwk, { kid: `${auditorDid}#root` }));
  await assert.rejects(verifyB2bAuditChain({ ...chain1, proof: badPayload }, auditorDid), /payload/);

  const badSeq = structuredClone(chain1);
  badSeq.records[0].seq = 9;
  await assert.rejects(verifyB2bAuditChain(badSeq, auditorDid), /sequence/);

  const badPrev = structuredClone(chain1);
  badPrev.records[1].prev_hash = 'f'.repeat(64);
  await assert.rejects(verifyB2bAuditChain(badPrev, auditorDid), /prev_hash/);

  const badHash = structuredClone(chain1);
  badHash.records[0].entry_id = 'tampered';
  await assert.rejects(verifyB2bAuditChain(badHash, auditorDid), /entry_hash/);

  const summary = {
    schema: chain1.schema,
    roster_id: chain1.roster_id,
    roster_title: chain1.roster_title,
    generated_at: chain1.generated_at,
    signer_did: chain1.signer_did,
    genesis_hash: chain1.genesis_hash,
    chain_head_hash: 'b'.repeat(64),
    record_count: chain1.record_count,
  };
  const sorted = Object.fromEntries(Object.keys(summary).sort().map((k) => [k, summary[k]]));
  const badHeadProof = base64UrlEncode(await signCoseSign1(
    new TextEncoder().encode(JSON.stringify(sorted)),
    auditor.privateJwk,
    { kid: `${auditorDid}#root` },
  ));
  await assert.rejects(verifyB2bAuditChain({ ...chain1, chain_head_hash: 'b'.repeat(64), proof: badHeadProof }, auditorDid), /head hash/);
});

// ============================================================================
// Group 7: Offline CLI scripts/b2b-vendor-ops.mjs E2E
// ============================================================================

test('Group 7: scripts/b2b-vendor-ops.mjs screen, verify-approval, check-renewal, export-master, and verify-audit', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sorane-b2b-cli-'));
  try {
    const ctx = await createB2bTestContext();
    const auditor = await generateSigningKeyPair();
    const auditorDid = didJwkFromPublicJwk(auditor.publicJwk);
    const compSigner = await generateSigningKeyPair();
    const finSigner = await generateSigningKeyPair();
    const corpNo = makeValidCorporateNumber('333344445555');

    const compEnv = await sealRestrictedRosterFields({
      senderPrivateJwk: ctx.rootSigning.privateJwk,
      senderPublicJwk: ctx.rootSigning.publicJwk,
      recipientManifest: ctx.manifest,
      rosterId: 'rst_b2b_cli',
      entryId: 'ent_v_cli',
      allowedRoles: [COMPLIANCE_OFFICER_ROLE],
      includeHqEscrow: true,
      values: {
        beneficial_owners: [
          { ubo_name: '﨑山 太郎', ubo_birth_date: '1970-01-01', ubo_ownership_pct: 60 },
        ],
      },
    });
    const ev = await createSignedRosterEvent({
      rosterId: 'rst_b2b_cli',
      entryId: 'ent_v_cli',
      actorSigning: ctx.rootSigning,
      hlc: 1000,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        general_values: {
          vendor_code: 'V-CLI-1',
          company_name: '株式会社サンプル商事',
          corporate_number: corpNo,
          representative_name: '田中 一郎',
          invoice_registration_number: `T${corpNo}`,
          screening_outcome: '要追加審査（HITL）',
          risk_tier: '標準',
          next_review_date: '2027-01-15',
        },
        restricted_envelopes: { [COMPLIANCE_OFFICER_ROLE]: compEnv },
      },
    });

    const bundleText = await exportEncryptedRosterEventsBundle({
      rosterId: 'rst_b2b_cli',
      events: [ev],
      senderSigning: ctx.rootSigning,
      recipientManifest: ctx.manifest,
      allowedRoles: [COMPLIANCE_OFFICER_ROLE, 'hq_escrow'],
    });

    const watchlist = [{ watchlist_id: 'WL-99', category: 'sanctions', person_name: '崎山太郎' }];
    const reviewSha = await computeVendorReviewDigest({
      rosterId: 'rst_b2b_cli',
      entryId: 'ent_v_cli',
      corporateNumber: corpNo,
      screeningOutcome: 'hitl_review_required',
      riskTier: '標準',
      watchlistMatchesCount: 1,
    });
    const approvals = [
      await createVendorApprovalAttestation({
        rosterId: 'rst_b2b_cli',
        entryId: 'ent_v_cli',
        corporateNumber: corpNo,
        reviewSha256: reviewSha,
        role: COMPLIANCE_OFFICER_ROLE,
        decision: 'approved',
        approverSigning: compSigner,
      }),
      await createVendorApprovalAttestation({
        rosterId: 'rst_b2b_cli',
        entryId: 'ent_v_cli',
        corporateNumber: corpNo,
        reviewSha256: reviewSha,
        role: FINANCE_OFFICER_ROLE,
        decision: 'approved',
        approverSigning: finSigner,
      }),
    ];

    const bundlePath = join(dir, 'vendor.sroster.cose');
    const signKeyPath = join(dir, 'auditor.json');
    const compKeyPath = join(dir, 'comp.json');
    const watchlistPath = join(dir, 'watchlist.json');
    const approvalsPath = join(dir, 'approvals.json');
    const reportPath = join(dir, 'screen-report.json');
    const auditScreenJson = join(dir, 'audit-screen.json');
    const auditScreenNdjson = join(dir, 'audit-screen.ndjson');
    const csvPath = join(dir, 'master.csv');
    const auditExportJson = join(dir, 'audit-export.json');

    await writeFile(bundlePath, bundleText, 'utf8');
    await writeFile(signKeyPath, JSON.stringify(auditor), 'utf8');
    await writeFile(compKeyPath, JSON.stringify(ctx.complianceKey.privateJwk), 'utf8');
    await writeFile(watchlistPath, JSON.stringify(watchlist), 'utf8');
    await writeFile(approvalsPath, JSON.stringify(approvals), 'utf8');

    const cli = new URL('../scripts/b2b-vendor-ops.mjs', import.meta.url).pathname;

    // 1) --mode screen (opens compliance_officer envelope and flags UBO variant match!)
    const scrOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'screen',
      '--bundle', bundlePath,
      '--roster-id', 'rst_b2b_cli',
      '--roster-title', 'CLI B2B Roster',
      '--sign-key', signKeyPath,
      '--watchlist', watchlistPath,
      '--compliance-key', compKeyPath,
      '--recipient-did', ctx.ownerDid,
      '--out-report', reportPath,
      '--out-audit-json', auditScreenJson,
      '--out-audit-ndjson', auditScreenNdjson,
    ]);
    const scrSummary = JSON.parse(scrOut.stdout);
    assert.equal(scrSummary.bundle_encrypted, true);
    assert.equal(scrSummary.summary.hitl_review_required, 1);

    // 2) --mode verify-approval
    const appOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'verify-approval',
      '--approvals', approvalsPath,
      '--roster-id', 'rst_b2b_cli',
      '--entry-id', 'ent_v_cli',
      '--corporate-number', corpNo,
      '--review-sha256', reviewSha,
    ]);
    assert.equal(JSON.parse(appOut.stdout).approved, true);

    // 3) --mode check-renewal
    const renOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'check-renewal',
      '--bundle', bundlePath,
      '--roster-id', 'rst_b2b_cli',
      '--as-of', '2026-12-26',
      '--warning-days', '30',
      '--enc-key', compKeyPath,
      '--recipient-did', ctx.ownerDid,
    ]);
    assert.equal(JSON.parse(renOut.stdout).summary.renewal_due, 1);

    // 4) --mode export-master chained via --prev-audit
    const expOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'export-master',
      '--bundle', bundlePath,
      '--roster-id', 'rst_b2b_cli',
      '--roster-title', 'CLI B2B Roster',
      '--sign-key', signKeyPath,
      '--operator-did', auditorDid,
      '--reason', 'ERP 月次マスタ連携',
      '--enc-key', compKeyPath,
      '--recipient-did', ctx.ownerDid,
      '--prev-audit', auditScreenJson,
      '--out-csv', csvPath,
      '--out-audit-json', auditExportJson,
    ]);
    assert.equal(JSON.parse(expOut.stdout).exported_count, 1);
    const csv = await readFile(csvPath, 'utf8');
    assert.ok(csv.includes(corpNo));
    assert.ok(!csv.includes('﨑山'));

    // 5) --mode verify-audit
    const verOut = await execFileAsync(process.execPath, [
      cli,
      '--mode', 'verify-audit',
      '--verify', auditExportJson,
      '--signer-did', auditorDid,
    ]);
    assert.equal(JSON.parse(verOut.stdout).verified, true);

    // 6) Error exit codes
    await assert.rejects(execFileAsync(process.execPath, [cli]));
    await assert.rejects(execFileAsync(process.execPath, [cli, '--mode', 'unknown', '--bundle', bundlePath, '--roster-id', 'rst_b2b_cli']));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
