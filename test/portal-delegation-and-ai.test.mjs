// SPDX-License-Identifier: MIT OR Apache-2.0
// Unit tests for WP-B3 (Delegated Department DIDs) and WP-B4 (On-Device AI Draft Extraction & Guardrails).

import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  extractDraftCandidatesWithOnDeviceAi,
  extractDeterministicDraftHints,
  isRestrictedOrMyNumberField,
  parseAndSanitizeDraftCandidates,
} from '../protocol/concierge-ai.js';
import { collectInboxFromRelays } from '../protocol/delivery-client.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import { publishOnlineForm } from '../protocol/online-form.js';
import {
  createSignedProcedurePortal,
  expectedSignerForPortalProcedure,
  openSignedProcedurePortal,
  publishProcedurePortal,
  resolvePortalProcedureForm,
  resolvePortalProcedureTarget,
  validateProcedurePortal,
} from '../protocol/procedure-portal.js';
import {
  collectSpotRosterV2,
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  submitSpotResponseV2,
} from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../worker/online-forms.js';

const RELAY_ORIGIN = 'https://send.sorane.dev';
const RELAY_BASE = `${RELAY_ORIGIN}/api/delivery/v1`;

function makeRelayFetch(store, onlineForms) {
  return async (input, init) => {
    const req = new Request(input, init);
    return dispatchDeliveryRelay(req, store, { onlineForms });
  };
}

async function createActor(relayFetch, keyId, nowSec) {
  const signing = await generateSigningKeyPair();
  const encryption = await generateEncryptionKeyPair(`#enc-${keyId}`);
  const did = didJwkFromPublicJwk(signing.publicJwk);
  const ownerHash = await keyHashFromDid(did);
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: encryption.id, alg: encryption.alg, publicKeyJwk: encryption.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  const res = await relayFetch(`${RELAY_BASE}/manifests/${ownerHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(res.status, 200);
  return { did, ownerHash, signing, encryption, manifest };
}

test('WP-B3: multi-department portal delegates online_form_id & inline_spot_v2 with isolated E2E encryption', async () => {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = makeRelayFetch(store, onlineForms);
  const nowSec = Math.floor(Date.now() / 1000);

  const organizer = await createActor(relayFetch, 'org', nowSec);
  const welfare = await createActor(relayFetch, 'welfare', nowSec);

  // Organizer's own form
  const generalSigned = await createSignedSpotFormV2({
    id: 'general-1',
    rosterId: 'general-roster',
    title: '総合相談申請',
    relay: RELAY_BASE,
    procedure: { id: 'general-proc', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, organizer.signing);
  const generalFormId = await publishOnlineForm(RELAY_BASE, generalSigned.signedFormToken, organizer.signing, organizer.ownerHash, relayFetch);

  // Welfare department's online form (signed by Welfare Dept DID)
  const welfareSigned = await createSignedSpotFormV2({
    id: 'welfare-1',
    rosterId: 'welfare-roster',
    title: '児童手当・福祉給付申請',
    relay: RELAY_BASE,
    procedure: { id: 'welfare-proc', version: '1.0.0' },
    fields: [
      { id: 'full_name', label: '申請者氏名', type: 'text', required: true, sensitivity: 'general' },
      { id: 'child_count', label: '対象児童数', type: 'number', required: true, sensitivity: 'general' },
    ],
    expiresAt: nowSec + 86400,
  }, welfare.signing);
  const welfareFormId = await publishOnlineForm(RELAY_BASE, welfareSigned.signedFormToken, welfare.signing, welfare.ownerHash, relayFetch);

  // Welfare department's inline form
  const welfareInline = await createSignedSpotFormV2({
    id: 'welfare-inline-1',
    rosterId: 'welfare-inline-roster',
    title: '福祉窓口 事前予約',
    relay: RELAY_BASE,
    procedure: { id: 'welfare-inline', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, welfare.signing);

  const signed = await createSignedProcedurePortal({
    portal_id: 'multi-dept-portal',
    version: '1.0.0',
    title: 'そらね市 総合手続き窓口',
    organizer_name: 'そらね市',
    welcome_message: 'ご相談内容を入力してください。',
    quick_prompts: ['児童手当を申請したい'],
    faqs: [{
      id: 'faq-welfare',
      question: '児童手当の担当課はどこですか',
      answer: '児童・福祉課が担当します。',
      keywords: ['児童手当', '福祉'],
      related_procedure_ids: ['welfare-proc'],
    }],
    triage_questions: [],
    delegated_departments: [{
      department_id: 'welfare-dept',
      department_name: '児童・福祉課',
      department_did: welfare.did,
      allowed_procedure_ids: ['welfare-proc', 'welfare-inline'],
      expires_at: nowSec + 3600,
    }],
    procedures: [
      {
        procedure_id: 'general-proc',
        title: '総合相談申請',
        summary: '総合窓口への相談',
        triggers: ['相談'],
        match_reason: '総合相談',
        form_ref: { kind: 'online_form_id', value: generalFormId },
      },
      {
        procedure_id: 'welfare-proc',
        title: '児童手当・福祉給付申請',
        summary: '児童・福祉課への給付申請',
        department_id: 'welfare-dept',
        triggers: ['児童手当', '福祉'],
        match_reason: '児童手当の対象',
        form_ref: { kind: 'online_form_id', value: welfareFormId },
      },
      {
        procedure_id: 'welfare-inline',
        title: '福祉窓口 事前予約',
        summary: '児童・福祉課の来庁予約',
        department_id: 'welfare-dept',
        triggers: ['予約'],
        match_reason: '予約',
        form_ref: { kind: 'inline_spot_v2', value: welfareInline.signedFormToken },
      },
    ],
    fallback_guidance: { out_of_scope_message: '対象外です。' },
    issued_at: nowSec - 60,
    expires_at: nowSec + 7200,
  }, organizer.signing);

  const publishedPortalId = await publishProcedurePortal(RELAY_BASE, signed.signedPortalToken, organizer.signing, organizer.ownerHash, relayFetch);
  assert.equal(publishedPortalId, signed.portalId);

  const openedPortal = await openSignedProcedurePortal(signed.signedPortalToken, organizer.did, nowSec);

  // Target metadata checks
  const generalTarget = await resolvePortalProcedureTarget(openedPortal, 'general-proc', nowSec);
  assert.equal(generalTarget.delegated, false);
  assert.equal(generalTarget.signerDid, organizer.did);
  assert.equal(generalTarget.departmentName, 'そらね市');

  const welfareTarget = await resolvePortalProcedureTarget(openedPortal, 'welfare-proc', nowSec);
  assert.equal(welfareTarget.delegated, true);
  assert.equal(welfareTarget.departmentId, 'welfare-dept');
  assert.equal(welfareTarget.departmentName, '児童・福祉課');
  assert.equal(welfareTarget.signerDid, welfare.did);
  assert.notEqual(welfareTarget.organizerCode, generalTarget.organizerCode);

  // Resolve both delegated online_form_id and inline_spot_v2 forms
  const resolvedWelfare = await resolvePortalProcedureForm(openedPortal, 'welfare-proc', RELAY_BASE, relayFetch, nowSec);
  assert.equal(resolvedWelfare.form.receiverDid, welfare.did);

  const resolvedInline = await resolvePortalProcedureForm(openedPortal, 'welfare-inline', RELAY_BASE, relayFetch, nowSec);
  assert.equal(resolvedInline.form.receiverDid, welfare.did);

  // Submit encrypted application to delegated department; ONLY Welfare Dept decrypts it (NOT Organizer)
  const prepared = await prepareSpotResponseV2(resolvedWelfare, { full_name: '鈴木 花子', child_count: 2 });
  await submitSpotResponseV2(resolvedWelfare, prepared.envelope, relayFetch);

  const welfareInbox = await collectSpotRosterV2(
    resolvedWelfare,
    { signing: welfare.signing, encryption: welfare.encryption.privateJwk },
    [],
    { fetchImpl: relayFetch },
  );
  assert.equal(welfareInbox.rows.length, 1);
  assert.equal(welfareInbox.rows[0].generalValues.full_name, '鈴木 花子');
  assert.equal(welfareInbox.rows[0].generalValues.child_count, 2);

  // Organizer inbox receives 0 items AND Organizer cannot decrypt the envelope even if intercepted
  const organizerInbox = await collectInboxFromRelays(
    organizer.manifest.relays,
    organizer.signing.privateJwk,
    organizer.signing.publicJwk,
    { fetchImpl: relayFetch },
  );
  assert.equal(organizerInbox.items.length, 0);
  await assert.rejects(
    () => openDeliveryEnvelope(prepared.envelope, {
      recipientPrivateJwk: organizer.encryption.privateJwk,
      recipientDid: organizer.did,
    }),
  );
});

test('WP-B3: fail-closed rejections for undelegated foreign forms, expired delegation, unknown/out-of-scope dept, and cross-dept substitution', async () => {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = makeRelayFetch(store, onlineForms);
  const nowSec = Math.floor(Date.now() / 1000);

  const organizer = await createActor(relayFetch, 'org2', nowSec);
  const deptA = await createActor(relayFetch, 'dept-a', nowSec);
  const deptB = await createActor(relayFetch, 'dept-b', nowSec);

  const deptASigned = await createSignedSpotFormV2({
    id: 'dept-a-form',
    rosterId: 'dept-a-roster',
    title: '福祉課申請',
    relay: RELAY_BASE,
    procedure: { id: 'proc-a', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, deptA.signing);
  const deptAFormId = await publishOnlineForm(RELAY_BASE, deptASigned.signedFormToken, deptA.signing, deptA.ownerHash, relayFetch);

  const deptBSigned = await createSignedSpotFormV2({
    id: 'dept-b-form',
    rosterId: 'dept-b-roster',
    title: '税務課申請',
    relay: RELAY_BASE,
    procedure: { id: 'proc-b', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, deptB.signing);
  const deptBFormId = await publishOnlineForm(RELAY_BASE, deptBSigned.signedFormToken, deptB.signing, deptB.ownerHash, relayFetch);

  const basePortal = {
    schema: 'sorane.procedure.portal.v1',
    portal_id: 'sec-test-portal',
    version: '1.0.0',
    title: 'セキュリティ検証窓口',
    organizer_did: organizer.did,
    organizer_name: 'そらね市',
    welcome_message: '案内',
    quick_prompts: ['福祉申請をしたい'],
    faqs: [{
      id: 'faq-sec',
      question: '福祉申請の方法は？',
      answer: 'オンライン申請できます。',
      keywords: ['福祉'],
      related_procedure_ids: ['proc-a'],
    }],
    triage_questions: [],
    procedures: [{
      procedure_id: 'proc-a',
      title: '福祉申請',
      summary: '概要',
      department_id: 'dept-a',
      triggers: ['福祉'],
      match_reason: '理由',
      form_ref: { kind: 'online_form_id', value: deptAFormId },
    }],
    delegated_departments: [{
      department_id: 'dept-a',
      department_name: '福祉課',
      department_did: deptA.did,
      allowed_procedure_ids: ['proc-a'],
      expires_at: nowSec + 600,
    }],
    fallback_guidance: { out_of_scope_message: '対象外' },
    issued_at: nowSec - 60,
    expires_at: nowSec + 3600,
  };

  // 1. Unknown department_id rejected
  assert.throws(() => validateProcedurePortal({
    ...basePortal,
    procedures: [{ ...basePortal.procedures[0], department_id: 'ghost-dept' }],
  }), /unknown delegated_department|unknown/i);

  // 2. Procedure not listed in department's allowed_procedure_ids rejected
  assert.throws(() => validateProcedurePortal({
    ...basePortal,
    delegated_departments: [{
      ...basePortal.delegated_departments[0],
      allowed_procedure_ids: ['other-proc'],
    }],
  }), /unknown procedure|not authorized/i);

  // 3. Department delegation expiry exceeding portal expiry rejected
  assert.throws(() => validateProcedurePortal({
    ...basePortal,
    delegated_departments: [{
      ...basePortal.delegated_departments[0],
      expires_at: nowSec + 9999,
    }],
  }), /expires_at/);

  // 4. Undelegated procedure pointing to foreign department form rejected at signing
  await assert.rejects(() => createSignedProcedurePortal({
    ...basePortal,
    delegated_departments: undefined,
    procedures: [{
      ...basePortal.procedures[0],
      department_id: undefined,
      form_ref: { kind: 'online_form_id', value: deptAFormId },
    }],
  }, organizer.signing), /does not match portal organizer DID/);

  // 5. Cross-department substitution (Dept B online_form_id attached to Dept A delegation) rejected at signing
  await assert.rejects(() => createSignedProcedurePortal({
    ...basePortal,
    procedures: [{
      ...basePortal.procedures[0],
      department_id: 'dept-a',
      form_ref: { kind: 'online_form_id', value: deptBFormId },
    }],
  }, organizer.signing), /does not match delegated department/);

  // 6. Cross-department substitution via inline_spot_v2 rejected at resolution
  const crossInlinePortal = await createSignedProcedurePortal({
    ...basePortal,
    procedures: [{
      ...basePortal.procedures[0],
      department_id: 'dept-a',
      form_ref: { kind: 'inline_spot_v2', value: deptBSigned.signedFormToken },
    }],
  }, organizer.signing);
  await assert.rejects(
    () => resolvePortalProcedureForm(crossInlinePortal.portal, 'proc-a', RELAY_BASE, relayFetch, nowSec),
    /COSE_Sign1 signature verification failed|does not match/i,
  );

  // 7. Expired department delegation rejected fail-closed even while portal itself is still valid
  const validSigned = await createSignedProcedurePortal(basePortal, organizer.signing);
  const afterDeptExpiry = nowSec + 1200; // > dept expires_at (nowSec+600), < portal expires_at (nowSec+3600)
  assert.throws(
    () => expectedSignerForPortalProcedure(validSigned.portal, validSigned.portal.procedures[0], afterDeptExpiry),
    /expired/i,
  );
  await assert.rejects(
    () => resolvePortalProcedureForm(validSigned.portal, 'proc-a', RELAY_BASE, relayFetch, afterDeptExpiry),
    /expired/i,
  );
});

const SAMPLE_AI_FORM = {
  schema: 'sorane.spot.form.v2',
  id: 'ai-test-form',
  rosterId: 'ai-test-roster',
  title: '罹災証明書 申請',
  receiverDid: 'did:jwk:eyJrdHkiOiJFQyJ9',
  relay: RELAY_BASE,
  fields: [
    { id: 'full_name', label: '申請者氏名', type: 'text', required: true, sensitivity: 'general' },
    { id: 'phone_number', label: '連絡先電話番号', type: 'text', required: false, sensitivity: 'general' },
    { id: 'damage_date', label: '被災日', type: 'date', required: false, sensitivity: 'general' },
    {
      id: 'survey_method',
      label: '調査方法',
      type: 'select',
      required: true,
      sensitivity: 'general',
      options: ['自己判定方式（写真のみ）', '現地調査（職員訪問）'],
    },
    {
      id: 'needs',
      label: '希望する支援',
      type: 'multiselect',
      required: false,
      sensitivity: 'general',
      options: ['食料', '毛布', '常備薬'],
    },
    { id: 'individual_number', label: 'マイナンバー', type: 'text', required: false, sensitivity: 'general' },
    { id: 'bank_account', label: '振込口座', type: 'text', required: false, sensitivity: 'restricted' },
  ],
};

test('WP-B4: on-device AI draft extraction enforces local_only, sanitizes hallucinations, and blocks restricted/My Number fields', async () => {
  assert.equal(isRestrictedOrMyNumberField(SAMPLE_AI_FORM.fields.find((f) => f.id === 'individual_number')), true);
  assert.equal(isRestrictedOrMyNumberField(SAMPLE_AI_FORM.fields.find((f) => f.id === 'bank_account')), true);
  assert.equal(isRestrictedOrMyNumberField(SAMPLE_AI_FORM.fields.find((f) => f.id === 'full_name')), false);

  // Reject non-local_only (external_cloud) providers fail-closed
  const cloudProvider = {
    capabilities: {
      id: 'github-models',
      label: 'Cloud',
      trustZone: 'external_cloud',
      supportsStreaming: false,
      requiresAuth: true,
    },
    async isAvailable() { return true; },
    async *complete() { yield '{}'; },
  };
  await assert.rejects(() => extractDraftCandidatesWithOnDeviceAi({
    form: SAMPLE_AI_FORM,
    userText: '山田太郎です',
    provider: cloudProvider,
  }), /local_only/);

  // Mocked local_only provider returning fenced flat JSON with valid fields + prohibited/hallucinated entries
  const mockLocalProvider = {
    capabilities: {
      id: 'on-device',
      label: 'Mock Local',
      trustZone: 'local_only',
      supportsStreaming: true,
      requiresAuth: false,
    },
    async isAvailable() { return true; },
    async *complete() {
      yield '```json\n';
      yield JSON.stringify({
        full_name: '山田 太郎',
        survey_method: '自己判定方式（写真のみ）',
        damage_date: '2026-02-30', // invalid calendar date -> dropped
        needs: ['食料', '存在しない選択肢'], // hallucinated option -> stripped
        individual_number: '123456789012', // My Number -> blocked
        bank_account: '0001-1234567', // restricted -> blocked
        unknown_injected_field: 'evil', // unknown key -> dropped
        phone_number: '080-9999-9999', // already filled -> NOT overwritten
      });
      yield '\n```';
    },
  };

  const res = await extractDraftCandidatesWithOnDeviceAi({
    form: SAMPLE_AI_FORM,
    userText: '山田太郎です。自己判定で申請したいです。食料が必要です。',
    existingValues: { phone_number: '090-0000-0000' },
    provider: mockLocalProvider,
  });

  assert.equal(res.usedOnDeviceAi, true);
  const byId = Object.fromEntries(res.candidates.map((c) => [c.fieldId, c]));
  assert.equal(byId.full_name?.value, '山田 太郎');
  assert.equal(byId.full_name?.source, 'on-device-llm');
  assert.equal(byId.survey_method?.value, '自己判定方式（写真のみ）');
  assert.deepEqual(byId.needs?.value, ['食料']);
  // Invalid date, restricted, My Number, unknown keys, and already-filled fields are all excluded
  assert.equal(byId.damage_date, undefined);
  assert.equal(byId.individual_number, undefined);
  assert.equal(byId.bank_account, undefined);
  assert.equal(byId.unknown_injected_field, undefined);
  assert.equal(byId.phone_number, undefined);

  // Direct sanitizer test on malformed output returns empty fail-closed
  assert.deepEqual(parseAndSanitizeDraftCandidates('not json at all', SAMPLE_AI_FORM), []);
});

test('WP-B4: deterministic zero-AI fallback extracts name, phone, date, select/multiselect and skips restricted/My Number fields', async () => {
  const unavailableProvider = {
    capabilities: {
      id: 'on-device',
      label: 'Unavailable',
      trustZone: 'local_only',
      supportsStreaming: false,
      requiresAuth: false,
    },
    async isAvailable() { return false; },
    async *complete() { throw new Error('should not be called'); },
  };

  const text = '佐藤花子です。2026年8月15日に被災しました。連絡先は 090-1234-5678 です。自己判定で申請し、食料と毛布を希望します。マイナンバーは 123456789012 です。';
  const res = await extractDraftCandidatesWithOnDeviceAi({
    form: SAMPLE_AI_FORM,
    userText: text,
    provider: unavailableProvider,
  });
  assert.equal(res.usedOnDeviceAi, false);

  const hints = extractDeterministicDraftHints(SAMPLE_AI_FORM, text);
  assert.deepEqual(res.candidates, hints);

  const byId = Object.fromEntries(res.candidates.map((c) => [c.fieldId, c]));
  assert.equal(byId.full_name?.value, '佐藤花子');
  assert.equal(byId.phone_number?.value, '090-1234-5678');
  assert.equal(byId.damage_date?.value, '2026-08-15');
  assert.equal(byId.survey_method?.value, '自己判定方式（写真のみ）');
  assert.deepEqual(byId.needs?.value, ['食料', '毛布']);
  assert.equal(byId.individual_number, undefined);
  assert.equal(byId.bank_account, undefined);
});
