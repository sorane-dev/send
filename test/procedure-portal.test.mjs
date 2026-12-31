// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { test } from 'node:test';
import { sha256Hex } from '../protocol/cose-envelope.js';
import { inspectProcedureReadiness } from '../protocol/eapp-suite.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { publishOnlineForm } from '../protocol/online-form.js';
import {
  collectMissingTriageQuestions,
  createDisasterDemoPortalBundle,
  createSignedProcedurePortal,
  createSoraneOnboardingDemoPortalBundle,
  evaluateEligibility,
  extractSharedPrefillValues,
  loadProcedurePortal,
  openSignedProcedurePortal,
  parsePortalFragment,
  parseSitesFaqDataJson,
  PORTAL_TOKEN_MAX_BYTES,
  PROCEDURE_PORTAL_SCHEMA,
  publishProcedurePortal,
  resolvePortalProcedureForm,
  runPortalConciergeTurn,
  searchPortalFaqs,
  validateProcedurePortal,
} from '../protocol/procedure-portal.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown } from '../protocol/procedure-template.js';
import { validateRosterFieldDefinition, validateRosterFieldValue } from '../protocol/roster.js';
import {
  createSignedSpotFormV2,
  prepareSpotResponseV2,
  validateSpotResponseV2Values,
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

test('parsePortalFragment handles demo slug, 86-char portal id, and rejects invalid values', async () => {
  assert.deepEqual(parsePortalFragment('demo=disaster-bcp'), { mode: 'demo', demoId: 'disaster-bcp' });
  assert.equal(parsePortalFragment('demo=BAD/SLUG'), null);
  assert.equal(parsePortalFragment(''), null);
  assert.equal(parsePortalFragment('not-a-portal-id'), null);
  const demo = await createDisasterDemoPortalBundle(RELAY_BASE);
  assert.deepEqual(parsePortalFragment(demo.portalId), { mode: 'portal', id: demo.portalId });
});

test('accept_credentials parses from .procedure.md and validates minimal disclosure', async () => {
  const md = `---
schema: sorane.procedure.template.v1
id: relief-benefit-test
version: "1.0.0"
title: 被災者支援申請
intake_fields:
  - id: full_name
    label: 氏名
    type: text
    required: true
  - id: disaster_certificate
    label: 罹災証明書
    type: file
    required: true
    accept: [application/pdf, image/png]
    max_file_bytes: 262144
    accept_credentials:
      - label: 罹災証明書（デジタル証明書）
        formats: [dc+sd-jwt, mso_mdoc]
        vct: https://send.sorane.dev/vct/disaster-certificate/v1
        doctype: dev.sorane.disaster-certificate.1
        required_claims: [certificate_no, damage_level]
        optional_claims: [disaster_name]
---
# 支援申請テスト
`;
  const parsed = parseProcedureTemplateMarkdown(md);
  const compiled = compileProcedureTemplate(parsed, {
    ownerAnchorDid: 'did:jwk:eyJrdHkiOiJFQyJ9',
    relayUrl: RELAY_BASE,
  });
  const rosterCertField = compiled.roster.fields.find((f) => f.id === 'disaster_certificate');
  const spotCertField = compiled.spotFormV2.fields.find((f) => f.id === 'disaster_certificate');
  assert.equal(rosterCertField.accept_credentials.length, 1);
  assert.equal(spotCertField.accept_credentials.length, 1);

  const token = 'eyJhbGciOiJFUzI1NiJ9.eyJ2Y3QiOiJ0ZXN0In0.sig';
  const digest = await sha256Hex(new TextEncoder().encode(token));
  const validSdJwt = {
    kind: 'credential_presentation',
    format: 'dc+sd-jwt',
    vct: 'https://send.sorane.dev/vct/disaster-certificate/v1',
    disclosed_claims: {
      certificate_no: 'R8-001',
      damage_level: '一部損壊',
      disaster_name: '台風10号',
    },
    presentation_token: token,
    presented_at: Math.floor(Date.now() / 1000),
    sha256: digest,
  };
  const checked = validateRosterFieldValue(rosterCertField, validSdJwt);
  assert.equal(checked.kind, 'credential_presentation');
  assert.equal(checked.disclosed_claims.certificate_no, 'R8-001');

  const spotChecked = validateSpotResponseV2Values(spotCertField ? [compiled.spotFormV2.fields[0], spotCertField] : [], {
    full_name: '山田 太郎',
    disaster_certificate: validSdJwt,
  });
  assert.equal(spotChecked.general.disaster_certificate.kind, 'credential_presentation');

  // Reject unpermitted extra claim (minimal disclosure violation)
  assert.throws(() => validateRosterFieldValue(rosterCertField, {
    ...validSdJwt,
    disclosed_claims: { ...validSdJwt.disclosed_claims, secret_extra: 'nope' },
  }), /not permitted/);

  // Reject missing required claim
  assert.throws(() => validateRosterFieldValue(rosterCertField, {
    ...validSdJwt,
    disclosed_claims: { certificate_no: 'R8-001' },
  }), /Missing required disclosed claim/);

  // Reject wrong vct
  assert.throws(() => validateRosterFieldValue(rosterCertField, {
    ...validSdJwt,
    vct: 'https://attacker.example/vct/other',
  }), /does not match/);

  // Reject invalid sha256
  assert.throws(() => validateRosterFieldValue(rosterCertField, {
    ...validSdJwt,
    sha256: 'not-a-hex-digest',
  }), /sha256/);

  // Reject credential presentation on file field without accept_credentials
  const plainFileField = validateRosterFieldDefinition({
    id: 'photo',
    label: '写真',
    type: 'file',
    accept: ['image/png'],
    required: true,
    sensitivity: 'general',
  });
  assert.throws(() => validateRosterFieldValue(plainFileField, validSdJwt), /not accepted/);
});

test('validateProcedurePortal rejects unsafe URLs and dangling references', async () => {
  const demo = await createDisasterDemoPortalBundle(RELAY_BASE);
  const base = demo.portal;

  assert.throws(() => validateProcedurePortal({ ...base, schema: 'wrong' }), /Unsupported/);
  assert.throws(() => validateProcedurePortal({
    ...base,
    fallback_guidance: { ...base.fallback_guidance, external_faq_url: 'javascript:alert(1)' },
  }), /http\(s\) URL/);
  assert.throws(() => validateProcedurePortal({
    ...base,
    faqs: [{ ...base.faqs[0], related_procedure_ids: ['nonexistent-proc'] }],
  }), /unknown procedure/);
  assert.throws(() => validateProcedurePortal({
    ...base,
    procedures: [{ ...base.procedures[0], eligibility: { question: 'missing_q', equals: true } }],
  }), /unknown triage question/);
  assert.equal(base.schema, PROCEDURE_PORTAL_SCHEMA);
});

test('signed portal round-trips through relay and fails closed on tampering, expiry, and cross-organizer refs', async () => {
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = makeRelayFetch(store, onlineForms);

  const org = await generateSigningKeyPair();
  const orgEnc = await generateEncryptionKeyPair('#enc-1');
  const orgDid = didJwkFromPublicJwk(org.publicJwk);
  const orgOwner = await keyHashFromDid(orgDid);
  const nowSec = Math.floor(Date.now() / 1000);

  const manifest = await createSignedManifest({
    rootPrivateJwk: org.privateJwk,
    rootPublicJwk: org.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: orgEnc.id, alg: orgEnc.alg, publicKeyJwk: orgEnc.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  const pubManifestRes = await relayFetch(`${RELAY_BASE}/manifests/${orgOwner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(pubManifestRes.status, 200);

  const signedForm = await createSignedSpotFormV2({
    id: 'simple-checkin-intake',
    rosterId: 'simple-checkin-roster',
    title: '簡易避難所受付',
    relay: RELAY_BASE,
    procedure: { id: 'simple-checkin', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, org);
  const formId = await publishOnlineForm(RELAY_BASE, signedForm.signedFormToken, org, orgOwner, relayFetch);

  const portalDef = {
    portal_id: 'org-portal-1',
    version: '1.0.0',
    title: 'テスト自治体 窓口',
    organizer_name: 'テスト自治体',
    welcome_message: 'ご相談をどうぞ。',
    quick_prompts: ['避難所'],
    fallback_guidance: { out_of_scope_message: '対象外です。' },
    triage_questions: [{ id: 'need_shelter', prompt: '避難所を使いますか？', type: 'boolean' }],
    procedures: [{
      procedure_id: 'simple-checkin',
      title: '簡易避難所受付',
      summary: '氏名のみで登録できます。',
      form_ref: { kind: 'online_form_id', value: formId },
      triggers: ['避難所'],
      eligibility: { question: 'need_shelter', equals: true },
      match_reason: '避難所の利用対象です。',
    }],
    faqs: [{
      id: 'faq-1',
      question: '避難所の受付方法を教えてください',
      answer: '氏名だけで登録できます。',
      keywords: ['避難所', '受付'],
      related_procedure_ids: ['simple-checkin'],
    }],
    issued_at: nowSec,
    expires_at: nowSec + 86400,
  };
  const { signedPortalToken, portalId } = await createSignedProcedurePortal(portalDef, org);
  const publishedPortalId = await publishProcedurePortal(RELAY_BASE, signedPortalToken, org, orgOwner, relayFetch);
  assert.equal(publishedPortalId, portalId);

  const loaded = await loadProcedurePortal(RELAY_BASE, portalId, relayFetch, nowSec);
  assert.equal(loaded.portal.title, 'テスト自治体 窓口');
  assert.equal(loaded.portalId, portalId);

  const resolvedForm = await resolvePortalProcedureForm(loaded.portal, 'simple-checkin', RELAY_BASE, relayFetch, nowSec);
  assert.equal(resolvedForm.form.receiverDid, orgDid);

  // Tampered token fails closed
  const tampered = signedPortalToken.slice(0, -4) + (signedPortalToken.endsWith('AAAA') ? 'BBBB' : 'AAAA');
  await assert.rejects(() => openSignedProcedurePortal(tampered, orgDid, nowSec));

  // Expired portal fails closed
  await assert.rejects(() => openSignedProcedurePortal(signedPortalToken, orgDid, nowSec + 90000), /expired/);

  // Cross-organizer form_ref fails closed
  const other = await generateSigningKeyPair();
  const otherEnc = await generateEncryptionKeyPair('#enc-other');
  const otherOwner = await keyHashFromDid(didJwkFromPublicJwk(other.publicJwk));
  const otherManifest = await createSignedManifest({
    rootPrivateJwk: other.privateJwk,
    rootPublicJwk: other.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: otherEnc.id, alg: otherEnc.alg, publicKeyJwk: otherEnc.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 86400,
  });
  await relayFetch(`${RELAY_BASE}/manifests/${otherOwner}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(otherManifest),
  });
  const otherForm = await createSignedSpotFormV2({
    id: 'other-form',
    rosterId: 'other-roster',
    title: '別機関フォーム',
    relay: RELAY_BASE,
    procedure: { id: 'other-proc', version: '1.0.0' },
    fields: [{ id: 'full_name', label: '氏名', type: 'text', required: true, sensitivity: 'general' }],
    expiresAt: nowSec + 86400,
  }, other);
  const otherFormId = await publishOnlineForm(RELAY_BASE, otherForm.signedFormToken, other, otherOwner, relayFetch);
  await assert.rejects(() => createSignedProcedurePortal({
    ...portalDef,
    procedures: [{ ...portalDef.procedures[0], form_ref: { kind: 'online_form_id', value: otherFormId } }],
  }, org), /does not match portal organizer/);
});

test('disaster demo bundle supports closed-world FAQ search, Kleene triage, prefill, and COSE sealing', async () => {
  const demo = await createDisasterDemoPortalBundle(RELAY_BASE);

  // Closed-world FAQ search
  const hits = searchPortalFaqs(demo.portal, '持病の情報は暗号化されますか？');
  assert.ok(hits.length >= 1);
  assert.equal(hits[0].faq.id, 'faq-shelter-medical');

  // Out-of-scope query triggers closed-world fallback
  const oos = runPortalConciergeTurn(demo.portal, { query: 'パスポートの更新手数料を教えて', triageAnswers: {} });
  assert.equal(oos.outOfScope, true);
  assert.equal(oos.recommendations.length, 0);
  assert.ok(oos.fallbackGuidance);

  // Deterministic 3-valued eligibility
  const shelterCond = demo.portal.procedures[0].eligibility;
  assert.equal(evaluateEligibility(shelterCond, {}), 'needs_input');
  assert.deepEqual(collectMissingTriageQuestions(shelterCond, {}), ['stay_location']);
  assert.equal(evaluateEligibility(shelterCond, { stay_location: '避難所を利用する' }), 'matched');
  assert.equal(evaluateEligibility(shelterCond, { stay_location: '今は避難していない' }), 'ineligible');

  // Consultation + triage returns both shelter and risai recommendations
  const turn = runPortalConciergeTurn(demo.portal, {
    query: '台風で自宅が浸水した。避難所に行きたい',
    triageAnswers: { stay_location: '避難所を利用する', has_house_damage: true },
  });
  assert.equal(turn.outOfScope, false);
  const matchedIds = turn.recommendations.filter((r) => r.status === 'matched').map((r) => r.procedure.procedure_id);
  assert.ok(matchedIds.includes('shelter-evacuee-bcp-v1'));
  assert.ok(matchedIds.includes('risai-shomei-field-v2'));

  // Shared prefill extracts validated candidates from wallet claims and previous submissions
  const risaiForm = demo.formsByProcedureId['risai-shomei-field-v2'].form;
  const prefill = extractSharedPrefillValues(risaiForm, {
    walletClaims: { full_name: '山田 太郎', birth_date: '1985-04-01' },
    previousSubmissions: [{
      title: '避難所チェックイン',
      values: { pre_disaster_address: '架空モデル市中央1-2-3', contact_phone: '090-0000-0000' },
    }],
  }, demo.portal);
  assert.equal(prefill.find((p) => p.fieldId === 'full_name')?.source, 'wallet');
  assert.equal(prefill.find((p) => p.fieldId === 'pre_disaster_address')?.source, 'previous_submission');

  // All 3 demo forms seal cleanly with real COSE encryption (including role_restricted medical_notes!)
  const sealedShelter = await prepareSpotResponseV2(demo.formsByProcedureId['shelter-evacuee-bcp-v1'], {
    full_name: '山田 太郎',
    birth_date: '1985-04-01',
    pre_disaster_address: '架空モデル市中央1-2-3',
    shelter_type: '避難所内',
    consent_safety_disclosure: '支援措置（厳格非公開）',
    medical_notes: 'テスト用の服薬情報',
  });
  assert.ok(sealedShelter.envelope.startsWith('sdd1:'));

  const sealedRisai = await prepareSpotResponseV2(demo.formsByProcedureId['risai-shomei-field-v2'], {
    applicant_type: '本人（世帯主）',
    full_name: '山田 太郎',
    birth_date: '1985-04-01',
    pre_disaster_address: '架空モデル市中央1-2-3',
    disaster_name: '令和8年台風第10号（デモ）',
    disaster_date: '2026-09-15',
    assessment_method: '現地調査を希望',
  });
  assert.ok(sealedRisai.envelope.startsWith('sdd1:'));

  const demoToken = 'eyJhbGciOiJFUzI1NiJ9.eyJkZW1vIjp0cnVlfQ.sig';
  const sealedRelief = await prepareSpotResponseV2(demo.formsByProcedureId['disaster-relief-benefit-demo-v1'], {
    full_name: '山田 太郎',
    pre_disaster_address: '架空モデル市中央1-2-3',
    disaster_certificate: {
      kind: 'credential_presentation',
      format: 'dc+sd-jwt',
      vct: 'https://send.sorane.dev/vct/disaster-certificate/v1',
      disclosed_claims: {
        certificate_no: 'R8-DEMO-001',
        issuing_municipality: '架空モデル市長',
        damage_level: '準半壊に至らない（一部損壊）',
      },
      presentation_token: demoToken,
      presented_at: Math.floor(Date.now() / 1000),
      sha256: await sha256Hex(new TextEncoder().encode(demoToken)),
    },
    support_menu: '義援金・見舞金',
  });
  assert.ok(sealedRelief.envelope.startsWith('sdd1:'));
});

test('Sorane Project onboarding templates pass readiness checks with zero restricted-to-VC leaks', async () => {
  const onboardingMd = await readFile(
    new URL('../docs/templates/sorane-contributor-onboarding.procedure.md', import.meta.url),
    'utf8',
  );
  const committerMd = await readFile(
    new URL('../docs/templates/sorane-committer-key.procedure.md', import.meta.url),
    'utf8',
  );
  const onboardingParsed = parseProcedureTemplateMarkdown(onboardingMd);
  const committerParsed = parseProcedureTemplateMarkdown(committerMd);

  // Privacy-by-design: no 12-digit Individual Number claim or field
  assert.ok(
    !onboardingParsed.identity_verification?.claims.some((c) => c.element.includes('individual_number') || c.id.includes('my_number')),
  );
  assert.ok(
    !onboardingParsed.intake_fields.some((f) => f.id.includes('individual_number') || f.id.includes('my_number')),
  );

  // Compile & verify zero restricted-field-to-VC leaks
  const demo = await createSoraneOnboardingDemoPortalBundle(RELAY_BASE);
  const readiness = inspectProcedureReadiness(onboardingParsed, { manifest: demo.manifest });
  assert.deepEqual(readiness.required_roles, ['membership_officer']);
  assert.deepEqual(readiness.missing_roles, []);
  assert.deepEqual(readiness.vc_restricted_leak_fields, []);
  assert.equal(readiness.ready_for_intake, true);

  const committerReadiness = inspectProcedureReadiness(committerParsed, { manifest: demo.manifest });
  assert.deepEqual(committerReadiness.vc_restricted_leak_fields, []);
  assert.equal(committerReadiness.ready_for_intake, true);
  assert.equal(committerParsed.intake_fields[0].accept_credentials?.[0]?.vct, 'https://send.sorane.dev/vct/sorane-contributor/v1');
});

test('Sorane onboarding demo bundle serves comprehensive 12-FAQ corpus, triage, prefill, and COSE sealing', async () => {
  const demo = await createSoraneOnboardingDemoPortalBundle(RELAY_BASE);
  assert.ok(demo.signedPortalToken.length <= PORTAL_TOKEN_MAX_BYTES, `token length ${demo.signedPortalToken.length}`);
  assert.equal(demo.portal.faqs.length, 12);

  // Verify broad Sorane Project FAQ retrieval accuracy
  assert.equal(searchPortalFaqs(demo.portal, 'SORANE-SEC-STD のセキュアコーディング規約は？')[0]?.faq.id, 'faq-sorane-sec-std');
  assert.equal(searchPortalFaqs(demo.portal, 'AGPL-3.0-only とライセンスの境界は？')[0]?.faq.id, 'faq-sorane-license');
  assert.equal(searchPortalFaqs(demo.portal, '個人番号は収集しますか？')[0]?.faq.id, 'faq-sorane-mynumber-privacy');
  assert.equal(searchPortalFaqs(demo.portal, 'PQC 耐量子暗号と SLSA L3')[0]?.faq.id, 'faq-sorane-pqc-supply-chain');
  assert.equal(searchPortalFaqs(demo.portal, '文選明朝と外字 IVS')[0]?.faq.id, 'faq-sorane-moji-mikaki');

  // Triage routes first-time contributors vs VC holders
  const newTurn = runPortalConciergeTurn(demo.portal, {
    query: 'Sorane Project に参加したい',
    triageAnswers: { participation_goal: 'はじめて参加登録・コントリビュートしたい', has_contributor_vc: false },
  });
  const newIds = newTurn.recommendations.filter((r) => r.status === 'matched').map((r) => r.procedure.procedure_id);
  assert.ok(newIds.includes('sorane-contributor-onboarding-v1'));
  assert.ok(!newIds.includes('sorane-committer-key-v1'));

  const vcTurn = runPortalConciergeTurn(demo.portal, {
    query: 'コミッタ権限と署名鍵を登録したい',
    triageAnswers: { participation_goal: 'コミッタ権限・署名鍵を登録したい', has_contributor_vc: true },
  });
  const vcIds = vcTurn.recommendations.filter((r) => r.status === 'matched').map((r) => r.procedure.procedure_id);
  assert.ok(vcIds.includes('sorane-committer-key-v1'));

  // Shared prefill carries github_handle from onboarding to committer key registration
  const committerForm = demo.formsByProcedureId['sorane-committer-key-v1'].form;
  const prefill = extractSharedPrefillValues(committerForm, {
    previousSubmissions: [{
      title: 'Sorane Project 参加登録・本人確認（GitHub 連携）',
      values: { github_handle: 'sorane-demo-dev' },
    }],
  }, demo.portal);
  assert.equal(prefill.find((p) => p.fieldId === 'github_handle')?.value, 'sorane-demo-dev');

  // Seal onboarding (with restricted membership_officer fields) and committer key (with Contributor VC)
  const sealedOnboarding = await prepareSpotResponseV2(demo.formsByProcedureId['sorane-contributor-onboarding-v1'], {
    full_name: '山田 太郎',
    birth_date: '1985-04-01',
    github_handle: 'sorane-demo-dev',
    contribution_roles: ['コード・PR 貢献', 'セキュリティ検証・レビュー'],
    target_repos: ['sorane', 'send'],
    agree_license_cleanroom: true,
    agree_sec_std: true,
  });
  assert.ok(sealedOnboarding.envelope.startsWith('sdd1:'));

  const vcToken = 'eyJhbGciOiJFUzI1NiJ9.eyJjb250cmlidXRvciI6dHJ1ZX0.sig';
  const sealedCommitter = await prepareSpotResponseV2(demo.formsByProcedureId['sorane-committer-key-v1'], {
    contributor_vc: {
      kind: 'credential_presentation',
      format: 'dc+sd-jwt',
      vct: 'https://send.sorane.dev/vct/sorane-contributor/v1',
      disclosed_claims: {
        github_login: 'sorane-demo-dev',
        role: 'contributor',
      },
      presentation_token: vcToken,
      presented_at: Math.floor(Date.now() / 1000),
      sha256: await sha256Hex(new TextEncoder().encode(vcToken)),
    },
    github_handle: 'sorane-demo-dev',
    target_repo: 'send',
    key_kind: 'ML-DSA-87 / PQC リリース鍵',
    signing_public_key: 'demo-ml-dsa-87-public-key-placeholder',
  });
  assert.ok(sealedCommitter.envelope.startsWith('sdd1:'));
});

test('answer_markdown roundtrips in parseSitesFaqDataJson and validateProcedurePortal', async () => {
  const parsed = parseSitesFaqDataJson({
    version: 'abc123def456',
    entries: [
      {
        id: 'faq-md-sample',
        question: 'Markdown 対応テスト',
        answer: '太字 と コード と リンク',
        answer_markdown: '**太字** と `code` と [公式](https://sorane.dev)',
        url: 'https://sorane.dev/faq.html#sample',
        updated: '2026-12-31',
      },
    ],
  });
  assert.equal(parsed.faqs[0].answer, '太字 と コード と リンク');
  assert.equal(parsed.faqs[0].answer_markdown, '**太字** と `code` と [公式](https://sorane.dev)');

  const demo = await createDisasterDemoPortalBundle(RELAY_BASE);
  const withMd = validateProcedurePortal({
    ...demo.portal,
    faqs: [
      {
        ...demo.portal.faqs[0],
        answer_markdown: '**重要**: `safe` な Markdown',
      },
      ...demo.portal.faqs.slice(1),
    ],
  });
  assert.equal(withMd.faqs[0].answer_markdown, '**重要**: `safe` な Markdown');
});
