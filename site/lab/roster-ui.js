// SPDX-License-Identifier: MIT OR Apache-2.0
// Organizer Roster UI controller for soraneSend Web PWA (Field-Ready Shelter Edition).

import { downloadText } from '../app/shared-utils.js';
import { base64UrlDecode, base64UrlEncode, sha256Hex } from '../app/protocol/cose-envelope.js';
import { ackInboxEnvelopes, deliverEnvelopeToRelays } from '../app/protocol/delivery-client.js';
import { DEFAULT_PUBLIC_RELAY_URL } from '../app/protocol/findability.js';
import { getOnlineFormLinkStatus, ONLINE_FORM_PAGE, publishOnlineForm } from '../app/protocol/online-form.js';
import { isCorrectionRequestId } from '../app/protocol/online-form-link.js';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  keyHashFromDid,
  publicJwkFromDidJwk,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from '../app/protocol/delivery-envelope.js';
import { createOid4vciPreAuthorizedOffer } from '../app/protocol/mdoc-issuer.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown, prepareProcedureSdJwtEntry } from '../app/protocol/procedure-template.js';
import { validateProcedureGuidance } from '../app/protocol/procedure-guidance.js';
import { checkedFieldAnswer, readFieldControl, renderApplicantPreview, renderFieldControl } from '../spot/form-view.js';
import { assessAttachmentSafety } from '../app/protocol/file-safety.js';
import { parseExternalRoleKeysJson, validateRoleKeyIsolation } from '../app/protocol/eapp-suite.js';
import {
  buildSpotIdentityVerificationSpec,
  createSpotOid4vpConfig,
  parseIacaCertificateInput,
  verifySpotResponseIdentity,
} from '../app/protocol/spot-oid4vp.js';
import {
  buildShelterRecipientManifest,
  checkSupplyRoundDuplicate,
  computeDedupDigests,
  createAttendeeRosterTemplate,
  createEmployeeRosterTemplate,
  createEvacueePassToken,
  createEvacueeRosterTemplate,
  createRelayEnvelopeRosterSyncAdapter,
  createS3SnapshotRosterSyncAdapter,
  createSignedRosterEvent,
  EVACUEE_PASS_PREFIX,
  exportEncryptedRosterEventsBundle,
  exportRosterEventsBundle,
  filterForSafetyInquiry,
  findDuplicateCandidates,
  formatRosterCsv,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  HQ_ESCROW_ROLE,
  importAnyRosterEventsBundle,
  isRosterAnyFileValue,
  isRosterBlobFileValue,
  isRosterCredentialAttachmentValue,
  isRosterFileListValue,
  isRosterFileValue,
  isRosterGroupValue,
  listCredentialsRequiringRevocation,
  materializeRosterEntries,
  mergeRosterEvents,
  openRestrictedRosterFields,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  sealRestrictedRosterFields,
  summarizeRoster,
  validateRosterFieldDefinition,
  verifyEvacueePassToken,
} from '../app/protocol/roster.js';
import {
  createLocalWebCryptoSdJwtSigner,
  issueSdJwtFromRosterEntry,
} from '../app/protocol/sdjwt-issuer.js';
import {
  collectSpotRosterV2,
  downloadSpotAttachmentBlob,
  readSpotRosterRowV2,
  createSignedSpotFormV2,
  createSpotInvitationV2,
  SPOT_V2_MAX_FIELDS,
  spotFormV2FromRoster,
  spotOrganizerCode,
  spotRowV2ToRosterCreatedEvent,
} from '../app/protocol/spot-intake.js';

/** @type {Array<[string, string]>} */
const STATUS_OPTIONS = [
  ['pending', '受付待ち'],
  ['active', '在籍・入所中'],
  ['temporarily_away', '一時外出'],
  ['checked_out', '退所・退職'],
  ['removed', '抹消済み'],
];

/** @type {Array<[string, string]>} */
const PROCEDURE_STATUS_OPTIONS = [
  ['pending', '審査待ち'],
  ['active', '審査済み'],
  ['temporarily_away', '保留'],
  ['checked_out', '受理・手続き完了'],
  ['removed', '取り消し済み'],
];

/** @type {Array<[string, string]>} */
const REGISTRATION_STATUS_OPTIONS = [
  ['pending', '受付済み'],
  ['active', '確認済み'],
  ['temporarily_away', '保留'],
  ['checked_out', '対応済み'],
  ['removed', '取り消し済み'],
];

const LINK_EXPIRY_FORMAT = new Intl.DateTimeFormat('ja-JP', {
  year: 'numeric', month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', timeZoneName: 'short',
});

const TRUST_LABEL = {
  vc_attested: '🪪 VC確認済',
  staff_verified: '✓ スタッフ確認',
  self_asserted: '自己申告',
};

const EVENT_TEMPLATES = [
  { id: 'study-session', title: '勉強会の参加登録' },
  { id: 'social-gathering', title: '飲み会の参加登録' },
  { id: 'shelter-registration', title: '避難所登録' },
  { id: 'shelter-evacuee-bcp', title: '避難所入所・要配慮・安否登録（BCP実務版）' },
  { id: 'risai-shomei-field', title: '罹災証明書交付申請（写真・世帯構成・再調査対応）' },
  { id: 'hr-mynumber-onboarding', title: '入社手続き・マイナンバー収集（特定個人情報分離版）' },
  { id: 'b2b-vendor-screening', title: '取引先審査・反社/コンプラ申告（B2B高機密版）' },
  { id: 'employee-onboarding', title: '入社時届出' },
];

function getStatusOptions(rec) {
  if (!rec.procedure) return STATUS_OPTIONS;
  const id = rec.procedure.template.id;
  if (id === 'shelter-evacuee-bcp-v1') return STATUS_OPTIONS;
  return ['sample-study-session', 'sample-social-gathering', 'sample-shelter-registration'].includes(id)
    ? REGISTRATION_STATUS_OPTIONS : PROCEDURE_STATUS_OPTIONS;
}

// Only the latest review decision can leave a correction request open.
// An incoming reference never changes an existing answer by itself.
function reviewIndex(rec, entries) {
  const reviews = new Map(entries.map(entry => [entry.entry_id, { entry, history: [] }]));
  const requests = new Map();
  for (const ev of rec.events || []) {
    const review = reviews.get(ev.entry_id);
    if (!review || ev.roster_id !== rec.roster.roster_id) continue;
    if (ev.body.kind === 'entry.created') {
      review.reference = ev.body.correction_request_id;
    } else if (['entry.status_changed', 'entry.removed'].includes(ev.body.kind)) {
      review.history.push(ev);
      if (ev.body.correction_requested && ev.body.status === 'temporarily_away'
        && ev.actor_did === rec.roster.owner_anchor_did && isCorrectionRequestId(ev.event_id)) {
        requests.set(ev.event_id, review);
      }
    }
  }
  for (const review of reviews.values()) {
    const last = review.history.at(-1);
    if (review.entry.status === 'temporarily_away' && last && requests.get(last.event_id) === review) {
      review.request = last;
    }
    if (review.reference) {
      const original = requests.get(review.reference);
      if (original && original !== review) review.original = original;
    }
  }
  return reviews;
}

function entryLabel(entry) {
  const values = entry.general_values;
  const name = values.full_name || values.name || values.q_1;
  return typeof name === 'string' && name ? `${name}（${entry.entry_id}）` : entry.entry_id;
}

export function initRosterUi({ state, saveState, toast, $, attachProcedureGuide, getRelayApiBase, ensureManifest, openChatWithDid, onRecordsChanged = () => {} }) {
  let activeRosterId = null;
  let screen = 'overview';
  let detailPanel = 'responses';
  let eventDraft = null;
  let eventReading = 0;
  let templatesReturnToEvent = false;
  let procedureSaving = false;
  const publications = new Map();
  const linkChecks = new WeakMap();
  const refreshes = new Map();
  const rosterWrites = new WeakMap();
  const storageWarnings = new WeakMap();
  let cameraScanner = null;
  let pendingDuplicates = []; // [{ sourceEntryId, targetEntryId, label }]
  let procedureDraft = null;
  let procedureReading = 0;

  function renderProcedure(container, template) {
    const heading = document.createElement('h3');
    heading.textContent = template.title;
    const version = document.createElement('p');
    version.className = 'small muted';
    version.textContent = `${template.id} · ${template.version}`;
    /** @type {HTMLElement[]} */
    const elements = [heading, version];
    for (const [label, fields] of [['申請者の入力項目', template.intake_fields], ['審査担当の項目', template.review_fields]]) {
      if (fields.length === 0) continue;
      const details = document.createElement('details');
      details.open = true;
      const summary = document.createElement('summary');
      summary.textContent = `${label}（${fields.length} 件）`;
      const list = document.createElement('ul');
      for (const field of fields) {
        const item = document.createElement('li');
        item.textContent = [field.label, field.required ? '必須' : '任意', ...(field.options ?? [])].join(' · ');
        list.append(item);
      }
      details.append(summary, list);
      elements.push(details);
    }
    const guideText = template.guide_markdown.replace(/<!--[\s\S]*?-->/g, '').trim();
    if (guideText) {
      const guide = document.createElement('p');
      guide.className = 'procedure-guide small';
      guide.textContent = guideText;
      elements.push(guide);
    }
    container.replaceChildren(...elements);
  }

  function hasConfiguredRoleKey(rec, role) {
    if (!rec || !role) return false;
    if (role === 'medical_officer' && (rec.medicalKey?.publicJwk || rec.medicalKey?.publicKeyJwk)) return true;
    return Boolean(rec.externalRoleKeys?.[role]?.publicKeyJwk);
  }

  function intakeBlock(template, rec = null, { allowMissingRoleKeys = false } = {}) {
    const identity = template.identity_verification;
    const requiresIdentity = Boolean(
      identity?.required
      || identity?.require_identity_match
      || identity?.claims?.some((claim) => claim.required)
      || template.intake_fields.some((field) => field.from_id_claim),
    );
    if (!allowMissingRoleKeys) {
      const reasons = [];
      if (requiresIdentity) {
        if (state.identity?.signing?.publicJwk?.kty !== 'EC') {
          reasons.push('Web の署名付き本人確認要求には P-256 のアカウントが必要です。');
        }
        if (!rec?.iacaRoots?.length) {
          reasons.push('信頼する IACA ルート証明書（DER / PEM）が未登録です（詳細設定の「役割分離・BCP 鍵設定」で登録してください）');
        }
      }
      const restrictedFields = template.intake_fields.filter((field) => field.sensitivity === 'restricted');
      if (restrictedFields.length > 0) {
        const missingSet = new Set();
        for (const field of restrictedFields) {
          const roles = Array.isArray(field.allowed_roles) ? field.allowed_roles : [];
          if (roles.length === 0) {
            missingSet.add(field.id);
            continue;
          }
          if (!rec || !roles.some((role) => hasConfiguredRoleKey(rec, role))) {
            for (const role of roles) missingSet.add(role);
          }
        }
        if (missingSet.size > 0) {
          const missingRoles = [...missingSet].sort();
          reasons.push(`限定閲覧の入力項目があります。不足している担当鍵: ${missingRoles.join(', ')}（詳細設定の「役割分離・BCP 鍵設定」で公開鍵 JWK を登録してください）`);
        }
      }
      if (reasons.length > 0) return reasons.join(' / ');
    }
    return '';
  }

  function isAllowedOnlineFormRelay(relay) {
    if (relay === `${DEFAULT_PUBLIC_RELAY_URL}/api/delivery/v1`) return true;
    if (typeof location === 'object' && location?.origin && /^https?:\/\//.test(location.origin)) {
      if (relay === `${location.origin}/api/delivery/v1`) return true;
    }
    return false;
  }

  function intakeDefinition(rec, identity) {
    const relay = getRelayApiBase(identity.relayUrl);
    if (!rec.procedure) return spotFormV2FromRoster(rec.roster, relay);
    const blocked = intakeBlock(parseProcedureTemplateMarkdown(rec.procedure.source), rec);
    if (blocked) throw new Error(blocked);
    if (rec.roster.owner_anchor_did !== identity.did) throw new Error('申請台帳の作成者として開いてください。');
    if (!isAllowedOnlineFormRelay(relay)) {
      throw new Error('Web の申請受付には send.sorane.dev または同一オリジンのリレーを指定してください。');
    }
    const relays = identity.manifest?.relays;
    if (relays?.length !== 1 || relays[0].url !== relay || !['cloudflare', 'custom'].includes(relays[0].provider)) {
      throw new Error('受付に使うリレーで送信者情報を再公開してください。');
    }
    return { ...rec.procedure.form, relay };
  }

  async function publishManifestToRelay(relayBase, manifest) {
    const kh = await keyHashFromDid(manifest.subject_did);
    const res = await fetch(`${relayBase}/manifests/${kh}`, {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(manifest),
      redirect: 'error',
    });
    if (!res.ok) throw new Error(`マニフェストの公開に失敗しました（HTTP ${res.status}）`);
  }

  async function createRosterInvitation(rec, identity) {
    let definition = intakeDefinition(rec, identity);
    if (!rec.procedure) return createSpotInvitationV2(definition, identity.signing);

    let pendingVerifierState = null;
    const baseIdVer = definition.identityVerification
      ?? buildSpotIdentityVerificationSpec(rec.procedure.template);
    if (baseIdVer?.required
      || (baseIdVer?.claims?.length > 0 && rec.iacaRoots?.length > 0)) {
      const idClaimByFieldId = new Map(
        (rec.procedure.template.intake_fields || [])
          .filter((f) => f.from_id_claim)
          .map((f) => [f.id, f.from_id_claim]),
      );
      const fieldsWithClaims = definition.fields.map((f) => (
        !f.from_id_claim && idClaimByFieldId.has(f.id)
          ? { ...f, from_id_claim: idClaimByFieldId.get(f.id) }
          : f
      ));
      const trustedIacaRootsDer = (rec.iacaRoots || []).map((r) => base64UrlDecode(r.b64));
      const cfg = await createSpotOid4vpConfig({
        signing: identity.signing,
        verifierDid: identity.did,
        expectedOrigin: location.origin,
        formId: definition.id,
        rosterId: definition.rosterId,
        identityVerification: baseIdVer,
        trustedIacaRootsDer,
      });
      definition = {
        ...definition,
        fields: fieldsWithClaims,
        identityVerification: {
          ...baseIdVer,
          oid4vp_request: cfg.oid4vpRequest,
          expected_origin: cfg.expectedOrigin,
          query_id: cfg.queryId,
        },
      };
      pendingVerifierState = cfg.verifierState;
    }

    const signed = await createSignedSpotFormV2(definition, identity.signing);
    const previous = rec.invitation;
    const reusePrevious = !pendingVerifierState && previous?.mode === 'online' && previous.formSha256 === signed.formSha256;
    const snapshot = reusePrevious ? previous : signed;
    if (pendingVerifierState) {
      rec.oid4vpState = pendingVerifierState;
      rec.oid4vpStatesByFormSha256 = {
        ...(rec.oid4vpStatesByFormSha256 || {}),
        [snapshot.formSha256]: pendingVerifierState,
      };
    }
    await ensureManifest(identity, definition.relay);
    if (rec.medicalKey || rec.hqEscrowKey || (rec.externalRoleKeys && Object.keys(rec.externalRoleKeys).length > 0)) {
      const shelterManifest = await buildIntakeManifest(rec);
      await publishManifestToRelay(definition.relay, shelterManifest);
      identity.manifest = shelterManifest;
    }
    const id = await publishOnlineForm(definition.relay, snapshot.signedFormToken, identity.signing, identity.keyHash);
    return { ...snapshot, mode: 'online', id };
  }

  function ensureStore() {
    if (!state.rosters || typeof state.rosters !== 'object') {
      state.rosters = {};
    }
    return state.rosters;
  }

  function currentRecord() {
    return activeRosterId ? ensureStore()[activeRosterId] || null : null;
  }

  function createProcedureRecord(source, template, identity, rosterId = `rst_${crypto.randomUUID()}`) {
    const { roster, spotFormV2, aiGuide } = compileProcedureTemplate(template, {
      ownerAnchorDid: identity.did, relayUrl: getRelayApiBase(identity.relayUrl), rosterId,
    });
    return { roster, events: [], procedure: { source, template, form: spotFormV2, guide: aiGuide } };
  }

  async function saveProcedureRecord(record) {
    const rosters = ensureStore();
    const id = record.roster.roster_id;
    const previous = rosters[id];
    if (previous?.invitation) throw new Error('既に発行済みの受付です。一覧から開き直してください。');
    if (publications.has(previous)) throw new Error('リンクを発行中です。少し待ってから一覧で確認してください。');
    if (previous?.events?.length) throw new Error('回答がある受付の入力項目は編集できません。');
    rosters[id] = record;
    try {
      await saveState();
    } catch (error) {
      if (previous) rosters[id] = previous;
      else delete rosters[id];
      throw error;
    }
  }

  function stopCameraScanner() {
    if (cameraScanner) {
      cameraScanner.stop();
      cameraScanner = null;
    }
    $('roster-cam-video')?.classList.add('hidden');
    $('btn-roster-cam-stop')?.classList.add('hidden');
  }

  function eventStatus(rec) {
    if (!rec.invitation) return rec.procedure ? '下書き' : '名簿';
    if (rec.invitation.mode === 'online') {
      const check = linkChecks.get(rec.invitation);
      const pastExpiry = (rec.invitation.linkExpiresAt ?? Infinity) <= Date.now();
      if (check === 'missing') return pastExpiry ? '期限切れ' : 'リンクが見つかりません';
      if (pastExpiry) return 'リンクの期限を要確認';
    }
    const expiry = rec.invitation.form.expiresAt;
    return expiry !== undefined && expiry * 1000 <= Date.now() ? '期限切れ' : 'リンク発行済み';
  }

  function listButton(title, detail, action) {
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'event-list-button';
    const name = document.createElement('strong');
    name.textContent = title;
    button.append(name);
    if (detail) {
      const summary = document.createElement('span');
      summary.className = 'small muted';
      summary.textContent = detail;
      button.append(summary);
    }
    button.addEventListener('click', action);
    const row = document.createElement('li');
    row.append(button);
    return row;
  }

  function renderEventList(container, { search = '', onOpen = openRecord } = {}) {
    if (!container) return;
    const records = Object.values(ensureStore()).reverse();
    const visible = records.filter((rec) => rec.roster.title.toLocaleLowerCase().includes(search));
    container.replaceChildren(...visible.map((rec) => {
      const count = materializeRosterEntries(rec.roster, rec.events || [])
        .filter((entry) => entry.status !== 'removed').length;
      const detail = [rec.eventInfo?.when, eventStatus(rec), `回答 ${count} 件`, storageWarnings.get(rec)].filter(Boolean).join(' · ');
      return listButton(rec.roster.title, detail, () => onOpen(rec.roster.roster_id));
    }));
    return visible.length;
  }

  function showScreen(next, title) {
    if (screen !== next || detailPanel !== 'share') stopCameraScanner();
    screen = next;
    $('roster-screen-title').textContent = title;
    renderRosterView();
    $('roster-body')?.scrollTo?.(0, 0);
    $('roster-screen-title')?.focus?.();
  }

  function showOverview() {
    showScreen('overview', 'イベント・受付');
  }

  function showDetail(panel = 'responses') {
    const rec = currentRecord();
    if (!rec) return showOverview();
    detailPanel = panel;
    showScreen('workspace', rec.roster.title);
    if (panel === 'share') return refreshOnlineLinkStatus(rec);
  }

  function openRecord(id) {
    if (!ensureStore()[id]) return;
    if (activeRosterId !== id) {
      stopCameraScanner();
      pendingDuplicates = [];
      $('roster-decrypted-box')?.classList.add('hidden');
      $('roster-search').value = '';
      $('roster-filter-status').value = 'all';
      $('roster-filters').open = false;
      $('roster-invite-renew').open = false;
      $('roster-refresh-status').textContent = '';
      $('roster-share-status').textContent = '';
    }
    activeRosterId = id;
    showDetail();
    if (currentRecord()?.invitation?.mode === 'online') void refreshResponses(currentRecord(), true);
  }

  function savedTemplates() {
    return state.procedureTemplates ??= [];
  }

  function showTemplates(fromEvent = false) {
    templatesReturnToEvent = fromEvent;
    showScreen('templates', 'テンプレートを管理');
  }

  function renderTemplates() {
    $('roster-template-list').replaceChildren(...savedTemplates().map(({ title, version, source }) =>
      listButton(title, `版 ${version}`, async () => {
        await previewProcedure(() => source);
      })));
    $('roster-template-empty').hidden = savedTemplates().length > 0;
  }

  function showEventStep(step) {
    for (const part of ['template', 'details', 'review']) {
      $(`event-${part}-step`).classList.toggle('hidden', step !== part);
    }
    $('roster-body')?.scrollTo?.(0, 0);
    if (step === 'details') $('event-title')?.focus?.();
    if (step === 'review') $('event-review-title')?.focus?.();
  }

  function showNewEvent() {
    ++eventReading;
    eventDraft = null;
    showEventError('details');
    showEventError('review');
    const items = [
      ...EVENT_TEMPLATES.map(({ id, title }) => listButton(title, '', () => loadEventTemplate(async () => {
        const response = await fetch(`../app/${id}.procedure.md`);
        if (!response.ok) throw new Error('テンプレートを読み込めませんでした。もう一度選んでください。');
        return response.text();
      }))),
      ...savedTemplates().map(({ title, version, source }) => listButton(title, `版 ${version}`, () =>
        loadEventTemplate(() => source))),
    ];
    $('event-template-choices').replaceChildren(...items);
    showScreen('new', 'イベント・受付を作る');
    showEventStep('template');
  }

  function showEventError(step, message) {
    const error = $(`event-${step}-error`);
    error.textContent = message || '';
    error.hidden = !message;
  }

  async function loadEventTemplate(loadSource) {
    const reading = ++eventReading;
    const identity = state.identity;
    try {
      const source = await loadSource();
      if (reading !== eventReading || screen !== 'new' || state.identity !== identity) return;
      const template = parseProcedureTemplateMarkdown(source);
      const blocked = intakeBlock(template, null, { allowMissingRoleKeys: true });
      if (blocked) throw new Error(blocked);
      editNewEvent(source, template);
    } catch (error) {
      if (reading === eventReading && screen === 'new' && state.identity === identity) toast(error.message, 'err');
    }
  }

  function editNewEvent(source, template, previous = null) {
    const info = previous?.eventInfo;
    eventDraft = {
      identity: state.identity,
      source,
      template,
      fields: structuredClone(template.intake_fields),
      rosterId: previous?.roster.roster_id ?? `rst_${crypto.randomUUID()}`,
    };
    $('event-title').value = info ? template.title : '';
    $('event-when').value = info?.when || '';
    $('event-where').value = info?.where || '';
    $('event-overview').value = info?.overview ?? template.applicant_guide?.overview ?? '';
    $('event-question-editor').open = false;
    $('btn-event-change-template').hidden = Boolean(previous);
    $('event-template-name').textContent = info?.templateTitle ?? template.title;
    renderEventQuestions();
    showEventError('details');
    showScreen('new', previous ? '下書きを編集' : 'イベント・受付を作る');
    showEventStep('details');
  }

  function renderEventQuestions() {
    const fields = eventDraft.fields;
    $('event-questions').replaceChildren(...fields.map((field, index) => {
      const row = document.createElement('li');
      const input = document.createElement('input');
      input.type = 'text';
      input.value = field.label;
      input.maxLength = 80;
      input.setAttribute('aria-label', `質問 ${index + 1} の名前`);
      input.addEventListener('input', () => { field.label = input.value; });
      const required = document.createElement('label');
      required.className = 'roster-check';
      const checkbox = document.createElement('input');
      checkbox.type = 'checkbox';
      checkbox.checked = field.required;
      checkbox.addEventListener('change', () => { field.required = checkbox.checked; });
      required.append(checkbox, ' 必須');
      const remove = document.createElement('button');
      remove.type = 'button';
      remove.className = 'btn small-btn';
      remove.textContent = '削除';
      remove.setAttribute('aria-label', `質問 ${index + 1} を削除`);
      remove.disabled = fields.length === 1;
      remove.addEventListener('click', () => {
        fields.splice(index, 1);
        renderEventQuestions();
      });
      row.append(input, required, remove);
      return row;
    }));
    $('btn-event-add-question').disabled = fields.length >= SPOT_V2_MAX_FIELDS;
  }

  function readEventDetails() {
    const draft = eventDraft;
    if (!draft || draft.identity !== state.identity || !state.identity) throw new Error('受付を開き直してください。');
    const title = $('event-title').value.trim();
    if (!title) throw new Error('イベント・受付名を入力してください。');
    const when = $('event-when').value.trim();
    const where = $('event-where').value.trim();
    const overview = $('event-overview').value.trim();
    const guidance = { ...draft.template.applicant_guide };
    const introduction = [overview, when && `日時 ${when}`, where && `場所 ${where}`].filter(Boolean).join('\n');
    if (introduction.length > 240) throw new Error('案内・日時・場所を合わせて240文字以内にしてください。');
    if (introduction) guidance.overview = introduction;
    else delete guidance.overview;
    const fields = draft.fields.map((field) => {
      const copy = { ...field, label: field.label.trim() };
      validateRosterFieldDefinition(copy);
      return copy;
    });
    const template = { ...draft.template, title, intake_fields: fields, applicant_guide: validateProcedureGuidance(guidance) };
    return {
      ...createProcedureRecord(draft.source, template, draft.identity, draft.rosterId),
      eventInfo: { when, where, overview, templateTitle: $('event-template-name').textContent },
    };
  }

  $('event-details-step')?.addEventListener('submit', (e) => {
    e.preventDefault();
    try {
      const record = readEventDetails();
      const heading = document.createElement('h4');
      heading.textContent = record.roster.title;
      const details = document.createElement('p');
      details.textContent = [record.eventInfo.when, record.eventInfo.where].filter(Boolean).join(' · ');
      details.hidden = !details.textContent;
      const preview = renderApplicantPreview(record.procedure.form);
      preview.open = true;
      $('event-review-content').replaceChildren(heading, details, preview);
      showEventError('review');
      showEventStep('review');
    } catch (error) {
      showEventError('details', error.message);
    }
  });

  async function saveEvent(publish) {
    if (procedureSaving) return;
    procedureSaving = true;
    const draft = eventDraft;
    for (const button of ['btn-event-publish', 'btn-event-save-draft', 'btn-event-edit']) $(button).disabled = true;
    showEventError('review');
    try {
      const record = readEventDetails();
      await saveProcedureRecord(record);
      if (state.identity !== draft.identity) return;
      if (screen === 'new' && eventDraft === draft) {
        activeRosterId = record.roster.roster_id;
        pendingDuplicates = [];
        $('roster-refresh-status').textContent = '';
        $('roster-share-status').textContent = '';
        eventDraft = null;
        showDetail(publish ? 'share' : 'responses');
      } else {
        renderRosterView();
      }
      if (publish) await publishRecord(record);
    } catch (error) {
      if (screen === 'new' && eventDraft === draft) showEventError('review', error.message);
      else if (state.identity === draft?.identity) toast(error.message, 'err');
    } finally {
      procedureSaving = false;
      for (const button of ['btn-event-publish', 'btn-event-save-draft', 'btn-event-edit']) $(button).disabled = false;
    }
  }

  $('btn-event-add-question')?.addEventListener('click', () => {
    if (!eventDraft || eventDraft.fields.length >= SPOT_V2_MAX_FIELDS) return;
    eventDraft.fields.push({
      id: `question_${crypto.randomUUID().replaceAll('-', '').slice(0, 16)}`,
      label: '', type: 'text', required: false, sensitivity: 'general',
    });
    renderEventQuestions();
    $('event-questions').lastElementChild?.querySelector('input')?.focus();
  });
  $('btn-event-change-template')?.addEventListener('click', showNewEvent);
  $('btn-event-edit')?.addEventListener('click', () => showEventStep('details'));
  $('btn-event-save-draft')?.addEventListener('click', () => saveEvent(false));
  $('btn-event-publish')?.addEventListener('click', () => saveEvent(true));

  function renderSummary(roster, entries) {
    const grid = $('roster-summary-grid');
    if (!grid) return;
    const s = summarizeRoster(roster, entries);
    const hq = generateShelterSituationReport(roster, entries);
    const items = [
      ['総登録数', String(s.total_entries)],
      ['在籍・入所中', String(s.active_entries)],
      ['推計人数計', String(hq.estimated_headcount)],
      ['世帯数', String(s.distinct_households)],
      ['要配慮・機微', String(Math.max(hq.needs_assistance_count, s.entries_with_restricted_data))],
      ['打刻合計', String(s.total_checkins)],
    ];
    grid.replaceChildren(...items.map(([label, value]) => {
      const card = document.createElement('div');
      card.className = 'roster-kpi';
      const valEl = document.createElement('strong');
      valEl.textContent = value;
      const lblEl = document.createElement('span');
      lblEl.className = 'small muted';
      lblEl.textContent = label;
      card.append(valEl, lblEl);
      return card;
    }));
  }

  function renderHqReport(roster, entries) {
    const box = $('roster-hq-report');
    if (!box) return;
    const report = generateShelterSituationReport(roster, entries);
    /** @type {Array<[string, Record<string, number>]>} */
    const sections = [
      ['避難区分別', report.by_shelter_type],
      ['要配慮内訳', report.by_assistance_category],
      ['安否公開同意', report.by_safety_disclosure],
      ['配給ラウンド別', report.by_supply_round],
    ];
    box.replaceChildren(...sections.map(([heading, map]) => {
      const col = document.createElement('div');
      col.className = 'roster-hq-col';
      const h = document.createElement('strong');
      h.textContent = heading;
      col.append(h);
      const kv = Object.entries(map);
      if (kv.length === 0) {
        const p = document.createElement('div');
        p.className = 'muted';
        p.textContent = 'データなし';
        col.append(p);
      } else {
        for (const [k, v] of kv) {
          const line = document.createElement('div');
          line.textContent = `${k}: ${v} 件`;
          col.append(line);
        }
      }
      return col;
    }));
  }

  function renderDuplicateBanner(rec) {
    const banner = $('roster-dup-alert');
    if (!banner) return;
    if (pendingDuplicates.length === 0) {
      banner.classList.add('hidden');
      banner.replaceChildren();
      return;
    }
    banner.classList.remove('hidden');
    const title = document.createElement('strong');
    title.textContent = `⚠ 重複候補を ${pendingDuplicates.length} 件検知しました:`;
    const list = document.createElement('div');
    list.className = 'roster-dup-list';
    for (const dup of pendingDuplicates) {
      const row = document.createElement('div');
      row.className = 'roster-dup-item';
      const txt = document.createElement('span');
      txt.textContent = `${dup.label}（既存行 ${dup.targetEntryId} と重複候補）`;
      const mergeBtn = document.createElement('button');
      mergeBtn.type = 'button';
      mergeBtn.className = 'btn small-btn';
      mergeBtn.textContent = '既存行へ統合';
      mergeBtn.addEventListener('click', async () => {
        if (!state.identity?.signing) return;
        const ev = await createSignedRosterEvent({
          rosterId: rec.roster.roster_id,
          entryId: dup.sourceEntryId,
          actorSigning: state.identity.signing,
          body: { kind: 'entry.merged', target_entry_id: dup.targetEntryId },
        });
        rec.events = mergeRosterEvents(rec.events, [ev]);
        pendingDuplicates = pendingDuplicates.filter((d) => d.sourceEntryId !== dup.sourceEntryId);
        saveState();
        renderRosterView();
        toast(`${dup.sourceEntryId} を ${dup.targetEntryId} へ統合しました`);
      });
      const keepBtn = document.createElement('button');
      keepBtn.type = 'button';
      keepBtn.className = 'btn small-btn';
      keepBtn.textContent = '別世帯として維持';
      keepBtn.addEventListener('click', () => {
        pendingDuplicates = pendingDuplicates.filter((d) => d.sourceEntryId !== dup.sourceEntryId);
        renderDuplicateBanner(rec);
      });
      row.append(txt, mergeBtn, keepBtn);
      list.append(row);
    }
    banner.replaceChildren(title, list);
  }

  async function recordDecision(rec, entry, body, replace = null) {
    const identity = state.identity;
    return withRosterWrite(rec, async () => {
      const entries = materializeRosterEntries(rec.roster, rec.events);
      const current = entries.find(e => e.entry_id === entry.entry_id);
      if (!identity?.signing || currentRecord() !== rec || !current || current.status === 'removed'
        || current.updated_at !== entry.updated_at || current.status !== entry.status) {
        throw new Error('回答が更新されました。一覧から確認し直してください。');
      }
      const sign = (target, decision) => createSignedRosterEvent({
        rosterId: rec.roster.roster_id, entryId: target.entry_id, actorSigning: identity.signing,
        hlc: Math.max(Date.now(), target.updated_at + 1), body: decision,
      });
      const events = [];
      if (replace) {
        const review = reviewIndex(rec, entries).get(entry.entry_id);
        const original = review.original;
        if (!original?.request || original.request.event_id !== review.reference
          || original.entry.entry_id !== replace.entry_id || original.entry.updated_at !== replace.updated_at) {
          throw new Error('差戻しの状態が変わりました。元の回答を確認してください。');
        }
        events.push(await sign(original.entry, {
          kind: 'entry.removed', reason: '再提出を受理して差し替え', replaced_by_entry_id: entry.entry_id,
        }));
        body = { ...body, replaces_entry_id: original.entry.entry_id };
      }
      const event = await sign(current, body);
      // The previous answer must remain active if persisting the acceptance fails.
      await appendRosterEvents(rec, identity, [...events, event]);
      return event;
    });
  }

  const reviewDialog = $('modal-review-fields');
  let reviewTarget = null;
  reviewDialog?.addEventListener('close', () => {
    if (reviewDialog.open) return;
    reviewTarget = null;
    $('review-fields-inputs').replaceChildren();
    $('review-fields-entry').textContent = '';
    $('review-fields-status').textContent = '';
  });

  function editableReviewFields(rec, identity) {
    if (rec.roster.owner_anchor_did !== identity?.did) return [];
    return (rec.procedure?.template.review_fields || []).filter(field =>
      field.sensitivity !== 'restricted' || field.allowed_roles?.some(role =>
        rec.roster.staff_roles?.[role]?.includes(identity.did)));
  }

  function showReviewFields(rec, entry) {
    if (reviewDialog.open) return;
    const fields = editableReviewFields(rec, state.identity);
    const previous = Object.hasOwn(rec.reviewValues || {}, entry.entry_id)
      ? rec.reviewValues[entry.entry_id] : undefined;
    reviewTarget = { rec, entry, fields, previous, identity: state.identity };
    const container = $('review-fields-inputs');
    const render = (field, value) => {
      const control = renderFieldControl(field, true, { prefix: 'staff-review-', value, explicitBoolean: true });
      if (isRosterFileValue(value)) {
        const download = document.createElement('button');
        download.type = 'button';
        download.className = 'btn small-btn';
        download.textContent = `保存済みの「${value.name}」をダウンロード`;
        download.addEventListener('click', () => downloadRosterAttachment(value).catch(error => toast(error.message, 'err')));
        const clear = document.createElement('button');
        clear.type = 'button';
        clear.className = 'btn small-btn';
        clear.textContent = '添付を取り消す';
        clear.addEventListener('click', () => control.replaceWith(render(field)));
        control.append(download, clear);
      }
      return control;
    };
    container.replaceChildren(...fields.map(field => render(field, Object.hasOwn(previous || {}, field.id) ? previous[field.id] : undefined)));
    $('review-fields-entry').textContent = entryLabel(entry);
    $('review-fields-status').textContent = '';
    reviewDialog.showModal();
  }

  $('form-review-fields')?.addEventListener('submit', async event => {
    event.preventDefault();
    const target = reviewTarget;
    const button = $('btn-save-review-fields');
    if (!target || button.disabled) return;
    const { rec, entry, fields, previous, identity } = target;
    const status = $('review-fields-status');
    const container = $('review-fields-inputs');
    button.disabled = true;
    try {
      const updated = new Map(Object.entries(previous || {}));
      for (const field of fields) {
        const input = container.querySelector(`#staff-review-${field.id}`);
        const raw = readFieldControl(container, field, 'staff-review-');
        if (field.type === 'file' && input?._fileNotReady) {
          throw new Error(`「${field.label}」のファイルの状態を確認してください。`);
        }
        const value = checkedFieldAnswer(field, raw);
        if (value === undefined) updated.delete(field.id);
        else updated.set(field.id, value);
      }
      await withRosterWrite(rec, async () => {
        const current = materializeRosterEntries(rec.roster, rec.events || []).find(e => e.entry_id === entry.entry_id);
        if (state.identity !== identity || currentRecord() !== rec || !current || current.status === 'removed'
          || current.updated_at !== entry.updated_at || (Object.hasOwn(rec.reviewValues || {}, entry.entry_id)
            ? rec.reviewValues[entry.entry_id] : undefined) !== previous
          || fields.some(field => !editableReviewFields(rec, identity).includes(field))) {
          throw new Error('回答が更新されました。一覧から確認し直してください。');
        }
        const oldValues = rec.reviewValues;
        rec.reviewValues = { ...oldValues, [entry.entry_id]: Object.fromEntries(updated) };
        try {
          await saveState({ reportError: false });
        } catch (error) {
          rec.reviewValues = oldValues;
          throw error;
        }
      });
      if (reviewTarget === target) reviewDialog.close();
      renderRosterView();
      toast('審査項目を保存しました');
    } catch (error) {
      if (reviewTarget === target) status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  let correction = null;
  function showCorrection(rec, entry, request) {
    const modal = $('modal-correction');
    correction = { rec, entry, request };
    $('correction-entry').textContent = entryLabel(entry);
    $('correction-reason').value = request?.body.reason || '';
    $('correction-reason').readOnly = Boolean(request);
    $('correction-share').hidden = !request;
    $('correction-url').value = request
      ? new URL(`${ONLINE_FORM_PAGE}#${rec.invitation.id}~${request.event_id}`, location.href).href : '';
    $('btn-save-correction').hidden = Boolean(request);
    $('btn-save-correction').disabled = false;
    $('correction-status').textContent = '';
    if (!modal.open) modal.showModal();
  }

  $('modal-correction')?.addEventListener('close', () => {
    correction = null;
    $('form-correction').reset();
    $('correction-entry').textContent = '';
  });
  $('form-correction')?.addEventListener('submit', async (event) => {
    event.preventDefault();
    const target = correction;
    const button = $('btn-save-correction');
    if (!target || target.request || button.disabled) return;
    const reason = $('correction-reason').value.trim();
    if (!reason) {
      $('correction-status').textContent = '差戻し理由を入力してください。';
      return;
    }
    button.disabled = true;
    try {
      const request = await recordDecision(target.rec, target.entry, {
        kind: 'entry.status_changed', status: 'temporarily_away', correction_requested: true, reason,
      });
      if (correction === target) showCorrection(target.rec, target.entry, request);
    } catch (error) {
      if (correction === target) {
        $('correction-status').textContent = error.message;
        button.disabled = false;
      }
    } finally {
      renderRosterView();
    }
  });
  $('btn-copy-correction')?.addEventListener('click', async () => {
    const url = $('correction-url');
    try {
      await navigator.clipboard.writeText(url.value);
      $('correction-status').textContent = '再提出用リンクをコピーしました。';
    } catch {
      url.select();
      $('correction-status').textContent = '選択したリンクをコピーしてください。';
    }
  });

  function renderReview(review, main, actions, rec) {
    const { entry, history, reference, original, request } = review;
    const open = reference && original?.request?.event_id === reference;
    const accepted = entry.status === 'checked_out' && history.some(ev => ev.body.replaces_entry_id);
    if (request || reference) {
      const note = document.createElement('div');
      note.className = 'small';
      note.textContent = request ? '差戻し中' : accepted ? '再提出を受理済み'
        : open ? `再提出候補 · 元の回答 ${entryLabel(original.entry)} と照合してください`
        : '再提出用リンクからの回答 · 対応する差戻しが終了または不明です。個別に照合してください。';
      main.append(note);
    }
    const details = document.createElement('details');
    details.className = 'review-history small';
    const summary = document.createElement('summary');
    summary.textContent = '審査履歴';
    details.append(summary);
    const line = (time, text) => {
      const item = document.createElement('p');
      item.textContent = `${new Date(time).toLocaleString('ja-JP')}　${text}`;
      details.append(item);
    };
    line(entry.created_at, `提出　${entry.entry_id}`);
    for (const { hlc, body } of history) {
      const status = body.kind === 'entry.removed' ? 'removed' : body.status;
      const label = body.correction_requested ? '差戻し' : new Map(PROCEDURE_STATUS_OPTIONS).get(status);
      const related = body.replaces_entry_id || body.replaced_by_entry_id;
      line(hlc, [label, body.reason, related].filter(Boolean).join('　'));
    }
    main.append(details);
    if (['removed', 'checked_out'].includes(entry.status) || open) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn small-btn';
    button.textContent = request ? '再提出用リンク' : '差戻し';
    button.addEventListener('click', () => showCorrection(rec, entry, request));
    actions.append(button);
  }

  function procedureCredential(rec, entry) {
    const templateId = rec.procedure?.template.credential?.template_id;
    return entry.issued_credentials.find(c => c.status === 'active' && c.template_id === templateId && c.format === 'dc+sd-jwt');
  }

  function downloadProcedureCredential(artifact) {
    downloadText(`${artifact.credential_id}.json`, JSON.stringify(artifact, null, 2), 'application/json;charset=utf-8');
  }

  async function issueProcedureCredential(rec, entry) {
    const identity = state.identity;
    const { template } = rec.procedure;
    return withRosterWrite(rec, async () => {
      const entries = materializeRosterEntries(rec.roster, rec.events || []);
      const current = entries.find(row => row.entry_id === entry.entry_id);
      if (state.identity !== identity || currentRecord() !== rec || identity?.did !== rec.roster.owner_anchor_did
        || !current || current.updated_at !== entry.updated_at || procedureCredential(rec, current)) {
        throw new Error('回答が更新されました。一覧から確認し直してください。');
      }
      const blocked = intakeBlock(template, rec);
      if (blocked) throw new Error(blocked);
      const values = rec.reviewValues || {};
      const reviewed = prepareProcedureSdJwtEntry(template, current,
        Object.hasOwn(values, current.entry_id) ? values[current.entry_id] : undefined);
      const holderDid = current.reply_target?.did;
      if (!holderDid?.startsWith('did:jwk:') || holderDid === identity.did) {
        throw new Error('申請者の返信先 DID を確認できないため発行できません。');
      }
      const holderPublicJwk = publicJwkFromDidJwk(holderDid);
      const claims = template.credential.claims.flatMap(({ name, source_field, selective_disclosure }) =>
        Object.hasOwn(reviewed.general_values, source_field)
          ? [`${name}　${JSON.stringify(reviewed.general_values[source_field])}${selective_disclosure ? '' : '（常時開示）'}`] : []);
      if (!window.confirm([
        '返信先 DID が申請者のものであることと、証明書の記載内容を確認してください。',
        '「常時開示」の項目は提示時に常に表示されます。', holderDid, ...claims, 'この内容で SD-JWT を発行しますか？',
      ].join('\n'))) return;

      const signer = createLocalWebCryptoSdJwtSigner(identity.did, identity.signing.privateJwk);
      const lastStatusIndex = entries.reduce((highest, row) => row.issued_credentials.reduce(
        (max, credential) => Math.max(max, credential.status_list_index ?? -1), highest), -1);
      const signed = await issueSdJwtFromRosterEntry(signer, {
        roster: rec.roster,
        entry: reviewed,
        templateId: template.credential.template_id,
        holderPublicJwk,
        statusListIndex: lastStatusIndex + 1,
        alwaysDisclosedClaims: template.credential.claims.filter(claim => !claim.selective_disclosure).map(claim => claim.name),
      });
      const event = await createSignedRosterEvent({
        rosterId: rec.roster.roster_id,
        entryId: current.entry_id,
        actorSigning: identity.signing,
        hlc: Math.max(Date.now(), current.updated_at + 1),
        body: { kind: 'entry.credential_issued', credential: signed.credentialRef },
      });
      // The encrypted vault keeps the signed artifact for download after a reload.
      const previous = rec.procedureCredentials;
      const artifact = {
        entry_id: current.entry_id,
        format: 'dc+sd-jwt',
        credential_id: signed.credentialId,
        sd_jwt: signed.sdJwtCompact,
      };
      rec.procedureCredentials = { ...previous, [signed.credentialId]: artifact };
      try {
        await appendRosterEvents(rec, identity, [event]);
      } catch (error) {
        rec.procedureCredentials = previous;
        throw error;
      }
      renderRosterView();
      toast('SD-JWT を発行しました。回答一覧から保存できます。');
    });
  }

  function renderProcedureCredentialAction(rec, entry, actions) {
    const template = rec.procedure?.template;
    if (!template?.credential?.sd_jwt || !template.credential.formats.includes('dc+sd-jwt')
      || rec.roster.owner_anchor_did !== state.identity?.did || entry.status === 'removed'
      || template.workflow.auto_revoke_on_statuses.includes(entry.status)) return;
    const issued = procedureCredential(rec, entry);
    const artifacts = rec.procedureCredentials || {};
    const artifact = issued && Object.hasOwn(artifacts, issued.credential_id) && artifacts[issued.credential_id];
    if (issued && !artifact) return;
    if (!issued && (!template.workflow.issue_allowed_statuses.includes(entry.status) || intakeBlock(template, rec))) return;
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'btn small-btn';
    button.textContent = artifact ? '発行済み SD-JWT を保存' : 'SD-JWT を発行';
    button.addEventListener('click', async () => {
      if (artifact) return downloadProcedureCredential(artifact);
      button.disabled = true;
      try {
        await issueProcedureCredential(rec, entry);
      } catch (error) {
        toast(error.message, 'err');
      } finally {
        button.disabled = false;
      }
    });
    actions.append(button);
  }

  async function downloadRosterAttachment(value) {
    let bytes;
    let safety;
    if (isRosterBlobFileValue(value)) {
      if (!state.identity?.signing || !state.identity?.manifest?.relays?.length) {
        throw new Error('暗号化添付Blobを復号・取得するにはアカウントのリレー設定が必要です');
      }
      const downloaded = await downloadSpotAttachmentBlob(
        state.identity.manifest.relays,
        value,
        {
          rootPrivateJwk: state.identity.signing.privateJwk,
          rootPublicJwk: state.identity.signing.publicJwk,
        },
      );
      bytes = downloaded.bytes;
      safety = downloaded.safety;
    } else {
      bytes = base64UrlDecode(value.data_b64u);
      const actualHash = await sha256Hex(bytes);
      if (actualHash !== value.sha256) {
        throw new Error('ファイルの整合性（SHA-256）検証に失敗しました');
      }
      safety = assessAttachmentSafety({
        filename: value.name,
        declaredMimeType: value.mime_type,
        headBytes: bytes.subarray(0, Math.min(bytes.byteLength, 512)),
      });
      if (safety.risk === 'high') {
        throw new Error(`高リスクファイルのため保存をブロックしました (${safety.reasons.join(', ')})`);
      }
    }
    const blob = new Blob([bytes], { type: 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = safety.sanitizedFilename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(`「${safety.sanitizedFilename}」を復号・検証して保存しました`);
  }

  function renderEntries(rec, entries) {
    const tbody = $('roster-entries-tbody');
    if (!tbody) return;
    const statusFilter = $('roster-filter-status')?.value || 'all';
    const query = ($('roster-search')?.value || '').trim().toLowerCase();
    const currentRound = ($('roster-supply-round')?.value || 'supply:配給1回目').trim();

    const visible = entries.filter((entry) => {
      if (statusFilter === 'all' && entry.status === 'removed') return false;
      if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
      if (query) {
        const hay = [
          entry.entry_id,
          entry.household_id || '',
          ...Object.values(entry.general_values).map((v) => Array.isArray(v) ? JSON.stringify(v) : String(v)),
        ].join(' ').toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    if (visible.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = rec.procedure ? 4 : 6;
      td.className = 'muted small';
      td.textContent = rec.procedure
        ? '表示する回答はありません。'
        : '表示する名簿データがありません。招待 QR・カメラ連続スキャン・スタッフ代理登録から登載してください。';
      tr.append(td);
      tbody.replaceChildren(tr);
      return;
    }

    const reviews = getStatusOptions(rec) === PROCEDURE_STATUS_OPTIONS && rec.invitation?.mode === 'online'
      ? reviewIndex(rec, entries) : null;
    const rows = visible.map((entry) => {
      const review = reviews?.get(entry.entry_id);
      const tr = document.createElement('tr');

      // Primary fields cell
      const tdMain = document.createElement('td');
      const primaryName = entry.general_values.full_name || entry.general_values.name || entry.entry_id;
      const title = document.createElement('strong');
      title.textContent = String(primaryName);
      const subParts = rec.procedure ? rec.roster.fields.flatMap((field) => {
        const value = entry.general_values[field.id];
        if (value === undefined || (['full_name', 'name'].includes(field.id) && value === primaryName)) return [];
        const fileLabel = (f) => isRosterCredentialAttachmentValue(f) ? (f.label || f.format) : f.name;
        const formatted = isRosterCredentialAttachmentValue(value)
          ? `🪪 ${fileLabel(value)}`
          : isRosterAnyFileValue(value)
            ? `📎 ${fileLabel(value)}`
            : isRosterFileListValue(value)
              ? `📎 ${value.length}件 (${value.map(fileLabel).join(', ')})`
              : isRosterGroupValue(value)
                ? `${value.length}件`
                : Array.isArray(value)
                  ? value.join('、')
                  : value;
        return [`${field.label} ${formatted}`];
      }) : [
        entry.general_values.shelter_type,
        entry.general_values.zone_or_room,
        entry.general_values.household_size ? `${entry.general_values.household_size}人` : '',
        entry.general_values.organization,
        entry.general_values.department,
      ].filter(Boolean).map(String);
      const sub = document.createElement('div');
      sub.className = 'small muted';
      sub.textContent = subParts.join(' / ') || (rec.procedure ? '' : entry.entry_id);
      sub.hidden = !sub.textContent;
      tdMain.append(title, sub);

      // Status select cell
      const tdStatus = document.createElement('td');
      const statusSel = document.createElement('select');
      statusSel.className = 'ai-select roster-status-select';
      statusSel.disabled = entry.status === 'removed';
      for (const [val, lbl] of getStatusOptions(rec)) {
        const o = document.createElement('option');
        o.value = val;
        o.textContent = lbl;
        statusSel.append(o);
      }
      statusSel.value = entry.status;
      statusSel.addEventListener('change', async () => {
        const nextStatus = statusSel.value;
        const identity = state.identity;
        if (!identity?.signing) return;
        statusSel.disabled = true;
        try {
          const replace = nextStatus === 'checked_out' && review?.original?.request
            && review.original.request.event_id === review.reference ? review.original.entry : null;
          if (replace && !window.confirm(
            `再提出者と元の回答を照合しましたか？リンクだけでは本人確認できません。\n元の回答　${entryLabel(replace)}\n再提出　${entryLabel(entry)}\n再提出を受理し、元の回答を取り消します。取り消しは元に戻せません。履歴は残ります。`
          )) return;
          await recordDecision(rec, entry, nextStatus === 'removed'
            ? { kind: 'entry.removed', reason: '管理者による抹消' }
            : { kind: 'entry.status_changed', status: nextStatus }, replace);
          const label = new Map(getStatusOptions(rec)).get(nextStatus);
          toast(`ステータスを「${label}」に更新しました`);
        } catch (error) {
          toast(error.message, 'err');
        } finally {
          renderRosterView();
        }
      });
      tdStatus.append(statusSel);

      // Trust level + Safety disclosure cell
      const tdTrust = document.createElement('td');
      tdTrust.className = 'roster-verification-column';
      const trustBadge = document.createElement('span');
      trustBadge.className = `roster-pill trust-${entry.trust_level}`;
      const baseTrustLabel = TRUST_LABEL[entry.trust_level] || entry.trust_level;
      trustBadge.textContent = entry.trust_level === 'vc_attested' && entry.vc_attested_fields?.length
        ? `${baseTrustLabel} (${entry.vc_attested_fields.length}項目)`
        : baseTrustLabel;
      tdTrust.append(trustBadge);
      const consent = entry.general_values.consent_safety_disclosure;
      if (consent) {
        const cBadge = document.createElement('div');
        cBadge.className = consent === SAFETY_DISCLOSURE_PROTECTED
          ? 'roster-pill consent-protected'
          : consent === SAFETY_DISCLOSURE_ALLOW
            ? 'roster-pill consent-allow'
            : 'roster-pill';
        cBadge.textContent = consent === SAFETY_DISCLOSURE_PROTECTED
          ? '🛡 支援措置（厳格非公開）'
          : consent === SAFETY_DISCLOSURE_ALLOW
            ? '安否公開可'
            : '安否非公開';
        tdTrust.append(cBadge);
      }

      // Household & restricted cell
      const tdMeta = document.createElement('td');
      const metaText = [];
      if (entry.household_id) metaText.push(`世帯: ${entry.household_id}`);
      const restrictedRoles = Object.keys(entry.restricted_envelopes || {});
      if (restrictedRoles.length > 0) metaText.push(`🔒 ${restrictedRoles.join(',')}`);
      if (entry.reply_target?.did) metaText.push('↩ 返信可');
      tdMeta.className = 'small roster-sensitive-column';
      tdMeta.textContent = metaText.join(' / ') || '—';

      // Checkins cell (highlights whether current supply round is already distributed)
      const tdCheckin = document.createElement('td');
      tdCheckin.className = 'small';
      const receivedCurrent = currentRound && hasReceivedSupplyRound(entry, currentRound);
      tdCheckin.textContent = `${entry.checkins.length} 回${receivedCurrent ? '（配給済）' : ''}`;

      // Actions cell
      const tdAct = document.createElement('td');
      const actWrap = document.createElement('div');
      actWrap.className = 'btn-row';
      if (review) renderReview(review, tdMain, actWrap, rec);
      if (entry.status !== 'removed' && editableReviewFields(rec, state.identity).length) {
        const button = document.createElement('button');
        button.type = 'button';
        button.className = 'btn small-btn';
        button.textContent = '審査項目を編集';
        button.addEventListener('click', () => showReviewFields(rec, entry));
        actWrap.append(button);
      }

      renderProcedureCredentialAction(rec, entry, actWrap);

      if (!rec.procedure) {
        const btnSupply = document.createElement('button');
        btnSupply.type = 'button';
        btnSupply.className = 'btn small-btn';
        btnSupply.textContent = receivedCurrent ? '✓配給済' : '+配給打刻';
        btnSupply.disabled = entry.status === 'removed' || receivedCurrent;
        btnSupply.addEventListener('click', async () => {
          if (!state.identity?.signing) return;
          const roundId = ($('roster-supply-round')?.value || 'supply:配給1回目').trim() || 'staff_checkin';
          if (hasReceivedSupplyRound(entry, roundId)) {
            toast(`「${roundId}」はすでに配給済みです（二重受給防止）`, 'err');
            return;
          }
          const ev = await createSignedRosterEvent({
            rosterId: rec.roster.roster_id,
            entryId: entry.entry_id,
            actorSigning: state.identity.signing,
            body: {
              kind: 'entry.checkin',
              checkin: {
                checkin_id: `chk_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
                kind: roundId,
                recorded_at: Date.now(),
                actor_did: state.identity.did,
              },
            },
          });
          rec.events = mergeRosterEvents(rec.events, [ev]);
          saveState();
          renderRosterView();
          toast(`「${roundId}」を打刻しました`);
        });
        actWrap.append(btnSupply);
      }

      if (entry.reply_target?.did && typeof openChatWithDid === 'function') {
        const btnReply = document.createElement('button');
        btnReply.type = 'button';
        btnReply.className = 'btn primary small-btn';
        btnReply.textContent = '💬 補正・連絡';
        btnReply.title = '申請者とE2EEチャットを開いて補正や追加確認を依頼します';
        btnReply.addEventListener('click', () => {
          openChatWithDid(entry.reply_target.did, String(primaryName)).catch((err) => toast(err.message, 'err'));
        });
        actWrap.append(btnReply);
      }

      for (const field of rec.roster.fields) {
        const val = entry.general_values[field.id];
        const files = isRosterFileListValue(val) ? val : isRosterAnyFileValue(val) ? [val] : [];
        for (const fileItem of files) {
          if (isRosterCredentialAttachmentValue(fileItem)) {
            const badge = document.createElement('span');
            badge.className = 'pill small';
            badge.textContent = `🪪 ${fileItem.label || fileItem.format}`;
            badge.title = `開示済みクレーム: ${Object.keys(fileItem.disclosed_claims || {}).join(', ')}`;
            actWrap.append(badge);
            continue;
          }
          const btnDl = document.createElement('button');
          btnDl.type = 'button';
          btnDl.className = 'btn small-btn';
          btnDl.textContent = `${isRosterBlobFileValue(fileItem) ? '🔐' : '📎'} ${fileItem.name}`;
          btnDl.title = isRosterBlobFileValue(fileItem)
            ? 'E2EE暗号化Blobを取得・復号し SHA-256 と安全性を検証して保存'
            : 'SHA-256 と安全性を検証して保存';
          btnDl.addEventListener('click', async () => {
            try {
              await downloadRosterAttachment(fileItem);
            } catch (err) {
              toast(err.message || 'ファイルの保存に失敗しました', 'err');
            }
          });
          actWrap.append(btnDl);
        }
      }

      // Medical officer restricted field decryption button
      if (entry.restricted_envelopes?.medical_officer) {
        const btnMed = document.createElement('button');
        btnMed.type = 'button';
        btnMed.className = 'btn small-btn';
        btnMed.textContent = '🩺 復号';
        btnMed.addEventListener('click', async () => {
          if (!rec.medicalKey?.privateJwk || !state.identity?.did) {
            toast('救護班鍵（medical_officer）が設定されていません。「🩺 救護班鍵を有効化」を実行してください。', 'err');
            return;
          }
          try {
            const opened = await openRestrictedRosterFields({
              envelope: entry.restricted_envelopes.medical_officer,
              recipientPrivateJwk: rec.medicalKey.privateJwk,
              recipientDid: state.identity.did,
              expectedRosterId: rec.roster.roster_id,
              expectedEntryId: entry.entry_id,
            });
            const box = $('roster-decrypted-box');
            if (box) {
              const header = document.createElement('strong');
              header.textContent = `🩺 救護班限定情報（${primaryName} / 監査記録: ${new Date(opened.audit.opened_at).toLocaleTimeString()}）`;
              const body = document.createElement('div');
              body.className = 'small';
              body.textContent = String(opened.values.medical_notes || JSON.stringify(opened.values));
              const closeBtn = document.createElement('button');
              closeBtn.type = 'button';
              closeBtn.className = 'btn small-btn';
              closeBtn.textContent = '閉じる';
              closeBtn.addEventListener('click', () => { box.classList.add('hidden'); box.replaceChildren(); });
              box.replaceChildren(header, body, closeBtn);
              box.classList.remove('hidden');
            }
          } catch (err) {
            toast(err.message || '救護班鍵での復号に失敗しました', 'err');
          }
        });
        actWrap.append(btnMed);
      }

      // Printable PII-free EVAC1 Paper Pass QR button (shelter mode)
      const isShelterRow = (!rec.procedure && rec.roster.template_kind === 'evacuee')
        || rec.procedure?.template?.id === 'shelter-evacuee-bcp-v1';
      if (isShelterRow && entry.status !== 'removed') {
        const btnPass = document.createElement('button');
        btnPass.type = 'button';
        btnPass.className = 'btn small-btn';
        btnPass.textContent = '🪪 紙QR';
        btnPass.title = 'スマホ非所持者向けの PII なし簡易避難者証 QR を表示・印刷します';
        btnPass.addEventListener('click', () => {
          void showEvacueePassCard(rec, entry);
        });
        actWrap.append(btnPass);
      }

      tdAct.append(actWrap);
      tr.append(tdMain, tdStatus, tdTrust, tdMeta, tdCheckin, tdAct);
      if (rec.procedure && rec.procedure.template.id !== 'shelter-evacuee-bcp-v1') {
        tdCheckin.hidden = true;
      }
      return tr;
    });

    tbody.replaceChildren(...rows);
  }

  function renderInviteBox(rec) {
    const box = $('roster-invite-box');
    const tokenEl = $('roster-invite-token');
    if (!box || !tokenEl) return;
    if (!rec?.invitation) {
      box.classList.add('hidden');
      return;
    }
    box.classList.remove('hidden');
    const online = rec.invitation.mode === 'online';
    const qrWrap = $('roster-invite-qr-wrap');
    const printQr = $('btn-roster-print-qr');
    qrWrap.classList.add('hidden');
    printQr.classList.add('hidden');
    $('roster-invite-offline-details').hidden = online;
    tokenEl.value = rec.invitation.invitation || '';
    const organizerCode = $('roster-organizer-code');
    const organizerNote = organizerCode.parentElement;
    organizerNote.hidden = true;
    if (rec.procedure) {
      const invitation = rec.invitation;
      void spotOrganizerCode(invitation.form.receiverDid).then((code) => {
        if (currentRecord()?.invitation !== invitation) return;
        organizerCode.textContent = code;
        organizerNote.hidden = false;
      }).catch(() => {});
    }
    const relHref = online
      ? `${ONLINE_FORM_PAGE}#${rec.invitation.id}`
      : `../spot/#invite=${encodeURIComponent(rec.invitation.invitation)}`;
    const spotLink = $('link-roster-spot-open');
    if (spotLink) {
      spotLink.href = relHref;
    }
    let shareUrl = relHref;
    try {
      shareUrl = new URL(relHref, location.href).href;
    } catch {
      // keep relative href in non-browser test environments
    }
    const urlInput = $('roster-invite-url');
    if (urlInput) urlInput.value = shareUrl;
    const invitation = rec.invitation;
    const caption = $('roster-qr-caption');
    const canvas = $('roster-invite-qr');
    if (!canvas) return;
    import('../spot/qr.js').then(({ drawQrCode }) => {
      if (currentRecord()?.invitation !== invitation || detailPanel !== 'share') return;
      try {
        drawQrCode(canvas, shareUrl, 'Byte', online ? 'M' : 'L');
        if (caption) caption.textContent = online
          ? 'スマホのカメラで回答ページを開けます（通信が必要です）'
          : 'スマホの標準カメラで読み取ってそのまま回答できます';
      } catch {
        if (online) return;
        drawQrCode(canvas, invitation.invitation, 'Byte');
        if (caption) caption.textContent = '/spot/ のカメラ読取でスキャンできます';
      }
      qrWrap.classList.remove('hidden');
      printQr.classList.remove('hidden');
    }).catch(() => {});
  }

  function renderOnlineLinkStatus(rec) {
    const status = $('roster-link-status');
    const invitation = rec.invitation;
    status.hidden = invitation?.mode !== 'online';
    if (status.hidden) return;
    switch (linkChecks.get(invitation)) {
      case 'checking':
        status.textContent = 'リンクの有効期限を確認中…';
        break;
      case 'available':
        status.textContent = `リンク有効期限 ${LINK_EXPIRY_FORMAT.format(invitation.linkExpiresAt)}`;
        break;
      case 'missing':
        status.textContent = (invitation.linkExpiresAt ?? Infinity) <= Date.now()
          ? 'リンクの有効期限が切れています。' : '回答リンクがリレーに見つかりません。';
        break;
      default:
        status.textContent = 'リンクの有効期限を確認できません。';
    }
  }

  function renderEventStatus(rec) {
    $('roster-event-status').textContent = [eventStatus(rec), rec.eventInfo?.when, rec.eventInfo?.where].filter(Boolean).join(' · ');
  }

  async function refreshOnlineLinkStatus(rec) {
    const invitation = rec.invitation;
    if (invitation?.mode !== 'online' || linkChecks.get(invitation) === 'checking') return;
    const identity = state.identity;
    linkChecks.set(invitation, 'checking');
    if (screen === 'workspace' && currentRecord() === rec && detailPanel === 'share') renderOnlineLinkStatus(rec);
    const result = await getOnlineFormLinkStatus(invitation.form.relay, invitation.id)
      .catch(() => (/** @type {const} */ ({ status: 'unknown' })));
    if (state.identity !== identity || ensureStore()[rec.roster.roster_id] !== rec || rec.invitation !== invitation) return;
    if (result.status === 'available' && result.expiresAt !== null) {
      linkChecks.set(invitation, 'available');
      if (invitation.linkExpiresAt !== result.expiresAt) {
        invitation.linkExpiresAt = result.expiresAt;
        await saveState().catch(() => {});
      }
    } else {
      linkChecks.set(invitation, result.status === 'missing' ? 'missing' : 'unknown');
    }
    if (state.identity !== identity || currentRecord()?.invitation !== invitation || screen !== 'workspace') return;
    renderEventStatus(rec);
    if (detailPanel === 'share') {
      if (result.status === 'missing') $('roster-invite-renew').open = true;
      renderOnlineLinkStatus(rec);
    }
  }

  function renderRosterView() {
    for (const part of ['overview', 'new', 'templates', 'builder', 'legacy', 'workspace']) {
      $(`roster-${part}`).classList.toggle('hidden', screen !== part);
    }
    $('btn-roster-back').classList.toggle('hidden', screen === 'overview');
    $('btn-roster-back').textContent = screen === 'templates' && templatesReturnToEvent ? '作成に戻る' : '一覧へ';
    renderEventList($('roster-event-list'));
    onRecordsChanged();
    $('roster-empty')?.classList.toggle('hidden', Object.keys(ensureStore()).length > 0);
    if (screen === 'templates') renderTemplates();
    if (screen !== 'workspace') return;
    const rec = currentRecord();
    if (!rec) return showOverview();
    for (const part of ['responses', 'share', 'settings']) {
      $(`roster-${part}`).classList.toggle('hidden', detailPanel !== part);
    }
    $('roster-detail-controls').classList.toggle('hidden', detailPanel !== 'responses');
    $('btn-roster-back-responses').classList.toggle('hidden', detailPanel === 'responses');
    $('btn-roster-share-panel').textContent = rec.invitation ? '共有' : '受付の準備';
    $('btn-roster-edit-draft').classList.toggle('hidden', !rec.eventInfo || Boolean(rec.invitation || rec.events?.length) || publications.has(rec));
    renderEventStatus(rec);

    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const summary = summarizeRoster(rec.roster, entries);
    const procedure = rec.procedure;
    const isShelterProcedure = procedure?.template?.id === 'shelter-evacuee-bcp-v1';
    const isEvacuee = (!procedure && rec.roster.template_kind === 'evacuee') || isShelterProcedure;
    for (const id of ['roster-manual-card', 'roster-hq-card', 'btn-roster-enable-medical']) {
      $(id)?.classList.toggle('hidden', !isEvacuee);
    }
    for (const id of ['roster-summary-grid', 'roster-vc-card']) {
      $(id)?.classList.toggle('hidden', Boolean(procedure) && !isShelterProcedure);
    }
    $('roster-supply-round').classList.toggle('hidden', Boolean(procedure) && !isShelterProcedure);
    $('roster-entries-card').classList.toggle('procedure-responses', Boolean(rec.eventInfo) && !isShelterProcedure);
    $('roster-entries-card').classList.toggle(
      'has-identity-verification',
      Boolean(procedure?.template?.identity_verification?.required),
    );
    $('roster-entries-heading').textContent = (procedure && !isShelterProcedure)
      ? `回答 ${entries.filter((entry) => entry.status !== 'removed').length} 件` : '名簿一覧・物資配給打刻';
    $('procedure-active')?.classList.toggle('hidden', !procedure);
    $('roster-checkin-heading').hidden = Boolean(procedure) && !isShelterProcedure;
    $('roster-actions-heading').hidden = false;
    const filters = $('roster-filter-status').options;
    filters[0].textContent = (procedure && !isShelterProcedure) ? 'すべて（取り消し除く）' : 'すべて（抹消除く）';
    for (const [value, label] of getStatusOptions(rec)) {
      const option = [...filters].find((filter) => filter.value === value);
      if (option) option.textContent = (procedure && !isShelterProcedure) ? label : `${label} (${value})`;
    }
    const blocked = procedure && intakeBlock(procedure.template, rec);
    if (procedure) {
      renderProcedure($('procedure-active-content'), procedure.template);
      $('procedure-intake-status').textContent = blocked || '';
    }
    const online = rec.invitation?.mode === 'online';
    $('btn-roster-gen-qr').disabled = Boolean(blocked) || publications.has(rec);
    $('btn-roster-gen-qr').classList.toggle('hidden', online);
    $('roster-invite-renew').hidden = !online;
    $('btn-roster-renew-link').disabled = Boolean(blocked) || publications.has(rec);
    $('btn-roster-collect-online').disabled = Boolean(blocked || (procedure && !rec.invitation)) || refreshes.has(rec);
    if (refreshes.has(rec)) {
      $('roster-refresh-status').textContent = '確認中…';
    } else if (!$('roster-refresh-status').textContent) {
      $('roster-refresh-status').textContent = procedure && !rec.invitation ? '下書きです。リンクを発行すると回答を受け取れます。' : '';
    }
    if (!procedure || isShelterProcedure) renderSummary(rec.roster, entries);
    renderDuplicateBanner(rec);
    $('roster-invite-heading').textContent = procedure ? '回答リンクとQR' : '回答の招待・回収（soraneSpot v2）';
    $('btn-roster-gen-qr').textContent = rec?.procedure ? '回答リンクを発行' : '招待 URL・QR を生成';
    $('roster-offline-intake').classList.toggle(
      'hidden',
      Boolean(rec?.procedure && !isShelterProcedure && rec.invitation?.mode !== 'inline' && rec.invitation?.mode !== 'reference'),
    );
    if (detailPanel === 'share') {
      renderInviteBox(rec);
      renderOnlineLinkStatus(rec);
    }
    renderEntries(rec, entries);
    if (isEvacuee) renderHqReport(rec.roster, entries);
    renderBcpKeysStatus(rec);

    const vcStatusEl = $('roster-vc-status');
    if (vcStatusEl) {
      vcStatusEl.textContent = `発行済アクティブ VC: ${summary.credentials_active} 件 / 失効済: ${summary.credentials_revoked} 件 / ステータス連動で要失効: ${summary.credentials_needing_revocation} 件`;
    }

    const medBtn = $('btn-roster-enable-medical');
    if (medBtn) {
      medBtn.textContent = rec.externalRoleKeys?.medical_officer
        ? '🩺 外部救護班鍵 設定済'
        : (rec.medicalKey ? '🩺 救護班鍵 有効済' : '🩺 救護班鍵を有効化');
    }
  }

  function renderBcpKeysStatus(rec) {
    const statusEl = $('roster-bcp-keys-status');
    const escrowInput = $('roster-hq-escrow-jwk');
    const extMedInput = $('roster-external-medical-jwk');
    const extRolesInput = $('roster-external-role-keys-json');
    const peersInput = $('roster-sync-peer-dids');
    if (escrowInput && (typeof document === 'undefined' || document.activeElement !== escrowInput)) {
      escrowInput.value = rec.hqEscrowKey?.publicKeyJwk ? JSON.stringify(rec.hqEscrowKey.publicKeyJwk) : '';
    }
    if (extMedInput && (typeof document === 'undefined' || document.activeElement !== extMedInput)) {
      extMedInput.value = rec.externalRoleKeys?.medical_officer?.publicKeyJwk
        ? JSON.stringify(rec.externalRoleKeys.medical_officer.publicKeyJwk) : '';
    }
    const extraRoles = Object.fromEntries(
      Object.entries(rec.externalRoleKeys || {})
        .filter(([role, spec]) => role !== 'medical_officer' && spec?.publicKeyJwk)
        .map(([role, spec]) => [role, spec.publicKeyJwk]),
    );
    if (extRolesInput && (typeof document === 'undefined' || document.activeElement !== extRolesInput)) {
      extRolesInput.value = Object.keys(extraRoles).length > 0 ? JSON.stringify(extraRoles, null, 2) : '';
    }
    if (peersInput && (typeof document === 'undefined' || document.activeElement !== peersInput)) {
      peersInput.value = (rec.syncPeerDids || []).join('\n');
    }
    if (statusEl) {
      const escrowTxt = rec.hqEscrowKey ? `設定済 (${rec.hqEscrowKey.alg})` : '未設定';
      const medTxt = rec.externalRoleKeys?.medical_officer
        ? `外部公開鍵 (${rec.externalRoleKeys.medical_officer.alg}・暗号化専用)`
        : (rec.medicalKey ? `ローカル鍵 (${rec.medicalKey.alg})` : '未設定');
      const extraRoleNames = Object.keys(extraRoles).sort();
      const extraTxt = extraRoleNames.length > 0 ? extraRoleNames.join(', ') : '未設定';
      const peerCount = (rec.syncPeerDids || []).length;
      const iacaTxt = rec.iacaRoots?.length
        ? `設定済 (${rec.iacaRoots.length}件・${rec.iacaRoots[0].sha256.slice(0, 12)})`
        : '未設定';
      statusEl.textContent = `本部エスクロー: ${escrowTxt} / 救護班鍵: ${medTxt} / 追加ロール鍵: ${extraTxt} / 同期ピア: ${peerCount} 件 / 本人確認 IACA: ${iacaTxt}`;
    }
  }

  async function buildIntakeManifest(rec) {
    const roleKeys = [];
    if (rec.externalRoleKeys?.medical_officer) {
      roleKeys.push({
        id: rec.externalRoleKeys.medical_officer.id || '#medical_officer_ext',
        alg: rec.externalRoleKeys.medical_officer.alg,
        publicKeyJwk: rec.externalRoleKeys.medical_officer.publicKeyJwk,
        role: 'medical_officer',
      });
    } else if (rec.medicalKey) {
      roleKeys.push({
        id: rec.medicalKey.id,
        alg: rec.medicalKey.alg,
        publicKeyJwk: rec.medicalKey.publicJwk,
        role: 'medical_officer',
      });
    }
    if (rec.externalRoleKeys) {
      for (const [role, spec] of Object.entries(rec.externalRoleKeys)) {
        if (role === 'medical_officer' || !spec?.publicKeyJwk) continue;
        roleKeys.push({
          id: spec.id || `#role_${role}`,
          alg: spec.alg,
          publicKeyJwk: spec.publicKeyJwk,
          role,
        });
      }
    }
    if (roleKeys.length === 0 && !rec.hqEscrowKey) return state.identity.manifest;
    return buildShelterRecipientManifest({
      rootSigning: state.identity.signing,
      generalKey: {
        id: state.identity.encryption.id,
        alg: state.identity.encryption.alg,
        publicKeyJwk: state.identity.encryption.publicJwk,
      },
      roleKeys,
      hqEscrowKey: rec.hqEscrowKey || undefined,
      relays: state.identity.manifest.relays,
      seq: (state.identity.manifest?.seq || 1) + 1,
    });
  }

  async function ingestSpotEnvelopes(rec, offlineTokens, { offlineOnly = true, quiet = false } = {}) {
    const identity = state.identity;
    if (!identity?.signing || !identity?.encryption || !identity?.manifest) {
      toast('先にアカウントを作成・復号してください', 'err');
      return;
    }
    const definition = intakeDefinition(rec, identity);
    const invitation = rec.invitation ?? await createSignedSpotFormV2(definition, identity.signing);
    const openForm = {
      form: invitation.form,
      formSha256: invitation.formSha256,
      manifest: identity.manifest,
    };
    const collected = await collectSpotRosterV2(
      openForm,
      { signing: identity.signing, encryption: identity.encryption.privateJwk },
      offlineTokens,
      { offlineOnly },
    );

    if (state.identity !== identity || ensureStore()[rec.roster.roster_id] !== rec) return;
    if (!offlineOnly && collected.relayErrors.length > 0) {
      throw new Error('回答を更新できませんでした。通信を確認して再試行してください。');
    }
    return storeResponses(rec, identity, collected, quiet);
  }

  async function ingestInboxResponses(identity, responses) {
    const batches = new Map();
    for (const { opened, relayId } of responses) {
      const rosterId = opened.payload?.roster_id;
      const rec = typeof rosterId === 'string' && Object.hasOwn(ensureStore(), rosterId) && ensureStore()[rosterId];
      if (!rec?.invitation || rec.roster.owner_anchor_did !== identity.did) continue;
      try {
        if (!batches.has(rec)) intakeDefinition(rec, identity);
        const row = readSpotRosterRowV2(rec.invitation, opened, relayId);
        if (!row) continue;
        if (!batches.has(rec)) batches.set(rec, { rows: [], relayEnvelopeIds: [], rejected: 0 });
        const batch = batches.get(rec);
        batch.rows.push(row);
        batch.relayEnvelopeIds.push(relayId);
      } catch {
        // Unknown, malformed and mismatched responses stay in the relay inbox.
      }
    }
    let added = 0;
    for (const [rec, batch] of batches) added += await storeResponses(rec, identity, batch, true);
    return added;
  }

  // Polling, explicit collection and QR import may complete in any order. Deduplicate
  // against the preceding committed log, never against another pending write.
  function withRosterWrite(rec, operation) {
    const previous = rosterWrites.get(rec) ?? Promise.resolve();
    const write = previous.catch(() => {}).then(operation);
    rosterWrites.set(rec, write);
    return write;
  }

  async function appendRosterEvents(rec, identity, events) {
    if (state.identity !== identity || ensureStore()[rec.roster.roster_id] !== rec) {
      throw new Error('受付が変更されました。一覧から開き直してください。');
    }
    const previous = rec.events;
    const merged = mergeRosterEvents(previous || [], events);
    rec.events = merged;
    try {
      await saveState({ reportError: false });
    } catch (error) {
      if (rec.events === merged) rec.events = previous;
      throw error;
    }
  }

  function storeResponses(rec, identity, collected, quiet) {
    return withRosterWrite(rec, () => commitResponses(rec, identity, collected, quiet));
  }

  async function commitResponses(rec, identity, collected, quiet) {
    const stillCurrent = () => state.identity === identity && ensureStore()[rec.roster.roster_id] === rec;
    if (!stillCurrent()) return 0;
    const existingEntries = materializeRosterEntries(rec.roster, rec.events || []);
    const entryIds = new Set(existingEntries.map((e) => e.entry_id));
    const existingEnvelopeIds = new Set(existingEntries.map((e) => e.source_envelope_id).filter(Boolean));
    const savedIds = collected.relayEnvelopeIds.filter(id => existingEnvelopeIds.has(id));
    const newEvents = [];
    const digestByEntryId = new Map();
    const seenBatchDigests = new Set(rec.consumedVpDigests || []);
    const duplicates = [];

    for (const rawRow of collected.rows) {
      if (existingEnvelopeIds.has(rawRow.envelopeId)) continue;
      if (entryIds.has(rawRow.entryId)) {
        collected.rejected++;
        continue;
      }
      let row = rawRow;
      if (rec.invitation?.form?.identityVerification?.required || rawRow.oid4vpPresentation) {
        const verifierState = rec.oid4vpStatesByFormSha256?.[rec.invitation?.formSha256] ?? rec.oid4vpState;
        if (!verifierState) {
          collected.rejected++;
          continue;
        }
        try {
          const idResult = await verifySpotResponseIdentity({
            form: rec.invitation.form,
            generalValues: rawRow.generalValues,
            oid4vpPresentation: rawRow.oid4vpPresentation,
            verifierState,
            consumedVpDigests: [...seenBatchDigests],
          });
          if (!stillCurrent()) return 0;
          if (rec.invitation.form.identityVerification?.require_identity_match && idResult.decision === 'mismatch') {
            collected.rejected++;
            continue;
          }
          seenBatchDigests.add(idResult.deviceResponseDigest);
          digestByEntryId.set(rawRow.entryId, idResult.deviceResponseDigest);
          row = {
            ...rawRow,
            generalValues: idResult.mergedGeneralValues,
            trustLevel: idResult.trustLevel,
            vcAttestedFields: idResult.vcAttestedFields,
          };
        } catch {
          collected.rejected++;
          continue;
        }
      }
      const ev = await spotRowV2ToRosterCreatedEvent(rec.roster, row, identity.signing);
      if (!stillCurrent()) return 0;
      entryIds.add(row.entryId);
      existingEnvelopeIds.add(row.envelopeId);
      const dups = findDuplicateCandidates(
        existingEntries,
        ev.body.kind === 'entry.created' ? (ev.body.dedup_digests || []) : [],
      );
      if (dups.length > 0 && !row.correctionRequestId) {
        duplicates.push({
          sourceEntryId: ev.entry_id,
          targetEntryId: dups[0].entry.entry_id,
          label: String(row.generalValues.full_name || row.entryId),
        });
      }
      newEvents.push(ev);
    }

    // Advance the ACK boundary only after the matching transaction commits.
    // On quota pressure, shrink the batch to salvage the prefix that still fits.
    const relayIds = new Set(collected.relayEnvelopeIds);
    async function acknowledge(ids) {
      const pending = ids.filter(id => relayIds.has(id));
      for (let offset = 0; offset < pending.length && stillCurrent(); offset += 50) {
        await ackInboxEnvelopes(identity.manifest.relays, identity.signing.privateJwk,
          identity.signing.publicJwk, pending.slice(offset, offset + 50));
      }
    }
    // Retry an interrupted ACK independently of new answers that may not fit.
    await acknowledge(savedIds);
    let saved = 0;
    let size = 8;
    while (saved < newEvents.length && stillCurrent()) {
      const batch = newEvents.slice(saved, saved + size);
      try {
        await appendRosterEvents(rec, identity, batch);
      } catch (error) {
        if (error.name !== 'QuotaExceededError') {
          if (saved) renderRosterView();
          throw error;
        }
        if (batch.length > 1) {
          size = Math.floor(batch.length / 2);
          continue;
        }
        const warning = `端末の空き容量が不足しています。未保存の回答は ${newEvents.length - saved} 件です。空き容量を増やして再試行してください。`;
        storageWarnings.set(rec, warning);
        if (currentRecord() === rec) $('roster-refresh-status').textContent = warning;
        renderRosterView();
        toast(warning, 'err');
        throw new Error(warning, { cause: error });
      }
      const committedDigests = batch.map(ev => digestByEntryId.get(ev.entry_id)).filter(Boolean);
      if (committedDigests.length > 0) {
        rec.consumedVpDigests = [...new Set([...(rec.consumedVpDigests || []), ...committedDigests])];
        saveState();
      }
      saved += batch.length;
      if (!stillCurrent()) return 0;
      if (currentRecord() === rec) {
        const ids = new Set(batch.map(ev => ev.entry_id));
        pendingDuplicates.push(...duplicates.filter(dup => ids.has(dup.sourceEntryId)));
      }
      await acknowledge(batch.map(ev => ev.body.source_envelope_id));
    }
    if (!stillCurrent()) return 0;
    if (currentRecord() === rec && $('roster-refresh-status').textContent === storageWarnings.get(rec)) {
      $('roster-refresh-status').textContent = '';
    }
    storageWarnings.delete(rec);
    renderRosterView();
    if (newEvents.length > 0 && !quiet) {
      toast(`${newEvents.length} 件の名簿レコードを登載しました`);
    } else if (collected.rejected > 0) {
      toast(`復号できない回答が ${collected.rejected} 件ありました`, 'err');
    } else if (newEvents.length === 0 && !quiet) {
      toast('新しい受付データはありませんでした');
    }
    return newEvents.length;
  }

  async function refreshResponses(rec, quiet = false) {
    if (refreshes.has(rec)) return;
    const status = $('roster-refresh-status');
    const refresh = ingestSpotEnvelopes(rec, [], { offlineOnly: false, quiet });
    refreshes.set(rec, refresh);
    status.textContent = '確認中…';
    $('btn-roster-collect-online').disabled = true;
    try {
      await refresh;
      if (currentRecord() === rec) status.textContent = '';
    } catch (error) {
      if (currentRecord() === rec) status.textContent = error.message;
    } finally {
      refreshes.delete(rec);
      renderRosterView();
    }
  }

  async function previewProcedure(loadSource) {
    const revision = ++procedureReading;
    const identity = state.identity;
    const preview = $('procedure-preview');
    const status = $('procedure-import-status');
    procedureDraft = null;
    preview.classList.add('hidden');
    status.textContent = '';
    if (!loadSource || !identity?.signing) return;
    try {
      const source = await loadSource();
      if (revision !== procedureReading || state.identity !== identity) return;
      const template = parseProcedureTemplateMarkdown(source);
      if (template.intake_fields.length > SPOT_V2_MAX_FIELDS || template.title.length > 120) {
        throw new Error(`Web 受付の上限は、入力項目 ${SPOT_V2_MAX_FIELDS} 件、タイトル120文字です。`);
      }
      const { spotFormV2 } = compileProcedureTemplate(template, {
        ownerAnchorDid: identity.did, relayUrl: getRelayApiBase(identity.relayUrl),
      });
      procedureDraft = { identity, source, template };
      renderProcedure($('procedure-preview-content'), template);
      $('procedure-preview-content').append(renderApplicantPreview(spotFormV2));
      status.textContent = intakeBlock(template);
      $('btn-procedure-install').classList.toggle('hidden', savedTemplates().some((saved) => saved.source === source));
      preview.classList.remove('hidden');
    } catch (error) {
      if (revision === procedureReading && state.identity === identity) status.textContent = error.message;
    }
  }

  $('procedure-file').addEventListener('change', (event) => {
    const [file] = event.target.files;
    return previewProcedure(file && (() => {
      if (file.size > 128 * 1024) throw new Error('申請テンプレートは128 KBまでです。');
      return file.text();
    }));
  });

  $('btn-procedure-install').addEventListener('click', async (event) => {
    const draft = procedureDraft;
    if (!draft || draft.identity !== state.identity) return;
    const { source, template: { id, version, title } } = draft;
    const button = event.currentTarget;
    const status = $('procedure-import-status');
    const prior = savedTemplates().find((saved) => saved.id === id && saved.version === version);
    if (prior) {
      status.textContent = prior.source === source ? 'このテンプレートは保存済みです。'
        : '同じIDと版のテンプレートが保存済みです。変更したファイルは版を更新してください。';
      return;
    }
    button.disabled = true;
    const record = { id, version, title, source };
    const templates = savedTemplates();
    templates.push(record);
    try {
      await saveState();
      if (procedureDraft === draft && draft.identity === state.identity) {
        $('procedure-file').value = '';
        $('procedure-preview').classList.add('hidden');
        status.textContent = `「${title}」をテンプレートに保存しました。`;
        renderTemplates();
      }
    } catch (error) {
      templates.splice(templates.indexOf(record), 1);
      if (procedureDraft === draft) status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  });

  $('btn-procedure-export').addEventListener('click', () => {
    const procedure = currentRecord()?.procedure;
    if (procedure) downloadText(`${procedure.template.id}.procedure.md`, procedure.source, 'text/markdown;charset=utf-8');
  });

  $('btn-procedure-ask-ai').addEventListener('click', () => {
    const procedure = currentRecord()?.procedure;
    if (procedure) attachProcedureGuide(procedure.guide);
  });

  $('btn-roster-new')?.addEventListener('click', showNewEvent);
  $('btn-roster-templates')?.addEventListener('click', () => showTemplates());
  $('btn-event-templates')?.addEventListener('click', () => showTemplates(true));
  $('btn-roster-builder')?.addEventListener('click', () => showScreen('builder', '質問を一から作る'));
  $('btn-event-builder')?.addEventListener('click', () => showScreen('builder', '質問を一から作る'));
  $('btn-roster-legacy')?.addEventListener('click', () => showScreen('legacy', '従来の名簿を作る'));
  $('btn-roster-back')?.addEventListener('click', () => {
    if (procedureSaving) return;
    if (screen === 'templates' && templatesReturnToEvent) showNewEvent();
    else showOverview();
  });
  $('btn-roster-share-panel')?.addEventListener('click', () => showDetail('share'));
  $('btn-roster-settings-panel')?.addEventListener('click', () => showDetail('settings'));
  $('btn-roster-back-responses')?.addEventListener('click', () => showDetail());
  $('btn-roster-edit-draft')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (rec?.eventInfo && rec.procedure && !rec.invitation && !rec.events?.length && !publications.has(rec)) {
      editNewEvent(rec.procedure.source, rec.procedure.template, rec);
    }
  });

  $('roster-create-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    if (!state.identity?.did) {
      toast('先にアカウントを作成してください', 'err');
      return;
    }
    const kind = $('roster-template-kind')?.value || 'evacuee';
    const title = ($('roster-create-title')?.value || '').trim();
    if (!title) return;

    const factory = kind === 'employee'
      ? createEmployeeRosterTemplate
      : kind === 'attendee'
        ? createAttendeeRosterTemplate
        : createEvacueeRosterTemplate;
    const roster = factory({ title, ownerAnchorDid: state.identity.did });
    const rosters = ensureStore();
    rosters[roster.roster_id] = { roster, events: [], invitation: null, medicalKey: null };
    activeRosterId = roster.roster_id;
    pendingDuplicates = [];
    $('roster-create-title').value = '';
    saveState();
    showDetail();
    toast(`名簿「${title}」を作成しました`);
  });

  $('btn-roster-enable-medical')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing) return;
    try {
      if (!rec.medicalKey) {
        rec.medicalKey = await generateEncryptionKeyPair('#medical_officer', 'X-Wing');
        saveState();
      }
      renderRosterView();
      toast('救護班限定鍵（X-Wing / medical_officer）を有効化しました');
    } catch (err) {
      toast(err.message || '救護班鍵の生成に失敗しました', 'err');
    }
  });

  async function publishRecord(rec) {
    const identity = state.identity;
    if (!identity?.signing || publications.has(rec)) return;
    const previous = rec.invitation;
    const pending = createRosterInvitation(rec, identity);
    publications.set(rec, pending);
    if (currentRecord() === rec) {
      $('roster-share-status').textContent = 'リンクを発行中…';
      $('btn-roster-gen-qr').disabled = true;
      $('btn-roster-renew-link').disabled = true;
    }
    try {
      const invitation = await pending;
      if (state.identity !== identity || ensureStore()[rec.roster.roster_id] !== rec) return;
      rec.invitation = invitation;
      try {
        await saveState();
      } catch (error) {
        rec.invitation = previous;
        throw error;
      }
      if (state.identity === identity && currentRecord() === rec) {
        $('roster-refresh-status').textContent = '';
        $('roster-share-status').textContent = '';
        toast(rec.procedure ? '回答リンクを発行しました' : 'Spot v2 招待 QR を生成しました');
      }
      if (state.identity === identity) void refreshOnlineLinkStatus(rec);
    } catch (error) {
      if (state.identity === identity && currentRecord() === rec) {
        $('roster-share-status').textContent = error.message || '招待の発行に失敗しました。';
      }
      throw error;
    } finally {
      publications.delete(rec);
      renderRosterView();
    }
  }

  async function publishCurrentRecord() {
    const rec = currentRecord();
    if (!rec) return;
    try {
      await publishRecord(rec);
    } catch (error) {
      toast(error.message || '招待の発行に失敗しました。', 'err');
    }
  }
  $('btn-roster-gen-qr')?.addEventListener('click', publishCurrentRecord);
  $('btn-roster-renew-link')?.addEventListener('click', publishCurrentRecord);

  $('btn-roster-copy-url')?.addEventListener('click', async () => {
    const val = $('roster-invite-url')?.value;
    if (!val) return;
    await navigator.clipboard.writeText(val);
    toast('回答用 URL をコピーしました');
  });

  $('btn-roster-copy-invite')?.addEventListener('click', async () => {
    const val = $('roster-invite-token')?.value;
    if (!val) return;
    await navigator.clipboard.writeText(val);
    toast('招待コードをコピーしました');
  });

  $('btn-roster-copy-did')?.addEventListener('click', async () => {
    if (!state.identity?.did) return;
    await navigator.clipboard.writeText(state.identity.did);
    toast('主催者 DID をコピーしました');
  });

  // Easy Procedure Form Builder (compiles to sorane.procedure.template.v1 .procedure.md)
  const builderList = $('builder-fields-list');
  const yamlQuote = (v) => JSON.stringify(String(v ?? '').replace(/[\r\n]+/g, ' ').trim());
  const MIME_SHORTCUTS = {
    pdf: 'application/pdf',
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    webp: 'image/webp',
    txt: 'text/plain',
    text: 'text/plain',
    csv: 'text/csv',
    json: 'application/json',
  };
  const DEFAULT_FILE_ACCEPT = ['application/pdf', 'image/jpeg', 'image/png'];

  function parseBuilderAcceptList(raw) {
    const tokens = String(raw || '').split(/[、,\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
    if (tokens.length === 0) return [...DEFAULT_FILE_ACCEPT];
    return [...new Set(tokens.map((t) => MIME_SHORTCUTS[t] || t))];
  }

  function addBuilderFieldRow(initial = {}) {
    if (!builderList) return;
    const row = document.createElement('div');
    row.className = 'builder-field-row';

    const labelInput = document.createElement('input');
    labelInput.type = 'text';
    labelInput.placeholder = '質問名（例: お名前）';
    labelInput.value = initial.label || '';
    labelInput.maxLength = 64;
    labelInput.required = true;

    const typeSel = document.createElement('select');
    typeSel.className = 'ai-select';
    typeSel.setAttribute?.('aria-label', '回答形式');
    for (const [val, txt] of [
      ['text', '1行テキスト'],
      ['textarea', '長文'],
      ['select', '選択式'],
      ['date', '日付'],
      ['number', '数値'],
      ['boolean', 'はい/いいえ'],
      ['file', '📎 ファイル添付'],
    ]) {
      const o = document.createElement('option');
      o.value = val;
      o.textContent = txt;
      typeSel.append(o);
    }
    typeSel.value = initial.type || 'text';

    const extraInput = document.createElement('input');
    extraInput.type = 'text';
    const syncExtraPlaceholder = () => {
      extraInput.placeholder = typeSel.value === 'select'
        ? '選択肢（カンマ区切り 例: 満足, 普通, 不満）'
        : typeSel.value === 'file'
          ? '許可形式（例: pdf, jpg, png / 省略でPDF・画像）'
          : '記入例・ガイド（任意）';
    };
    syncExtraPlaceholder();
    extraInput.value = initial.type === 'select'
      ? (initial.options || []).join(', ')
      : initial.type === 'file'
        ? (initial.accept_hint || '')
        : (initial.input_help || '');
    typeSel.addEventListener('change', syncExtraPlaceholder);

    const reqLabel = document.createElement('label');
    reqLabel.className = 'roster-check';
    const reqCb = document.createElement('input');
    reqCb.type = 'checkbox';
    reqCb.checked = initial.required !== false;
    const reqText = document.createElement('span');
    reqText.textContent = '必須';
    reqLabel.append(reqCb, reqText);

    const delBtn = document.createElement('button');
    delBtn.type = 'button';
    delBtn.className = 'btn small-btn';
    delBtn.textContent = '削除';
    delBtn.addEventListener('click', () => {
      if (builderList.children.length <= 1) {
        toast('質問項目は1つ以上必要です', 'err');
        return;
      }
      row.remove();
    });

    /** @type {any} */ (row)._refs = { labelInput, typeSel, extraInput, reqCb };
    row.append(labelInput, typeSel, extraInput, reqLabel, delBtn);
    builderList.append(row);
  }

  function applyBuilderPreset(kind) {
    if (!builderList) return;
    builderList.replaceChildren();
    if (kind === 'submission') {
      if ($('builder-title')) $('builder-title').value = '事前情報・書類提出フォーム';
      if ($('builder-overview')) $('builder-overview').value = '必要事項と対象書類を暗号化提出してください。内容に確認が必要な場合は暗号化チャットでご連絡します。';
      if ($('builder-deadline')) $('builder-deadline').value = 'ご案内から3営業日以内';
      if ($('builder-documents')) $('builder-documents').value = 'PDF または画像（JPEG/PNG・256KB以内）をご用意ください。';
      addBuilderFieldRow({ label: '氏名', type: 'text', required: true, input_help: 'フルネームをご入力ください' });
      addBuilderFieldRow({ label: '区分', type: 'select', required: true, options: ['新規提出', '変更・補正', '再提出'] });
      addBuilderFieldRow({ label: '提出書類（PDF・画像）', type: 'file', required: true, accept_hint: 'pdf, jpg, png' });
      addBuilderFieldRow({ label: '補足メモ・連絡事項', type: 'textarea', required: false, input_help: '担当者への連絡事項があれば記入してください' });
    } else {
      if ($('builder-title')) $('builder-title').value = 'アンケート';
      if ($('builder-overview')) $('builder-overview').value = '回答内容は主催者の鍵で暗号化され、第三者からは閲覧できません。';
      if ($('builder-deadline')) $('builder-deadline').value = '';
      if ($('builder-documents')) $('builder-documents').value = '';
      addBuilderFieldRow({ label: 'お名前（ニックネーム可）', type: 'text', required: true });
      addBuilderFieldRow({ label: '満足度', type: 'select', required: true, options: ['とても満足', '満足', '普通', '改善してほしい'] });
      addBuilderFieldRow({ label: 'ご意見・ご感想', type: 'textarea', required: false, input_help: '自由にご記入ください' });
    }
  }

  if (builderList && builderList.children.length === 0) {
    applyBuilderPreset('survey');
  }
  $('btn-builder-preset-survey')?.addEventListener('click', () => applyBuilderPreset('survey'));
  $('btn-builder-preset-submission')?.addEventListener('click', () => applyBuilderPreset('submission'));
  $('btn-builder-add-field')?.addEventListener('click', () => {
    if (builderList && builderList.children.length >= SPOT_V2_MAX_FIELDS) {
      toast(`質問項目は最大 ${SPOT_V2_MAX_FIELDS} 件までです`, 'err');
      return;
    }
    addBuilderFieldRow({ required: false });
  });

  $('procedure-builder-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (procedureSaving) return;
    const identity = state.identity;
    if (!identity?.signing) {
      toast('先にアカウントを作成してください', 'err');
      return;
    }
    const title = ($('builder-title')?.value || '').trim();
    if (!title) return;
    const overview = ($('builder-overview')?.value || '').trim();
    const deadline = ($('builder-deadline')?.value || '').trim();
    const documents = ($('builder-documents')?.value || '').trim();
    const rows = Array.from(builderList?.children || []);
    const fields = rows.map((row, idx) => {
      const { labelInput, typeSel, extraInput, reqCb } = row._refs || {};
      const label = (labelInput?.value || '').trim();
      const type = typeSel?.value || 'text';
      const extra = (extraInput?.value || '').trim();
      const options = type === 'select'
        ? extra.split(/[、,]/).map((s) => s.trim()).filter(Boolean)
        : [];
      const accept = type === 'file' ? parseBuilderAcceptList(extra) : [];
      return {
        id: `q_${idx + 1}`,
        label,
        type,
        required: Boolean(reqCb?.checked),
        options,
        accept,
        input_help: type === 'select' || type === 'file' ? '' : extra,
      };
    }).filter((f) => f.label);

    if (fields.length === 0) {
      toast('質問項目を1つ以上入力してください', 'err');
      return;
    }
    for (const f of fields) {
      if (f.type === 'select' && f.options.length < 2) {
        toast(`「${f.label}」の選択肢はカンマ区切りで2つ以上入力してください`, 'err');
        return;
      }
    }

    const formId = `form-${crypto.randomUUID()}`;
    const lines = [
      '---',
      'schema: sorane.procedure.template.v1',
      `id: ${formId}`,
      'version: "1.0.0"',
      `title: ${yamlQuote(title)}`,
    ];
    if (overview || documents || deadline) {
      lines.push('applicant_guide:');
      if (overview) lines.push(`  overview: ${yamlQuote(overview)}`);
      if (documents) lines.push(`  documents: ${yamlQuote(documents)}`);
      if (deadline) lines.push(`  deadline: ${yamlQuote(deadline)}`);
    }
    lines.push('intake_fields:');
    for (const f of fields) {
      lines.push(`  - id: ${f.id}`);
      lines.push(`    label: ${yamlQuote(f.label)}`);
      if (f.type !== 'text') lines.push(`    type: ${f.type}`);
      if (f.type === 'select') {
        lines.push(`    options: [${f.options.map(yamlQuote).join(', ')}]`);
      }
      if (f.type === 'file') {
        lines.push(`    accept: [${f.accept.map(yamlQuote).join(', ')}]`);
        lines.push('    max_file_bytes: 262144');
      }
      lines.push(`    required: ${f.required ? 'true' : 'false'}`);
      if (f.input_help) lines.push(`    input_help: ${yamlQuote(f.input_help)}`);
    }
    lines.push('review_fields:');
    lines.push('  - id: staff_note');
    lines.push('    label: "担当者メモ"');
    lines.push('---', '', `## ${title}`, '', overview || '回答内容は暗号化して送信されます。', '');
    const source = lines.join('\n');

    const button = $('btn-builder-create');
    procedureSaving = true;
    button.disabled = true;
    try {
      const template = parseProcedureTemplateMarkdown(source);
      const record = createProcedureRecord(source, template, identity);
      await saveProcedureRecord(record);
      if (state.identity !== identity) return;
      if (screen === 'builder') {
        activeRosterId = record.roster.roster_id;
        pendingDuplicates = [];
        $('roster-refresh-status').textContent = '';
        $('roster-share-status').textContent = '';
        showDetail('share');
      } else {
        renderRosterView();
      }
      await publishRecord(record);
    } catch (err) {
      if (state.identity === identity) toast(err.message || 'フォームの作成に失敗しました', 'err');
    } finally {
      procedureSaving = false;
      button.disabled = false;
    }
  });

  // Delete active form/roster
  $('btn-roster-delete')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec) return;
    if (typeof window.confirm === 'function'
      && !window.confirm(`「${rec.roster.title}」と回収済みデータをこの端末から削除しますか？`)) {
      return;
    }
    const rosters = ensureStore();
    delete rosters[rec.roster.roster_id];
    const remaining = Object.keys(rosters);
    activeRosterId = remaining[0] || null;
    pendingDuplicates = [];
    await saveState();
    renderRosterView();
    toast(`「${rec.roster.title}」を削除しました`);
  });

  // Web Share API for form URL (mobile OS share sheet)
  const shareUrlBtn = $('btn-roster-share-url');
  if (shareUrlBtn && typeof navigator?.share === 'function') {
    shareUrlBtn.classList.remove('hidden');
    shareUrlBtn.addEventListener('click', async () => {
      const url = $('roster-invite-url')?.value;
      const rec = currentRecord();
      if (!url) return;
      try {
        await navigator.share({
          title: rec?.roster?.title || 'soraneSend 回答フォーム',
          text: '暗号化フォームの回答用リンクです。',
          url,
        });
      } catch (err) {
        if (err?.name !== 'AbortError') toast(err.message || '共有できませんでした', 'err');
      }
    });
  }

  // Printable QR poster view
  $('btn-roster-print-qr')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec?.invitation) {
      toast('先に「招待 URL・QR を生成」を実行してください', 'err');
      return;
    }
    const cleanup = () => document.body?.classList?.remove('printing-roster-qr');
    document.body?.classList?.add('printing-roster-qr');
    window.addEventListener?.('afterprint', cleanup, { once: true });
    window.print?.();
    setTimeout(cleanup, 1500);
  });

  $('btn-roster-collect-online')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (rec) return refreshResponses(rec);
  });

  function parsePublicEncryptionJwkInput(rawText, label) {
    const trimmed = (rawText || '').trim();
    if (!trimmed) return null;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      throw new Error(`${label} の JSON 形式が正しくありません`);
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`${label} は JWK オブジェクトを指定してください`);
    }
    if ('d' in parsed || 'seed' in parsed || 'priv' in parsed || 'k' in parsed) {
      throw new Error(`${label} には秘密鍵ではなく公開鍵 JWK のみを貼り付けてください`);
    }
    let alg = null;
    if (parsed.kty === 'AKP' && (parsed.alg === 'X-Wing' || parsed.alg === 'ML-KEM-1024')) {
      alg = parsed.alg;
    } else if (parsed.kty === 'OKP' && parsed.crv === 'X-Wing') {
      alg = 'X-Wing';
    } else if (parsed.kty === 'EC' && parsed.crv === 'P-256') {
      alg = 'ECDH-ES+HKDF-256';
    } else if (typeof parsed.alg === 'string' && ['X-Wing', 'ML-KEM-1024', 'ECDH-ES+HKDF-256'].includes(parsed.alg)) {
      alg = parsed.alg;
    }
    if (!alg) {
      throw new Error(`${label} は X-Wing / ML-KEM-1024 / P-256 の公開鍵 JWK を指定してください`);
    }
    return { alg, publicKeyJwk: parsed };
  }

  async function resolveSyncPeerManifests(rec) {
    const peerDids = Array.isArray(rec.syncPeerDids) ? rec.syncPeerDids : [];
    const manifests = [];
    const relayBase = getRelayApiBase(state.identity?.relayUrl);
    for (const did of peerDids) {
      if (!did || did === state.identity?.did) continue;
      try {
        const kh = await keyHashFromDid(did);
        const res = await fetch(`${relayBase}/manifests/${kh}`, { redirect: 'error' });
        if (!res.ok) continue;
        const verified = await verifySignedManifest(await res.json());
        manifests.push(verified);
      } catch {
        // Ignore unreachable peer during offline/partial connectivity.
      }
    }
    return manifests;
  }

  async function showEvacueePassCard(rec, entry) {
    if (!state.identity?.signing || !rec || !entry) return;
    const card = $('roster-evacuee-pass-card');
    if (!card) return;
    const shortCode = entry.entry_id.replace(/^ent_(?:staff_)?/, '').slice(-6).toUpperCase();
    const receiptCode = `受付番号: ${shortCode}`;
    const { token } = await createEvacueePassToken({
      rosterId: rec.roster.roster_id,
      entryId: entry.entry_id,
      issuerSigning: state.identity.signing,
      receiptCode: shortCode,
    });
    const titleEl = $('evac-pass-shelter-title');
    if (titleEl) titleEl.textContent = rec.roster.title;
    const codeEl = $('evac-pass-receipt-code');
    if (codeEl) codeEl.textContent = receiptCode;
    const canvas = $('evac-pass-qr');
    if (canvas) {
      const { drawQrCode } = await import('../spot/qr.js');
      drawQrCode(canvas, token);
    }
    card.classList.remove('hidden');
  }

  $('btn-evac-pass-close')?.addEventListener('click', () => {
    $('roster-evacuee-pass-card')?.classList.add('hidden');
  });

  $('btn-evac-pass-print')?.addEventListener('click', () => {
    const cleanup = () => document.body?.classList?.remove('printing-evacuee-pass');
    document.body?.classList?.add('printing-evacuee-pass');
    window.addEventListener?.('afterprint', cleanup, { once: true });
    window.print?.();
    setTimeout(cleanup, 1500);
  });

  async function handleScannedOrPastedToken(rec, rawToken) {
    const trimmed = String(rawToken || '').trim();
    if (!trimmed) return;
    if (trimmed.startsWith(EVACUEE_PASS_PREFIX)) {
      if (!state.identity?.signing) {
        toast('先にアカウントを作成・復号してください', 'err');
        return;
      }
      const allowedIssuers = [
        rec.roster.owner_anchor_did,
        state.identity.did,
        ...(rec.syncPeerDids || []),
      ].filter(Boolean);
      const verified = await verifyEvacueePassToken(trimmed, {
        expectedRosterId: rec.roster.roster_id,
        allowedIssuerDids: allowedIssuers,
      });
      const entries = materializeRosterEntries(rec.roster, rec.events || []);
      const entry = entries.find((e) => e.entry_id === verified.entryId);
      if (!entry || entry.status === 'removed') {
        toast('該当する有効な避難者レコードが見つかりません（未同期または抹消済み）', 'err');
        return;
      }
      const roundId = ($('roster-supply-round')?.value || 'supply:配給1回目').trim() || 'supply:配給1回目';
      const dup = checkSupplyRoundDuplicate(entry, entries, roundId);
      const displayName = String(entry.general_values.full_name || entry.entry_id);
      if (dup.duplicate) {
        const scopeLabel = dup.scope === 'household'
          ? `同一世帯（${dup.matchedName}）が受領済み`
          : '本人が受領済み';
        toast(`⚠ 重複受給ブロック: ${displayName} は「${roundId}」を${scopeLabel}です`, 'err');
        return;
      }
      const ev = await createSignedRosterEvent({
        rosterId: rec.roster.roster_id,
        entryId: entry.entry_id,
        actorSigning: state.identity.signing,
        body: {
          kind: 'entry.checkin',
          checkin: {
            checkin_id: `chk_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
            kind: roundId,
            recorded_at: Date.now(),
            actor_did: state.identity.did,
            note: verified.receiptCode ? `EVAC1:${verified.receiptCode}` : 'EVAC1',
          },
        },
      });
      rec.events = mergeRosterEvents(rec.events || [], [ev]);
      saveState();
      renderRosterView();
      toast(`✓ 紙QR確認: ${displayName} に「${roundId}」を打刻しました`);
      return;
    }
    await ingestSpotEnvelopes(rec, [trimmed], { offlineOnly: true });
  }

  $('btn-roster-cam-scan')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec) return;
    stopCameraScanner();
    try {
      const { startCameraQrScanner } = await import('../spot/qr.js');
      const video = $('roster-cam-video');
      video?.classList.remove('hidden');
      $('btn-roster-cam-stop')?.classList.remove('hidden');
      toast('カメラ連続スキャンを開始しました。回答 QR（SPOT1:）または避難者証 QR（EVAC1:）を映してください。');
      cameraScanner = await startCameraQrScanner(video, {
        acceptPrefixes: ['SPOT1:', EVACUEE_PASS_PREFIX, 'sdd1:'],
        onDetect: async (token) => {
          await handleScannedOrPastedToken(rec, token);
        },
      });
    } catch (err) {
      stopCameraScanner();
      toast(err.message || 'カメラを起動できませんでした', 'err');
    }
  });

  $('btn-roster-cam-stop')?.addEventListener('click', () => {
    stopCameraScanner();
    toast('カメラ連続スキャンを停止しました');
  });

  $('btn-roster-ingest-text')?.addEventListener('click', async () => {
    const rec = currentRecord();
    const input = $('roster-offline-input');
    const raw = input?.value?.trim();
    if (!rec || !raw) return;
    try {
      await handleScannedOrPastedToken(rec, raw);
      input.value = '';
    } catch (err) {
      toast(err.message || 'オフラインコードの処理に失敗しました', 'err');
    }
  });

  $('input-roster-qr-image')?.addEventListener('change', async (e) => {
    const [file] = e.target.files || [];
    e.target.value = '';
    const rec = currentRecord();
    if (!file || !rec) return;
    try {
      const { readResponseQrImage } = await import('../spot/qr.js');
      const token = await readResponseQrImage(file);
      await handleScannedOrPastedToken(rec, token);
    } catch (err) {
      toast(err.message || 'QR 画像の読取に失敗しました', 'err');
    }
  });

  $('roster-iaca-root-file')?.addEventListener('change', async (event) => {
    const file = event.target?.files?.[0];
    if (event.target) event.target.value = '';
    const rec = currentRecord();
    if (!file || !rec) return;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const der = parseIacaCertificateInput(bytes);
      const sha256 = await sha256Hex(der);
      const entry = { filename: file.name, b64: base64UrlEncode(der), sha256 };
      rec.iacaRoots = [entry];
      saveState();
      renderRosterView();
      toast(`本人確認用 IACA ルート証明書を登録しました（${file.name} / ${sha256.slice(0, 12)}）`);
    } catch (err) {
      toast(err instanceof Error ? err.message : 'IACA ルート証明書の読込に失敗しました', 'err');
    }
  });

  $('btn-roster-save-bcp-keys')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec) return;
    try {
      const escrowSpec = parsePublicEncryptionJwkInput($('roster-hq-escrow-jwk')?.value, '本部エスクロー公開鍵');
      const extMedSpec = parsePublicEncryptionJwkInput($('roster-external-medical-jwk')?.value, '外部救護班公開鍵');
      const extraRoleKeys = parseExternalRoleKeysJson($('roster-external-role-keys-json')?.value || '');
      const peersRaw = ($('roster-sync-peer-dids')?.value || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      for (const did of peersRaw) {
        if (!did.startsWith('did:jwk:')) {
          throw new Error(`同期ピア DID は did:jwk: 形式で指定してください: ${did}`);
        }
      }
      const nextEscrowKey = escrowSpec ? { id: '#hq_escrow', ...escrowSpec } : null;
      const nextExternalRoleKeys = { ...extraRoleKeys };
      if (extMedSpec) {
        nextExternalRoleKeys.medical_officer = { id: '#medical_officer_ext', ...extMedSpec };
      }
      if (state.identity?.encryption) {
        validateRoleKeyIsolation({
          generalKey: {
            id: state.identity.encryption.id,
            publicKeyJwk: state.identity.encryption.publicJwk,
          },
          roleKeys: nextExternalRoleKeys,
          hqEscrowKey: nextEscrowKey,
        });
      }
      rec.hqEscrowKey = nextEscrowKey;
      rec.externalRoleKeys = nextExternalRoleKeys;
      rec.syncPeerDids = [...new Set(peersRaw)];
      saveState();
      renderRosterView();
      toast('役割分離・BCP 鍵設定（本部エスクロー・外部担当ロール鍵・同期ピア）を保存しました');
    } catch (err) {
      toast(err.message || 'BCP 鍵設定の保存に失敗しました', 'err');
    }
  });

  // Staff Proxy / Household Direct Registration
  async function submitManualEntry(keepHousehold) {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing) return;
    const fullName = ($('manual-full-name')?.value || '').trim();
    if (!fullName) { toast('氏名を入力してください', 'err'); return; }

    const generalValues = { full_name: fullName };
    const kana = ($('manual-kana')?.value || '').trim();
    const birthDate = ($('manual-birth-date')?.value || '').trim();
    const address = ($('manual-address')?.value || '').trim();
    const shelterType = $('manual-shelter-type')?.value || '';
    const zone = ($('manual-zone')?.value || '').trim();
    const hhSizeRaw = ($('manual-household-size')?.value || '').trim();
    const consent = $('manual-consent')?.value || '';
    const needsAssist = !!$('manual-needs-assistance')?.checked;
    const householdId = ($('manual-household-id')?.value || '').trim() || undefined;
    const medicalNotes = ($('manual-medical-notes')?.value || '').trim();

    if (kana) generalValues.kana = kana;
    if (birthDate) generalValues.birth_date = birthDate;
    if (address) generalValues.pre_disaster_address = address;
    if (shelterType) generalValues.shelter_type = shelterType;
    if (zone) generalValues.zone_or_room = zone;
    if (hhSizeRaw && Number.isFinite(Number(hhSizeRaw))) generalValues.household_size = Number(hhSizeRaw);
    if (consent) generalValues.consent_safety_disclosure = consent;
    generalValues.needs_assistance = needsAssist;

    const entryId = `ent_staff_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    const restrictedEnvelopes = {};
    if (medicalNotes) {
      if (!rec.externalRoleKeys?.medical_officer && !rec.medicalKey) {
        rec.medicalKey = await generateEncryptionKeyPair('#medical_officer', 'X-Wing');
      }
      const intakeManifest = await buildIntakeManifest(rec);
      restrictedEnvelopes.medical_officer = await sealRestrictedRosterFields({
        senderPrivateJwk: state.identity.signing.privateJwk,
        senderPublicJwk: state.identity.signing.publicJwk,
        recipientManifest: intakeManifest,
        rosterId: rec.roster.roster_id,
        entryId,
        allowedRoles: ['medical_officer'],
        includeHqEscrow: true,
        values: { medical_notes: medicalNotes },
      });
    }

    const dedupDigests = await computeDedupDigests(rec.roster.dedup_salt, rec.roster.fields, generalValues);
    const existingEntries = materializeRosterEntries(rec.roster, rec.events || []);
    const dups = findDuplicateCandidates(existingEntries, dedupDigests);
    if (dups.length > 0) {
      pendingDuplicates.push({
        sourceEntryId: entryId,
        targetEntryId: dups[0].entry.entry_id,
        label: fullName,
      });
    }

    const ev = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId,
      actorSigning: state.identity.signing,
      body: {
        kind: 'entry.created',
        trust_level: 'staff_verified',
        status: 'active',
        household_id: householdId,
        proxy_by: { staff_did: state.identity.did, relation: '受付スタッフ代理登録' },
        general_values: generalValues,
        restricted_envelopes: restrictedEnvelopes,
        dedup_digests: dedupDigests,
      },
    });
    rec.events = mergeRosterEvents(rec.events || [], [ev]);
    saveState();

    // Reset fields (optionally keep household_id & zone for rapid family member entry)
    $('manual-full-name').value = '';
    $('manual-kana').value = '';
    $('manual-birth-date').value = '';
    $('manual-needs-assistance').checked = false;
    $('manual-medical-notes').value = '';
    if (!keepHousehold) {
      $('manual-household-id').value = '';
      $('manual-household-size').value = '';
      $('manual-address').value = '';
      $('manual-zone').value = '';
    }
    renderRosterView();
    const createdEntry = materializeRosterEntries(rec.roster, rec.events || []).find((e) => e.entry_id === entryId);
    if (createdEntry) void showEvacueePassCard(rec, createdEntry);
    toast(`「${fullName}」をスタッフ代理登録し、紙QR避難者証を生成しました`);
  }

  $('roster-manual-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    void submitManualEntry(false);
  });
  $('btn-manual-keep-hh')?.addEventListener('click', () => {
    void submitManualEntry(true);
  });

  $('roster-filter-status')?.addEventListener('change', () => renderRosterView());
  $('roster-search')?.addEventListener('input', () => renderRosterView());
  $('roster-supply-round')?.addEventListener('input', () => renderRosterView());

  $('btn-roster-export-hq')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec) return;
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const report = generateShelterSituationReport(rec.roster, entries);
    downloadText(`${rec.roster.roster_id}-hq-report.json`, JSON.stringify(report, null, 2), 'application/json;charset=utf-8');
    toast('災害対策本部向け定時報告（PII なし）を出力しました');
  });

  $('btn-roster-export-safety-csv')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec) return;
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const allowed = filterForSafetyInquiry(entries);
    const csv = formatRosterCsv(rec.roster, allowed, { applyMask: true });
    downloadText(`${rec.roster.roster_id}-safety-inquiry.csv`, csv, 'text/csv;charset=utf-8');
    toast(`安否照会可リストを出力しました（公開同意 ${allowed.length} 件 / 非公開・支援措置は除外）`);
  });

  $('btn-roster-relay-sync')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing || !state.identity?.encryption || !state.identity?.manifest) return;
    try {
      const peerManifests = await resolveSyncPeerManifests(rec);
      const syncManifest = await buildIntakeManifest(rec);
      const adapter = createRelayEnvelopeRosterSyncAdapter({
        rosterId: rec.roster.roster_id,
        senderSigning: state.identity.signing,
        syncRecipientManifest: syncManifest,
        peerManifests,
        syncRecipientKeys: {
          signing: state.identity.signing,
          encryption: state.identity.encryption.privateJwk,
        },
      });
      const pushed = await adapter.pushEvents(rec.events || []);
      const pulled = await adapter.pullEvents();
      if (pulled.events.length > 0) {
        rec.events = mergeRosterEvents(rec.events || [], pulled.events);
        saveState();
        renderRosterView();
      }
      const peerInfo = peerManifests.length > 0 ? `（ピア ${peerManifests.length} 件へ配信）` : '';
      toast(`リレー同期完了${peerInfo}: 送信 ${pushed.pushed} 件 / 受信 ${pulled.events.length} 件`);
    } catch (err) {
      toast(err.message || 'リレー同期に失敗しました', 'err');
    }
  });

  $('btn-roster-export-csv')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec) return;
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const csv = formatRosterCsv(rec.roster, entries, { applyMask: true });
    downloadText(`${rec.roster.roster_id}-masked.csv`, csv, 'text/csv;charset=utf-8');
    toast('マスク済み CSV を出力しました');
  });

  $('btn-roster-export-bundle')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec) return;
    try {
      if (state.identity?.signing && state.identity?.encryption && state.identity?.manifest) {
        const manifest = await buildIntakeManifest(rec);
        const encrypted = await exportEncryptedRosterEventsBundle({
          rosterId: rec.roster.roster_id,
          events: rec.events || [],
          senderSigning: state.identity.signing,
          recipientManifest: manifest,
          allowedRoles: ['general', HQ_ESCROW_ROLE],
        });
        downloadText(`${rec.roster.roster_id}-sync-bundle.sroster.cose`, encrypted, 'text/plain;charset=utf-8');
        const escrowLabel = rec.hqEscrowKey ? '（本部エスクロー鍵にも多重暗号化）' : '';
        toast(`暗号化オフライン同期バンドルを書き出しました${escrowLabel}`);
        return;
      }
      const bundle = exportRosterEventsBundle(rec.roster.roster_id, rec.events || []);
      downloadText(`${rec.roster.roster_id}-sync-bundle.json`, bundle, 'application/json;charset=utf-8');
      toast('オフライン同期バンドルを書き出しました');
    } catch (err) {
      toast(err.message || '同期バンドルの書き出しに失敗しました', 'err');
    }
  });

  $('input-roster-import-bundle')?.addEventListener('change', async (e) => {
    const [file] = e.target.files || [];
    e.target.value = '';
    const rec = currentRecord();
    if (!file || !rec) return;
    try {
      const text = await file.text();
      const { accepted, rejected, encrypted } = await importAnyRosterEventsBundle(text, {
        expectedRosterId: rec.roster.roster_id,
        recipientPrivateJwk: state.identity?.encryption?.privateJwk,
        recipientDid: state.identity?.did,
      });
      rec.events = mergeRosterEvents(rec.events || [], accepted);
      saveState();
      renderRosterView();
      toast(`${encrypted ? '暗号化' : ''}同期バンドルを取込: 有効 ${accepted.length} 件 / 拒否 ${rejected} 件`);
    } catch (err) {
      toast(err.message || '同期バンドルの取込に失敗しました', 'err');
    }
  });

  $('btn-roster-batch-issue-vc')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing) return;
    const format = $('roster-vc-format')?.value || 'mso_mdoc';
    const template = rec.roster.credential_templates?.[0];
    if (!template) { toast('この名簿には VC テンプレートがありません', 'err'); return; }

    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const eligible = entries.filter((e) => (
      e.status === 'active'
      && !e.issued_credentials.some((c) => c.template_id === template.template_id && c.status === 'active')
    ));
    if (eligible.length === 0) {
      toast('新規 VC 発行対象の在籍者（active・未発行）がいません');
      return;
    }

    try {
      const issuedArtifacts = [];
      const newEvents = [];
      let nextIdx = entries.reduce((max, e) => Math.max(max, ...e.issued_credentials.map((c) => (c.status_list_index ?? -1) + 1)), 0);

      for (const entry of eligible) {
        if (format === 'dc+sd-jwt') {
          const holderPub = entry.reply_target?.did?.startsWith('did:jwk:')
            ? publicJwkFromDidJwk(entry.reply_target.did)
            : state.identity.signing.publicJwk;
          const signer = createLocalWebCryptoSdJwtSigner(state.identity.did, state.identity.signing.privateJwk);
          const issued = await issueSdJwtFromRosterEntry(signer, {
            roster: rec.roster,
            entry,
            templateId: template.template_id,
            holderPublicJwk: holderPub,
            statusListIndex: nextIdx++,
          });
          newEvents.push(await createSignedRosterEvent({
            rosterId: rec.roster.roster_id,
            entryId: entry.entry_id,
            actorSigning: state.identity.signing,
            body: { kind: 'entry.credential_issued', credential: issued.credentialRef },
          }));
          issuedArtifacts.push({
            entry_id: entry.entry_id,
            name: entry.general_values.full_name || entry.entry_id,
            format: 'dc+sd-jwt',
            credential_id: issued.credentialId,
            sd_jwt: issued.sdJwtCompact,
          });
        } else {
          const { uri, preAuthorizedCode } = createOid4vciPreAuthorizedOffer({
            credentialIssuerUrl: location.origin,
            configurationId: template.mdoc?.doctype || template.template_id,
            requireTxCode: true,
          });
          const credId = `mdoc_${Date.now()}_${nextIdx}`;
          newEvents.push(await createSignedRosterEvent({
            rosterId: rec.roster.roster_id,
            entryId: entry.entry_id,
            actorSigning: state.identity.signing,
            body: {
              kind: 'entry.credential_issued',
              credential: {
                credential_id: credId,
                template_id: template.template_id,
                format: 'mso_mdoc',
                issued_at: Date.now(),
                status_list_index: nextIdx++,
              },
            },
          }));
          issuedArtifacts.push({
            entry_id: entry.entry_id,
            name: entry.general_values.full_name || entry.entry_id,
            format: 'mso_mdoc',
            credential_id: credId,
            oid4vci_offer_uri: uri,
            pre_authorized_code: preAuthorizedCode,
          });
        }
      }

      rec.events = mergeRosterEvents(rec.events || [], newEvents);
      saveState();
      renderRosterView();

      const outBox = $('roster-vc-output-box');
      if (outBox) {
        const head = document.createElement('strong');
        head.textContent = `🪪 ${issuedArtifacts.length} 件の ${format} 発行データを生成しました`;
        const dlBtn = document.createElement('button');
        dlBtn.type = 'button';
        dlBtn.className = 'btn small-btn';
        dlBtn.textContent = '発行バンドル JSON を保存';
        dlBtn.addEventListener('click', () => {
          downloadText(`${rec.roster.roster_id}-issued-${format}.json`, JSON.stringify(issuedArtifacts, null, 2), 'application/json;charset=utf-8');
        });
        const closeBtn = document.createElement('button');
        closeBtn.type = 'button';
        closeBtn.className = 'btn small-btn';
        closeBtn.textContent = '閉じる';
        closeBtn.addEventListener('click', () => { outBox.classList.add('hidden'); outBox.replaceChildren(); });
        const row = document.createElement('div');
        row.className = 'btn-row';
        row.append(dlBtn, closeBtn);
        outBox.replaceChildren(head, row);
        outBox.classList.remove('hidden');
      }
      toast(`${issuedArtifacts.length} 件の VC（${format}）を発行記録しました`);
    } catch (err) {
      toast(err.message || 'VC 発行に失敗しました', 'err');
    }
  });

  $('btn-roster-revoke-due-vc')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing) return;
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const due = listCredentialsRequiringRevocation(rec.roster, entries);
    if (due.length === 0) {
      toast('現在、失効が必要な VC はありません');
      return;
    }
    const revokeEvents = [];
    for (const item of due) {
      revokeEvents.push(await createSignedRosterEvent({
        rosterId: rec.roster.roster_id,
        entryId: item.entry_id,
        actorSigning: state.identity.signing,
        body: {
          kind: 'entry.credential_revoked',
          credential_id: item.credential.credential_id,
          reason: `名簿ステータス変更 (${item.entry_status}) による自動失効`,
        },
      }));
    }
    rec.events = mergeRosterEvents(rec.events || [], revokeEvents);
    saveState();
    renderRosterView();
    toast(`${revokeEvents.length} 件の VC を失効登録しました（Status List 更新対象）`);
  });

  $('btn-roster-broadcast-send')?.addEventListener('click', async () => {
    const rec = currentRecord();
    const textInput = $('roster-broadcast-text');
    const text = (textInput?.value || '').trim();
    if (!rec || !text || !state.identity?.signing) {
      toast('一斉連絡の本文を入力してください', 'err');
      return;
    }
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const targets = entries.filter((e) => e.status !== 'removed' && e.reply_target?.did);
    if (targets.length === 0) {
      toast('返信先 DID を持つメンバーがいません', 'err');
      return;
    }
    let sent = 0;
    let failed = 0;
    for (const entry of targets) {
      try {
        let targetManifest = entry.reply_target.manifest;
        if (!targetManifest) {
          const kh = await keyHashFromDid(entry.reply_target.did);
          const res = await fetch(`${state.identity.relayUrl}/manifests/${kh}`, { redirect: 'error' });
          if (!res.ok) throw new Error(`HTTP ${res.status}`);
          targetManifest = await verifySignedManifest(await res.json());
        }
        const sealed = await sealDeliveryEnvelope({
          senderPrivateJwk: state.identity.signing.privateJwk,
          senderPublicJwk: state.identity.signing.publicJwk,
          recipientManifest: targetManifest,
          docId: `bcast_${rec.roster.roster_id}_${Date.now()}_${sent}`,
          contentType: 'application/json',
          payload: {
            kind: 'roster.broadcast',
            roster_id: rec.roster.roster_id,
            roster_title: rec.roster.title,
            text,
            sent_at: Date.now(),
          },
        });
        const bytes = base64UrlDecode(sealed.envelope.slice('sdd1:'.length));
        const envelopeId = await sha256Hex(bytes);
        const delivered = await deliverEnvelopeToRelays(targetManifest, { envelope: sealed.envelope, envelopeId, bytes }, { binary: true });
        if (delivered.succeeded.length > 0) sent++;
        else failed++;
      } catch {
        failed++;
      }
    }
    if (sent > 0 && textInput) textInput.value = '';
    toast(`E2EE 一斉連絡完了: 送信成功 ${sent} 件 / 失敗 ${failed} 件`, failed > 0 && sent === 0 ? 'err' : 'ok');
  });

  $('btn-roster-s3-sync')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec || !state.identity?.signing || !state.identity?.encryption || !state.identity?.manifest) return;
    try {
      const peerManifests = await resolveSyncPeerManifests(rec);
      const syncManifest = await buildIntakeManifest(rec);
      const adapter = createS3SnapshotRosterSyncAdapter({
        rosterId: rec.roster.roster_id,
        senderSigning: state.identity.signing,
        syncRecipientManifest: syncManifest,
        peerManifests,
        syncRecipientKeys: {
          signing: state.identity.signing,
          encryption: state.identity.encryption.privateJwk,
        },
        storageBucketId: 'default',
      });
      const pushed = await adapter.pushSnapshot(rec.events || []);
      const pulled = await adapter.pullEvents();
      if (pulled.events.length > 0) {
        rec.events = mergeRosterEvents(rec.events || [], pulled.events);
        saveState();
        renderRosterView();
      }
      const peerInfo = peerManifests.length > 0 ? ` / ピア ${peerManifests.length} 件` : '';
      toast(`S3 スナップショット同期完了 (${pushed.tier}${peerInfo}): 送信 ${pushed.pushed} 件 / 受信 ${pulled.events.length} 件`);
    } catch (err) {
      toast(err.message || 'S3 スナップショット同期に失敗しました', 'err');
    }
  });

  return { renderRosterView, renderEventList, openRecord, showNewEvent, showOverview, showTemplates, ingestInboxResponses };
}
