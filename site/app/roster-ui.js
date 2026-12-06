// SPDX-License-Identifier: MIT OR Apache-2.0
// Organizer Roster UI controller for soraneSend Web PWA (Field-Ready Shelter Edition).

import { base64UrlDecode, sha256Hex } from './protocol/cose-envelope.js';
import { deliverEnvelopeToRelays } from './protocol/delivery-client.js';
import { DEFAULT_PUBLIC_RELAY_URL } from './protocol/findability.js';
import {
  createSignedManifest,
  generateEncryptionKeyPair,
  keyHashFromDid,
  publicJwkFromDidJwk,
  sealDeliveryEnvelope,
  verifySignedManifest,
} from './protocol/delivery-envelope.js';
import { createOid4vciPreAuthorizedOffer } from './protocol/mdoc-issuer.js';
import { compileProcedureTemplate, parseProcedureTemplateMarkdown } from './protocol/procedure-template.js';
import { renderApplicantPreview } from '../spot/form-view.js';
import {
  computeDedupDigests,
  createAttendeeRosterTemplate,
  createEmployeeRosterTemplate,
  createEvacueeRosterTemplate,
  createRelayEnvelopeRosterSyncAdapter,
  createS3SnapshotRosterSyncAdapter,
  createSignedRosterEvent,
  exportRosterEventsBundle,
  filterForSafetyInquiry,
  findDuplicateCandidates,
  formatRosterCsv,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  importRosterEventsBundle,
  listCredentialsRequiringRevocation,
  materializeRosterEntries,
  mergeRosterEvents,
  openRestrictedRosterFields,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  sealRestrictedRosterFields,
  summarizeRoster,
} from './protocol/roster.js';
import {
  createLocalWebCryptoSdJwtSigner,
  issueSdJwtFromRosterEntry,
} from './protocol/sdjwt-issuer.js';
import {
  collectSpotRosterV2,
  createSpotInvitationV2,
  SPOT_V2_MAX_FIELDS,
  SpotV2QrCapacityError,
  spotFormV2FromRoster,
  spotOrganizerCode,
  spotRowV2ToRosterCreatedEvent,
} from './protocol/spot-intake.js';

const STATUS_OPTIONS = [
  ['pending', '受付待ち'],
  ['active', '在籍・入所中'],
  ['temporarily_away', '一時外出'],
  ['checked_out', '退所・退職'],
  ['removed', '抹消済み'],
];

const PROCEDURE_STATUS_OPTIONS = [
  ['pending', '審査待ち'],
  ['active', '審査済み'],
  ['temporarily_away', '保留'],
  ['checked_out', '手続き完了'],
  ['removed', '取り消し済み'],
];

const TRUST_LABEL = {
  vc_attested: '🪪 VC確認済',
  staff_verified: '✓ スタッフ確認',
  self_asserted: '自己申告',
};

function downloadText(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function initRosterUi({ state, saveState, toast, $, attachProcedureGuide, getRelayApiBase, ensureManifest }) {
  let activeRosterId = null;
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

  function intakeBlock(template) {
    const identity = template.identity_verification;
    if (identity?.required || identity?.require_identity_match || identity?.claims?.some((claim) => claim.required)
      || template.intake_fields.some((field) => field.from_id_claim)) {
      return 'この手続きでは本人確認が必須です。Web 受付の本人確認が利用可能になるまで招待は発行できません。';
    }
    if (template.intake_fields.some((field) => field.sensitivity === 'restricted')) {
      return '限定閲覧の入力項目があります。担当者の鍵を設定できる受付環境で招待を発行してください。';
    }
    return '';
  }

  function intakeDefinition(rec, identity) {
    const relay = getRelayApiBase(identity.relayUrl);
    if (!rec.procedure) return spotFormV2FromRoster(rec.roster, relay);
    const blocked = intakeBlock(parseProcedureTemplateMarkdown(rec.procedure.source));
    if (blocked) throw new Error(blocked);
    if (rec.roster.owner_anchor_did !== identity.did) throw new Error('申請台帳の作成者として開いてください。');
    if (relay !== `${DEFAULT_PUBLIC_RELAY_URL}/api/delivery/v1`) {
      throw new Error('Web の申請受付には send.sorane.dev のリレーを指定してください。');
    }
    const relays = identity.manifest?.relays;
    if (relays?.length !== 1 || relays[0].url !== relay || !['cloudflare', 'custom'].includes(relays[0].provider)) {
      throw new Error('受付に使うリレーで送信者情報を再公開してください。');
    }
    return { ...rec.procedure.form, relay };
  }

  function ensureStore() {
    if (!state.rosters || typeof state.rosters !== 'object') {
      state.rosters = {};
    }
    return state.rosters;
  }

  function currentRecord() {
    const rosters = ensureStore();
    if (activeRosterId && rosters[activeRosterId]) return rosters[activeRosterId];
    const firstKey = Object.keys(rosters)[0] || null;
    activeRosterId = firstKey;
    return firstKey ? rosters[firstKey] : null;
  }

  function stopCameraScanner() {
    if (cameraScanner) {
      cameraScanner.stop();
      cameraScanner = null;
    }
    $('roster-cam-video')?.classList.add('hidden');
    $('btn-roster-cam-stop')?.classList.add('hidden');
  }

  function renderSelector() {
    const select = $('roster-select');
    if (!select) return;
    const rosters = ensureStore();
    const keys = Object.keys(rosters);
    const placeholder = document.createElement('option');
    placeholder.value = '';
    placeholder.textContent = keys.length ? '名簿を選択...' : '名簿はまだありません';
    const opts = [placeholder];
    for (const id of keys) {
      const rec = rosters[id];
      const opt = document.createElement('option');
      opt.value = id;
      opt.textContent = `${rec.roster.title} (${rec.procedure ? '申請' : rec.roster.template_kind})`;
      opts.push(opt);
    }
    select.replaceChildren(...opts);
    if (activeRosterId && rosters[activeRosterId]) {
      select.value = activeRosterId;
    }
  }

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
          ...Object.values(entry.general_values).map((v) => Array.isArray(v) ? v.join(' ') : String(v)),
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
        ? '申請が届いたら「オンライン回収」で台帳に取り込みます。'
        : '表示する名簿データがありません。招待 QR・カメラ連続スキャン・スタッフ代理登録から登載してください。';
      tr.append(td);
      tbody.replaceChildren(tr);
      return;
    }

    const rows = visible.map((entry) => {
      const tr = document.createElement('tr');

      // Primary fields cell
      const tdMain = document.createElement('td');
      const primaryName = entry.general_values.full_name || entry.general_values.name || entry.entry_id;
      const title = document.createElement('strong');
      title.textContent = String(primaryName);
      const subParts = rec.procedure ? rec.roster.fields.flatMap((field) => {
        const value = entry.general_values[field.id];
        return value === undefined ? [] : [`${field.label} ${Array.isArray(value) ? value.join('、') : value}`];
      }) : [
        entry.general_values.shelter_type,
        entry.general_values.zone_or_room,
        entry.general_values.household_size ? `${entry.general_values.household_size}人` : '',
        entry.general_values.organization,
        entry.general_values.department,
      ].filter(Boolean).map(String);
      const sub = document.createElement('div');
      sub.className = 'small muted';
      sub.textContent = subParts.join(' / ') || entry.entry_id;
      tdMain.append(title, sub);

      // Status select cell
      const tdStatus = document.createElement('td');
      const statusSel = document.createElement('select');
      statusSel.className = 'ai-select roster-status-select';
      statusSel.disabled = entry.status === 'removed';
      for (const [val, lbl] of rec.procedure ? PROCEDURE_STATUS_OPTIONS : STATUS_OPTIONS) {
        const o = document.createElement('option');
        o.value = val;
        o.textContent = lbl;
        statusSel.append(o);
      }
      statusSel.value = entry.status;
      statusSel.addEventListener('change', async () => {
        const nextStatus = statusSel.value;
        if (!state.identity?.signing) return;
        const ev = await createSignedRosterEvent({
          rosterId: rec.roster.roster_id,
          entryId: entry.entry_id,
          actorSigning: state.identity.signing,
          body: nextStatus === 'removed'
            ? { kind: 'entry.removed', reason: '管理者による抹消' }
            : { kind: 'entry.status_changed', status: nextStatus },
        });
        rec.events = mergeRosterEvents(rec.events, [ev]);
        saveState();
        renderRosterView();
        toast(`ステータスを ${nextStatus} に更新しました`);
      });
      tdStatus.append(statusSel);

      // Trust level + Safety disclosure cell
      const tdTrust = document.createElement('td');
      const trustBadge = document.createElement('span');
      trustBadge.className = `roster-pill trust-${entry.trust_level}`;
      trustBadge.textContent = TRUST_LABEL[entry.trust_level] || entry.trust_level;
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
      tdMeta.className = 'small';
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

      tdAct.append(actWrap);
      tr.append(tdMain, tdStatus, tdTrust, tdMeta, tdCheckin, tdAct);
      if (rec.procedure) {
        tdCheckin.hidden = true;
        tdAct.hidden = true;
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
    tokenEl.value = rec.invitation.invitation;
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
    const spotLink = $('link-roster-spot-open');
    if (spotLink) {
      spotLink.href = `../spot/#invite=${encodeURIComponent(rec.invitation.invitation)}`;
    }
    import('../spot/qr.js').then(({ drawQrCode }) => {
      const canvas = $('roster-invite-qr');
      if (canvas) drawQrCode(canvas, rec.invitation.invitation, 'Byte');
    }).catch(() => {});
  }

  function renderRosterView() {
    renderSelector();
    const rec = currentRecord();
    $('roster-empty')?.classList.toggle('hidden', !!rec);
    $('roster-workspace')?.classList.toggle('hidden', !rec);
    if (!rec) return;

    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const summary = summarizeRoster(rec.roster, entries);
    const procedure = rec.procedure;
    for (const id of ['roster-summary-grid', 'roster-manual-card', 'roster-hq-card', 'roster-vc-card', 'btn-roster-enable-medical']) {
      $(id)?.classList.toggle('hidden', Boolean(procedure));
    }
    $('procedure-active')?.classList.toggle('hidden', !procedure);
    $('roster-checkin-heading').hidden = Boolean(procedure);
    $('roster-actions-heading').hidden = Boolean(procedure);
    const filters = $('roster-filter-status').options;
    filters[0].textContent = procedure ? 'すべて（取り消し除く）' : 'すべて（抹消除く）';
    for (const [value, label] of procedure ? PROCEDURE_STATUS_OPTIONS : STATUS_OPTIONS) {
      const option = [...filters].find((filter) => filter.value === value);
      if (option) option.textContent = procedure ? label : `${label} (${value})`;
    }
    const blocked = procedure && intakeBlock(procedure.template);
    if (procedure) {
      renderProcedure($('procedure-active-content'), procedure.template);
      $('procedure-intake-status').textContent = blocked || '';
    }
    $('btn-roster-gen-qr').disabled = Boolean(blocked);
    $('btn-roster-collect-online').disabled = Boolean(blocked);
    if (!procedure) renderSummary(rec.roster, entries);
    renderDuplicateBanner(rec);
    renderInviteBox(rec);
    renderEntries(rec, entries);
    if (!procedure) renderHqReport(rec.roster, entries);

    const vcStatusEl = $('roster-vc-status');
    if (vcStatusEl) {
      vcStatusEl.textContent = `発行済アクティブ VC: ${summary.credentials_active} 件 / 失効済: ${summary.credentials_revoked} 件 / ステータス連動で要失効: ${summary.credentials_needing_revocation} 件`;
    }

    const medBtn = $('btn-roster-enable-medical');
    if (medBtn) {
      medBtn.textContent = rec.medicalKey ? '🩺 救護班鍵 有効済' : '🩺 救護班鍵を有効化';
    }
  }

  async function buildIntakeManifest(rec) {
    if (!rec.medicalKey) return state.identity.manifest;
    return createSignedManifest({
      rootPrivateJwk: state.identity.signing.privateJwk,
      rootPublicJwk: state.identity.signing.publicJwk,
      seq: (state.identity.manifest?.seq || 1) + 1,
      encryptionKeys: [
        {
          id: state.identity.encryption.id,
          alg: state.identity.encryption.alg,
          publicKeyJwk: state.identity.encryption.publicJwk,
          role: 'general',
        },
        {
          id: rec.medicalKey.id,
          alg: rec.medicalKey.alg,
          publicKeyJwk: rec.medicalKey.publicJwk,
          role: 'medical_officer',
        },
      ],
      relays: state.identity.manifest.relays,
    });
  }

  async function ingestSpotEnvelopes(rec, offlineTokens, { offlineOnly = true } = {}) {
    if (!state.identity?.signing || !state.identity?.encryption || !state.identity?.manifest) {
      toast('先にアカウントを作成・復号してください', 'err');
      return;
    }
    const definition = intakeDefinition(rec, state.identity);
    if (!rec.invitation) {
      const inv = await createSpotInvitationV2(
        definition,
        state.identity.signing,
      );
      rec.invitation = inv;
    }
    const openForm = {
      form: rec.invitation.form,
      formSha256: rec.invitation.formSha256,
      manifest: state.identity.manifest,
    };
    const collected = await collectSpotRosterV2(
      openForm,
      { signing: state.identity.signing, encryption: state.identity.encryption.privateJwk },
      offlineTokens,
      { offlineOnly },
    );

    const existingEntries = materializeRosterEntries(rec.roster, rec.events || []);
    const existingEnvelopeIds = new Set(existingEntries.map((e) => e.source_envelope_id).filter(Boolean));
    const newEvents = [];

    for (const row of collected.rows) {
      if (existingEnvelopeIds.has(row.envelopeId)) continue;
      const ev = await spotRowV2ToRosterCreatedEvent(rec.roster, row, state.identity.signing);
      const dups = findDuplicateCandidates(existingEntries, ev.body.dedup_digests || []);
      if (dups.length > 0) {
        pendingDuplicates.push({
          sourceEntryId: ev.entry_id,
          targetEntryId: dups[0].entry.entry_id,
          label: String(row.generalValues.full_name || row.entryId),
        });
      }
      newEvents.push(ev);
    }

    if (newEvents.length > 0) {
      rec.events = mergeRosterEvents(rec.events || [], newEvents);
      saveState();
    }

    renderRosterView();
    if (newEvents.length > 0) {
      toast(`${newEvents.length} 件の名簿レコードを登載しました`);
    } else if (collected.rejected > 0) {
      toast(`復号できない回答が ${collected.rejected} 件ありました`, 'err');
    } else {
      toast('新しい受付データはありませんでした');
    }
  }

  // Event bindings
  $('procedure-file').addEventListener('change', async (event) => {
    const revision = ++procedureReading;
    const [file] = event.target.files;
    const identity = state.identity;
    const preview = $('procedure-preview');
    const status = $('procedure-import-status');
    procedureDraft = null;
    preview.classList.add('hidden');
    status.textContent = '';
    if (!file || !identity?.signing) return;
    const manifest = identity.manifest;
    try {
      if (file.size > 128 * 1024) throw new Error('申請テンプレートは 128 KB までです。');
      const source = await file.text();
      if (revision !== procedureReading) return;
      const template = parseProcedureTemplateMarkdown(source);
      if (template.intake_fields.length > SPOT_V2_MAX_FIELDS || template.title.length > 120) {
        throw new Error(`Web 受付は申請項目 ${SPOT_V2_MAX_FIELDS} 件、タイトル 120 文字までです。`);
      }
      const rosterId = `rst_${crypto.randomUUID()}`;
      const { roster, spotFormV2, aiGuide } = compileProcedureTemplate(template, {
        ownerAnchorDid: identity.did, relayUrl: getRelayApiBase(identity.relayUrl), rosterId,
      });
      const record = { roster, events: [], procedure: { source, template, form: spotFormV2, guide: aiGuide } };
      const blocked = intakeBlock(template);
      if (!blocked) {
        // Measure the signed token using the real form and sender key. Nothing is published during preview.
        await createSpotInvitationV2(intakeDefinition(record, identity), identity.signing);
      }
      if (revision !== procedureReading || state.identity !== identity) return;
      if (identity.manifest !== manifest) throw new Error('受付設定が変更されました。申請テンプレートを読み込み直してください。');
      procedureDraft = { identity, manifest, record };
      renderProcedure($('procedure-preview-content'), template);
      $('procedure-preview-content').append(renderApplicantPreview(spotFormV2));
      status.textContent = blocked;
      preview.classList.remove('hidden');
    } catch (error) {
      if (revision === procedureReading) {
        status.textContent = error instanceof SpotV2QrCapacityError
          ? `この申請テンプレートの招待は QR コード 1 枚に収まりません（${error.tokenBytes} バイト）。項目名や選択肢を短くして、読み込み直してください。`
          : error.message;
      }
    }
  });

  $('btn-procedure-install').addEventListener('click', async (event) => {
    const draft = procedureDraft;
    const identity = state.identity;
    if (!draft || !identity?.signing) return;
    const button = event.currentTarget;
    const status = $('procedure-import-status');
    if (draft.identity !== identity || draft.manifest !== identity.manifest
      || draft.record.procedure.form.relay !== getRelayApiBase(identity.relayUrl)) {
      procedureDraft = null;
      $('procedure-file').value = '';
      $('procedure-preview').classList.add('hidden');
      status.textContent = '受付設定が変更されました。申請テンプレートを読み込み直してください。';
      return;
    }
    const { record } = draft;
    const { source, template } = record.procedure;
    const rosters = ensureStore();
    const previous = Object.values(rosters).find((rec) => rec.roster.owner_anchor_did === identity.did
      && rec.procedure?.template.id === template.id && rec.procedure.template.version === template.version);
    if (previous) {
      status.textContent = previous.procedure.source === source
        ? 'このテンプレートは登録済みです。'
        : '同じ ID と版のテンプレートが登録済みです。内容を変更した場合は version を更新してください。';
      activeRosterId = previous.roster.roster_id;
      renderRosterView();
      return;
    }
    button.disabled = true;
    const rosterId = record.roster.roster_id;
    try {
      rosters[rosterId] = record;
      await saveState();
      stopCameraScanner();
      pendingDuplicates = [];
      activeRosterId = rosterId;
      if (procedureDraft === draft) {
        procedureDraft = null;
        $('procedure-file').value = '';
        $('procedure-preview').classList.add('hidden');
      }
      status.textContent = `「${record.roster.title}」を申請台帳に登録しました。`;
      renderRosterView();
    } catch (error) {
      delete rosters[rosterId];
      status.textContent = error.message;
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

  $('roster-select')?.addEventListener('change', (e) => {
    stopCameraScanner();
    activeRosterId = e.target.value || null;
    pendingDuplicates = [];
    $('roster-decrypted-box')?.classList.add('hidden');
    renderRosterView();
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
    renderRosterView();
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

  $('btn-roster-gen-qr')?.addEventListener('click', async () => {
    const rec = currentRecord();
    const identity = state.identity;
    if (!rec || !identity?.signing) return;
    try {
      const formDef = intakeDefinition(rec, identity);
      const invitation = await createSpotInvitationV2(formDef, identity.signing);
      if (rec.procedure) await ensureManifest(identity, formDef.relay);
      if (state.identity !== identity) return;
      const previous = rec.invitation;
      rec.invitation = invitation;
      try {
        await saveState();
      } catch (error) {
        rec.invitation = previous;
        throw error;
      }
      if (currentRecord() === rec) renderInviteBox(rec);
      toast('Spot v2 招待 QR を生成しました');
    } catch (err) {
      toast(err.message || '招待 QR の生成に失敗しました', 'err');
    }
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

  $('btn-roster-collect-online')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec) return;
    try {
      await ingestSpotEnvelopes(rec, [], { offlineOnly: false });
    } catch (err) {
      toast(err.message || 'オンライン回収に失敗しました', 'err');
    }
  });

  $('btn-roster-cam-scan')?.addEventListener('click', async () => {
    const rec = currentRecord();
    if (!rec) return;
    stopCameraScanner();
    try {
      const { startCameraQrScanner } = await import('../spot/qr.js');
      const video = $('roster-cam-video');
      video?.classList.remove('hidden');
      $('btn-roster-cam-stop')?.classList.remove('hidden');
      toast('カメラ連続スキャンを開始しました。回答 QR（SPOT1:）を映してください。');
      cameraScanner = await startCameraQrScanner(video, {
        acceptPrefixes: ['SPOT1:', 'sdd1:'],
        onDetect: async (token) => {
          await ingestSpotEnvelopes(rec, [token], { offlineOnly: true });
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
      await ingestSpotEnvelopes(rec, [raw], { offlineOnly: true });
      input.value = '';
    } catch (err) {
      toast(err.message || 'オフライン回答の復号に失敗しました', 'err');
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
      await ingestSpotEnvelopes(rec, [token], { offlineOnly: true });
    } catch (err) {
      toast(err.message || '回答 QR 画像の読取に失敗しました', 'err');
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
      if (!rec.medicalKey) {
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
    toast(`「${fullName}」をスタッフ代理登録しました`);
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
      const adapter = createRelayEnvelopeRosterSyncAdapter({
        rosterId: rec.roster.roster_id,
        senderSigning: state.identity.signing,
        syncRecipientManifest: state.identity.manifest,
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
      toast(`リレー同期完了: 送信 ${pushed.pushed} 件 / 受信 ${pulled.events.length} 件`);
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

  $('btn-roster-export-bundle')?.addEventListener('click', () => {
    const rec = currentRecord();
    if (!rec) return;
    const bundle = exportRosterEventsBundle(rec.roster.roster_id, rec.events || []);
    downloadText(`${rec.roster.roster_id}-sync-bundle.json`, bundle, 'application/json;charset=utf-8');
    toast('オフライン同期バンドルを書き出しました');
  });

  $('input-roster-import-bundle')?.addEventListener('change', async (e) => {
    const [file] = e.target.files || [];
    e.target.value = '';
    const rec = currentRecord();
    if (!file || !rec) return;
    try {
      const text = await file.text();
      const { accepted, rejected } = await importRosterEventsBundle(text, {
        expectedRosterId: rec.roster.roster_id,
      });
      rec.events = mergeRosterEvents(rec.events || [], accepted);
      saveState();
      renderRosterView();
      toast(`同期バンドルを取込: 有効 ${accepted.length} 件 / 拒否 ${rejected} 件`);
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
      const adapter = createS3SnapshotRosterSyncAdapter({
        rosterId: rec.roster.roster_id,
        senderSigning: state.identity.signing,
        syncRecipientManifest: state.identity.manifest,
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
      toast(`S3 スナップショット同期完了 (${pushed.tier}): 送信 ${pushed.pushed} 件 / 受信 ${pulled.events.length} 件`);
    } catch (err) {
      toast(err.message || 'S3 スナップショット同期に失敗しました', 'err');
    }
  });

  return { renderRosterView };
}
