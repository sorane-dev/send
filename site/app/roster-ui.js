// SPDX-License-Identifier: MIT OR Apache-2.0
// Organizer Roster UI controller for soraneSend Web PWA (Field-Ready Shelter Edition).

import {
  createSignedManifest,
  generateEncryptionKeyPair,
} from './protocol/delivery-envelope.js';
import {
  computeDedupDigests,
  createAttendeeRosterTemplate,
  createEmployeeRosterTemplate,
  createEvacueeRosterTemplate,
  createRelayEnvelopeRosterSyncAdapter,
  createSignedRosterEvent,
  exportRosterEventsBundle,
  filterForSafetyInquiry,
  findDuplicateCandidates,
  formatRosterCsv,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  importRosterEventsBundle,
  materializeRosterEntries,
  mergeRosterEvents,
  openRestrictedRosterFields,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  sealRestrictedRosterFields,
  summarizeRoster,
} from './protocol/roster.js';
import {
  collectSpotRosterV2,
  createSpotInvitationV2,
  spotFormV2FromRoster,
  spotRowV2ToRosterCreatedEvent,
} from './protocol/spot-intake.js';

const STATUS_OPTIONS = [
  ['pending', '受付待ち'],
  ['active', '在籍・入所中'],
  ['temporarily_away', '一時外出'],
  ['checked_out', '退所・退職'],
  ['removed', '抹消済み'],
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

export function initRosterUi({ state, saveState, toast, $ }) {
  let activeRosterId = null;
  let cameraScanner = null;
  let pendingDuplicates = []; // [{ sourceEntryId, targetEntryId, label }]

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
      opt.textContent = `${rec.roster.title} (${rec.roster.template_kind})`;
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
      td.colSpan = 6;
      td.className = 'muted small';
      td.textContent = '表示する名簿データがありません。招待 QR・カメラ連続スキャン・スタッフ代理登録から登載してください。';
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
      const subParts = [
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
      for (const [val, lbl] of STATUS_OPTIONS) {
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
    renderSummary(rec.roster, entries);
    renderDuplicateBanner(rec);
    renderInviteBox(rec);
    renderEntries(rec, entries);
    renderHqReport(rec.roster, entries);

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
    if (!rec.invitation) {
      const inv = await createSpotInvitationV2(
        spotFormV2FromRoster(rec.roster, state.identity.relayUrl),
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
      const ev = await spotRowV2ToRosterCreatedEvent(rec.roster, row, state.identity.signing, {
        initialStatus: 'pending',
      });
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
    if (!rec || !state.identity?.signing) return;
    try {
      const formDef = spotFormV2FromRoster(rec.roster, state.identity.relayUrl);
      rec.invitation = await createSpotInvitationV2(formDef, state.identity.signing);
      saveState();
      renderInviteBox(rec);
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

  return { renderRosterView };
}
