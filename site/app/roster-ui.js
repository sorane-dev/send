// SPDX-License-Identifier: MIT OR Apache-2.0
// Organizer Roster UI controller for soraneSend Web PWA (M2).

import {
  createAttendeeRosterTemplate,
  createEmployeeRosterTemplate,
  createEvacueeRosterTemplate,
  createSignedRosterEvent,
  exportRosterEventsBundle,
  findDuplicateCandidates,
  formatRosterCsv,
  importRosterEventsBundle,
  materializeRosterEntries,
  mergeRosterEvents,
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
    const items = [
      ['総登録数', String(s.total_entries)],
      ['在籍・入所中', String(s.active_entries)],
      ['受付待ち', String(s.counts_by_status.pending)],
      ['世帯数', String(s.distinct_households)],
      ['要配慮・機微あり', String(s.entries_with_restricted_data)],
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

  function renderEntries(rec, entries) {
    const tbody = $('roster-entries-tbody');
    if (!tbody) return;
    const statusFilter = $('roster-filter-status')?.value || 'all';
    const query = ($('roster-search')?.value || '').trim().toLowerCase();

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
      td.textContent = '表示する名簿データがありません。招待 QR またはオフライン受付から登録してください。';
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
      const subParts = Object.entries(entry.general_values)
        .filter(([k]) => k !== 'full_name' && k !== 'name')
        .slice(0, 3)
        .map(([, v]) => Array.isArray(v) ? v.join(', ') : String(v));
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

      // Trust level cell
      const tdTrust = document.createElement('td');
      const trustBadge = document.createElement('span');
      trustBadge.className = `roster-pill trust-${entry.trust_level}`;
      trustBadge.textContent = TRUST_LABEL[entry.trust_level] || entry.trust_level;
      tdTrust.append(trustBadge);

      // Household & restricted cell
      const tdMeta = document.createElement('td');
      const metaText = [];
      if (entry.household_id) metaText.push(`世帯: ${entry.household_id}`);
      const restrictedRoles = Object.keys(entry.restricted_envelopes || {});
      if (restrictedRoles.length > 0) metaText.push(`🔒 ${restrictedRoles.join(',')}`);
      if (entry.reply_target?.did) metaText.push('↩ 返信可');
      tdMeta.className = 'small';
      tdMeta.textContent = metaText.join(' / ') || '—';

      // Checkins cell
      const tdCheckin = document.createElement('td');
      tdCheckin.className = 'small';
      tdCheckin.textContent = `${entry.checkins.length} 回`;

      // Actions cell
      const tdAct = document.createElement('td');
      const btnCheckin = document.createElement('button');
      btnCheckin.type = 'button';
      btnCheckin.className = 'btn small-btn';
      btnCheckin.textContent = '+打刻';
      btnCheckin.disabled = entry.status === 'removed';
      btnCheckin.addEventListener('click', async () => {
        if (!state.identity?.signing) return;
        const ev = await createSignedRosterEvent({
          rosterId: rec.roster.roster_id,
          entryId: entry.entry_id,
          actorSigning: state.identity.signing,
          body: {
            kind: 'entry.checkin',
            checkin: {
              checkin_id: `chk_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
              kind: 'staff_checkin',
              recorded_at: Date.now(),
              actor_did: state.identity.did,
            },
          },
        });
        rec.events = mergeRosterEvents(rec.events, [ev]);
        saveState();
        renderRosterView();
        toast('チェックインを打刻しました');
      });
      tdAct.append(btnCheckin);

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
    renderInviteBox(rec);
    renderEntries(rec, entries);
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
    const dupMessages = [];

    for (const row of collected.rows) {
      if (existingEnvelopeIds.has(row.envelopeId)) continue;
      const ev = await spotRowV2ToRosterCreatedEvent(rec.roster, row, state.identity.signing, {
        initialStatus: 'pending',
      });
      const dups = findDuplicateCandidates(existingEntries, ev.body.dedup_digests || []);
      if (dups.length > 0) {
        dupMessages.push(`${row.generalValues.full_name || row.entryId}（既存行 ${dups[0].entry.entry_id} と重複候補）`);
      }
      newEvents.push(ev);
    }

    if (newEvents.length > 0) {
      rec.events = mergeRosterEvents(rec.events || [], newEvents);
      saveState();
    }

    const dupBanner = $('roster-dup-alert');
    if (dupBanner) {
      if (dupMessages.length > 0) {
        dupBanner.textContent = `⚠ 重複候補を検知しました: ${dupMessages.join(' / ')}`;
        dupBanner.classList.remove('hidden');
      } else {
        dupBanner.classList.add('hidden');
      }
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
    activeRosterId = e.target.value || null;
    $('roster-dup-alert')?.classList.add('hidden');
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
    rosters[roster.roster_id] = { roster, events: [], invitation: null };
    activeRosterId = roster.roster_id;
    $('roster-create-title').value = '';
    saveState();
    renderRosterView();
    toast(`名簿「${title}」を作成しました`);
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

  $('roster-filter-status')?.addEventListener('change', () => renderRosterView());
  $('roster-search')?.addEventListener('input', () => renderRosterView());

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
