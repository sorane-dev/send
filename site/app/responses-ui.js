// SPDX-License-Identifier: MIT OR Apache-2.0
// Responses ledger UI, duplicate merge, supply check-in, evacuee pass print,
// entry detail modal, and correction/resubmission review flow for /app/.

import { generateSigningKeyPair } from './protocol/delivery-envelope.js';
import { DEFAULT_PUBLIC_RELAY_URL } from './protocol/findability.js';
import { ONLINE_FORM_PAGE } from './protocol/online-form.js';
import { isCorrectionRequestId } from './protocol/online-form-link.js';
import {
  checkSupplyRoundDuplicate,
  createEvacueePassToken,
  createSignedRosterEvent,
  findDuplicateCandidates,
  generateShelterSituationReport,
  hasReceivedSupplyRound,
  isRosterAnyFileValue,
  isRosterFileListValue,
  materializeRosterEntries,
  SAFETY_DISCLOSURE_ALLOW,
  SAFETY_DISCLOSURE_PROTECTED,
  summarizeRoster,
} from './protocol/roster.js';
import {
  applicationPayloadFromSpotFormV2,
  compileSpotFormToCddl,
  exportApplicationPayloadToXml,
  restrictedBlocksFromSpotEnvelopes,
  signApplicationPayloadCbor,
} from './protocol/application-payload.js';
import {
  createLocalWebCryptoSdJwtSigner,
  issueSdJwtFromRosterEntry,
} from './protocol/sdjwt-issuer.js';
import { drawQrCode } from '../spot/qr.js';
import {
  downloadBlobFile,
  entryPrimaryName,
  formatValueForSummary,
  getStatusOptions,
} from './shared-utils.js';

export function triggerPrint(classes) {
  const classList = Array.isArray(classes) ? classes : [classes];
  for (const cls of classList) document.body.classList.add(cls);
  const cleanup = () => {
    for (const cls of classList) document.body.classList.remove(cls);
  };
  window.addEventListener('afterprint', cleanup, { once: true });
  window.print();
  setTimeout(() => {
    if (!window.matchMedia?.('print')?.matches) cleanup();
  }, 1500);
}

export function createResponsesUi(deps) {
  const {
    $,
    $$,
    state,
    DEFAULT_SUPPLY_LABEL,
    EXPIRY_FORMAT,
    normalizeSupplyRoundId,
    formatSupplyLabel,
    getActiveRecord,
    saveState,
    toast,
    renderWorkspace,
    buildAttachmentCard,
    revokeDetailBlobUrls,
    downloadText,
    copyToClipboard,
  } = deps;

  let selectedPassPrintSize = 'a4';
  let correctionEntryId = null;
  let detailCddlSeq = 0;

  // ============================================================================
  // Responses Table, KPIs, Duplicate Merge, Supply Check-in, HQ Report
  // ============================================================================

  function renderResponsesPanel(rec, entries, isEvacuee) {
    const summary = summarizeRoster(rec.roster, entries);
    const kpiGrid = $('ws-kpi-grid');
    kpiGrid.replaceChildren();

    const nonRemovedTotal = entries.filter((e) => e.status !== 'removed').length;
    const kpis = isEvacuee
      ? [
          ['登録総数', nonRemovedTotal],
          ['入所中', summary.counts_by_status.active || 0],
          ['受付待ち', summary.counts_by_status.pending || 0],
          ['要配慮あり', entries.filter((e) => e.status !== 'removed' && e.general_values.needs_assistance === true).length],
        ]
      : [
          ['回答総数', nonRemovedTotal],
          ['審査待ち / 受付済', summary.counts_by_status.pending || 0],
          ['確認済み', summary.counts_by_status.active || 0],
          ['完了', summary.counts_by_status.checked_out || 0],
        ];

    for (const [label, value] of kpis) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = String(value);
      card.append(l, v);
      kpiGrid.append(card);
    }

    // Duplicate detection
    const dups = [];
    const seenPairs = new Set();
    for (const entry of entries) {
      if (entry.status === 'removed' || !entry.dedup_digests?.length) continue;
      for (const hit of findDuplicateCandidates(entries, entry.dedup_digests, entry.entry_id)) {
        const pairKey = [entry.entry_id, hit.entry.entry_id].sort().join('|');
        if (seenPairs.has(pairKey)) continue;
        seenPairs.add(pairKey);
        dups.push({ target: hit.entry, source: entry });
      }
    }
    const dupBanner = $('ws-dup-alert');
    dupBanner.replaceChildren();
    if (dups.length > 0) {
      dupBanner.classList.remove('hidden');
      const title = document.createElement('strong');
      title.textContent = `重複候補が ${dups.length} 組見つかりました`;
      dupBanner.append(title);
      for (const { target, source } of dups.slice(0, 3)) {
        const row = document.createElement('div');
        row.className = 'btn-row';
        const msg = document.createElement('span');
        msg.className = 'small';
        msg.textContent = `「${entryPrimaryName(source)}」と「${entryPrimaryName(target)}」が同一人物の可能性があります`;
        const mergeBtn = document.createElement('button');
        mergeBtn.type = 'button';
        mergeBtn.className = 'btn small-btn';
        mergeBtn.textContent = '1件に統合';
        mergeBtn.addEventListener('click', () => mergeDuplicateEntries(rec, source.entry_id, target.entry_id));
        row.append(msg, mergeBtn);
        dupBanner.append(row);
      }
    } else {
      dupBanner.classList.add('hidden');
    }

    // Filter & render rows
    const statusFilter = $('ws-filter-status').value;
    const searchQuery = $('ws-filter-search').value.trim().toLowerCase();
    const rawRound = ($('ws-supply-round')?.value || DEFAULT_SUPPLY_LABEL).trim();
    const roundId = normalizeSupplyRoundId(rawRound);
    const roundLabel = formatSupplyLabel(roundId);
    const statusOptions = getStatusOptions(rec);
    const reviews = buildReviewIndex(rec, entries);

    const scanSupplyBar = $('ws-scan-supply-bar');
    if (scanSupplyBar) scanSupplyBar.classList.toggle('hidden', !isEvacuee);
    if (isEvacuee) {
      for (const btn of $$('[data-supply-preset]')) {
        btn.setAttribute('aria-pressed', btn.dataset.supplyPreset === roundLabel ? 'true' : 'false');
      }
      const receivedCount = entries.filter((e) => e.status !== 'removed' && hasReceivedSupplyRound(e, roundId)).length;
      const progressText = `受給済: ${receivedCount} / ${nonRemovedTotal} 名`;
      const progressEl = $('ws-supply-progress');
      if (progressEl) progressEl.textContent = progressText;
      const scanLabelEl = $('ws-scan-supply-label');
      if (scanLabelEl) scanLabelEl.textContent = roundLabel;
      const scanProgressEl = $('ws-scan-supply-progress');
      if (scanProgressEl) scanProgressEl.textContent = progressText;
    }

    const filtered = entries.filter((entry) => {
      if (statusFilter === 'all' && entry.status === 'removed') return false;
      if (statusFilter !== 'all' && entry.status !== statusFilter) return false;
      if (searchQuery) {
        const hay = JSON.stringify(entry.general_values).toLowerCase();
        if (!hay.includes(searchQuery) && !entry.entry_id.toLowerCase().includes(searchQuery)) return false;
      }
      return true;
    });

    const printTitleEl = $('ws-list-print-title');
    if (printTitleEl) printTitleEl.textContent = rec.roster.title;
    const printSummaryEl = $('ws-list-print-summary');
    if (printSummaryEl) {
      printSummaryEl.textContent = `出力日時: ${EXPIRY_FORMAT.format(new Date())} / 表示件数: ${filtered.length} 件（全 ${nonRemovedTotal} 件）`;
    }

    const hasRows = filtered.length > 0;
    $('ws-entries-empty').classList.toggle('hidden', hasRows);
    $('ws-table-wrap').classList.toggle('hidden', !hasRows);

    const tbody = $('ws-entries-tbody');
    tbody.replaceChildren();
    for (const entry of filtered) {
      const review = reviews.get(entry.entry_id);
      const isOpenResub = Boolean(
        review?.referenceId
        && review.originalReview?.correctionRequest?.event_id === review.referenceId
        && entry.status !== 'checked_out'
        && entry.status !== 'removed',
      );
      const isAcceptedResub = Boolean(review?.replacesEntryId);

      const tr = document.createElement('tr');
      if (review?.referenceId && entry.status !== 'removed') tr.classList.add('row-resubmission');
      else if (review?.correctionRequest) tr.classList.add('row-correction-open');

      // Col 1: Name, meta & correction/resubmission badges
      const tdName = document.createElement('td');
      tdName.dataset.label = '氏名・主要項目';
      const nameSpan = document.createElement('span');
      nameSpan.className = 'entry-name bunsen-official-text';
      nameSpan.textContent = entryPrimaryName(entry);
      const subSpan = document.createElement('span');
      subSpan.className = 'entry-sub';
      const subParts = [];
      if (entry.general_values.shelter_type) subParts.push(String(entry.general_values.shelter_type));
      if (entry.general_values.zone_or_room) subParts.push(String(entry.general_values.zone_or_room));
      if (entry.household_id || entry.general_values.household_id) subParts.push(`世帯:${entry.household_id || entry.general_values.household_id}`);
      if (entry.trust_level === 'staff_verified') subParts.push('スタッフ代理登録');
      subSpan.textContent = subParts.join(' · ') || `ID: ${entry.entry_id.slice(0, 12)}`;
      tdName.append(nameSpan, subSpan);

      if (review && (review.correctionRequest || review.referenceId || review.replacesEntryId || review.resubmissions.length > 0)) {
        const badges = document.createElement('div');
        badges.className = 'entry-badges';
        if (isOpenResub) {
          const pill = document.createElement('span');
          pill.className = 'pill pill-resub';
          pill.textContent = '再提出';
          badges.append(pill);
          const jump = document.createElement('button');
          jump.type = 'button';
          jump.className = 'inline-link-btn';
          jump.textContent = `元の回答「${entryPrimaryName(review.originalReview.entry)}」を見る`;
          jump.addEventListener('click', () => openEntryDetail(rec, review.originalReview.entry, reviews));
          badges.append(jump);
        } else if (isAcceptedResub) {
          const pill = document.createElement('span');
          pill.className = 'pill pill-ok';
          pill.textContent = '再提出・受理済';
          badges.append(pill);
        } else if (review.referenceId) {
          const pill = document.createElement('span');
          pill.className = 'pill';
          pill.textContent = '再提出リンク経由';
          badges.append(pill);
        }
        if (review.correctionRequest) {
          const pill = document.createElement('span');
          pill.className = 'pill pill-warn';
          pill.textContent = '差戻し中';
          badges.append(pill);
          if (review.resubmissions.length > 0) {
            const resubPill = document.createElement('span');
            resubPill.className = 'pill pill-resub';
            resubPill.textContent = `再提出あり (${review.resubmissions.length}件)`;
            badges.append(resubPill);
            const latestResub = review.resubmissions[review.resubmissions.length - 1];
            const jump = document.createElement('button');
            jump.type = 'button';
            jump.className = 'inline-link-btn';
            jump.textContent = '再提出を見る';
            jump.addEventListener('click', () => openEntryDetail(rec, latestResub.entry, reviews));
            badges.append(jump);
          }
        }
        tdName.append(badges);
      }

      // Col 2: Status selector
      const tdStatus = document.createElement('td');
      tdStatus.dataset.label = 'ステータス';
      const sel = document.createElement('select');
      sel.className = 'status-select';
      sel.setAttribute('aria-label', `${entryPrimaryName(entry)}のステータス`);
      for (const [val, lbl] of statusOptions) {
        const opt = document.createElement('option');
        opt.value = val;
        opt.textContent = lbl;
        sel.append(opt);
      }
      sel.value = entry.status;
      sel.addEventListener('change', () => updateEntryStatus(rec, entry.entry_id, sel.value));
      const statusLabel = statusOptions.find(([v]) => v === entry.status)?.[1] || entry.status;
      const printStatus = document.createElement('span');
      printStatus.className = 'print-only print-status-text';
      printStatus.textContent = statusLabel;
      tdStatus.append(sel, printStatus);

      // Col 3: Extra summary
      const tdExtra = document.createElement('td');
      tdExtra.dataset.label = '内容の要約';
      const summaryBits = [];
      if (isEvacuee) {
        if (entry.general_values.needs_assistance === true) summaryBits.push('⚠ 要配慮あり');
        const consent = entry.general_values.consent_safety_disclosure;
        if (consent === SAFETY_DISCLOSURE_PROTECTED) summaryBits.push('🔒 支援措置（厳格非公開）');
        else if (consent === SAFETY_DISCLOSURE_ALLOW) summaryBits.push('安否公開可');
        if (hasReceivedSupplyRound(entry, roundId)) summaryBits.push(`✓ ${roundLabel}済`);
      } else {
        if (review?.correctionRequest?.body?.reason) {
          summaryBits.push(`差戻し理由: ${String(review.correctionRequest.body.reason).slice(0, 40)}`);
        }
        for (const field of rec.roster.fields.slice(1, 4)) {
          const txt = formatValueForSummary(entry.general_values[field.id]);
          if (txt) summaryBits.push(`${field.label}: ${txt.slice(0, 40)}`);
        }
      }
      tdExtra.textContent = summaryBits.join(' / ') || '—';

      // Col 4: Actions
      const tdActions = document.createElement('td');
      tdActions.dataset.label = '操作';
      const btnRow = document.createElement('div');
      btnRow.className = 'btn-row';

      const detailBtn = document.createElement('button');
      detailBtn.type = 'button';
      detailBtn.className = 'btn small-btn';
      detailBtn.textContent = '詳細';
      detailBtn.addEventListener('click', () => openEntryDetail(rec, entry, reviews));
      btnRow.append(detailBtn);

      if (isEvacuee) {
        const supplyBtn = document.createElement('button');
        supplyBtn.type = 'button';
        supplyBtn.className = 'btn small-btn';
        const alreadyDone = hasReceivedSupplyRound(entry, roundId);
        supplyBtn.textContent = alreadyDone ? '✓ 配給済' : '配給打刻';
        supplyBtn.disabled = alreadyDone;
        supplyBtn.addEventListener('click', () => recordSupplyCheckin(rec, entry, entries, roundId));
        btnRow.append(supplyBtn);

        const passBtn = document.createElement('button');
        passBtn.type = 'button';
        passBtn.className = 'btn small-btn';
        passBtn.textContent = '紙 QR';
        passBtn.addEventListener('click', () => showEvacueePass(rec, entry));
        btnRow.append(passBtn);
      } else if (rec.onlineForm?.id) {
        if (isOpenResub) {
          const acceptBtn = document.createElement('button');
          acceptBtn.type = 'button';
          acceptBtn.className = 'btn primary small-btn';
          acceptBtn.textContent = '再提出を受理';
          acceptBtn.addEventListener('click', () => acceptResubmission(rec, review));
          btnRow.append(acceptBtn);
        } else if (entry.status !== 'removed' && entry.status !== 'checked_out') {
          const corrBtn = document.createElement('button');
          corrBtn.type = 'button';
          corrBtn.className = 'btn small-btn';
          corrBtn.textContent = review?.correctionRequest ? '再提出リンク' : '差戻し';
          corrBtn.addEventListener('click', () => openCorrectionModal(rec, entry, review?.correctionRequest || null));
          btnRow.append(corrBtn);
        }
      }

      tdActions.append(btnRow);
      tr.append(tdName, tdStatus, tdExtra, tdActions);
      tbody.append(tr);
    }

    // Shelter HQ Summary
    if (isEvacuee) {
      const report = generateShelterSituationReport(rec.roster, entries);
      const hqEl = $('ws-hq-summary');
      hqEl.replaceChildren();
      const sections = [
        ['入所・在籍人数', `${report.active_entries} 名（世帯数: ${report.active_households}）`],
        ['避難区分別', Object.entries(report.by_shelter_type || {}).map(([k, v]) => `${k}: ${v}`).join(' / ') || 'なし'],
        ['安否照会区分', Object.entries(report.by_safety_disclosure || {}).map(([k, v]) => `${k}: ${v}`).join(' / ') || 'なし'],
      ];
      for (const [heading, text] of sections) {
        const box = document.createElement('div');
        box.className = 'hq-box';
        const strong = document.createElement('strong');
        strong.textContent = heading;
        const span = document.createElement('span');
        span.textContent = text;
        box.append(strong, span);
        hqEl.append(box);
      }
    }
  }

  async function updateEntryStatus(rec, entryId, nextStatus) {
    const ev = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId,
      actorSigning: state.identity.signing,
      body: nextStatus === 'removed'
        ? { kind: 'entry.removed', reason: 'operator_removed' }
        : { kind: 'entry.status_changed', status: nextStatus },
    });
    rec.events.push(ev);
    await saveState();
    toast('ステータスを更新しました', 'ok');
    renderWorkspace();
  }

  async function mergeDuplicateEntries(rec, sourceEntryId, targetEntryId) {
    const ev = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId: sourceEntryId,
      actorSigning: state.identity.signing,
      body: { kind: 'entry.merged', target_entry_id: targetEntryId },
    });
    rec.events.push(ev);
    await saveState();
    toast('重複レコードを 1 件に統合しました', 'ok');
    renderWorkspace();
  }

  async function recordSupplyCheckin(rec, entry, allEntries, roundId) {
    const normalizedRound = normalizeSupplyRoundId(roundId);
    const roundLabel = formatSupplyLabel(normalizedRound);
    const name = entryPrimaryName(entry);
    const check = checkSupplyRoundDuplicate(entry, allEntries, normalizedRound);
    if (check.duplicate) {
      const reason = check.scope === 'household'
        ? `同一世帯（${check.matchedName || check.matchedEntryId}）が受給済みです`
        : 'すでに受給済みです';
      toast(`二重配給を防止しました: ${reason}`, 'err');
      return { ok: false, duplicate: true, reason, name, roundLabel };
    }
    const ev = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId: entry.entry_id,
      actorSigning: state.identity.signing,
      body: {
        kind: 'entry.checkin',
        checkin: {
          checkin_id: `chk_${crypto.randomUUID().slice(0, 12)}`,
          kind: normalizedRound,
          recorded_at: Date.now(),
          actor_did: state.identity.did,
        },
      },
    });
    rec.events.push(ev);
    await saveState();
    toast(`「${name}」の ${roundLabel} を記録しました`, 'ok');
    renderWorkspace();
    return { ok: true, duplicate: false, name, roundLabel };
  }

  function setPassPrintSize(size) {
    const valid = size === 'thermal-80' || size === 'thermal-58' ? size : 'a4';
    selectedPassPrintSize = valid;
    for (const btn of $$('[data-pass-print-size]')) {
      btn.setAttribute('aria-pressed', btn.dataset.passPrintSize === valid ? 'true' : 'false');
    }
    const sheet = document.querySelector('#modal-evac-pass .evac-pass-sheet');
    if (sheet) {
      sheet.classList.remove('pass-size-a4', 'pass-size-thermal-80', 'pass-size-thermal-58');
      sheet.classList.add(`pass-size-${valid}`);
    }
  }

  async function showEvacueePass(rec, entry) {
    const receiptCode = entry.entry_id.replace(/^evac-/i, '').slice(0, 8).toUpperCase();
    const { token, payload } = await createEvacueePassToken({
      rosterId: rec.roster.roster_id,
      entryId: entry.entry_id,
      issuerSigning: state.identity.signing,
      receiptCode,
    });
    $('evac-pass-shelter').textContent = rec.roster.title;
    $('evac-pass-code').textContent = `受付番号: ${payload.c || receiptCode}`;
    $('evac-pass-issued').textContent = `発行日時: ${EXPIRY_FORMAT.format(new Date())}`;
    setPassPrintSize(selectedPassPrintSize);
    drawQrCode($('evac-pass-qr'), token);
    $('modal-evac-pass').showModal();
  }

  function buildReviewIndex(rec, entries) {
    const reviews = new Map(entries.map((entry) => [entry.entry_id, {
      entry,
      history: [],
      correctionRequest: null,
      referenceId: null,
      originalReview: null,
      resubmissions: [],
      replacesEntryId: null,
      replacedByEntryId: null,
    }]));
    const requests = new Map();
    const events = [...(rec.events || [])].sort((a, b) => (a.hlc || 0) - (b.hlc || 0));

    for (const ev of events) {
      const review = reviews.get(ev.entry_id);
      if (!review || ev.roster_id !== rec.roster.roster_id) continue;
      if (ev.body.kind === 'entry.created') {
        if (isCorrectionRequestId(ev.body.correction_request_id)) {
          review.referenceId = ev.body.correction_request_id;
        }
      } else if (ev.body.kind === 'entry.status_changed' || ev.body.kind === 'entry.removed') {
        review.history.push(ev);
        if (ev.body.replaces_entry_id) review.replacesEntryId = ev.body.replaces_entry_id;
        if (ev.body.replaced_by_entry_id) review.replacedByEntryId = ev.body.replaced_by_entry_id;
        if (
          ev.body.kind === 'entry.status_changed'
          && ev.body.correction_requested
          && ev.body.status === 'temporarily_away'
          && ev.actor_did === rec.roster.owner_anchor_did
          && isCorrectionRequestId(ev.event_id)
        ) {
          requests.set(ev.event_id, review);
        }
      }
    }

    for (const review of reviews.values()) {
      const last = review.history.at(-1);
      if (review.entry.status === 'temporarily_away' && last && requests.get(last.event_id) === review) {
        review.correctionRequest = last;
      }
      if (review.referenceId) {
        const original = requests.get(review.referenceId);
        if (original && original !== review) {
          review.originalReview = original;
          original.resubmissions.push(review);
        }
      }
    }
    return reviews;
  }

  function buildCorrectionUrl(rec, eventId) {
    const origin = location.origin.startsWith('http') ? location.origin : DEFAULT_PUBLIC_RELAY_URL;
    return isCorrectionRequestId(eventId)
      ? `${origin}${ONLINE_FORM_PAGE}#${rec.onlineForm.id}~${eventId}`
      : `${origin}${ONLINE_FORM_PAGE}#${rec.onlineForm.id}`;
  }

  async function acceptResubmission(rec, resubReview) {
    const original = resubReview?.originalReview;
    if (!original?.correctionRequest || original.correctionRequest.event_id !== resubReview.referenceId) {
      toast('対応する差戻し状態が見つかりません。一覧から確認し直してください。', 'err');
      return;
    }
    const origName = entryPrimaryName(original.entry);
    if (!window.confirm(`この再提出を受理し、元の回答「${origName}」を差し替えますか？`)) return;

    const removeEv = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId: original.entry.entry_id,
      actorSigning: state.identity.signing,
      hlc: Math.max(Date.now(), original.entry.updated_at + 1),
      body: {
        kind: 'entry.removed',
        reason: '再提出を受理して差し替え',
        replaced_by_entry_id: resubReview.entry.entry_id,
      },
    });
    const acceptEv = await createSignedRosterEvent({
      rosterId: rec.roster.roster_id,
      entryId: resubReview.entry.entry_id,
      actorSigning: state.identity.signing,
      hlc: Math.max(Date.now(), resubReview.entry.updated_at + 1),
      body: {
        kind: 'entry.status_changed',
        status: 'checked_out',
        reason: '再提出を受理',
        replaces_entry_id: original.entry.entry_id,
      },
    });
    rec.events.push(removeEv, acceptEv);
    await saveState();
    if ($('modal-entry-detail').open) $('modal-entry-detail').close();
    toast('再提出を受理し、元の回答を差し替えました', 'ok');
    renderWorkspace();
  }

  function findSdJwtCredentialTemplate(rec) {
    const templates = rec?.roster?.credential_templates || [];
    return templates.find((t) => t?.formats?.includes('dc+sd-jwt') && t?.sd_jwt) || null;
  }

  function buildWalletExportArtifact(rec, tpl, signed) {
    const expiresDate = new Date(signed.expiresAt).toISOString().slice(0, 10);
    return {
      schema: 'sorane.issued-credential.v1',
      id: signed.credentialId,
      title: `${rec.roster.title}（デジタル証明書）`,
      issuer_name: state.identity?.displayName || '窓口担当',
      issuer_did: state.identity?.did || '',
      format: 'dc+sd-jwt',
      template_id: tpl.template_id,
      vct: signed.vct,
      ...(tpl.mdoc?.doctype ? { doctype: tpl.mdoc.doctype } : {}),
      issued_at: new Date(signed.issuedAt).toISOString(),
      expires_at: expiresDate,
      claims: signed.claims,
      sd_jwt: signed.sdJwtCompact,
      disclosures: signed.disclosures,
    };
  }

  function renderDetailVcBox(rec, entry, entries) {
    const box = $('detail-vc-box');
    if (!box) return;
    box.replaceChildren();
    const tpl = findSdJwtCredentialTemplate(rec);
    if (!tpl) {
      box.className = 'detail-vc-box hidden';
      return;
    }

    const issuedRef = (entry.issued_credentials || []).find(
      (c) => c.status === 'active' && c.template_id === tpl.template_id && c.format === 'dc+sd-jwt',
    );
    const storedArtifact = issuedRef && rec.procedureCredentials?.[issuedRef.credential_id];

    const heading = document.createElement('strong');
    heading.textContent = storedArtifact
      ? `🪪 デジタル証明書（VC）発行済み`
      : `🪪 デジタル証明書（SD-JWT VC）の発行`;
    box.append(heading);

    if (storedArtifact) {
      box.className = 'detail-vc-box is-issued';
      const meta = document.createElement('p');
      meta.className = 'small';
      meta.textContent = `証明書 ID: ${storedArtifact.id || issuedRef.credential_id} / VCT: ${storedArtifact.vct || tpl.sd_jwt.vct}`;
      box.append(meta);

      const claimEntries = Object.entries(storedArtifact.claims || {});
      if (claimEntries.length > 0) {
        const claimsP = document.createElement('p');
        claimsP.className = 'small muted';
        claimsP.textContent = `証明項目: ${claimEntries.map(([k, v]) => `${k}=${String(v)}`).join(' · ')}`;
        box.append(claimsP);
      }

      const actions = document.createElement('div');
      actions.className = 'btn-row';
      const dlBtn = document.createElement('button');
      dlBtn.type = 'button';
      dlBtn.id = 'btn-detail-download-vc';
      dlBtn.className = 'btn primary small-btn';
      dlBtn.textContent = '⬇ ウォレット取込ファイル（.sorane-vc.json）を保存';
      dlBtn.addEventListener('click', () => {
        downloadText(
          `${storedArtifact.id || 'credential'}.sorane-vc.json`,
          JSON.stringify(storedArtifact, null, 2),
          'application/json;charset=utf-8',
        );
        toast('ウォレット取込用の証明書ファイルを保存しました', 'ok');
      });

      const copyBtn = document.createElement('button');
      copyBtn.type = 'button';
      copyBtn.className = 'btn small-btn';
      copyBtn.textContent = 'JSON をコピー';
      copyBtn.addEventListener('click', () =>
        copyToClipboard(JSON.stringify(storedArtifact, null, 2), '証明書 JSON をコピーしました'));
      actions.append(dlBtn, copyBtn);
      box.append(actions);
      return;
    }

    box.className = 'detail-vc-box';
    const allowedStatuses = rec.procedure?.template?.workflow?.issue_allowed_statuses || ['active'];
    if (!allowedStatuses.includes(entry.status)) {
      const note = document.createElement('p');
      note.className = 'small muted';
      note.textContent = `ステータスを「確認済み」に変更すると、この回答に対して署名付き SD-JWT VC（${tpl.template_id}）を発行できます。`;
      box.append(note);
      const approveBtn = document.createElement('button');
      approveBtn.type = 'button';
      approveBtn.id = 'btn-detail-approve-for-vc';
      approveBtn.className = 'btn small-btn';
      approveBtn.textContent = '確認済みに変更して発行準備';
      approveBtn.addEventListener('click', async () => {
        const ev = await createSignedRosterEvent({
          rosterId: rec.roster.roster_id,
          entryId: entry.entry_id,
          actorSigning: state.identity.signing,
          body: { kind: 'entry.status_changed', status: allowedStatuses[0] || 'active' },
        });
        rec.events.push(ev);
        await saveState();
        renderWorkspace();
        const freshEntries = materializeRosterEntries(rec.roster, rec.events || []);
        const freshEntry = freshEntries.find((e) => e.entry_id === entry.entry_id);
        if (freshEntry) openEntryDetail(rec, freshEntry);
      });
      box.append(approveBtn);
      return;
    }

    // Check for any missing review_fields / claim_map source fields so staff can enter them inline before signing
    const reviewFieldsById = new Map((rec.procedure?.template?.review_fields || []).map((f) => [f.id, f]));
    const claimSourceFields = Array.from(new Set(Object.values(tpl.sd_jwt.claim_map || {})));
    const missingFields = claimSourceFields.filter((fid) => {
      const val = entry.general_values[fid];
      return val === undefined || val === null || String(val).trim() === '';
    });

    /** @type {Map<string, HTMLInputElement | HTMLSelectElement>} */
    const extraInputs = new Map();
    if (missingFields.length > 0) {
      const intro = document.createElement('p');
      intro.className = 'small muted';
      intro.textContent = '証明書に含める審査項目を入力して発行します：';
      box.append(intro);

      for (const fid of missingFields) {
        const rf = reviewFieldsById.get(fid);
        const fieldWrap = document.createElement('div');
        fieldWrap.className = 'field';
        const label = document.createElement('label');
        const inputId = `vc-review-field-${fid}`;
        label.htmlFor = inputId;
        label.textContent = rf?.label || fid;

        let ctrl;
        if (rf?.type === 'select' && Array.isArray(rf.options) && rf.options.length > 0) {
          ctrl = document.createElement('select');
          for (const opt of rf.options) {
            const o = document.createElement('option');
            o.value = opt;
            o.textContent = opt;
            ctrl.append(o);
          }
        } else {
          ctrl = document.createElement('input');
          ctrl.type = rf?.type === 'date' ? 'date' : 'text';
          if (fid === 'issuing_municipality') ctrl.value = state.identity?.displayName || '';
          else if (fid === 'certificate_no') ctrl.value = `CERT-${entry.entry_id.slice(-6).toUpperCase()}`;
          else if (fid === 'inspection_date' || fid === 'disaster_date' || fid === 'admitted_at') {
            ctrl.value = new Date().toISOString().slice(0, 10);
          }
        }
        ctrl.id = inputId;
        extraInputs.set(fid, ctrl);
        fieldWrap.append(label, ctrl);
        box.append(fieldWrap);
      }
    }

    const issueBtn = document.createElement('button');
    issueBtn.type = 'button';
    issueBtn.id = 'btn-detail-issue-vc';
    issueBtn.className = 'btn primary small-btn';
    issueBtn.textContent = '🪪 デジタル証明書（SD-JWT VC）を発行';
    issueBtn.addEventListener('click', async () => {
      issueBtn.disabled = true;
      try {
        // Persist any newly supplied review fields via signed entry.updated event
        const updatedValues = {};
        for (const [fid, ctrl] of extraInputs.entries()) {
          const val = String(ctrl.value || '').trim();
          if (val) updatedValues[fid] = val;
        }
        let targetEntry = entry;
        if (Object.keys(updatedValues).length > 0) {
          const updateEv = await createSignedRosterEvent({
            rosterId: rec.roster.roster_id,
            entryId: entry.entry_id,
            actorSigning: state.identity.signing,
            body: { kind: 'entry.updated', general_values: updatedValues },
          });
          rec.events.push(updateEv);
          const refreshed = materializeRosterEntries(rec.roster, rec.events || []);
          targetEntry = refreshed.find((e) => e.entry_id === entry.entry_id) || entry;
        }

        const signer = createLocalWebCryptoSdJwtSigner(
          state.identity.did,
          state.identity.signing.privateJwk,
        );
        const holderKp = await generateSigningKeyPair();
        const alwaysDisclosed = (rec.procedure?.template?.credential?.claims || [])
          .filter((c) => !c.selective_disclosure)
          .map((c) => c.name);
        const lastStatusIndex = entries.reduce(
          (highest, row) => (row.issued_credentials || []).reduce(
            (max, cred) => Math.max(max, cred.status_list_index ?? -1),
            highest,
          ),
          -1,
        );

        const signed = await issueSdJwtFromRosterEntry(signer, {
          roster: rec.roster,
          entry: targetEntry,
          templateId: tpl.template_id,
          holderPublicJwk: holderKp.publicJwk,
          alwaysDisclosedClaims: alwaysDisclosed,
          statusListIndex: lastStatusIndex + 1,
        });

        const issueEv = await createSignedRosterEvent({
          rosterId: rec.roster.roster_id,
          entryId: entry.entry_id,
          actorSigning: state.identity.signing,
          body: { kind: 'entry.credential_issued', credential: signed.credentialRef },
        });
        rec.events.push(issueEv);

        const artifact = buildWalletExportArtifact(rec, tpl, signed);
        rec.procedureCredentials = {
          ...(rec.procedureCredentials || {}),
          [signed.credentialId]: artifact,
        };
        await saveState();
        toast('署名付きデジタル証明書（SD-JWT VC）を発行しました', 'ok');
        renderWorkspace();
        const latestEntries = materializeRosterEntries(rec.roster, rec.events || []);
        const latestEntry = latestEntries.find((e) => e.entry_id === entry.entry_id);
        if (latestEntry) openEntryDetail(rec, latestEntry);
      } catch (err) {
        toast(err?.message || '証明書の発行に失敗しました', 'err');
        issueBtn.disabled = false;
      }
    });
    box.append(issueBtn);
  }

  function buildCddlFormDescriptor(rec) {
    if (rec.procedure?.form?.fields) return rec.procedure.form;
    return {
      id: rec.roster.roster_id,
      rosterId: rec.roster.roster_id,
      title: rec.roster.title,
      fields: rec.roster.fields || [],
      ...(rec.procedure?.template
        ? { procedure: { id: rec.procedure.template.id, version: rec.procedure.template.version } }
        : {}),
    };
  }

  function renderDetailCddlBox(rec, entry) {
    const box = $('detail-cddl-box');
    if (!box) return;
    const seq = ++detailCddlSeq;
    box.replaceChildren();
    box.className = 'detail-cddl-box hidden';

    const form = buildCddlFormDescriptor(rec);
    const baseName = `${(form.procedure?.id || rec.roster.roster_id || 'application').replace(/[^A-Za-z0-9._-]/g, '_')}-${String(entry.entry_id || 'entry').slice(-8).replace(/[^A-Za-z0-9._-]/g, '_')}`;

    const createdMs = Date.parse(entry.created_at);
    const submittedAt = Number.isFinite(createdMs) ? Math.floor(createdMs / 1000) : Math.floor(Date.now() / 1000);

    (async () => {
      try {
        const compiledCddl = await compileSpotFormToCddl(form);
        if (seq !== detailCddlSeq) return;

        box.className = 'detail-cddl-box';
        const heading = document.createElement('strong');
        heading.textContent = '📦 決定論的 CBOR（dCBOR）・CDDL・XML 出力';
        box.append(heading);

        const uriEl = document.createElement('p');
        uriEl.className = 'small muted detail-cddl-pin';
        uriEl.textContent = `Schema URI: ${compiledCddl.schemaUri}`;
        box.append(uriEl);

        const pinEl = document.createElement('p');
        pinEl.id = 'detail-cddl-sha256';
        pinEl.className = 'small detail-cddl-pin';
        pinEl.dataset.cddlSha256 = compiledCddl.cddlSha256Hex;
        pinEl.textContent = `CDDL SHA-256: ${compiledCddl.cddlSha256Hex}`;
        box.append(pinEl);

        const restrictedBlocks = restrictedBlocksFromSpotEnvelopes(
          form.fields || [],
          entry.restricted_envelopes || {},
        );
        const restrictedRoles = Object.keys(restrictedBlocks);

        const statusEl = document.createElement('p');
        statusEl.className = 'small muted';
        statusEl.textContent = restrictedRoles.length > 0
          ? `※ restricted 項目は平文 fields に含まれず、ロール分離暗号ブロック（${restrictedRoles.join(', ')}）として同梱されます。`
          : '※ restricted 項目（マイナンバー・口座情報など）は一般 dCBOR 平文 fields には含まれません。';
        box.append(statusEl);

        const buildPayload = () => applicationPayloadFromSpotFormV2(
          form,
          entry.general_values || {},
          {
            submittedAt,
            submissionId: entry.entry_id,
            ...(state.identity?.did ? { organizerDid: state.identity.did } : {}),
            ...(restrictedRoles.length > 0 ? { restrictedBlocks } : {}),
          },
        );

        const actions = document.createElement('div');
        actions.className = 'btn-row';

        const cborBtn = document.createElement('button');
        cborBtn.type = 'button';
        cborBtn.id = 'btn-detail-download-cbor';
        cborBtn.className = 'btn small-btn';
        cborBtn.textContent = '⬇ dCBOR (.cbor)';
        cborBtn.addEventListener('click', async () => {
          try {
            const built = await buildPayload();
            downloadBlobFile(`${baseName}.cbor`, new Blob([new Uint8Array(built.cborBytes)], { type: 'application/cbor' }));
            toast('決定論的 CBOR（.cbor）を保存しました', 'ok');
          } catch (err) {
            toast(err?.message || 'dCBOR 出力に失敗しました', 'err');
          }
        });

        const coseBtn = document.createElement('button');
        coseBtn.type = 'button';
        coseBtn.id = 'btn-detail-download-cose';
        coseBtn.className = 'btn small-btn';
        coseBtn.textContent = '⬇ 署名付き dCBOR (.cose)';
        coseBtn.addEventListener('click', async () => {
          try {
            if (!state.identity?.signing?.privateJwk) {
              throw new Error('署名鍵が見つかりません。主催者アカウントを作成してください。');
            }
            const built = await buildPayload();
            const signed = await signApplicationPayloadCbor(
              built.payload,
              state.identity.signing.privateJwk,
              { kid: state.identity.did },
            );
            downloadBlobFile(`${baseName}.cose`, new Blob([new Uint8Array(signed.coseSign1)], { type: 'application/cose' }));
            toast('署名付き dCBOR（COSE_Sign1）を保存しました', 'ok');
          } catch (err) {
            toast(err?.message || '署名付き dCBOR 出力に失敗しました', 'err');
          }
        });

        const cddlBtn = document.createElement('button');
        cddlBtn.type = 'button';
        cddlBtn.id = 'btn-detail-download-cddl';
        cddlBtn.className = 'btn small-btn';
        cddlBtn.textContent = '⬇ CDDL (.cddl)';
        cddlBtn.addEventListener('click', () => {
          downloadText(`${baseName}.cddl`, compiledCddl.cddl, 'text/plain;charset=utf-8');
          toast('CDDL スキーマ（.cddl）を保存しました', 'ok');
        });

        const xmlBtn = document.createElement('button');
        xmlBtn.type = 'button';
        xmlBtn.id = 'btn-detail-download-xml';
        xmlBtn.className = 'btn small-btn';
        xmlBtn.textContent = '⬇ 互換 XML (.xml)';
        xmlBtn.addEventListener('click', async () => {
          try {
            const built = await buildPayload();
            const xml = exportApplicationPayloadToXml(built.payload);
            downloadText(`${baseName}.xml`, xml, 'application/xml;charset=utf-8');
            toast('互換 XML（.xml）を保存しました', 'ok');
          } catch (err) {
            toast(err?.message || '互換 XML 出力に失敗しました', 'err');
          }
        });

        actions.append(cborBtn, coseBtn, cddlBtn, xmlBtn);
        box.append(actions);
      } catch (err) {
        if (seq !== detailCddlSeq) return;
        box.className = 'detail-cddl-box';
        const msg = document.createElement('p');
        msg.className = 'small muted';
        msg.textContent = `dCBOR / CDDL 出力を準備できませんでした: ${err?.message || err}`;
        box.append(msg);
      }
    })();
  }

  function openEntryDetail(rec, entry, reviewsArg = null) {
    revokeDetailBlobUrls();
    const entries = materializeRosterEntries(rec.roster, rec.events || []);
    const reviews = reviewsArg || buildReviewIndex(rec, entries);
    const review = reviews.get(entry.entry_id);

    $('detail-title').textContent = entryPrimaryName(entry);
    $('detail-meta').textContent = `受付 ID: ${entry.entry_id} / 登録日時: ${EXPIRY_FORMAT.format(new Date(entry.created_at))}`;

    // Relation box (correction request <-> resubmission)
    const relBox = $('detail-relation-box');
    relBox.replaceChildren();
    relBox.className = 'relation-box hidden';

    if (review) {
      const isOpenResub = Boolean(
        review.referenceId
        && review.originalReview?.correctionRequest?.event_id === review.referenceId
        && entry.status !== 'checked_out'
        && entry.status !== 'removed',
      );
      if (isOpenResub) {
        relBox.className = 'relation-box is-info';
        const head = document.createElement('div');
        head.className = 'relation-box-head';
        head.textContent = `差戻しに対する再提出（元: ${entryPrimaryName(review.originalReview.entry)}）`;
        relBox.append(head);
        if (review.originalReview.correctionRequest?.body?.reason) {
          const reasonEl = document.createElement('p');
          reasonEl.className = 'relation-box-reason';
          reasonEl.textContent = `差戻し理由: ${review.originalReview.correctionRequest.body.reason}`;
          relBox.append(reasonEl);
        }
        const btnRow = document.createElement('div');
        btnRow.className = 'btn-row';
        const jumpBtn = document.createElement('button');
        jumpBtn.type = 'button';
        jumpBtn.className = 'btn small-btn';
        jumpBtn.textContent = '元の回答を確認';
        jumpBtn.addEventListener('click', () => openEntryDetail(rec, review.originalReview.entry, reviews));
        const acceptBtn = document.createElement('button');
        acceptBtn.type = 'button';
        acceptBtn.className = 'btn primary small-btn';
        acceptBtn.textContent = 'この再提出を受理（差し替え）';
        acceptBtn.addEventListener('click', () => acceptResubmission(rec, review));
        btnRow.append(jumpBtn, acceptBtn);
        relBox.append(btnRow);
      } else if (review.correctionRequest) {
        relBox.className = 'relation-box is-warn';
        const head = document.createElement('div');
        head.className = 'relation-box-head';
        head.textContent = review.resubmissions.length > 0
          ? `差戻し中 · 再提出が ${review.resubmissions.length} 件届いています`
          : '差戻し中（再提出待ち）';
        relBox.append(head);
        if (review.correctionRequest.body?.reason) {
          const reasonEl = document.createElement('p');
          reasonEl.className = 'relation-box-reason';
          reasonEl.textContent = `差戻し理由: ${review.correctionRequest.body.reason}`;
          relBox.append(reasonEl);
        }
        const btnRow = document.createElement('div');
        btnRow.className = 'btn-row';
        if (review.resubmissions.length > 0) {
          const latestResub = review.resubmissions[review.resubmissions.length - 1];
          const jumpBtn = document.createElement('button');
          jumpBtn.type = 'button';
          jumpBtn.className = 'btn primary small-btn';
          jumpBtn.textContent = '届いた再提出を見る';
          jumpBtn.addEventListener('click', () => openEntryDetail(rec, latestResub.entry, reviews));
          btnRow.append(jumpBtn);
        }
        if (rec.onlineForm?.id) {
          const linkBtn = document.createElement('button');
          linkBtn.type = 'button';
          linkBtn.className = 'btn small-btn';
          linkBtn.textContent = '再提出用リンクを表示';
          linkBtn.addEventListener('click', () => {
            $('modal-entry-detail').close();
            openCorrectionModal(rec, entry, review.correctionRequest);
          });
          btnRow.append(linkBtn);
        }
        if (btnRow.children.length > 0) relBox.append(btnRow);
      } else if (review.replacesEntryId) {
        relBox.className = 'relation-box is-info';
        const head = document.createElement('div');
        head.className = 'relation-box-head';
        head.textContent = `再提出を受理済み（差し替え元 ID: ${review.replacesEntryId}）`;
        relBox.append(head);
      } else if (review.referenceId) {
        relBox.className = 'relation-box';
        const head = document.createElement('div');
        head.className = 'relation-box-head';
        head.textContent = '再提出用リンクからの回答（対応する差戻しが終了または不明）';
        relBox.append(head);
      }
    }

    const dl = $('detail-fields');
    dl.replaceChildren();
    for (const field of rec.roster.fields) {
      const val = entry.general_values[field.id];
      const row = document.createElement('div');
      row.className = 'detail-row';
      const dt = document.createElement('dt');
      dt.textContent = field.label;
      const dd = document.createElement('dd');
      dd.className = 'bunsen-official-text';

      if (isRosterFileListValue(val)) {
        const list = document.createElement('div');
        list.className = 'attachment-list';
        for (const fileItem of val) list.append(buildAttachmentCard(fileItem));
        dd.append(list);
      } else if (isRosterAnyFileValue(val)) {
        const list = document.createElement('div');
        list.className = 'attachment-list';
        list.append(buildAttachmentCard(val));
        dd.append(list);
      } else {
        dd.textContent = formatValueForSummary(val) || '（未入力）';
      }
      row.append(dt, dd);
      dl.append(row);
    }

    renderDetailVcBox(rec, entry, entries);
    renderDetailCddlBox(rec, entry);

    const checkins = entry.checkins || [];
    $('detail-checkins').textContent = checkins.length
      ? `記録履歴: ${checkins.map((c) => `${formatSupplyLabel(c.kind)} (${EXPIRY_FORMAT.format(new Date(c.recorded_at || c.at))})`).join(' / ')}`
      : '';

    // Review / Status history
    const histWrap = $('detail-history');
    histWrap.replaceChildren();
    if (review && review.history.length > 0) {
      const heading = document.createElement('h3');
      heading.textContent = '審査・更新履歴';
      const ul = document.createElement('ul');
      ul.className = 'detail-history-list';
      const statusMap = new Map(getStatusOptions(rec));
      for (const ev of review.history) {
        const li = document.createElement('li');
        li.className = 'detail-history-item';
        const ts = EXPIRY_FORMAT.format(new Date(ev.hlc));
        const label = ev.body.correction_requested
          ? '差戻し'
          : ev.body.kind === 'entry.removed'
            ? '取り消し・差替'
            : (statusMap.get(ev.body.status) || ev.body.status);
        const parts = [ts, label];
        if (ev.body.reason) parts.push(ev.body.reason);
        if (ev.body.replaces_entry_id) parts.push(`(元: ${ev.body.replaces_entry_id})`);
        if (ev.body.replaced_by_entry_id) parts.push(`(先: ${ev.body.replaced_by_entry_id})`);
        li.textContent = parts.join(' — ');
        ul.append(li);
      }
      histWrap.append(heading, ul);
      histWrap.classList.remove('hidden');
    } else {
      histWrap.classList.add('hidden');
    }

    if (!$('modal-entry-detail').open) $('modal-entry-detail').showModal();
  }

  // ============================================================================
  // Correction Request Modal
  // ============================================================================

  function openCorrectionModal(rec, entry, existingRequest = null) {
    correctionEntryId = entry.entry_id;
    $('correction-entry-label').textContent = `対象: ${entryPrimaryName(entry)}（${entry.entry_id}）`;
    const reasonInput = $('correction-reason');
    const saveBtn = $('btn-save-correction');
    if (existingRequest) {
      reasonInput.value = existingRequest.body?.reason || '';
      reasonInput.readOnly = true;
      saveBtn.classList.add('hidden');
      $('correction-url').value = buildCorrectionUrl(rec, existingRequest.event_id);
      $('correction-result').classList.remove('hidden');
      $('correction-status').textContent = '発行済みの再提出用 URL です。コピーして申請者へ案内してください。';
    } else {
      reasonInput.value = '';
      reasonInput.readOnly = false;
      saveBtn.classList.remove('hidden');
      saveBtn.disabled = false;
      $('correction-result').classList.add('hidden');
      $('correction-status').textContent = '';
    }
    $('modal-correction').showModal();
  }

  async function handleCorrectionSubmit(event) {
    event.preventDefault();
    const rec = getActiveRecord();
    if (!rec || !correctionEntryId || !rec.onlineForm?.id) return;
    const reason = $('correction-reason').value.trim();
    if (!reason) return;
    const saveBtn = $('btn-save-correction');
    saveBtn.disabled = true;

    try {
      const ev = await createSignedRosterEvent({
        rosterId: rec.roster.roster_id,
        entryId: correctionEntryId,
        actorSigning: state.identity.signing,
        body: {
          kind: 'entry.status_changed',
          status: 'temporarily_away',
          reason,
          correction_requested: true,
        },
      });
      rec.events.push(ev);
      await saveState();

      $('correction-reason').readOnly = true;
      saveBtn.classList.add('hidden');
      $('correction-url').value = buildCorrectionUrl(rec, ev.event_id);
      $('correction-result').classList.remove('hidden');
      $('correction-status').textContent = '差戻しを記録しました。上の再提出用 URL をコピーして申請者へお送りください。';
      renderWorkspace();
    } catch (err) {
      $('correction-status').textContent = err.message || '差戻しの記録に失敗しました。';
      saveBtn.disabled = false;
    }
  }


  return {
    renderResponsesPanel,
    recordSupplyCheckin,
    setPassPrintSize,
    getSelectedPassPrintSize: () => selectedPassPrintSize,
    showEvacueePass,
    buildReviewIndex,
    openEntryDetail,
    openCorrectionModal,
    handleCorrectionSubmit,
  };
}
