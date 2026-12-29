// SPDX-License-Identifier: MIT OR Apache-2.0
// Cryptographically verified multi-device roster merge and delta transfer helpers for /app/.
import { mergeRosterEvents, verifySignedRosterEvent } from './protocol/roster.js';

export const ROSTER_DELTA_SCHEMA = 'sorane.send.roster-delta.v1';

/**
 * Builds a private-key-free payload containing a single roster and its signed event log
 * so a field terminal can hand off updates to another terminal without exporting private keys.
 *
 * @param {string} ownerDid
 * @param {any} rec
 */
export function buildRosterDeltaPayload(ownerDid, rec) {
  if (!ownerDid || !rec?.roster?.roster_id) {
    throw new Error('引き継ぎ対象の受付データが見つかりません。');
  }
  return {
    schema: ROSTER_DELTA_SCHEMA,
    exportedAt: Date.now(),
    ownerDid,
    rosters: {
      [rec.roster.roster_id]: {
        roster: rec.roster,
        events: Array.isArray(rec.events) ? rec.events : [],
        ...(rec.procedure ? { procedure: rec.procedure } : {}),
        ...(rec.organizerCode ? { organizerCode: rec.organizerCode } : {}),
        ...(rec.onlineForm ? { onlineForm: rec.onlineForm } : {}),
        ...(rec.offlineInvite ? { offlineInvite: rec.offlineInvite } : {}),
      },
    },
  };
}

/**
 * Extracts normalized roster map and declared owner DID from either a full vault snapshot
 * or a single-roster delta payload (`sorane.send.roster-delta.v1`).
 *
 * @param {any} parsed
 * @returns {{ ownerDid: string, rosters: Record<string, any>, kind: 'vault' | 'delta' }}
 */
export function extractMergeSource(parsed) {
  if (!parsed || typeof parsed !== 'object') {
    throw new Error('統合用データの内容を読み取れませんでした。');
  }
  if (parsed.schema === ROSTER_DELTA_SCHEMA) {
    if (!parsed.ownerDid || !parsed.rosters || typeof parsed.rosters !== 'object') {
      throw new Error('差分引き継ぎファイルの形式が不正です。');
    }
    return { ownerDid: parsed.ownerDid, rosters: parsed.rosters, kind: 'delta' };
  }
  if (parsed.identity?.did && parsed.rosters && typeof parsed.rosters === 'object') {
    return { ownerDid: parsed.identity.did, rosters: parsed.rosters, kind: 'vault' };
  }
  throw new Error('soraneSend のバックアップまたは差分引き継ぎファイルではありません。');
}

/**
 * Merges incoming roster records into local rosters using join-semilattice CRDT semantics.
 * Every incoming event is cryptographically verified with `verifySignedRosterEvent` against
 * `allowedSignerDids` and `expectedRosterId` (fail-closed: tampered or foreign-signed events
 * are rejected and counted).
 *
 * @param {Record<string, any>} localRosters
 * @param {Record<string, any>} incomingRosters
 * @param {{ allowedSignerDids: readonly string[], targetRosterId?: string }} options
 */
export async function mergeVaultRosters(localRosters, incomingRosters, { allowedSignerDids, targetRosterId } = { allowedSignerDids: [] }) {
  const allowed = Array.from(new Set((allowedSignerDids || []).filter(Boolean)));
  if (allowed.length === 0) {
    throw new Error('許可された署名者 DID が指定されていません。');
  }
  const allowedSet = new Set(allowed);
  const nextRosters = { ...(localRosters || {}) };

  let addedRosters = 0;
  let mergedRosters = 0;
  let addedEvents = 0;
  let duplicateEvents = 0;
  let rejectedEvents = 0;
  let rejectedRosters = 0;

  for (const [rosterId, incomingRec] of Object.entries(incomingRosters || {})) {
    if (targetRosterId && rosterId !== targetRosterId) continue;
    if (!incomingRec?.roster || incomingRec.roster.roster_id !== rosterId) {
      rejectedRosters += 1;
      continue;
    }

    const localRec = nextRosters[rosterId];
    const incomingEvents = Array.isArray(incomingRec.events) ? incomingRec.events : [];

    if (localRec) {
      const localEvents = Array.isArray(localRec.events) ? localRec.events : [];
      const localIds = new Set(localEvents.map((e) => e?.event_id).filter(Boolean));
      const verifiedNew = [];
      const seenIncomingIds = new Set();

      for (const ev of incomingEvents) {
        const id = ev?.event_id;
        if (!id || typeof id !== 'string') {
          rejectedEvents += 1;
          continue;
        }
        if (localIds.has(id) || seenIncomingIds.has(id)) {
          duplicateEvents += 1;
          continue;
        }
        seenIncomingIds.add(id);
        const ok = await verifySignedRosterEvent(ev, {
          expectedRosterId: rosterId,
          allowedActorDids: allowed,
        });
        if (!ok) {
          rejectedEvents += 1;
          continue;
        }
        verifiedNew.push(ev);
      }

      const merged = mergeRosterEvents(localEvents, verifiedNew);
      nextRosters[rosterId] = {
        ...localRec,
        events: merged,
        ...(!localRec.onlineForm && incomingRec.onlineForm ? { onlineForm: incomingRec.onlineForm } : {}),
        ...(!localRec.offlineInvite && incomingRec.offlineInvite ? { offlineInvite: incomingRec.offlineInvite } : {}),
        ...(!localRec.organizerCode && incomingRec.organizerCode ? { organizerCode: incomingRec.organizerCode } : {}),
        ...(!localRec.procedure && incomingRec.procedure ? { procedure: incomingRec.procedure } : {}),
      };
      if (verifiedNew.length > 0) {
        mergedRosters += 1;
        addedEvents += verifiedNew.length;
      }
    } else {
      if (!allowedSet.has(incomingRec.roster.owner_anchor_did)) {
        rejectedRosters += 1;
        continue;
      }
      const verifiedEvents = [];
      const seenIds = new Set();
      for (const ev of incomingEvents) {
        const id = ev?.event_id;
        if (!id || typeof id !== 'string') {
          rejectedEvents += 1;
          continue;
        }
        if (seenIds.has(id)) {
          duplicateEvents += 1;
          continue;
        }
        seenIds.add(id);
        const ok = await verifySignedRosterEvent(ev, {
          expectedRosterId: rosterId,
          allowedActorDids: allowed,
        });
        if (!ok) {
          rejectedEvents += 1;
          continue;
        }
        verifiedEvents.push(ev);
      }
      nextRosters[rosterId] = {
        roster: incomingRec.roster,
        events: mergeRosterEvents([], verifiedEvents),
        ...(incomingRec.procedure ? { procedure: incomingRec.procedure } : {}),
        ...(incomingRec.organizerCode ? { organizerCode: incomingRec.organizerCode } : {}),
        ...(incomingRec.onlineForm ? { onlineForm: incomingRec.onlineForm } : {}),
        ...(incomingRec.offlineInvite ? { offlineInvite: incomingRec.offlineInvite } : {}),
      };
      addedRosters += 1;
      addedEvents += verifiedEvents.length;
    }
  }

  return {
    rosters: nextRosters,
    summary: {
      addedRosters,
      mergedRosters,
      addedEvents,
      duplicateEvents,
      rejectedEvents,
      rejectedRosters,
    },
  };
}
