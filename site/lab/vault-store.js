// SPDX-License-Identifier: MIT OR Apache-2.0
import { base64UrlDecodeBytes, base64UrlEncodeBytes } from '../app/protocol/base64url.js';
import { publicJwkFromDidJwk, verifyCoseSign1 } from '../app/protocol/delivery-envelope.js';
import { verifySignedRosterEvent } from '../app/protocol/roster.js';

const DB_NAME = 'sorane-send-vault';
const STORE = 'vault';
const ROOT = 'account';
const EXTERNAL_PROOF_CHARS = 16 * 1024;
const LEGACY_VAULT = 'sorane_send_wrapped_vault_v1';
const LEGACY_STATE = 'sorane_send_signal_v1';
export const VAULT_CONFLICT = '別のタブでデータが更新されました。変更は保存されていません。ページを再読み込みしてからやり直してください。';
const INCOMPLETE = '受付データを読み込めません。暗号化バックアップから復元してください。';

function openDatabase() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(DB_NAME, 1);
    request.onupgradeneeded = () => request.result.createObjectStore(STORE);
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

// Run WebCrypto outside transactions. Only report success once *all* writes,
// including deletion of superseded records, have committed.
async function transact(mode, work) {
  const db = await openDatabase();
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE, mode, { durability: 'strict' });
      const store = tx.objectStore(STORE);
      let failure;
      let result;
      tx.onabort = () => reject(failure || tx.error || new Error('保存を中断しました。'));
      tx.oncomplete = () => resolve(result);
      const root = store.get(ROOT);
      const keys = mode === 'readwrite' ? store.getAllKeys() : null;
      // Requests finish in issue order, while the transaction is still active.
      (keys ?? root).onsuccess = () => {
        try {
          result = work(store, root.result ?? null, keys?.result);
        } catch (error) {
          failure = error;
          tx.abort();
        }
      };
    });
  } finally {
    db.close();
  }
}

export function readVault() {
  return transact('readonly', (_, raw) => raw === null
    ? { raw: localStorage.getItem(LEGACY_VAULT), legacy: true }
    : { raw, legacy: false });
}

// Large signed events contain the entire canonical body in COSE_Sign1. Keep
// only that binary representation on disk. The portable format stays unchanged.
const references = new WeakMap();
function eventRefs(session) {
  if (!references.has(session)) references.set(session, new WeakMap());
  return references.get(session);
}

export function captureVault(payload, session) {
  const records = new Map();
  const known = eventRefs(session);
  const rosters = Object.fromEntries(Object.entries(payload.rosters || {}).map(([id, rec]) => {
    const events = (rec.events || []).map((event) => {
      if (Object.hasOwn(event, 'vaultRecord')) throw new Error(INCOMPLETE);
      if (typeof event.proof !== 'string' || event.proof.length < EXTERNAL_PROOF_CHARS) return event;
      // Signed log events are immutable. Only reuse records committed by this
      // session, never references from a backup or a previous protection key.
      if (event.roster_id !== id) throw new Error(INCOMPLETE);
      const cached = known.get(event);
      const key = cached || crypto.randomUUID();
      records.set(key, cached ? null : { event, rosterId: id });
      return { vaultRecord: key, actor_did: event.actor_did };
    });
    return [id, { ...rec, events }];
  }));
  return { serialized: JSON.stringify({ ...payload, rosters }), records };
}

export async function commitVault({ serialized, records }, session, expected) {
  const writes = new Map();
  for (const [id, pending] of records) {
    if (!pending) continue;
    if (!await verifySignedRosterEvent(pending.event, { expectedRosterId: pending.rosterId })) {
      throw new Error('受付データの署名を確認できません。');
    }
    writes.set(id, await session.sealRecord(id, base64UrlDecodeBytes(pending.event.proof)));
  }
  const sealed = JSON.stringify(await session.seal(serialized));
  const commit = async () => {
    const migrated = await transact('readwrite', (store, raw, keys) => {
      if ((raw ?? localStorage.getItem(LEGACY_VAULT)) !== expected) throw new Error(VAULT_CONFLICT);
      const previous = new Set(keys);
      for (const id of records.keys()) {
        if (!writes.has(id) && !previous.has(id)) throw new Error(INCOMPLETE);
      }
      for (const id of previous) {
        if (id !== ROOT && !records.has(id)) store.delete(id);
      }
      for (const [id, record] of writes) store.add(record, id);
      store.put(sealed, ROOT);
      return raw === null;
    });
    // If the page closes before cleanup, IndexedDB takes precedence at startup.
    if (migrated) {
      localStorage.removeItem(LEGACY_VAULT);
      localStorage.removeItem(LEGACY_STATE);
    }
  };
  // Legacy versions use this lock for their localStorage compare-and-write.
  if (navigator.locks?.request) await navigator.locks.request(LEGACY_VAULT, commit);
  else await commit();
  for (const [id, pending] of records) {
    if (pending) eventRefs(session).set(pending.event, id);
  }
  return sealed;
}

export async function restoreVaultRecords(payload, session, expected) {
  const pending = [];
  for (const [rosterId, rec] of Object.entries(payload.rosters || {})) {
    for (const [index, event] of (rec.events || []).entries()) {
      if (Object.hasOwn(event, 'vaultRecord')) pending.push({ rosterId, rec, index, ref: event });
    }
  }
  if (!pending.length) return;
  const requests = await transact('readonly', (store, raw) => {
    if (raw !== expected) throw new Error(VAULT_CONFLICT);
    return pending.map(({ ref }) => store.get(ref.vaultRecord));
  });
  for (const [i, { rosterId, rec, index, ref }] of pending.entries()) {
    const record = requests[i].result;
    if (!record) throw new Error(INCOMPLETE);
    const proof = await session.openRecord(ref.vaultRecord, record);
    const verified = await verifyCoseSign1(proof, publicJwkFromDidJwk(ref.actor_did));
    const event = JSON.parse(new TextDecoder().decode(verified.payload));
    if (verified.kid !== ref.actor_did + '#root' || event.actor_did !== ref.actor_did
      || event.roster_id !== rosterId) throw new Error(INCOMPLETE);
    event.proof = base64UrlEncodeBytes(proof);
    rec.events[index] = event;
    eventRefs(session).set(event, ref.vaultRecord);
  }
}
