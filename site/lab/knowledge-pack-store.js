// SPDX-License-Identifier: MIT OR Apache-2.0
// Isolated IndexedDB store for public offline Knowledge Packs (separate from sorane-send-vault).

export const KNOWLEDGE_PACK_DB_NAME = 'sorane-send-knowledge-packs';
const STORE_NAME = 'packs';

function openPackDatabase() {
  if (typeof indexedDB === 'undefined') {
    return Promise.resolve(null);
  }
  return new Promise((resolve, reject) => {
    const request = indexedDB.open(KNOWLEDGE_PACK_DB_NAME, 1);
    request.onupgradeneeded = () => {
      const db = request.result;
      if (!db.objectStoreNames.contains(STORE_NAME)) {
        db.createObjectStore(STORE_NAME, { keyPath: 'packId' });
      }
    };
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

async function runTransaction(mode, work) {
  const db = await openPackDatabase();
  if (!db) return null;
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction(STORE_NAME, mode);
      const store = tx.objectStore(STORE_NAME);
      let failure;
      let result;
      tx.onabort = () => reject(failure || tx.error || new Error('ナレッジパックの保存処理を中断しました。'));
      tx.onerror = () => reject(failure || tx.error || new Error('ナレッジパックの操作に失敗しました。'));
      tx.oncomplete = () => resolve(result);
      try {
        const req = work(store);
        if (req && typeof req === 'object' && 'onsuccess' in req) {
          req.onsuccess = () => { result = req.result ?? null; };
          req.onerror = () => { failure = req.error; };
        }
      } catch (err) {
        failure = err;
        tx.abort();
      }
    });
  } finally {
    db.close();
  }
}

export function readKnowledgePack(packId) {
  if (!packId) return Promise.resolve(null);
  return runTransaction('readonly', (store) => store.get(packId));
}

export function saveKnowledgePack(pack) {
  if (!pack || typeof pack !== 'object' || !pack.packId || !pack.manifest || !Array.isArray(pack.records) || !pack.index) {
    return Promise.reject(new Error('Invalid knowledge pack object.'));
  }
  const stored = {
    packId: pack.packId,
    manifestUrl: pack.manifestUrl || '',
    manifest: pack.manifest,
    records: pack.records,
    index: pack.index,
    savedAt: new Date().toISOString(),
  };
  return runTransaction('readwrite', (store) => store.put(stored)).then(() => stored);
}

export function deleteKnowledgePack(packId) {
  if (!packId) return Promise.resolve(false);
  return runTransaction('readwrite', (store) => store.delete(packId)).then(() => true);
}

export async function listKnowledgePackSummaries() {
  const all = await runTransaction('readonly', (store) => store.getAll());
  if (!Array.isArray(all)) return [];
  return all.map((entry) => ({
    packId: entry.packId,
    title: entry.manifest?.title || entry.packId,
    version: entry.manifest?.version || '',
    checkedAt: entry.manifest?.checkedAt || '',
    workbookDate: entry.manifest?.source?.workbookDate || '',
    counts: entry.manifest?.counts || null,
    savedAt: entry.savedAt || '',
  }));
}
