// SPDX-License-Identifier: MIT OR Apache-2.0
// Also passed to Playwright page.evaluate, so keep this helper self-contained.
export async function inspectVault({ action = 'read', value } = {}) {
  const db = await new Promise((resolve, reject) => {
    const request = indexedDB.open('sorane-send-vault');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
  try {
    return await new Promise((resolve, reject) => {
      const tx = db.transaction('vault', ['read', 'stats'].includes(action) ? 'readonly' : 'readwrite');
      const store = tx.objectStore('vault');
      const root = store.get('account');
      const keys = store.getAllKeys();
      let bytes = 0;
      keys.onsuccess = () => {
        const ids = keys.result.filter(id => id !== 'account');
        if (action === 'stats') {
          for (const id of ids) {
            const record = store.get(id);
            record.onsuccess = () => { bytes += record.result.ciphertext.byteLength; };
          }
        }
        if (action === 'remove-record') store.delete(ids[0]);
        if (action === 'clear') store.clear();
        if (action === 'put') store.put(value, 'account');
      };
      tx.onabort = () => reject(tx.error);
      tx.oncomplete = () => resolve(action === 'stats'
        ? { rootSize: root.result.length, keys: keys.result, bytes }
        : root.result);
    });
  } finally {
    db.close();
  }
}
