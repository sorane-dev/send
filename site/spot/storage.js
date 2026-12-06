// SPDX-License-Identifier: MIT OR Apache-2.0

export function openSpotStorage() {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('sorane-spot', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('intake');
    request.onerror = () => reject(request.error);
    request.onsuccess = () => resolve(request.result);
  });
}

// Mutations read and write in one transaction so separate tabs cannot replace a pending response.
export function spotState(db, change) {
  return new Promise((resolve, reject) => {
    const tx = db.transaction('intake', change ? 'readwrite' : 'readonly');
    const store = tx.objectStore('intake');
    const read = store.get('active');
    let result;
    let failure;
    read.onsuccess = () => {
      try {
        result = change ? change(read.result) : read.result;
        if (change) store.put(result ?? null, 'active');
      } catch (error) {
        failure = error;
        tx.abort();
      }
    };
    tx.oncomplete = () => resolve(result);
    tx.onabort = () => reject(failure ?? tx.error);
  });
}
