// SPDX-License-Identifier: MIT OR Apache-2.0
// REVISION and ASSETS are supplied by the site build.
const prefix = 'sorane-spot-static-';
const cacheName = prefix + REVISION;
const staticPaths = new Set(ASSETS);

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(cacheName).then((cache) =>
    cache.addAll(ASSETS.map((path) => new Request(path, { cache: 'reload' }))),
  ));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    const obsolete = (await caches.keys()).filter((key) => key.startsWith(prefix) && key !== cacheName);
    await Promise.all(obsolete.map((key) => caches.delete(key)));
    await self.clients.claim();
  })());
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || event.request.method !== 'GET') return;
  if (!staticPaths.has(url.pathname)) return;
  event.respondWith(caches.open(cacheName).then(async (cache) =>
    (await cache.match(url.pathname)) || fetch(event.request),
  ));
});
