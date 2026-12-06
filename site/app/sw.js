const CACHE_PREFIX = 'sorane-send-app-';
const CACHE_NAME = `${CACHE_PREFIX}v13`;
const ASSETS = [
  './',
  './index.html',
  './app.css',
  './app.js',
  './roster-ui.js',
  './site-entry.procedure.md',
  '../spot/form-view.js',
  './wallet-codec.js',
  './manifest.webmanifest',
  '../assets/sorane-send.svg',
  '../assets/sorane-send-512.png',
  './protocol/agent-delegation.js',
  './protocol/agent-oid4vp.js',
  './protocol/agent-workflow.js',
  './protocol/ai-assistant.js',
  './protocol/alias-normalization.js',
  './protocol/alias-resolver.js',
  './protocol/alias-vault.js',
  './protocol/cose-envelope.js',
  './protocol/crypto-agility.js',
  './protocol/delivery-client.js',
  './protocol/delivery-envelope.js',
  './protocol/delivery-receipt.js',
  './protocol/delivery-verify.js',
  './protocol/drop-transport.js',
  './protocol/findability.js',
  './protocol/git-mirror.js',
  './protocol/oid4vp-mdoc.js',
  './protocol/procedure-guidance.js',
  './protocol/procedure-template.js',
  './protocol/roster.js',
  './protocol/spot-intake.js',
  './protocol/social-graph.js',
  './protocol/vendor/fn-dsa.mjs',
  './protocol/vendor/slh-dsa.mjs',
  './protocol/vendor/xwing.mjs',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS)));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys().then((keys) => Promise.all(
    keys.filter((key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME)
      .map((key) => caches.delete(key)),
  )));
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin || url.pathname.startsWith('/api/') || event.request.method !== 'GET') return;
  event.respondWith(caches.open(CACHE_NAME).then(async (cache) =>
    (await cache.match(event.request)) || fetch(event.request),
  ));
});
