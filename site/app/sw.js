const CACHE_PREFIX = 'sorane-send-app-';
const CACHE_NAME = `${CACHE_PREFIX}v47`;
const ASSETS = [
  './',
  './index.html',
  './form/',
  './app.css',
  './app.js',
  './attachments.js',
  './create-form.js',
  './portal-ui.js',
  './responses-ui.js',
  './roster-merge.js',
  './shared-utils.js',
  './vault-store.js',
  './manifest.webmanifest',
  '../assets/site.css',
  '../assets/sorane-send.svg',
  '../assets/sorane-send-512.png',
  '../spot/form-view.js',
  '../spot/spot.js',
  '../spot/spot.css',
  '../spot/storage.js',
  '../spot/qr.js',
  '../spot/vendor/qrcode.mjs',
  '../spot/vendor/jsQR.js',
  './protocol/agent-delegation.js',
  './protocol/agent-oid4vp.js',
  './protocol/application-payload.js',
  './protocol/base64url.js',
  './protocol/cose-envelope.js',
  './protocol/crypto-agility.js',
  './protocol/crypto-primitives-pure.js',
  './protocol/delivery-client.js',
  './protocol/delivery-envelope.js',
  './protocol/delivery-receipt.js',
  './protocol/delivery-verify.js',
  './protocol/drop-transport.js',
  './protocol/ds5x1-profile.js',
  './protocol/file-safety.js',
  './protocol/findability.js',
  './protocol/github-ownership.js',
  './protocol/git-mirror.js',
  './protocol/knowledge-pack.js',
  './protocol/mdoc-issuer.js',
  './protocol/ml-dsa.js',
  './protocol/oid4vp-mdoc.js',
  './protocol/online-form.js',
  './protocol/online-form-link.js',
  './protocol/procedure-guidance.js',
  './protocol/procedure-portal.js',
  './protocol/procedure-template.js',
  './protocol/roster-identity-match.js',
  './protocol/roster.js',
  './protocol/sdjwt-issuer.js',
  './protocol/spot-intake.js',
  './protocol/spot-oid4vp.js',
  './protocol/vendor/fn-dsa.mjs',
  './protocol/vendor/ml-dsa.mjs',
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
