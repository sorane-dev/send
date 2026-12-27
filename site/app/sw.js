const CACHE_PREFIX = 'sorane-send-app-';
const CACHE_NAME = `${CACHE_PREFIX}v37`;
const ASSETS = [
  './',
  './index.html',
  './form/',
  './app.css',
  './app.js',
  './knowledge-pack-store.js',
  './vault-store.js',
  './pqc-ui.js',
  './roster-ui.js',
  './site-entry.procedure.md',
  './employee-onboarding.procedure.md',
  './study-session.procedure.md',
  './social-gathering.procedure.md',
  './shelter-registration.procedure.md',
  './shelter-evacuee-bcp.procedure.md',
  './risai-shomei-field.procedure.md',
  './hr-mynumber-onboarding.procedure.md',
  './b2b-vendor-screening.procedure.md',
  './wallet-codec.js',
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
  './protocol/abuse-report.js',
  './protocol/agent-delegation.js',
  './protocol/agent-oid4vp.js',
  './protocol/agent-workflow.js',
  './protocol/ai-assistant.js',
  './protocol/attachment-preview.js',
  './protocol/knowledge-pack.js',
  './protocol/alias-normalization.js',
  './protocol/alias-resolver.js',
  './protocol/alias-vault.js',
  './protocol/b2b-vendor-screening.js',
  './protocol/base64url.js',
  './protocol/bunsen-font.js',
  './protocol/chat-oid4vp.js',
  './protocol/cose-envelope.js',
  './protocol/crypto-agility.js',
  './protocol/ds5x1-profile.js',
  './protocol/crypto-primitives-pure.js',
  './protocol/delivery-client.js',
  './protocol/delivery-envelope.js',
  './protocol/delivery-receipt.js',
  './protocol/receipt-bundle.js',
  './protocol/delivery-verify.js',
  './protocol/drop-transport.js',
  './protocol/eapp-suite.js',
  './protocol/file-safety.js',
  './protocol/findability.js',
  './protocol/git-mirror.js',
  './protocol/lgwan-reconcile.js',
  './protocol/mdoc-issuer.js',
  './protocol/ml-dsa.js',
  './protocol/municipal-audit.js',
  './protocol/mynumber-compliance.js',
  './protocol/oid4vp-mdoc.js',
  './protocol/pqc-migration.js',
  './protocol/procedure-guidance.js',
  './protocol/procedure-template.js',
  './protocol/roster-identity-match.js',
  './protocol/roster.js',
  './protocol/sdjwt-issuer.js',
  './protocol/social-graph.js',
  './protocol/spot-intake.js',
  './protocol/spot-oid4vp.js',
  './protocol/online-form.js',
  './protocol/online-form-link.js',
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
