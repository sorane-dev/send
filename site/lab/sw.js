const CACHE_PREFIX = 'sorane-send-lab-';
const CACHE_NAME = `${CACHE_PREFIX}v41`;
const ASSETS = [
  './',
  './index.html',
  '../app/form/',
  './app.css',
  './app.js',
  './ai-ui.js',
  './knowledge-pack-store.js',
  '../app/vault-store.js',
  '../app/shared-utils.js',
  './pqc-ui.js',
  './roster-ui.js',
  './wallet-ui.js',
  '../app/site-entry.procedure.md',
  '../app/employee-onboarding.procedure.md',
  '../app/study-session.procedure.md',
  '../app/social-gathering.procedure.md',
  '../app/shelter-registration.procedure.md',
  '../app/shelter-evacuee-bcp.procedure.md',
  '../app/risai-shomei-field.procedure.md',
  '../app/hr-mynumber-onboarding.procedure.md',
  '../app/b2b-vendor-screening.procedure.md',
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
  '../app/protocol/abuse-report.js',
  '../app/protocol/agent-delegation.js',
  '../app/protocol/agent-oid4vp.js',
  '../app/protocol/agent-workflow.js',
  '../app/protocol/ai-assistant.js',
  '../app/protocol/application-payload.js',
  '../app/protocol/attachment-preview.js',
  '../app/protocol/knowledge-pack.js',
  '../app/protocol/alias-normalization.js',
  '../app/protocol/alias-resolver.js',
  '../app/protocol/alias-vault.js',
  '../app/protocol/b2b-vendor-screening.js',
  '../app/protocol/base64url.js',
  '../app/protocol/bunsen-font.js',
  '../app/protocol/chat-oid4vp.js',
  '../app/protocol/cose-envelope.js',
  '../app/protocol/crypto-agility.js',
  '../app/protocol/ds5x1-profile.js',
  '../app/protocol/crypto-primitives-pure.js',
  '../app/protocol/delivery-client.js',
  '../app/protocol/delivery-envelope.js',
  '../app/protocol/delivery-receipt.js',
  '../app/protocol/receipt-bundle.js',
  '../app/protocol/delivery-verify.js',
  '../app/protocol/drop-transport.js',
  '../app/protocol/eapp-suite.js',
  '../app/protocol/file-safety.js',
  '../app/protocol/findability.js',
  '../app/protocol/git-mirror.js',
  '../app/protocol/lgwan-reconcile.js',
  '../app/protocol/mdoc-issuer.js',
  '../app/protocol/ml-dsa.js',
  '../app/protocol/municipal-audit.js',
  '../app/protocol/mynumber-compliance.js',
  '../app/protocol/oid4vp-mdoc.js',
  '../app/protocol/pqc-migration.js',
  '../app/protocol/procedure-guidance.js',
  '../app/protocol/procedure-template.js',
  '../app/protocol/roster-identity-match.js',
  '../app/protocol/roster.js',
  '../app/protocol/sdjwt-issuer.js',
  '../app/protocol/social-graph.js',
  '../app/protocol/spot-intake.js',
  '../app/protocol/spot-oid4vp.js',
  '../app/protocol/online-form.js',
  '../app/protocol/online-form-link.js',
  '../app/protocol/vendor/fn-dsa.mjs',
  '../app/protocol/vendor/ml-dsa.mjs',
  '../app/protocol/vendor/slh-dsa.mjs',
  '../app/protocol/vendor/xwing.mjs',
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
