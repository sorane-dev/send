import { unwrapVaultWithPrfSecret } from '../protocol/findability.js';
// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
  openDeliveryEnvelope,
  sealDeliveryEnvelope,
} from '../protocol/delivery-envelope.js';
import {
  grantAgentDelegationInManifest,
} from '../protocol/agent-workflow.js';
import {
  formatSendUri,
  wrapVaultWithPassphrase,
  wrapVaultWithPrfSecret,
} from '../protocol/findability.js';

function descendants(element) {
  return element.children.flatMap((child) => [child, ...descendants(child)]);
}

async function waitFor(predicate, message) {
  const deadline = Date.now() + 2000;
  while (!predicate() && Date.now() < deadline) {
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.ok(predicate(), message);
}

function createMockElement(id = '') {
  const listeners = new Map();
  const classes = new Set();
  const el = {
    id,
    value: '',
    textContent: '',
    set innerHTML(_) { this.children = []; },
    className: '',
    checked: false,
    disabled: false,
    open: false,
    href: '',
    download: '',
    dataset: {},
    style: {},
    children: [],
    options: [],
    scrollTop: 0,
    scrollHeight: 0,
    classList: {
      add(...cs) { cs.forEach((c) => classes.add(c)); },
      remove(...cs) { cs.forEach((c) => classes.delete(c)); },
      toggle(c, force) {
        if (force === undefined) {
          if (classes.has(c)) classes.delete(c);
          else classes.add(c);
        } else if (force) classes.add(c);
        else classes.delete(c);
      },
      contains(c) { return classes.has(c); },
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    async dispatch(type, event = {}) {
      const fns = listeners.get(type) || [];
      for (const fn of fns) {
        await fn({ preventDefault() {}, currentTarget: el, target: el, ...event });
      }
    },
    appendChild(child) { this.children.push(child); return child; },
    append(...kids) { this.children.push(...kids); },
    replaceChildren(...kids) {
      this.children = [...kids];
      this.options = [];
      if (this.id === 'disclosure-card-select') this.value = '';
    },
    add(option) {
      this.options.push(option);
      if (!this.value) this.value = option.value;
    },
    querySelectorAll(selector) {
      if (selector === 'input[type="checkbox"]:checked') {
        return descendants(this).filter((child) => child.type === 'checkbox' && child.checked);
      }
      return [];
    },
    querySelector() { return createMockElement(); },
    showModal() { this.open = true; },
    close() { this.open = false; },
    click() {},
    reset() {},
  };
  return el;
}

test('PWA static security invariants: strict CSP, zero inline styles, and service worker precaching', async () => {
  const html = await readFile(new URL('../site/app/index.html', import.meta.url), 'utf8');
  const appJs = await readFile(new URL('../site/app/app.js', import.meta.url), 'utf8');
  const swJs = await readFile(new URL('../site/app/sw.js', import.meta.url), 'utf8');
  const buildMjs = await readFile(new URL('../site/build.mjs', import.meta.url), 'utf8');

  // 1. No inline style="..." attributes in index.html and no .style. assignments in app.js
  assert.equal(/style\s*=/.test(html), false, 'index.html must not contain inline style attributes');
  assert.equal(/\.style\./.test(appJs), false, 'app.js must not assign inline element.style properties');

  // 2. CSP in site/build.mjs must NOT allow bare http: in connect-src and must include form-action 'self'
  assert.equal(/connect-src[^;\n]*\bhttp:/.test(buildMjs), false, 'CSP connect-src must not include bare http:');
  assert.match(buildMjs, /form-action 'self'/);

  // Landing pages link the formal models without hard-coding a module count.
  assert.match(buildMjs, /docs\/formal\/delivery\/README/);

  // The service worker precaches branding and the runtime modules needed offline.
  assert.match(swJs, /\.\.\/assets\/sorane-send\.svg/);
  assert.match(swJs, /\.\/protocol\/crypto-agility\.js/);
  assert.match(swJs, /\.\/protocol\/delivery-envelope\.js/);
  assert.match(swJs, /\.\/protocol\/delivery-client\.js/);
  assert.match(swJs, /\.\/protocol\/agent-workflow\.js/);
  assert.match(swJs, /\.\/protocol\/vendor\/xwing\.mjs/);
  assert.match(swJs, /\.\/protocol\/vendor\/slh-dsa\.mjs/);
  assert.match(swJs, /\.\/protocol\/vendor\/fn-dsa\.mjs/);
  assert.match(swJs, /\.\/protocol\/vendor\/ml-dsa\.mjs/);
  assert.match(swJs, /\.\/roster-ui\.js/);
  assert.match(swJs, /\.\/pqc-ui\.js/);
  assert.match(swJs, /\.\/protocol\/pqc-migration\.js/);

  // Verify every statically or dynamically imported local module from site/app/app.js
  // (transitively across app/, spot/, and protocol/) is precached by site/app/sw.js.
  const cachedAssets = new Set(
    [...swJs.matchAll(/'(\.[^']+)'/g)].map((m) => m[1]),
  );
  const visited = new Set();
  const queue = ['/app/app.js'];
  const importRe = /(?:from\s+|import\s*\(\s*|import\s+)['"](\.[^'"]+\.(?:js|mjs))['"]/g;
  while (queue.length > 0) {
    const pathname = queue.shift();
    if (visited.has(pathname)) continue;
    visited.add(pathname);
    const swRel = pathname.startsWith('/app/') ? `.${pathname.slice('/app'.length)}` : `..${pathname}`;
    assert.ok(cachedAssets.has(swRel), `site/app/sw.js ASSETS is missing transitive runtime module ${swRel}`);
    let diskRel;
    if (pathname.startsWith('/app/protocol/')) {
      diskRel = `../${pathname.slice('/app/'.length).replace(/\.js$/, '.ts')}`;
    } else if (pathname.startsWith('/app/')) {
      diskRel = `../site${pathname}`;
    } else if (pathname.startsWith('/spot/') && !pathname.startsWith('/spot/vendor/')) {
      diskRel = `../site${pathname}`;
    } else {
      continue;
    }
    const fileUrl = new URL(diskRel, import.meta.url);
    if (!existsSync(fileUrl)) continue;
    const src = await readFile(fileUrl, 'utf8');
    for (const match of src.matchAll(importRe)) {
      const resolved = new URL(match[1], `https://app.local${pathname}`).pathname;
      if (!visited.has(resolved)) queue.push(resolved);
    }
  }

  // Key security mechanisms present in app.js
  assert.match(appJs, /passkeyProtected/);
  assert.match(appJs, /keyHashFromDid/);
  assert.match(appJs, /verifyWellKnownDescriptor/);
  assert.match(appJs, /manifestSeq/);
  assert.match(appJs, /next_cursor/);
  assert.match(appJs, /\/inbox\/ack/);
  assert.match(appJs, /isActiveDelegatedAgentInManifest/);
  assert.match(appJs, /URL\.revokeObjectURL/);
});

test('PWA runtime security behaviors: passkey vault strips privateJwk & fails closed, manifest keyHash & seq rollback, paginated inbox sync with subkey open/ACK/approval guard, safe backup import, and manifest republish', async () => {
  // Always exercise the current source, even if an earlier site build is present.
  const distAppPath = new URL('../dist/app/app.js', import.meta.url);
  execFileSync(process.execPath, [fileURLToPath(new URL('../site/build.mjs', import.meta.url))], {
    stdio: 'pipe',
  });
  assert.ok(existsSync(distAppPath), 'dist/app/app.js must be built via npm run build:site');

  // Set up minimal browser globals for importing dist/app/app.js
  const elements = new Map();
  const getEl = (id) => {
    if (!elements.has(id)) elements.set(id, createMockElement(id));
    return elements.get(id);
  };
  const storageMap = new Map();
  const mockLocalStorage = {
    getItem(k) { return storageMap.has(k) ? storageMap.get(k) : null; },
    setItem(k, v) { storageMap.set(k, String(v)); },
    removeItem(k) { storageMap.delete(k); },
    clear() { storageMap.clear(); },
  };

  const revokedUrls = [];
  const origURLCreate = URL.createObjectURL;
  const origURLRevoke = URL.revokeObjectURL;
  let urlCounter = 0;
  URL.createObjectURL = () => `blob:mock-${++urlCounter}`;
  URL.revokeObjectURL = (u) => { revokedUrls.push(u); };

  let digitalCredentialCalls = 0;
  const passkeyRequests = [];
  let passkeyError;
  const prfSecret = new Uint8Array(32).fill(7);
  const mockPublicKeyCredential = function PublicKeyCredential() {};

  const relayBase = 'https://send.sorane.dev/api/delivery/v1';
  const manifests = new Map();
  const inboxPages = new Map();
  const ackedEnvelopes = [];
  const submittedEnvelopes = [];
  let lastPublishedManifest = null;
  const wellKnownResponses = new Map();
  const webFingerResponses = new Map();
  let clipboardText = '';
  let clipboardAvailable = true;
  const directoryBindings = new Map();
  const session = new Map();
  const openedProviderUrls = [];
  const registrationRequests = [];
  const pendingRegistration = 'sorane-send-oidc-registration';
  let startStatus = 200;
  let startBody = { authorization_url: 'https://idp.example/authorize' };

  const mockFetch = async (url, init) => {
    const s = String(url);
    if (s.includes('/.well-known/webfinger?')) {
      const response = webFingerResponses.get(s);
      return response ? Response.json(response) : Response.json({}, { status: 404 });
    }
    if (s.includes('/.well-known/sorane-send.json')) {
      const handler = wellKnownResponses.get(s);
      if (handler) return handler();
      return new Response('not found', { status: 404 });
    }
    if (s === `${relayBase}/oauth/oidc/config`) return Response.json({ provider: 'google' });
    if (s === `${relayBase}/oauth/oidc/start`) {
      registrationRequests.push({ method: init.method, headers: init.headers, body: JSON.parse(init.body) });
      return Response.json(startBody, { status: startStatus });
    }
    if (s.startsWith(`${relayBase}/aliases/resolve?`)) {
      const binding = directoryBindings.get(new URL(s).searchParams.get('alias'));
      return binding ? Response.json(binding) : Response.json({ error: 'alias_not_found' }, { status: 404 });
    }
    if (s.includes('/challenge')) {
      return new Response(JSON.stringify({ nonce: 'challenge-1', expires_at: Math.floor(Date.now() / 1000) + 60 }), { status: 200 });
    }
    const mMatch = s.match(/\/manifests\/([0-9a-f]{64})$/);
    if (mMatch) {
      if (init?.method === 'PUT') {
        lastPublishedManifest = JSON.parse(String(init.body));
        manifests.set(mMatch[1], lastPublishedManifest);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      }
      const m = manifests.get(mMatch[1]);
      return m ? new Response(JSON.stringify(m), { status: 200 }) : new Response('not found', { status: 404 });
    }
    if (s.includes('/inbox/ack') && init?.method === 'POST') {
      const body = JSON.parse(String(init.body));
      ackedEnvelopes.push(...(body.envelope_ids || []));
      return new Response(JSON.stringify({ ok: true, removed: body.envelope_ids?.length || 0 }), { status: 200 });
    }
    if (s.endsWith('/submit') && init?.method === 'POST') {
      submittedEnvelopes.push(JSON.parse(String(init.body)));
      return Response.json({ accepted: true });
    }
    if (s.includes('/inbox?')) {
      const u = new URL(s);
      const cursor = u.searchParams.get('cursor') || '';
      const page = inboxPages.get(cursor) || { items: [] };
      return new Response(JSON.stringify(page), { status: 200 });
    }
    return new Response('not found', { status: 404 });
  };

  const origDoc = globalThis.document;
  const origWin = globalThis.window;
  const origLS = globalThis.localStorage;
  const origLoc = globalThis.location;
  const origHistory = globalThis.history;
  const windowEvents = new Map();
  const origSession = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
  const origFetch = globalThis.fetch;
  const origPKC = globalThis.PublicKeyCredential;
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origOption = globalThis.Option;
  globalThis.Option = class { constructor(text, value) { this.text = text; this.value = value; } };

  globalThis.document = {
    getElementById: getEl,
    createElement: () => createMockElement(),
    querySelectorAll: () => [],
  };
  globalThis.window = {
    PublicKeyCredential: mockPublicKeyCredential, DigitalCredential: class {},
    addEventListener(type, fn) { windowEvents.set(type, fn); },
  };
  globalThis.PublicKeyCredential = mockPublicKeyCredential;
  globalThis.localStorage = mockLocalStorage;
  globalThis.location = {
    hostname: 'send.sorane.dev', origin: 'https://send.sorane.dev', pathname: '/app/', search: '', hash: '',
    assign(url) { openedProviderUrls.push(String(url)); },
  };
  globalThis.history = { replaceState() { globalThis.location.hash = ''; } };
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    value: {
      getItem: (key) => session.get(key) ?? null,
      setItem: (key, value) => session.set(key, String(value)),
      removeItem: (key) => session.delete(key),
    },
  });
  globalThis.fetch = mockFetch;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      credentials: {
        async create() {
          return {
            rawId: new Uint8Array([1, 2, 3, 4]).buffer,
            getClientExtensionResults: () => ({ prf: { enabled: true, results: { first: prfSecret.slice().buffer } } }),
          };
        },
        async get(options) {
          if (options?.digital) digitalCredentialCalls += 1;
          if (options?.publicKey) {
            passkeyRequests.push(options.publicKey);
            if (passkeyError) throw passkeyError;
          }
          return {
            rawId: new Uint8Array([1, 2, 3, 4]).buffer,
            getClientExtensionResults: () => ({ prf: { results: { first: prfSecret.slice().buffer } } }),
          };
        },
      },
      clipboard: {
        async writeText(value) {
          if (!clipboardAvailable) throw new Error('Clipboard permission denied');
          clipboardText = value;
        },
      },
    },
  });

  try {
    // Import built app.js (calls init() automatically)
    await import(`${distAppPath.href}?t=${Date.now()}`);
    assert.equal(passkeyRequests.length, 0, 'A first visit does not prompt for a passkey');
    assert.equal(getEl('form-onboard-unlock').classList.contains('hidden'), true);

    // 1. Start a new account
    getEl('onboard-name').value = 'Alice';
    await getEl('btn-start').dispatch('click');

    assert.equal(mockLocalStorage.getItem('sorane_send_signal_v1'), null);
    const savedVaultRaw = mockLocalStorage.getItem('sorane_send_wrapped_vault_v1');
    assert.ok(savedVaultRaw, 'onboarding must provision a vault before publishing');
    assert.doesNotMatch(savedVaultRaw, /privateJwk/);
    const protectedState = JSON.parse(await unwrapVaultWithPrfSecret(prfSecret, JSON.parse(savedVaultRaw)));
    assert.equal(protectedState.identity.passkeyProtected, true);
    assert.ok(protectedState.identity.signing.privateJwk);

    // 3. Deleting STORAGE_VAULT while passkeyProtected=true MUST fail closed on republish/protected operations!
    mockLocalStorage.removeItem('sorane_send_wrapped_vault_v1');
    await getEl('btn-republish-manifest').dispatch('click');
    assert.match(getEl('toast').textContent, /Passkey vault is missing/i);
    assert.equal(lastPublishedManifest.seq, 1, 'Manifest must NOT be republished when passkey vault is missing');

    // Restore STORAGE_VAULT -> Republish manifest increments seq+1, updates relays, and re-signs!
    mockLocalStorage.setItem('sorane_send_wrapped_vault_v1', savedVaultRaw);
    getEl('settings-relay-url').value = 'https://relay2.example.jp';
    await getEl('btn-republish-manifest').dispatch('click');
    assert.equal(lastPublishedManifest.seq, 2);
    assert.equal(lastPublishedManifest.relays[0].url, 'https://relay2.example.jp/api/delivery/v1');
    // Reset relay URL to default for inbox sync test
    getEl('settings-relay-url').value = 'https://send.sorane.dev';
    await getEl('btn-republish-manifest').dispatch('click');
    assert.equal(lastPublishedManifest.seq, 3);

    // 4. Backup export revokes ObjectURL; invalid backup import does NOT overwrite STORAGE_VAULT
    getEl('settings-passphrase').value = 'test-passphrase-123';
    await getEl('btn-export-backup').dispatch('click');
    await waitFor(() => revokedUrls.length >= 1, 'exportBackup must revoke created ObjectURL');

    const badFile = { async text() { return JSON.stringify({ schema: 'sorane.send.wrapped-vault.v1', kdf: 'pbkdf2-sha256', salt: 'AA', iv: 'AA', ciphertext: 'AA' }); } };
    const vaultBeforeBadImport = mockLocalStorage.getItem('sorane_send_wrapped_vault_v1');
    await getEl('input-import-backup').dispatch('change', { target: { files: [badFile] } });
    assert.equal(mockLocalStorage.getItem('sorane_send_wrapped_vault_v1'), vaultBeforeBadImport, 'Failed backup import must NOT clobber STORAGE_VAULT');

    // 5. Contact resolution rejects unsafe web: hostnames and manifest seq rollback, and updates #peer-trust
    await getEl('btn-open-new-chat').dispatch('click');
    getEl('new-peer-query').value = 'web:localhost';
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /unsafe hostname/i);

    getEl('new-peer-query').value = 'web:127.0.0.1';
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /unsafe hostname/i);

    getEl('new-peer-query').value = 'web:example.org/evil';
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /Invalid domain hostname/i);

    // Valid web: contact at seq=2, then rollback to seq=1 must be rejected
    const bobSign = await generateSigningKeyPair();
    const bobEnc = await generateEncryptionKeyPair('#enc-bob');
    const bobKh = await keyHashFromDid(bobSign.did);
    const bobManifestV2 = await createSignedManifest({
      rootPrivateJwk: bobSign.privateJwk,
      rootPublicJwk: bobSign.publicJwk,
      seq: 2,
      encryptionKeys: [{ id: bobEnc.id, alg: bobEnc.alg, publicKeyJwk: bobEnc.publicJwk }],
      relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
    });
    const bobManifestV1 = await createSignedManifest({
      rootPrivateJwk: bobSign.privateJwk,
      rootPublicJwk: bobSign.publicJwk,
      seq: 1,
      encryptionKeys: [{ id: bobEnc.id, alg: bobEnc.alg, publicKeyJwk: bobEnc.publicJwk }],
      relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }],
    });
    manifests.set(bobKh, bobManifestV2);
    wellKnownResponses.set('https://bob.example.org/.well-known/sorane-send.json', () =>
      new Response(JSON.stringify({ did: bobSign.did, key_hash: bobKh, trust_level: 'idp_verified', relays: [{ priority: 1, url: 'https://send.sorane.dev', provider: 'cloudflare' }] }), { status: 200 }),
    );
    getEl('new-peer-query').value = 'web:bob.example.org';
    getEl('new-peer-label').value = 'Bob';
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('peer-trust').textContent, /Trust on first use/);
    assert.match(getEl('peer-trust').textContent, /seq 2/);

    // Attempt manifest seq rollback (seq 1 < seq 2)
    manifests.set(bobKh, bobManifestV1);
    await getEl('btn-open-new-chat').dispatch('click');
    getEl('new-peer-query').value = 'web:bob.example.org';
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /rollback/i);

    // A pasted browser link applies recipient checks and keeps the existing pinned contact.
    manifests.set(bobKh, bobManifestV2);
    const browserContactLink = (relay) => {
      const address = formatSendUri({ keyHash: bobKh, did: bobSign.did, displayName: 'Unverified name', relays: [relay] });
      return `https://send.sorane.dev/app/#${new URLSearchParams({ contact: address })}`;
    };
    await getEl('btn-add-contact-link').dispatch('click');
    getEl('new-peer-query').value = browserContactLink('https://127.0.0.1');
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /unsafe private\/loopback/i);

    getEl('new-peer-query').value = browserContactLink('https://send.sorane.dev');
    await getEl('form-new-chat').dispatch('submit');
    assert.equal(getEl('peer-name').textContent, 'Bob');
    assert.match(getEl('peer-trust').textContent, /Trust on first use/);

    // 6. Inbox sync: paginated next_cursor, subkey-signed delegated envelope, approval sender check, ms timestamp, nested body.blob_ref, and /inbox/ack
    const aliceManifest = lastPublishedManifest;
    const rogueAgent = await generateSigningKeyPair();
    const delegatedAgent = await generateSigningKeyPair();

    // Grant delegatedAgent on Alice's manifest via UI form!
    getEl('grant-agent-did').value = delegatedAgent.did;
    getEl('grant-agent-label').value = 'trusted-bot';
    getEl('grant-ttl-hours').value = '12';
    getEl('grant-scopes').querySelectorAll = () => [{ value: 'envelope:send' }];
    await getEl('form-grant-agent').dispatch('submit');
    const aliceWithAgentManifest = lastPublishedManifest;
    const bobWithAgent = await grantAgentDelegationInManifest({
      identity: { did: bobSign.did, signing: bobSign, encryption: bobEnc, manifest: bobManifestV2, relayUrl: 'https://send.sorane.dev' },
      agentDid: delegatedAgent.did,
      agentLabel: 'bob-bot',
      scopes: ['envelope:send'],
      ttlHours: 12,
    });
    manifests.set(bobKh, bobWithAgent.manifest);

    // Page 1: subkey-signed message from Bob's delegated agent (with nested body.blob_ref) + spoofed approval from rogueAgent
    const subkeyMsg = await sealDeliveryEnvelope({
      senderPrivateJwk: delegatedAgent.privateJwk,
      senderPublicJwk: delegatedAgent.publicJwk,
      senderDid: bobSign.did,
      senderSigningKeyId: `${bobSign.did}${bobWithAgent.signingKeyId}`,
      recipientManifest: aliceWithAgentManifest,
      docId: 'doc-subkey-1',
      contentType: 'application/json',
      payload: {
        kind: 'document',
        body: { blob_ref: { blob_id: '1'.repeat(64), filename: 'nested-report.pdf', size: 123 } },
        act: {
          actor_type: 'ai_agent',
          actor_did: delegatedAgent.did,
          on_behalf_of: bobSign.did,
          signing_key_id: bobWithAgent.signingKeyId,
          delegation_digest: bobWithAgent.delegationDigest,
          delegation_vc: bobWithAgent.delegationVc,
        },
      },
    });
    const spoofedApproval = await sealDeliveryEnvelope({
      senderPrivateJwk: rogueAgent.privateJwk,
      senderPublicJwk: rogueAgent.publicJwk,
      senderDid: rogueAgent.did,
      recipientManifest: aliceWithAgentManifest,
      docId: 'doc-spoof-approval',
      contentType: 'application/json',
      payload: {
        kind: 'agent.approval.request',
        request_id: 'spoof-req-1',
        recipient_did: bobSign.did,
        doc_sha256: 'a'.repeat(64),
        delegation_digest: 'b'.repeat(64),
      },
    });
    // Page 2: legitimate approval request from Alice's active delegatedAgent
    const legitApproval = await sealDeliveryEnvelope({
      senderPrivateJwk: delegatedAgent.privateJwk,
      senderPublicJwk: delegatedAgent.publicJwk,
      senderDid: delegatedAgent.did,
      recipientManifest: aliceWithAgentManifest,
      docId: 'doc-legit-approval',
      contentType: 'application/json',
      payload: {
        kind: 'agent.approval.request',
        request_id: 'legit-req-1',
        recipient_did: bobSign.did,
        doc_sha256: 'c'.repeat(64),
        delegation_digest: 'd'.repeat(64),
      },
    });

    const receivedAtMs = 1764800000000;
    const cursor1 = `${receivedAtMs}:${spoofedApproval.envelopeId}`;
    inboxPages.set('', {
      items: [
        { envelope_id: subkeyMsg.envelopeId, envelope: subkeyMsg.envelope, received_at: receivedAtMs },
        { envelope_id: spoofedApproval.envelopeId, envelope: spoofedApproval.envelope, received_at: receivedAtMs + 1 },
      ],
      next_cursor: cursor1,
    });
    inboxPages.set(cursor1, {
      items: [
        { envelope_id: legitApproval.envelopeId, envelope: legitApproval.envelope, received_at: receivedAtMs + 2 },
      ],
    });

    await getEl('btn-sync-inbox').dispatch('click');

    assert.equal(mockLocalStorage.getItem('sorane_send_signal_v1'), null);
    const afterSync = JSON.parse(await unwrapVaultWithPrfSecret(prfSecret,
      JSON.parse(mockLocalStorage.getItem('sorane_send_wrapped_vault_v1'))));
    // Subkey-signed delegated message was opened with fetched senderManifest, nested blob_ref extracted, and ts is in ms (NOT * 1000)
    const bobMsgs = afterSync.messages[bobKh] || [];
    assert.equal(bobMsgs.length, 1);
    assert.equal(bobMsgs[0].text, 'nested-report.pdf');
    assert.equal(bobMsgs[0].attachment.ref.blob_id, '1'.repeat(64));
    assert.equal(bobMsgs[0].ts, receivedAtMs, 'received_at is already in milliseconds and must not be multiplied by 1000');

    // Only legit approval from active delegated agent accepted; spoofed approval from rogueAgent rejected!
    assert.equal(afterSync.pendingApprovals.length, 1);
    assert.equal(afterSync.pendingApprovals[0].request_id, 'legit-req-1');

    // Processed envelopes from BOTH pages were ACKed via /inbox/ack
    assert.ok(ackedEnvelopes.includes(subkeyMsg.envelopeId));
    assert.ok(ackedEnvelopes.includes(legitApproval.envelopeId));
    assert.equal(ackedEnvelopes.includes(spoofedApproval.envelopeId), false);

    // A native-format request is rendered, but restricted unsigned claims must never reach the OS wallet.
    const restrictedRequest = await sealDeliveryEnvelope({
      senderPrivateJwk: bobSign.privateJwk,
      senderPublicJwk: bobSign.publicJwk,
      senderDid: bobSign.did,
      recipientManifest: aliceWithAgentManifest,
      docId: 'doc-restricted-request',
      contentType: 'application/json',
      payload: {
        kind: 'oid4vp.request',
        text: JSON.stringify({
          protocol: 'openid4vp-v1-unsigned',
          nonce: 'test-nonce',
          client_id: 'https://bob.example.org',
          dcql_query_json: JSON.stringify({
            credentials: [{ claims: [{ path: ['jp.go.digital.mynumber.1', 'individual_number'] }] }],
          }),
        }),
      },
    });
    inboxPages.set('', {
      items: [{ envelope_id: restrictedRequest.envelopeId, envelope: restrictedRequest.envelope, received_at: receivedAtMs + 3 }],
    });
    await getEl('btn-sync-inbox').dispatch('click');
    const renderedButtons = getEl('messages').children.flatMap((bubble) =>
      bubble.children.flatMap((child) => child.children));
    const presentButton = renderedButtons.find((element) => element.textContent === 'ウォレットから選択して提示');
    assert.ok(presentButton, 'The native-format request must render a presentation button');
    await presentButton.dispatch('click');
    assert.equal(getEl('modal-disclosure').open, true);
    await getEl('btn-disc-src-dcapi').dispatch('click');
    await getEl('form-disclosure').dispatch('submit');
    assert.match(getEl('toast').textContent, /unsigned OID4VP/);
    assert.equal(digitalCredentialCalls, 0);

    const vaultKey = 'sorane_send_wallet_vault_v1';
    const cardsStage = getEl('wallet-cards-stage');
    const select = getEl('disclosure-card-select');
    const claimsList = getEl('disclosure-claims-list');
    const disclosure = getEl('modal-disclosure');
    disclosure.close();
    await disclosure.dispatch('close');

    // Add all card types through the PWA and verify that sensitive fields stay in the encrypted vault.
    for (const kind of ['MY_NUMBER_CARD', 'DRIVING_LICENCE', 'PASSPORT']) {
      getEl('card-kind').value = kind;
      await getEl('btn-wallet-add-top').dispatch('click');
      await getEl('btn-fill-sample-card').dispatch('click');
      await getEl('form-add-card').dispatch('submit');
      assert.match(getEl('toast').textContent, /暗号化保存/);
    }
    assert.equal(cardsStage.children.length, 3);
    const vault = mockLocalStorage.getItem(vaultKey);
    assert.ok(vault);
    assert.doesNotMatch(vault, /123456789012|SORANE TARO/);

    const flip = descendants(cardsStage).find((element) => element.textContent === '裏面（個人番号）');
    await flip.dispatch('click');
    const reveal = descendants(cardsStage).find((element) => element.textContent === '個人番号を表示');
    await reveal.dispatch('click');
    assert.ok(descendants(cardsStage).some((element) => element.textContent === '1234 5678 9012'));

    // Lock during disclosure. The dialog and displayed claims must be cleared, with no relay submission.
    await getEl('btn-open-disclosure').dispatch('click');
    assert.equal(select.options.length, 3);
    assert.ok(claimsList.children.length > 0);
    await getEl('btn-wallet-lock-toggle').dispatch('click');
    assert.equal(disclosure.open, false);
    assert.equal(claimsList.children.length, 0);
    await getEl('form-disclosure').dispatch('submit');
    assert.equal(submittedEnvelopes.length, 0);
    assert.equal(descendants(cardsStage).some((element) => element.textContent === '1234 5678 9012'), false);

    await getEl('btn-wallet-lock-toggle').dispatch('click');
    await waitFor(() => getEl('wallet-lock-label').textContent.startsWith('🔓'), 'Vault must unlock');
    await getEl('btn-open-disclosure').dispatch('click');
    await waitFor(() => disclosure.open, 'Disclosure dialog must open');
    select.value = 'PASSPORT';
    await select.dispatch('change');
    await getEl('form-disclosure').dispatch('submit');
    assert.equal(submittedEnvelopes.length, 1, getEl('toast').textContent);
    assert.equal(submittedEnvelopes[0].recipient_bucket, bobKh);
    const delivered = await openDeliveryEnvelope(submittedEnvelopes[0].items[0].envelope, {
      recipientDid: bobSign.did,
      recipientPrivateJwk: bobEnc.privateJwk,
      senderManifest: aliceWithAgentManifest,
    });
    assert.equal(delivered.payload.kind, 'credential.disclosure');
    assert.deepEqual(JSON.parse(delivered.payload.text).claims, {
      name: 'SORANE TARO',
      date_of_birth: '1992-05-14',
    });

    // An outbound request uses the same flat text representation.
    await getEl('btn-open-oid4vp-req').dispatch('click');
    await getEl('preset-req-mdl').dispatch('click');
    await getEl('form-oid4vp-request').dispatch('submit');
    assert.equal(submittedEnvelopes.length, 2);
    const request = await openDeliveryEnvelope(submittedEnvelopes[1].items[0].envelope, {
      recipientDid: bobSign.did,
      recipientPrivateJwk: bobEnc.privateJwk,
      senderManifest: aliceWithAgentManifest,
    });
    assert.equal(request.payload.kind, 'oid4vp.request');
    assert.equal(JSON.parse(request.payload.text).protocol, 'openid4vp-v1-unsigned');

    const deleteButtons = () => descendants(cardsStage).filter((element) => element.textContent === '削除');
    while (deleteButtons().length) {
      const count = deleteButtons().length;
      await deleteButtons()[0].dispatch('click');
      await waitFor(() => deleteButtons().length < count, 'Deletion must remove the card from the unlocked view');
    }
    assert.equal(mockLocalStorage.getItem(vaultKey), null);

    // A pre-upgrade protected account has an encrypted key vault and plaintext history.
    // Migrate the newer history without replacing the encrypted keys or exposing it at rest.
    const legacy = JSON.parse(await unwrapVaultWithPrfSecret(prfSecret,
      JSON.parse(mockLocalStorage.getItem('sorane_send_wrapped_vault_v1'))));
    delete legacy.identity.signing.privateJwk;
    delete legacy.identity.encryption.privateJwk;
    legacy.messages[bobKh].push({ id: 'legacy-entry', text: 'legacy confidential history' });
    mockLocalStorage.setItem('sorane_send_signal_v1', JSON.stringify(legacy));
    await getEl('btn-passkey-restore').dispatch('click');
    await waitFor(() => !mockLocalStorage.getItem('sorane_send_signal_v1'), 'Legacy plaintext is deleted after the new vault is saved');
    const migratedRaw = mockLocalStorage.getItem('sorane_send_wrapped_vault_v1');
    assert.doesNotMatch(migratedRaw, /legacy confidential history/);
    const migrated = JSON.parse(await unwrapVaultWithPrfSecret(prfSecret, JSON.parse(migratedRaw)));
    assert.ok(migrated.identity.signing.privateJwk);
    assert.equal(migrated.messages[bobKh].at(-1).text, 'legacy confidential history');

    // Sharing republishes a missing manifest before emitting a link for this identity.
    const currentIdentity = migrated.identity;
    manifests.delete(currentIdentity.keyHash);
    getEl('settings-relay-url').value = 'https://send.sorane.dev';
    const priorSeq = lastPublishedManifest.seq;
    await getEl('btn-invite-from-settings').dispatch('click');
    assert.equal(lastPublishedManifest.seq, priorSeq + 1);
    assert.equal(manifests.get(currentIdentity.keyHash).subject_did, currentIdentity.did);
    assert.equal(getEl('modal-invite-contact').open, true);
    const inviteInput = getEl('invite-contact-url');
    const contactUrl = new URL(inviteInput.value);
    assert.equal(contactUrl.origin, globalThis.location.origin);
    assert.equal(contactUrl.pathname, '/app/');
    assert.equal(new URLSearchParams(contactUrl.hash.slice(1)).get('contact'), getEl('settings-send-uri').value);
    await getEl('btn-copy-invite-link').dispatch('click');
    assert.equal(clipboardText, contactUrl.href);
    clipboardAvailable = false;
    let selected = false;
    inviteInput.select = () => { selected = true; };
    await getEl('btn-copy-invite-link').dispatch('click');
    assert.equal(selected, true);
    clipboardAvailable = true;
    await getEl('btn-copy-uri').dispatch('click');
    assert.equal(clipboardText, getEl('settings-send-uri').value);

    // WebFinger may locate a signed descriptor, but a descriptor cannot switch its DID.
    const account = 'acct:bob@bob.example.org';
    const discovery = `https://bob.example.org/.well-known/webfinger?resource=${encodeURIComponent(account)}`;
    const descriptorUrl = 'https://bob.example.org/.well-known/sorane-send.json';
    webFingerResponses.set(discovery, {
      subject: account, links: [{ rel: 'https://sorane.dev/ns/send-endpoint', href: descriptorUrl }],
    });
    const descriptor = { did: bobSign.did, key_hash: bobKh, manifest: bobWithAgent.manifest };
    wellKnownResponses.set(descriptorUrl, () => Response.json(descriptor));
    await getEl('btn-open-new-chat').dispatch('click');
    getEl('new-peer-query').value = account;
    getEl('new-peer-label').value = 'Bob over WebFinger';
    await getEl('form-new-chat').dispatch('submit');
    assert.equal(getEl('peer-name').textContent, 'Bob over WebFinger');
    assert.match(getEl('peer-trust').textContent, new RegExp(`seq ${bobWithAgent.manifest.seq}`));

    wellKnownResponses.set(descriptorUrl, () => Response.json({ ...descriptor, manifest: currentIdentity.manifest }));
    await getEl('btn-open-new-chat').dispatch('click');
    getEl('new-peer-query').value = account;
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /manifest subject_did mismatch/);
    assert.equal(getEl('peer-name').textContent, 'Bob over WebFinger');

    // A link from another site cannot open an invitation. A valid local
    // invitation must go through the confirmation dialog, and dismissal clears it.
    const inboundLink = new URL(browserContactLink('https://send.sorane.dev'));
    await getEl('btn-add-contact-link').dispatch('click');
    getEl('new-peer-query').value = `https://elsewhere.example/app/${inboundLink.hash}`;
    await getEl('form-new-chat').dispatch('submit');
    assert.match(getEl('toast').textContent, /contact link from this soraneSend site/);
    globalThis.location.hash = '#contact=';
    windowEvents.get('hashchange')();
    assert.match(getEl('toast').textContent, /incomplete/);
    globalThis.location.hash = inboundLink.hash;
    windowEvents.get('hashchange')();
    assert.equal(getEl('new-peer-query').readOnly, true);
    assert.match(getEl('new-chat-title').textContent, /^Chat with /);
    getEl('modal-new-chat').close();
    await getEl('modal-new-chat').dispatch('close');
    assert.equal(globalThis.location.hash, '');

    // OIDC alias publication requires a successful redirect and a matching relay binding.
    const ownAlias = 'google:email:alice@identity.example';
    const aliceDid = migrated.identity.did;
    const aliceKeyHash = await keyHashFromDid(aliceDid);
    const start = () => getEl('wallet-oidc-form').dispatch('submit');
    const callback = async (status, alias) => {
      globalThis.location.hash = `#${new URLSearchParams({ oidc_registration: status, alias })}`;
      await getEl('form-onboard-unlock').dispatch('submit');
      assert.equal(globalThis.location.hash, '');
      assert.equal(session.has(pendingRegistration), false);
    };
    await getEl('btn-mode-wallet').dispatch('click');
    await waitFor(() => getEl('wallet-oidc-registration').hidden === false, 'Configured relay exposes the OIDC form');
    getEl('wallet-oidc-alias').value = ownAlias;
    startStatus = 409;
    startBody = { error: 'published_manifest_required' };
    await start();
    assert.match(getEl('toast').textContent, /Publish your Send identity/);
    assert.equal(session.has(pendingRegistration), false);

    startStatus = 200;
    startBody = { authorization_url: 'http://idp.example/authorize' };
    await start();
    assert.match(getEl('toast').textContent, /Invalid OpenID Connect provider URL/);
    assert.deepEqual(openedProviderUrls, []);

    startBody = { authorization_url: 'https://idp.example/authorize' };
    await start();
    assert.deepEqual(registrationRequests.at(-1).body, { alias_key: ownAlias });
    assert.equal(openedProviderUrls.at(-1), startBody.authorization_url);
    assert.equal(session.get(pendingRegistration), aliceKeyHash);
    await callback('canceled', ownAlias);
    assert.match(getEl('toast').textContent, /was canceled/);

    await start();
    directoryBindings.set(ownAlias, {
      alias_key: ownAlias, did: bobSign.did, key_hash: bobKh, trust_level: 'idp_verified',
      attestation: { kind: 'oidc' },
    });
    await callback('bound', ownAlias);
    assert.match(getEl('toast').textContent, /Could not confirm the verified alias/);
    assert.equal(getEl('wallet-oidc-status').textContent, 'Not bound (private)');

    await start();
    directoryBindings.set(ownAlias, {
      alias_key: ownAlias, did: aliceDid, key_hash: aliceKeyHash, trust_level: 'idp_verified',
      attestation: { kind: 'oidc' },
    });
    await callback('bound', ownAlias);
    assert.equal(getEl('wallet-oidc-status').textContent, ownAlias);
    const afterBinding = JSON.parse(await unwrapVaultWithPrfSecret(prfSecret,
      JSON.parse(mockLocalStorage.getItem('sorane_send_wrapped_vault_v1'))));
    assert.equal(afterBinding.identity.oidcAlias, ownAlias);

    // Contact lookup uses the relay binding, and the existing pinned manifest prevents rollback.
    await getEl('btn-mode-chat').dispatch('click');
    const bobAlias = 'google:email:bob@identity.example';
    const openAlias = async (alias) => {
      await getEl('btn-open-new-chat').dispatch('click');
      getEl('new-peer-query').value = alias;
      await getEl('form-new-chat').dispatch('submit');
    };
    await openAlias('corp:jp:invalid');
    assert.match(getEl('toast').textContent, /valid verified alias/);
    await openAlias(bobAlias);
    assert.match(getEl('toast').textContent, /could not be verified/);
    const bobBinding = {
      alias_key: bobAlias, did: bobSign.did, trust_level: 'idp_verified', verified_name: 'Bob',
      manifest: bobWithAgent.manifest,
    };
    directoryBindings.set(bobAlias, bobBinding);
    await openAlias(bobAlias);
    assert.equal(getEl('peer-name').textContent, 'Bob');
    assert.match(getEl('peer-trust').textContent, /Identity provider verified/);
    directoryBindings.set(bobAlias, { ...bobBinding, manifest: bobManifestV1 });
    await openAlias(bobAlias);
    assert.match(getEl('toast').textContent, /rollback/i);

    // Reload the app with the existing encrypted account and keep its vault byte-for-byte.
    const localVaultKey = 'sorane_send_wrapped_vault_v1';
    const currentVault = mockLocalStorage.getItem(localVaultKey);
    passkeyRequests.length = 0;
    elements.clear();
    await import(`${distAppPath.href}?reload=passkey`);
    assert.equal(getEl('onboard-create').classList.contains('hidden'), true);
    assert.equal(passkeyRequests.length, 1);
    assert.equal(passkeyRequests[0].userVerification, 'required');
    assert.deepEqual(new Uint8Array(passkeyRequests[0].allowCredentials[0].id), new Uint8Array([1, 2, 3, 4]));
    await waitFor(() => getEl('settings-keyhash').value === aliceKeyHash, 'Startup should unlock the existing identity');
    assert.equal(mockLocalStorage.getItem(localVaultKey), currentVault);

    // Cancelling the prompt leaves the account locked and allows manual retry.
    passkeyError = new DOMException('Cancelled', 'NotAllowedError');
    elements.clear();
    await import(`${distAppPath.href}?reload=cancelled`);
    await waitFor(() => !getEl('btn-onboard-passkey').disabled, 'Unlock button is available again');
    assert.equal(getEl('app-shell').classList.contains('hidden'), true);
    assert.match(getEl('onboard-unlock-status').textContent, /再試行/);
    assert.equal(getEl('input-onboard-import').disabled, false);
    assert.equal(mockLocalStorage.getItem(localVaultKey), currentVault);
    passkeyError = undefined;
    await getEl('form-onboard-unlock').dispatch('submit');
    assert.equal(getEl('settings-keyhash').value, aliceKeyHash);
    assert.equal(passkeyRequests.length, 3);

    // A passphrase-protected account offers its own unlock field without calling WebAuthn.
    const localPassphrase = 'test-local-passphrase';
    const passphraseVault = await wrapVaultWithPassphrase(localPassphrase, JSON.stringify(afterBinding));
    mockLocalStorage.setItem(localVaultKey, JSON.stringify(passphraseVault));
    elements.clear();
    await import(`${distAppPath.href}?reload=passphrase`);
    assert.equal(getEl('onboard-create').classList.contains('hidden'), true);
    assert.equal(getEl('onboard-unlock-passphrase-field').classList.contains('hidden'), false);
    assert.equal(passkeyRequests.length, 3);
    getEl('onboard-unlock-passphrase').value = localPassphrase;
    await getEl('form-onboard-unlock').dispatch('submit');
    assert.equal(getEl('settings-keyhash').value, aliceKeyHash);
    assert.equal(passkeyRequests.length, 3);
  } finally {
    URL.createObjectURL = origURLCreate;
    URL.revokeObjectURL = origURLRevoke;
    globalThis.document = origDoc;
    globalThis.window = origWin;
    globalThis.localStorage = origLS;
    globalThis.location = origLoc;
    globalThis.history = origHistory;
    if (origSession) Object.defineProperty(globalThis, 'sessionStorage', origSession);
    else delete globalThis.sessionStorage;
    globalThis.fetch = origFetch;
    globalThis.PublicKeyCredential = origPKC;
    globalThis.Option = origOption;
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
  }
});
