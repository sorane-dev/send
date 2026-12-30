// SPDX-License-Identifier: MIT OR Apache-2.0
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '../protocol/cose-envelope.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import {
  computeCanonicalOkfcContentSha256,
  createSignedPortalPointer,
  createSignedProcedurePortal,
  loadProcedurePortal,
  loadProcedurePortalFromSite,
  OKFC_CONTENT_SHA256_META_KEY,
  OKFC_SEND_META_KEYS,
  parsePortalFragment,
  parseSitesFaqDataJson,
  PORTAL_FAQ_PACK_MAX_BYTES,
  PORTAL_POINTER_SCHEMA,
  PORTAL_TOKEN_MAX_BYTES,
  portalPointerUrlForSite,
  PROCEDURE_PORTAL_SCHEMA,
  publishProcedurePortal,
  resolvePortalFaqPack,
  runPortalConciergeTurn,
  searchPortalFaqs,
  validateProcedurePortal,
  verifySignedPortalPointer,
} from '../protocol/procedure-portal.js';
import { parseProcedureTemplateMarkdown, parseProcedureTemplateObject } from '../protocol/procedure-template.js';
import { createSignedSpotFormV2 } from '../protocol/spot-intake.js';
import { createMemoryDeliveryRelayStore, dispatchDeliveryRelay } from '../worker/delivery-relay.js';
import { createMemoryOnlineFormStore } from '../worker/online-forms.js';
import { packProcedurePortal, verifySignedOkfcPortal } from '../scripts/pack-procedure-portal.mjs';

const REPO_ROOT = resolve(fileURLToPath(new URL('../', import.meta.url)));
const RELAY_ORIGIN = 'https://send.sorane.dev';
const RELAY_BASE = `${RELAY_ORIGIN}/api/delivery/v1`;
const ONBOARDING_MD = join(REPO_ROOT, 'docs/templates/sorane-contributor-onboarding.procedure.md');
const COMMITTER_MD = join(REPO_ROOT, 'docs/templates/sorane-committer-key.procedure.md');
const PACK_SCRIPT = join(REPO_ROOT, 'scripts/pack-procedure-portal.mjs');

function makeRelayFetch(store, onlineForms) {
  return async (input, init) => {
    const req = new Request(input, init);
    return dispatchDeliveryRelay(req, store, { onlineForms });
  };
}

function makeBasePortalConfig(overrides = {}) {
  return {
    portal_id: 'sorane-onboarding-test',
    version: '1.0.0',
    title: 'Sorane Onboarding Test Portal',
    organizer_name: 'Sorane Project',
    welcome_message: 'Welcome to Sorane onboarding portal.',
    quick_prompts: ['How to join?', 'Key registration'],
    fallback_guidance: {
      out_of_scope_message: 'Please check official docs.',
      external_faq_url: 'https://sorane.dev/',
    },
    triage_questions: [
      { id: 'has_contributor_vc', prompt: 'Do you already have a Contributor VC?', type: 'boolean' },
    ],
    procedures: [
      {
        procedure_id: 'sorane-contributor-onboarding-v1',
        title: 'Contributor Onboarding',
        summary: 'Register with minimal identity claims and GitHub handle.',
        triggers: ['join', 'onboarding', '参加', '登録'],
        eligibility: { question: 'has_contributor_vc', equals: false },
        match_reason: 'Initial registration for new contributors.',
        related_faq_ids: ['faq-join'],
      },
      {
        procedure_id: 'sorane-committer-key-v1',
        title: 'Committer Key Registration',
        summary: 'Register SSH / ML-DSA-87 / did:jwk public key.',
        triggers: ['key', 'committer', '署名鍵', 'コミッタ'],
        eligibility: { question: 'has_contributor_vc', equals: true },
        match_reason: 'For holders of Sorane Contributor VC.',
      },
    ],
    ...overrides,
  };
}

function createUnsignedOkfc(dbPath, concepts, bundleId = 'urn:sorane:test:site') {
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(`
      CREATE TABLE okfc_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
      CREATE TABLE concepts (
        id TEXT PRIMARY KEY, type TEXT NOT NULL, title TEXT, description TEXT,
        resource TEXT, tags TEXT, status TEXT NOT NULL DEFAULT 'stable',
        stale_after TEXT, generated_by TEXT, generated_at TEXT,
        frontmatter TEXT NOT NULL, body TEXT NOT NULL,
        body_format TEXT NOT NULL DEFAULT 'markdown',
        source_hash TEXT NOT NULL, packed_at TEXT NOT NULL
      );
      CREATE VIRTUAL TABLE concepts_fts USING fts5(body, content='concepts', content_rowid='rowid', tokenize='trigram');
      CREATE TRIGGER concepts_ai AFTER INSERT ON concepts BEGIN
        INSERT INTO concepts_fts(rowid, body) VALUES (new.rowid, new.body);
      END;
      CREATE TABLE sources (id INTEGER PRIMARY KEY, concept_id TEXT NOT NULL, source_id TEXT, resource TEXT NOT NULL, title TEXT, author TEXT, usage_count INTEGER, last_modified TEXT);
      CREATE TABLE verified (id INTEGER PRIMARY KEY, concept_id TEXT NOT NULL, verified_by TEXT NOT NULL, verified_at TEXT NOT NULL);
      CREATE TABLE chunks (id INTEGER PRIMARY KEY, concept_id TEXT NOT NULL, chunk_index INTEGER NOT NULL, heading_path TEXT, heading_slug TEXT, chunk_format TEXT NOT NULL DEFAULT 'text', field_id TEXT, text TEXT NOT NULL, source_hash TEXT NOT NULL);
    `);
    const sorted = [...concepts].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    const contentPayload = sorted.map((c) => `${c.id}\0${c.type}\0${c.source_hash}\n`).join('');
    const contentSha256 = createHash('sha256').update(contentPayload, 'utf8').digest('hex');
    const setMeta = db.prepare('INSERT INTO okfc_meta(key, value) VALUES (?, ?)');
    setMeta.run('schema_version', '1');
    setMeta.run('okf_version', '0.3');
    setMeta.run('bundle_id', bundleId);
    setMeta.run('packed_at', '2026-12-30T00:00:00.000Z');
    setMeta.run('pack_tool', 'tool:sorane/okfc-pack@0.5');
    setMeta.run(OKFC_CONTENT_SHA256_META_KEY, contentSha256);
    const ins = db.prepare(`
      INSERT INTO concepts (id, type, title, frontmatter, body, body_format, source_hash, packed_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of sorted) {
      ins.run(c.id, c.type, c.title, JSON.stringify(c.frontmatter), c.body, c.body_format, c.source_hash, '2026-12-30T00:00:00.000Z');
    }
    return contentSha256;
  } finally {
    db.close();
  }
}

test('parseProcedureTemplateObject rejects OKF envelope keys strictly unless stripOkfEnvelope is true', () => {
  const minimal = {
    schema: 'sorane.procedure.template.v1',
    id: 'envelope-test',
    version: '1.0.0',
    title: 'Envelope Test',
    type: 'procedure',
    profile: 'sorane-okf/0.3',
    status: 'stable',
    intake_fields: [
      { id: 'handle', label: 'Handle', type: 'text', required: true },
    ],
  };
  assert.throws(() => parseProcedureTemplateObject(minimal, '# Guide\nBody.'), /type|unexpected|unknown/i);
  const parsed = parseProcedureTemplateObject(minimal, '# Guide\nBody.', { stripOkfEnvelope: true });
  assert.equal(parsed.id, 'envelope-test');
  assert.equal(parsed.intake_fields.length, 1);
  // Standalone markdown parser stays strict
  assert.throws(() => parseProcedureTemplateMarkdown(
    '---\nschema: sorane.procedure.template.v1\nid: x\ntitle: X\ntype: procedure\nintake_fields:\n  - id: a\n    label: A\n    type: text\n    required: true\n---\n',
  ));
});

test('validateProcedurePortal enforces faq_pack_ref and okfc_pack_ref invariants', async () => {
  const signing = await generateSigningKeyPair();
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const nowSec = Math.floor(Date.now() / 1000);
  const form = await createSignedSpotFormV2({
    id: 'form-1',
    rosterId: 'rst-1',
    title: 'Test Form',
    relay: RELAY_BASE,
    fields: [{ id: 'name', label: 'Name', type: 'text', required: true, sensitivity: 'general' }],
    allowReplyChannel: false,
    allowProxy: false,
    allowOid4vp: false,
    expiresAt: nowSec + 3600,
  }, signing);
  const basePortal = {
    schema: PROCEDURE_PORTAL_SCHEMA,
    portal_id: 'pack-ref-test',
    version: '1.0.0',
    title: 'Pack Ref Test',
    organizer_name: 'Org',
    organizer_did: organizerDid,
    welcome_message: 'Welcome',
    quick_prompts: ['Help'],
    fallback_guidance: { out_of_scope_message: 'Out of scope' },
    faqs: [],
    triage_questions: [],
    procedures: [{
      procedure_id: 'proc-1',
      title: 'Proc 1',
      summary: 'Summary',
      form_ref: { kind: 'inline_spot_v2', value: form.signedFormToken },
      triggers: ['help'],
      match_reason: 'Matches',
      related_faq_ids: ['faq-ext-1'],
    }],
    issued_at: nowSec,
    expires_at: nowSec + 3600,
  };

  // faqs: [] without faq_pack_ref must fail
  assert.throws(() => validateProcedurePortal(basePortal), /faqs must contain 1 to 64 entries/);

  // okfc_pack_ref with url but no sha256 must fail
  assert.throws(() => validateProcedurePortal({
    ...basePortal,
    faqs: [{ id: 'faq-ext-1', question: 'Q?', answer: 'A.' }],
    okfc_pack_ref: {
      url: 'https://sites.sorane.dev/okf/site.okfc',
      content_sha256: 'a'.repeat(64),
    },
  }), /okfc_pack_ref\.sha256 is required/);

  // Valid faq_pack_ref allows empty inline faqs and external related_faq_ids
  const valid = validateProcedurePortal({
    ...basePortal,
    faq_pack_ref: {
      url: 'https://sites.sorane.dev/data/faq.json',
      sha256: 'b'.repeat(64),
      version: 'abc123def456',
      entry_count: 1,
    },
  });
  assert.equal(valid.faqs.length, 0);
  assert.equal(valid.faq_pack_ref.entry_count, 1);
});

test('loadProcedurePortal hydrates external faq_pack_ref and fails closed on tampering/mismatch/oversize', async () => {
  const signing = await generateSigningKeyPair();
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const nowSec = Math.floor(Date.now() / 1000);
  const form = await createSignedSpotFormV2({
    id: 'form-ext',
    rosterId: 'rst-ext',
    title: 'External FAQ Test Form',
    relay: RELAY_BASE,
    fields: [{ id: 'name', label: 'Name', type: 'text', required: true, sensitivity: 'general' }],
    allowReplyChannel: false,
    allowProxy: false,
    allowOid4vp: false,
    expiresAt: nowSec + 3600,
  }, signing);

  const faqUrl = 'https://sites.sorane.dev/data/faq.json';
  const faqPayload = {
    version: 'v20261230aa',
    entries: [
      {
        id: 'faq-join',
        page: 'Onboarding',
        question: 'Sorane Project への参加方法は？',
        answer: '本人確認と GitHub ハンドル登録のフォームから参加申請できます。',
        url: 'https://sites.sorane.dev/faq/onboarding.html#join',
        lang: 'ja',
        updated: '2026-12-30',
        keywords: ['参加', 'onboarding'],
        category: 'onboarding',
        related_procedure_ids: ['proc-join', 'unknown-proc-should-be-filtered'],
      },
      {
        page: 'Relative URL Entry',
        question: 'Where are docs?',
        answer: 'Docs are in sorane-dev/sorane.',
        url: 'docs/index.html',
        lang: 'ja',
        updated: '2026-12-30T10:00:00Z',
      },
    ],
  };
  const faqBytes = new TextEncoder().encode(JSON.stringify(faqPayload));
  const faqSha256 = await sha256Hex(faqBytes);

  const { signedPortalToken, portalId } = await createSignedProcedurePortal({
    portal_id: 'ext-faq-portal',
    version: '1.0.0',
    title: 'External FAQ Portal',
    organizer_name: 'Sorane Project',
    welcome_message: 'Welcome',
    quick_prompts: ['参加方法'],
    fallback_guidance: { out_of_scope_message: 'Out of scope' },
    faqs: [],
    faq_pack_ref: {
      url: faqUrl,
      sha256: faqSha256,
      version: faqPayload.version,
      entry_count: faqPayload.entries.length,
    },
    triage_questions: [],
    procedures: [{
      procedure_id: 'proc-join',
      title: 'Join Sorane',
      summary: 'Onboarding procedure',
      form_ref: { kind: 'inline_spot_v2', value: form.signedFormToken },
      triggers: ['参加', 'join'],
      match_reason: 'New contributor onboarding',
      related_faq_ids: ['faq-join'],
    }],
    issued_at: nowSec,
    expires_at: nowSec + 3600,
  }, signing);

  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = makeRelayFetch(store, onlineForms);
  const ownerHash = await keyHashFromDid(organizerDid);
  const encKey = await generateEncryptionKeyPair('#enc-general');
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: encKey.id, alg: encKey.alg, publicKeyJwk: encKey.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 3600,
  });
  const pubManifestRes = await relayFetch(`${RELAY_BASE}/manifests/${ownerHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  assert.equal(pubManifestRes.status, 200);
  await publishProcedurePortal(RELAY_BASE, signedPortalToken, signing, ownerHash, relayFetch);

  const okPackFetch = async (url) => {
    assert.equal(String(url), faqUrl);
    return new Response(faqBytes, { status: 200, headers: { 'content-type': 'application/json' } });
  };
  const loaded = await loadProcedurePortal(RELAY_BASE, portalId, relayFetch, nowSec, { packFetch: okPackFetch });
  assert.equal(loaded.portal.faqs.length, 2);
  assert.deepEqual(loaded.portal.faqs[0].related_procedure_ids, ['proc-join']);
  assert.equal(loaded.portal.faqs[1].source_url, undefined);
  assert.equal(loaded.portal.faqs[1].updated_at, '2026-12-30');

  const hits = searchPortalFaqs(loaded.portal, '参加方法');
  assert.equal(hits[0].faq.id, 'faq-join');
  const reply = runPortalConciergeTurn(loaded.portal, { query: '参加したい', triageAnswers: {} });
  assert.equal(reply.outOfScope, false);
  assert.equal(reply.recommendations[0].procedure.procedure_id, 'proc-join');

  // Tampered 1-byte payload must fail closed
  const tampered = new Uint8Array(faqBytes);
  tampered[tampered.length - 2] = tampered[tampered.length - 2] ^ 1;
  await assert.rejects(
    () => loadProcedurePortal(RELAY_BASE, portalId, relayFetch, nowSec, {
      packFetch: async () => new Response(tampered, { status: 200 }),
    }),
    /SHA-256/,
  );

  // Oversized response must fail closed
  await assert.rejects(
    () => loadProcedurePortal(RELAY_BASE, portalId, relayFetch, nowSec, {
      packFetch: async () => new Response(new Uint8Array(PORTAL_FAQ_PACK_MAX_BYTES + 1), { status: 200 }),
    }),
    /上限/,
  );

  // Wrong version or entry_count fails closed even if SHA-256 matches
  const wrongVersionBytes = new TextEncoder().encode(JSON.stringify({ ...faqPayload, version: 'other' }));
  const wrongVersionPortal = {
    ...loaded.portal,
    faqs: [],
    faq_pack_ref: { url: faqUrl, sha256: await sha256Hex(wrongVersionBytes), version: 'expected' },
  };
  await assert.rejects(
    () => resolvePortalFaqPack(wrongVersionPortal, async () => new Response(wrongVersionBytes, { status: 200 })),
    /バージョン/,
  );
  const wrongCountPortal = {
    ...loaded.portal,
    faqs: [],
    faq_pack_ref: { url: faqUrl, sha256: faqSha256, entry_count: 99 },
  };
  await assert.rejects(
    () => resolvePortalFaqPack(wrongCountPortal, async () => new Response(faqBytes, { status: 200 })),
    /件数/,
  );

  // parseSitesFaqDataJson strict unknownProcedurePolicy
  assert.throws(
    () => parseSitesFaqDataJson(faqPayload, { validProcedureIds: new Set(['proc-join']), unknownProcedurePolicy: 'error' }),
    /unknown procedure/,
  );
  assert.equal(organizerDid.startsWith('did:jwk:'), true);
});

test('packProcedurePortal Mode A packs 100 external FAQs under 64 KiB + writes verifiable Signed OKFC', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-pack-mode-a-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const faqJsonPath = join(dir, 'faq.json');
  const outDir = join(dir, 'bundle');
  const outOkfcPath = join(dir, 'signed-portal.okfc');
  const entries = Array.from({ length: 100 }, (_, i) => ({
    id: i === 0 ? 'faq-join' : `faq-item-${i}`,
    page: 'Sorane FAQ',
    question: `Sorane question number ${i}?`,
    answer: `Detailed verified answer for topic ${i} grounded in SORANE-SEC-STD.`,
    url: `https://sorane.dev/faq.html#q-${i}`,
    lang: 'ja',
    updated: '2026-12-30',
    keywords: [`topic-${i}`],
    category: 'guide',
    related_procedure_ids: i === 0 ? ['sorane-contributor-onboarding-v1'] : undefined,
  }));
  writeFileSync(faqJsonPath, JSON.stringify({ version: 'deadbeef1234', entries }, null, 2), 'utf8');

  const res = await packProcedurePortal({
    portalConfig: makeBasePortalConfig(),
    procedurePaths: [ONBOARDING_MD, COMMITTER_MD],
    faqJsonPath,
    faqUrl: 'https://sorane.dev/data/faq.json',
    ephemeralKey: true,
    outDir,
    outOkfcPath,
  });

  assert.ok(new TextEncoder().encode(res.signedPortalToken).byteLength < PORTAL_TOKEN_MAX_BYTES);
  assert.equal(res.portal.faqs.length, 0);
  assert.equal(res.portal.faq_pack_ref.entry_count, 100);
  assert.ok(res.manifest.encryption_keys.some((k) => k.role === 'membership_officer'));

  const bundleJson = JSON.parse(readFileSync(join(outDir, 'portal-bundle.json'), 'utf8'));
  assert.equal(bundleJson.schema, 'sorane.procedure.portal.bundle.v1');
  assert.equal(bundleJson.portal_id, res.portalId);
  assert.equal('privateJwk' in bundleJson, false);

  const verified = await verifySignedOkfcPortal(outOkfcPath);
  assert.equal(verified.portalId, res.portalId);
  assert.equal(verified.contentSha256, res.okfcContentSha256);
  assert.equal(verified.conceptCount, 103); // 100 faqs + 2 procedures + 1 portal

  // Tamper detection: mutating a concept source_hash must fail closed
  const db = new DatabaseSync(outOkfcPath);
  try {
    db.prepare("UPDATE concepts SET source_hash = ? WHERE id = 'faq/faq-join'").run('0'.repeat(64));
  } finally {
    db.close();
  }
  await assert.rejects(() => verifySignedOkfcPortal(outOkfcPath), /content hash mismatch/);
});

test('packProcedurePortal Mode B reads unsigned OKFC, strips OKF envelope, signs, verifies, and detects rogue rows', async (t) => {
  const dir = mkdtempSync(join(tmpdir(), 'sorane-pack-mode-b-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));

  const unsignedOkfc = join(dir, 'unsigned.okfc');
  const signedOkfc = join(dir, 'signed.okfc');
  const outDir = join(dir, 'bundle');

  const procConcept = {
    id: 'procedure/sorane-contributor-onboarding-v1',
    type: 'procedure',
    title: 'Contributor Onboarding',
    body_format: 'procedure-md',
    frontmatter: {
      type: 'procedure',
      profile: 'sorane-okf/0.3',
      status: 'stable',
      sources: [{ resource: 'docs/architecture.md', title: 'Architecture' }],
      schema: 'sorane.procedure.template.v1',
      id: 'sorane-contributor-onboarding-v1',
      version: '1.0.0',
      title: 'Contributor Onboarding',
      intake_fields: [
        { id: 'github_handle', label: 'GitHub', type: 'text', required: true },
      ],
    },
    body: '## 案内\n\nOKFC から読み込まれた手続きテンプレートです。',
    source_hash: '1'.repeat(64),
  };
  const faqConcept = {
    id: 'faq/faq-join',
    type: 'faq',
    title: '参加方法',
    body_format: 'markdown',
    frontmatter: {
      type: 'faq',
      profile: 'sorane-okf/0.3',
      id: 'faq-join',
      keywords: ['参加'],
      related_procedure_ids: ['sorane-contributor-onboarding-v1'],
      updated: '2026-12-30',
    },
    body: '## 参加するには？\n\nオンボーディング手続きから申請してください。',
    source_hash: '2'.repeat(64),
  };
  const portalConcept = {
    id: 'portal/sorane-onboarding-okfc',
    type: 'portal',
    title: 'Sorane OKFC Portal',
    body_format: 'json',
    frontmatter: { type: 'portal', profile: 'sorane-okf/0.3', portal_id: 'sorane-onboarding-okfc' },
    body: JSON.stringify(makeBasePortalConfig({
      portal_id: 'sorane-onboarding-okfc',
      procedures: [makeBasePortalConfig().procedures[0]],
    })),
    source_hash: '3'.repeat(64),
  };

  const expectedHash = createUnsignedOkfc(unsignedOkfc, [procConcept, faqConcept, portalConcept]);
  assert.equal(await computeCanonicalOkfcContentSha256([procConcept, faqConcept, portalConcept]), expectedHash);

  // CLI end-to-end smoke test
  const stdout = execFileSync(process.execPath, [
    PACK_SCRIPT,
    '--okfc', unsignedOkfc,
    '--okfc-url', 'https://sites.sorane.dev/okf/onboarding.okfc',
    '--ephemeral-key',
    '--out-dir', outDir,
    '--out-okfc', signedOkfc,
  ], { encoding: 'utf8' });
  const summary = JSON.parse(stdout);
  assert.equal(summary.ok, true);
  assert.equal(summary.okfc_content_sha256, expectedHash);
  assert.equal(summary.faq_count, 1);

  const verifyOut = execFileSync(process.execPath, [PACK_SCRIPT, '--verify', signedOkfc], { encoding: 'utf8' });
  const verified = JSON.parse(verifyOut);
  assert.equal(verified.ok, true);
  assert.equal(verified.portal_id, summary.portal_id);
  assert.equal(verified.content_sha256, expectedHash);

  // Unsigned input remains untouched (no sorane.send.* keys)
  const rawDb = new DatabaseSync(unsignedOkfc, { readOnly: true });
  try {
    const sendKey = rawDb.prepare('SELECT value FROM okfc_meta WHERE key = ?').get(OKFC_SEND_META_KEYS.portalToken);
    assert.equal(sendKey, undefined);
  } finally {
    rawDb.close();
  }

  // Inserting a rogue concept into Signed OKFC must fail closed
  const signedDb = new DatabaseSync(signedOkfc);
  try {
    signedDb.prepare(`
      INSERT INTO concepts (id, type, title, frontmatter, body, body_format, source_hash, packed_at)
      VALUES ('faq/rogue', 'faq', 'Rogue', '{}', 'injected', 'markdown', ?, '2026-12-30T00:00:00.000Z')
    `).run('f'.repeat(64));
  } finally {
    signedDb.close();
  }
  await assert.rejects(() => verifySignedOkfcPortal(signedOkfc), /content hash mismatch/);
});

test('portal pointer supports #site= resolution, monotonic seq rollback guard, tamper rejection, and CLI --out-pointer', async (t) => {
  const signing = await generateSigningKeyPair();
  const otherSigning = await generateSigningKeyPair();
  const organizerDid = didJwkFromPublicJwk(signing.publicJwk);
  const ownerHash = await keyHashFromDid(organizerDid);
  const otherOwner = await keyHashFromDid(didJwkFromPublicJwk(otherSigning.publicJwk));
  const nowSec = Math.floor(Date.now() / 1000);

  // Fragment parsing
  assert.deepEqual(
    parsePortalFragment(`site=sorane.dev/portal&owner=${ownerHash}`),
    { mode: 'site', site: 'sorane.dev/portal', owner: ownerHash },
  );
  assert.equal(parsePortalFragment(`site=evil.test/../x&owner=${ownerHash}`), null);
  assert.equal(parsePortalFragment(`site=https://sorane.dev&owner=${ownerHash}`), null);
  assert.equal(parsePortalFragment('site=sorane.dev&owner=not-hex'), null);
  assert.equal(
    portalPointerUrlForSite('sorane.dev/portal'),
    'https://sorane.dev/portal/.well-known/sorane-portal.json',
  );
  assert.equal(
    portalPointerUrlForSite('127.0.0.1:8787', { allowLocalHttp: true }),
    'http://127.0.0.1:8787/.well-known/sorane-portal.json',
  );

  // Publish portal & manifest to in-memory relay
  const store = createMemoryDeliveryRelayStore();
  const onlineForms = createMemoryOnlineFormStore();
  const relayFetch = makeRelayFetch(store, onlineForms);
  const encKey = await generateEncryptionKeyPair('#enc-general');
  const manifest = await createSignedManifest({
    rootPrivateJwk: signing.privateJwk,
    rootPublicJwk: signing.publicJwk,
    seq: 1,
    encryptionKeys: [{ id: encKey.id, alg: encKey.alg, publicKeyJwk: encKey.publicJwk }],
    relays: [{ url: RELAY_BASE, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: 3600,
  });
  await relayFetch(`${RELAY_BASE}/manifests/${ownerHash}`, {
    method: 'PUT',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(manifest),
  });
  const form = await createSignedSpotFormV2({
    id: 'ptr-form',
    rosterId: 'ptr-rst',
    title: 'Pointer Test Form',
    relay: RELAY_BASE,
    fields: [{ id: 'name', label: 'Name', type: 'text', required: true, sensitivity: 'general' }],
    allowReplyChannel: false,
    allowProxy: false,
    allowOid4vp: false,
    expiresAt: nowSec + 3600,
  }, signing);
  const { signedPortalToken, portalId } = await createSignedProcedurePortal({
    portal_id: 'pointer-portal',
    version: '1.0.0',
    title: 'Pointer Portal',
    organizer_name: 'Sorane',
    welcome_message: 'Welcome',
    quick_prompts: ['Help'],
    fallback_guidance: { out_of_scope_message: 'Out of scope' },
    faqs: [{ id: 'faq-1', question: 'Q?', answer: 'A.' }],
    triage_questions: [],
    procedures: [{
      procedure_id: 'proc-1',
      title: 'Proc',
      summary: 'Summary',
      form_ref: { kind: 'inline_spot_v2', value: form.signedFormToken },
      triggers: ['help'],
      match_reason: 'Match',
    }],
    issued_at: nowSec,
    expires_at: nowSec + 3600,
  }, signing);
  await publishProcedurePortal(RELAY_BASE, signedPortalToken, signing, ownerHash, relayFetch);

  const ptrSeq2 = await createSignedPortalPointer({
    seq: 2,
    portal_id: portalId,
    updated_at: nowSec,
  }, signing);
  assert.equal(ptrSeq2.schema, PORTAL_POINTER_SCHEMA);
  const verified = await verifySignedPortalPointer(ptrSeq2, ownerHash, { minSeq: 2 });
  assert.equal(verified.seq, 2);

  // Rollback rejected
  await assert.rejects(
    () => verifySignedPortalPointer(ptrSeq2, ownerHash, { minSeq: 3 }),
    /巻き戻っている/,
  );
  // Tampered outer field rejected
  await assert.rejects(
    () => verifySignedPortalPointer({ ...ptrSeq2, seq: 99 }, ownerHash),
    /does not match signed proof/,
  );
  // Wrong owner rejected
  await assert.rejects(
    () => verifySignedPortalPointer(ptrSeq2, otherOwner),
    /一致しません/,
  );

  const loaded = await loadProcedurePortalFromSite(
    RELAY_BASE,
    'sorane.dev/portal',
    ownerHash,
    relayFetch,
    nowSec,
    {
      minSeq: 1,
      packFetch: async (url) => {
        assert.equal(String(url), 'https://sorane.dev/portal/.well-known/sorane-portal.json');
        return new Response(JSON.stringify(ptrSeq2), { status: 200 });
      },
    },
  );
  assert.equal(loaded.pointer.seq, 2);
  assert.equal(loaded.portalId, portalId);

  // CLI --out-pointer --seq 3
  const dir = mkdtempSync(join(tmpdir(), 'sorane-pointer-cli-'));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  const portalPath = join(dir, 'portal.json');
  const faqPath = join(dir, 'faq.json');
  const ptrOut = join(dir, '.well-known', 'sorane-portal.json');
  writeFileSync(portalPath, JSON.stringify(makeBasePortalConfig()), 'utf8');
  writeFileSync(faqPath, JSON.stringify({
    version: 'ptr123456789',
    entries: [{ id: 'faq-join', page: 'FAQ', question: 'Join?', answer: 'Yes.', url: 'https://sorane.dev/', lang: 'ja', updated: '2026-12-30' }],
  }), 'utf8');
  const cliOut = JSON.parse(execFileSync(process.execPath, [
    PACK_SCRIPT,
    '--portal', portalPath,
    '--procedures', `${ONBOARDING_MD},${COMMITTER_MD}`,
    '--faq-json', faqPath,
    '--ephemeral-key',
    '--seq', '3',
    '--out-pointer', ptrOut,
  ], { encoding: 'utf8' }));
  assert.equal(cliOut.pointer_seq, 3);
  const writtenPtr = JSON.parse(readFileSync(ptrOut, 'utf8'));
  const expectedOwner = await keyHashFromDid(cliOut.organizer_did);
  const verifiedCliPtr = await verifySignedPortalPointer(writtenPtr, expectedOwner, { minSeq: 3 });
  assert.equal(verifiedCliPtr.portal_id, cliOut.portal_id);
});
