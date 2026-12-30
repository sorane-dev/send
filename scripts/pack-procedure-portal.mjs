#!/usr/bin/env node
// SPDX-License-Identifier: MIT OR Apache-2.0
// Pack `sites` outputs (`data/faq.json` and/or unsigned OKFC Schema 1) and `.procedure.md`
// templates into a signed `ProcedurePortalV1` bundle and/or a Signed OKFC (Schema 1).
//
// Uses Node 26 built-in `node:sqlite` (`DatabaseSync`) — zero external npm dependencies.
// Browser code under `protocol/` never imports `node:sqlite` or `node:fs`.

import { createHash } from 'node:crypto';
import { copyFileSync, mkdirSync, readFileSync, rmSync, existsSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import { sha256Hex } from '../protocol/cose-envelope.js';
import {
  createSignedManifest,
  didJwkFromPublicJwk,
  generateEncryptionKeyPair,
  generateSigningKeyPair,
  keyHashFromDid,
} from '../protocol/delivery-envelope.js';
import { makeOnlineFormId } from '../protocol/online-form-link.js';
import {
  computeCanonicalOkfcContentSha256,
  createSignedPortalPointer,
  createSignedProcedurePortal,
  OKFC_CONTENT_SHA256_META_KEY,
  OKFC_SEND_META_KEYS,
  openSignedProcedurePortal,
  parseSitesFaqDataJson,
  PROCEDURE_PORTAL_SCHEMA,
} from '../protocol/procedure-portal.js';
import {
  compileProcedureTemplate,
  parseProcedureTemplateMarkdown,
  parseProcedureTemplateObject,
} from '../protocol/procedure-template.js';
import { createSignedSpotFormV2, spotOrganizerCode } from '../protocol/spot-intake.js';

const DEFAULT_RELAY_URL = 'https://send.sorane.dev/api/delivery/v1';
const DEFAULT_TTL_DAYS = 90;
const TE = new TextEncoder();

// OKFC Schema 1 DDL (compatible with `sorane-dev/sites` and Rust `sorane-okfc` v0.1.0).
const OKFC_SCHEMA_SQL = `
CREATE TABLE okfc_meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE concepts (
  id            TEXT PRIMARY KEY,
  type          TEXT NOT NULL,
  title         TEXT,
  description   TEXT,
  resource      TEXT,
  tags          TEXT,
  status        TEXT NOT NULL DEFAULT 'stable',
  stale_after   TEXT,
  generated_by  TEXT,
  generated_at  TEXT,
  frontmatter   TEXT NOT NULL,
  body          TEXT NOT NULL,
  body_format   TEXT NOT NULL DEFAULT 'markdown',
  source_hash   TEXT NOT NULL,
  packed_at     TEXT NOT NULL
);

CREATE INDEX idx_concepts_type        ON concepts(type);
CREATE INDEX idx_concepts_status      ON concepts(status);
CREATE INDEX idx_concepts_tags        ON concepts(tags);
CREATE INDEX idx_concepts_body_format ON concepts(body_format);

CREATE VIRTUAL TABLE concepts_fts USING fts5(
  body,
  content='concepts',
  content_rowid='rowid',
  tokenize='trigram'
);

CREATE TRIGGER concepts_ai AFTER INSERT ON concepts BEGIN
  INSERT INTO concepts_fts(rowid, body) VALUES (new.rowid, new.body);
END;
CREATE TRIGGER concepts_ad AFTER DELETE ON concepts BEGIN
  INSERT INTO concepts_fts(concepts_fts, rowid, body) VALUES ('delete', old.rowid, old.body);
END;
CREATE TRIGGER concepts_au AFTER UPDATE ON concepts BEGIN
  INSERT INTO concepts_fts(concepts_fts, rowid, body) VALUES ('delete', old.rowid, old.body);
  INSERT INTO concepts_fts(rowid, body) VALUES (new.rowid, new.body);
END;

CREATE TABLE sources (
  id            INTEGER PRIMARY KEY,
  concept_id    TEXT NOT NULL,
  source_id     TEXT,
  resource      TEXT NOT NULL,
  title         TEXT,
  author        TEXT,
  usage_count   INTEGER,
  last_modified TEXT
);
CREATE INDEX idx_sources_concept ON sources(concept_id);

CREATE TABLE verified (
  id            INTEGER PRIMARY KEY,
  concept_id    TEXT NOT NULL,
  verified_by   TEXT NOT NULL,
  verified_at   TEXT NOT NULL
);
CREATE INDEX idx_verified_concept ON verified(concept_id);

CREATE TABLE chunks (
  id            INTEGER PRIMARY KEY,
  concept_id    TEXT NOT NULL,
  chunk_index   INTEGER NOT NULL,
  heading_path  TEXT,
  heading_slug  TEXT,
  chunk_format  TEXT NOT NULL DEFAULT 'text',
  field_id      TEXT,
  text          TEXT NOT NULL,
  source_hash   TEXT NOT NULL
);
CREATE INDEX idx_chunks_concept  ON chunks(concept_id);
CREATE INDEX idx_chunks_field_id ON chunks(field_id);
`;

function sha256TextHex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function canonicalSourceHash(frontmatterObj, body) {
  return sha256TextHex(`---\n${JSON.stringify(frontmatterObj)}\n---\n\n${body}`);
}

function slugifyId(raw) {
  return String(raw || '')
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/-+/g, '-')
    .replace(/^-|-$/g, '')
    .slice(0, 64) || 'item';
}

function readMetaMap(db) {
  const rows = db.prepare('SELECT key, value FROM okfc_meta').all();
  const map = Object.create(null);
  for (const row of rows) {
    map[String(row.key)] = String(row.value);
  }
  return map;
}

function extractFaqEntriesFromOkfcConcept(row) {
  const fm = safeParseJson(row.frontmatter, `concepts[${row.id}].frontmatter`);
  const body = String(row.body || '').trim();
  if (!body) return [];
  const baseId = typeof fm.id === 'string' && /^[a-z0-9][a-z0-9_-]{0,63}$/i.test(fm.id.trim())
    ? fm.id.trim()
    : slugifyId(String(row.id).replace(/^faq\//, ''));
  const keywords = Array.isArray(fm.keywords)
    ? fm.keywords.filter((v) => typeof v === 'string' && v.trim()).map((v) => v.trim())
    : undefined;
  const category = typeof fm.category === 'string' && fm.category.trim() ? fm.category.trim() : undefined;
  const relatedProcIds = Array.isArray(fm.related_procedure_ids)
    ? fm.related_procedure_ids.filter((v) => typeof v === 'string' && v.trim()).map((v) => v.trim())
    : undefined;
  const updatedAt = typeof fm.updated === 'string' && /^\d{4}-\d{2}-\d{2}/.test(fm.updated.trim())
    ? fm.updated.trim().slice(0, 10)
    : undefined;

  const sections = [];
  const headingRe = /^##\s+(.+?)(?:\s+\{#([a-zA-Z0-9_-]+)\})?\s*$/gm;
  const matches = [...body.matchAll(headingRe)];
  if (matches.length === 0) {
    sections.push({
      id: baseId,
      question: String(row.title || fm.title || baseId).trim(),
      answer: body.slice(0, 1200),
    });
  } else {
    const single = matches.length === 1;
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i];
      const start = m.index + m[0].length;
      const end = i + 1 < matches.length ? matches[i + 1].index : body.length;
      const answer = body.slice(start, end).trim();
      if (!answer) continue;
      const anchor = m[2];
      const entryId = single ? baseId : (anchor ? `${baseId}-${anchor}` : `${baseId}-${i + 1}`);
      sections.push({
        id: entryId.slice(0, 64),
        question: m[1].trim().slice(0, 200),
        answer: answer.slice(0, 1200),
      });
    }
  }
  return sections.map((s) => ({
    ...s,
    ...(keywords?.length ? { keywords } : {}),
    ...(category ? { category } : {}),
    ...(relatedProcIds?.length ? { related_procedure_ids: relatedProcIds } : {}),
    ...(updatedAt ? { updated_at: updatedAt } : {}),
  }));
}

function safeParseJson(text, label) {
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throw new Error(`${label} must be a JSON object`);
    }
    return parsed;
  } catch (err) {
    throw new Error(`Invalid JSON in ${label}: ${err instanceof Error ? err.message : String(err)}`);
  }
}

async function loadOrganizerKeys(options) {
  if (options.keys) {
    const signing = options.keys.signing;
    if (!signing?.privateJwk || !signing?.publicJwk) {
      throw new Error('keys.signing requires privateJwk and publicJwk');
    }
    const encryption = options.keys.encryption ?? await generateEncryptionKeyPair('#enc-general');
    const roleEncryption = options.keys.roleEncryption ?? {};
    return { signing, encryption, roleEncryption, ephemeral: false };
  }
  if (options.keyPath) {
    const raw = safeParseJson(readFileSync(resolve(options.keyPath), 'utf8'), options.keyPath);
    const signing = raw.signing ?? (raw.privateJwk && raw.publicJwk ? { privateJwk: raw.privateJwk, publicJwk: raw.publicJwk } : null);
    if (!signing?.privateJwk || !signing?.publicJwk) {
      throw new Error('Key file must contain signing.{privateJwk,publicJwk} (or top-level privateJwk/publicJwk)');
    }
    const encryption = raw.encryption ?? await generateEncryptionKeyPair('#enc-general');
    const roleEncryption = raw.roleEncryption && typeof raw.roleEncryption === 'object' ? raw.roleEncryption : {};
    return { signing, encryption, roleEncryption, ephemeral: false };
  }
  if (options.ephemeralKey) {
    const signing = await generateSigningKeyPair();
    const encryption = await generateEncryptionKeyPair('#enc-general');
    return { signing, encryption, roleEncryption: {}, ephemeral: true };
  }
  throw new Error('Signing key required: pass keys, keyPath (--key), or ephemeralKey (--ephemeral-key)');
}

function readInputOkfc(okfcPath) {
  const absPath = resolve(okfcPath);
  const fileBytes = readFileSync(absPath);
  const db = new DatabaseSync(absPath, { readOnly: true });
  try {
    const meta = readMetaMap(db);
    if (meta.schema_version !== '1') {
      throw new Error(`Unsupported OKFC schema_version: ${meta.schema_version ?? '(missing)'} (expected 1)`);
    }
    const concepts = db.prepare(
      'SELECT id, type, title, description, resource, tags, status, stale_after, generated_by, generated_at, frontmatter, body, body_format, source_hash FROM concepts ORDER BY id ASC',
    ).all();
    return { absPath, fileBytes, meta, concepts };
  } finally {
    db.close();
  }
}

function writeFreshOkfc({ outOkfcPath, bundleId, title, description, concepts, metaEntries, packedAt }) {
  const absOut = resolve(outOkfcPath);
  mkdirSync(dirname(absOut), { recursive: true });
  if (existsSync(absOut)) {
    rmSync(absOut, { force: true });
    for (const suffix of ['-wal', '-shm']) {
      if (existsSync(`${absOut}${suffix}`)) rmSync(`${absOut}${suffix}`, { force: true });
    }
  }
  const db = new DatabaseSync(absOut);
  try {
    db.exec('PRAGMA journal_mode = DELETE;');
    db.exec('PRAGMA foreign_keys = ON;');
    db.exec(OKFC_SCHEMA_SQL);
    const setMeta = db.prepare('INSERT OR REPLACE INTO okfc_meta(key, value) VALUES (?, ?)');
    const baseMeta = [
      ['schema_version', '1'],
      ['okf_version', '0.3'],
      ['bundle_id', bundleId],
      ['packed_at', packedAt],
      ['pack_tool', 'tool:sorane/send-pack-portal@0.1'],
    ];
    if (title) baseMeta.push(['title', title]);
    if (description) baseMeta.push(['description', description]);
    baseMeta.push(['bundle_type', 'portal']);
    for (const [k, v] of [...baseMeta, ...metaEntries]) {
      setMeta.run(k, String(v));
    }
    const insConcept = db.prepare(`
      INSERT INTO concepts (
        id, type, title, description, resource, tags, status, stale_after,
        generated_by, generated_at, frontmatter, body, body_format, source_hash, packed_at
      ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `);
    const insChunk = db.prepare(`
      INSERT INTO chunks (
        concept_id, chunk_index, heading_path, heading_slug, chunk_format, field_id, text, source_hash
      ) VALUES (?,?,?,?,?,?,?,?)
    `);
    const sorted = [...concepts].sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
    for (const c of sorted) {
      insConcept.run(
        c.id,
        c.type,
        c.title ?? null,
        c.description ?? null,
        c.resource ?? null,
        c.tags ?? null,
        c.status ?? 'stable',
        c.stale_after ?? null,
        c.generated_by ?? null,
        c.generated_at ?? null,
        c.frontmatter,
        c.body,
        c.body_format,
        c.source_hash,
        packedAt,
      );
      insChunk.run(
        c.id,
        0,
        c.title ?? c.id,
        slugifyId(c.id),
        c.type === 'faq' ? 'entry' : 'text',
        null,
        c.body,
        sha256TextHex(c.body),
      );
    }
  } finally {
    db.close();
  }
}

function attachSendMetaToExistingOkfc(srcOkfcPath, outOkfcPath, metaEntries) {
  const absSrc = resolve(srcOkfcPath);
  const absOut = resolve(outOkfcPath);
  if (absSrc === absOut) {
    throw new Error('outOkfcPath must be different from input okfcPath to keep the unsigned input intact');
  }
  mkdirSync(dirname(absOut), { recursive: true });
  copyFileSync(absSrc, absOut);
  const db = new DatabaseSync(absOut);
  try {
    db.exec('PRAGMA journal_mode = DELETE;');
    const setMeta = db.prepare('INSERT OR REPLACE INTO okfc_meta(key, value) VALUES (?, ?)');
    for (const [k, v] of metaEntries) {
      setMeta.run(k, String(v));
    }
  } finally {
    db.close();
  }
}

/**
 * Packs `sites` outputs (`data/faq.json` and/or unsigned Schema 1 `.okfc`) and `.procedure.md`
 * templates into a signed `ProcedurePortalV1` bundle and/or a Signed OKFC file.
 */
export async function packProcedurePortal(options = {}) {
  const nowSec = options.nowSec ?? Math.floor(Date.now() / 1000);
  const ttlDays = options.ttlDays ?? DEFAULT_TTL_DAYS;
  const relayUrl = options.relayUrl ?? DEFAULT_RELAY_URL;
  const formMode = options.formMode ?? 'inline';
  if (formMode !== 'inline' && formMode !== 'online_form_id') {
    throw new Error(`Unsupported formMode: ${formMode} (expected 'inline' or 'online_form_id')`);
  }
  if (!Number.isSafeInteger(ttlDays) || ttlDays < 1 || ttlDays > 3650) {
    throw new Error('ttlDays must be an integer between 1 and 3650');
  }

  const keySet = await loadOrganizerKeys(options);
  const organizerDid = didJwkFromPublicJwk(keySet.signing.publicJwk);
  const ownerHash = await keyHashFromDid(organizerDid);
  const expiresAt = nowSec + ttlDays * 86400;

  let inputOkfc = null;
  let inputOkfcContentSha256;
  let inputOkfcFileSha256;
  let okfcPortalConfig = null;
  const okfcProcedures = new Map();
  const okfcFaqs = [];

  if (options.okfcPath) {
    inputOkfc = readInputOkfc(options.okfcPath);
    inputOkfcContentSha256 = await computeCanonicalOkfcContentSha256(
      inputOkfc.concepts.map((c) => ({
        id: String(c.id),
        type: String(c.type),
        source_hash: String(c.source_hash),
      })),
    );
    const declaredHash = inputOkfc.meta[OKFC_CONTENT_SHA256_META_KEY];
    if (declaredHash && declaredHash !== inputOkfcContentSha256) {
      throw new Error(
        `Input OKFC ${OKFC_CONTENT_SHA256_META_KEY} mismatch: meta=${declaredHash} computed=${inputOkfcContentSha256}`,
      );
    }
    inputOkfcFileSha256 = await sha256Hex(new Uint8Array(inputOkfc.fileBytes));

    for (const row of inputOkfc.concepts) {
      const type = String(row.type);
      if (type === 'portal') {
        const parsed = safeParseJson(String(row.body || ''), `concepts[${row.id}].body`);
        if (!okfcPortalConfig) okfcPortalConfig = parsed;
      } else if (type === 'procedure') {
        const fm = safeParseJson(String(row.frontmatter || ''), `concepts[${row.id}].frontmatter`);
        const parsed = parseProcedureTemplateObject(fm, String(row.body || ''), { stripOkfEnvelope: true });
        okfcProcedures.set(parsed.id, { parsed, rawFrontmatter: fm, body: String(row.body || '') });
      } else if (type === 'faq') {
        okfcFaqs.push(...extractFaqEntriesFromOkfcConcept(row));
      }
    }
  }

  let portalConfig;
  if (options.portalConfig) {
    portalConfig = options.portalConfig;
  } else if (options.portalPath) {
    portalConfig = safeParseJson(readFileSync(resolve(options.portalPath), 'utf8'), options.portalPath);
  } else if (okfcPortalConfig) {
    portalConfig = okfcPortalConfig;
  } else {
    throw new Error('Portal config required: pass portalConfig, portalPath (--portal), or an OKFC containing a type=portal concept');
  }

  const procedureMap = new Map(okfcProcedures);
  const rawProcedurePaths = options.procedurePaths ?? [];
  for (const procPath of rawProcedurePaths) {
    const abs = resolve(procPath);
    const md = readFileSync(abs, 'utf8');
    const parsed = parseProcedureTemplateMarkdown(md);
    procedureMap.set(parsed.id, { parsed, rawMarkdown: md, body: parsed.guide_markdown });
  }

  if (!Array.isArray(portalConfig.procedures) || portalConfig.procedures.length === 0) {
    throw new Error('portalConfig.procedures must be a non-empty array');
  }

  const roleEncryption = { ...keySet.roleEncryption };
  const compiledForms = Object.create(null);
  const portalProcedures = [];
  const validProcedureIds = new Set();

  for (const entry of portalConfig.procedures) {
    const procId = entry.procedure_id;
    if (typeof procId !== 'string' || !procId.trim()) {
      throw new Error('Each procedure entry in portalConfig.procedures must specify procedure_id');
    }
    validProcedureIds.add(procId);

    const templateEntry = procedureMap.get(procId);
    let formRef = entry.form_ref;
    if (templateEntry) {
      const compiled = compileProcedureTemplate(templateEntry.parsed, {
        ownerAnchorDid: organizerDid,
        relayUrl,
        includeIdentityVerification: Boolean(templateEntry.parsed.identity_verification?.required),
      });
      if (keySet.ephemeral) {
        for (const field of compiled.spotFormV2.fields) {
          for (const role of field.allowed_roles ?? []) {
            if (!roleEncryption[role]) {
              roleEncryption[role] = await generateEncryptionKeyPair(`#enc-${slugifyId(role)}`);
            }
          }
        }
      }
      const spotFormDef = {
        ...compiled.spotFormV2,
        expiresAt,
      };
      const signedForm = await createSignedSpotFormV2(spotFormDef, keySet.signing);
      const formId = await makeOnlineFormId(ownerHash, signedForm.signedFormToken);
      compiledForms[procId] = {
        form_id: formId,
        signed_form_token: signedForm.signedFormToken,
        spot_form_v2: signedForm.form,
      };
      if (!formRef) {
        formRef = formMode === 'online_form_id'
          ? { kind: 'online_form_id', value: formId }
          : { kind: 'inline_spot_v2', value: signedForm.signedFormToken };
      }
    } else if (!formRef) {
      throw new Error(`No .procedure.md template or pre-built form_ref found for procedure: ${procId}`);
    }

    portalProcedures.push({
      ...entry,
      form_ref: formRef,
    });
  }

  let faqPackSha256;
  let faqPackRef = portalConfig.faq_pack_ref;
  let portalFaqs = Array.isArray(portalConfig.faqs) ? [...portalConfig.faqs] : [];
  let loadedExternalFaqs = [];

  if (options.faqJsonPath) {
    const absFaq = resolve(options.faqJsonPath);
    const rawBytes = readFileSync(absFaq);
    faqPackSha256 = await sha256Hex(new Uint8Array(rawBytes));
    const parsedJson = safeParseJson(rawBytes.toString('utf8'), absFaq);
    const parsedPack = parseSitesFaqDataJson(parsedJson, {
      validProcedureIds,
      unknownProcedurePolicy: options.strictFaqProcedures ? 'error' : 'filter',
    });
    loadedExternalFaqs = parsedPack.faqs;
    if (options.faqUrl) {
      faqPackRef = {
        url: options.faqUrl,
        sha256: faqPackSha256,
        ...(parsedPack.version ? { version: parsedPack.version } : {}),
        entry_count: parsedPack.faqs.length,
      };
    } else {
      const seen = new Set(portalFaqs.map((f) => f.id));
      for (const f of parsedPack.faqs) {
        if (!seen.has(f.id)) {
          seen.add(f.id);
          portalFaqs.push(f);
        }
      }
    }
  } else if (portalFaqs.length === 0 && !faqPackRef && okfcFaqs.length > 0) {
    portalFaqs = okfcFaqs;
  }

  const encryptionKeys = [
    { id: keySet.encryption.id, alg: keySet.encryption.alg, publicKeyJwk: keySet.encryption.publicJwk },
    ...Object.entries(roleEncryption).map(([role, kp]) => ({
      id: kp.id,
      alg: kp.alg,
      role,
      publicKeyJwk: kp.publicJwk,
    })),
  ];

  const manifest = await createSignedManifest({
    rootPrivateJwk: keySet.signing.privateJwk,
    rootPublicJwk: keySet.signing.publicJwk,
    seq: options.manifestSeq ?? 1,
    encryptionKeys,
    relays: [{ url: relayUrl, provider: 'custom', priority: 1 }],
    now: nowSec,
    ttlSeconds: ttlDays * 86400,
  });

  const portalIdSlug = portalConfig.portal_id;
  const bundleId = options.bundleId
    ?? inputOkfc?.meta?.bundle_id
    ?? `urn:sorane:portal:${portalIdSlug}`;

  let okfcContentSha256 = inputOkfcContentSha256;
  let freshConcepts;

  if (!inputOkfc && options.outOkfcPath) {
    const concepts = [];
    const faqsForOkfc = loadedExternalFaqs.length > 0 ? loadedExternalFaqs : portalFaqs;
    for (const faq of faqsForOkfc) {
      const id = `faq/${slugifyId(faq.id)}`;
      const fmObj = {
        type: 'faq',
        title: faq.question,
        profile: 'sorane-okf/0.3',
        id: faq.id,
        ...(faq.keywords?.length ? { keywords: faq.keywords } : {}),
        ...(faq.category ? { category: faq.category } : {}),
        ...(faq.related_procedure_ids?.length ? { related_procedure_ids: faq.related_procedure_ids } : {}),
        ...(faq.updated_at ? { updated: faq.updated_at } : {}),
      };
      const body = `## ${faq.question}\n\n${faq.answer}`;
      concepts.push({
        id,
        type: 'faq',
        title: faq.question,
        description: null,
        tags: faq.keywords?.length ? faq.keywords.join(',') : null,
        frontmatter: JSON.stringify(fmObj),
        body,
        body_format: 'markdown',
        source_hash: canonicalSourceHash(fmObj, body),
      });
    }
    for (const [procId, item] of procedureMap.entries()) {
      const id = `procedure/${slugifyId(procId)}`;
      const fmObj = {
        type: 'procedure',
        title: item.parsed.title,
        profile: 'sorane-okf/0.3',
        schema: item.parsed.schema,
        id: item.parsed.id,
        version: item.parsed.version,
        category: item.parsed.category,
        ...(item.parsed.legal_basis ? { legal_basis: item.parsed.legal_basis } : {}),
        ...(item.parsed.issuer_role ? { issuer_role: item.parsed.issuer_role } : {}),
        ...(item.parsed.identity_verification ? { identity_verification: item.parsed.identity_verification } : {}),
        ...(item.parsed.applicant_guide ? { applicant_guide: item.parsed.applicant_guide } : {}),
        intake_fields: item.parsed.intake_fields,
        review_fields: item.parsed.review_fields,
        workflow: item.parsed.workflow,
        ...(item.parsed.credential ? { credential: item.parsed.credential } : {}),
      };
      const body = item.parsed.guide_markdown || '';
      concepts.push({
        id,
        type: 'procedure',
        title: item.parsed.title,
        description: null,
        tags: item.parsed.category ? item.parsed.category : null,
        frontmatter: JSON.stringify(fmObj),
        body,
        body_format: 'procedure-md',
        source_hash: canonicalSourceHash(fmObj, body),
      });
    }
    const portalConceptId = `portal/${slugifyId(portalIdSlug)}`;
    const portalConceptFm = {
      type: 'portal',
      title: portalConfig.title,
      profile: 'sorane-okf/0.3',
      portal_id: portalIdSlug,
      version: portalConfig.version ?? '1.0.0',
    };
    const portalConceptBody = JSON.stringify({
      portal_id: portalIdSlug,
      version: portalConfig.version ?? '1.0.0',
      title: portalConfig.title,
      organizer_name: portalConfig.organizer_name,
      welcome_message: portalConfig.welcome_message,
      quick_prompts: portalConfig.quick_prompts,
      fallback_guidance: portalConfig.fallback_guidance,
      triage_questions: portalConfig.triage_questions ?? [],
      procedures: portalProcedures.map(({ form_ref: _drop, ...rest }) => rest),
    });
    concepts.push({
      id: portalConceptId,
      type: 'portal',
      title: portalConfig.title,
      description: null,
      tags: null,
      frontmatter: JSON.stringify(portalConceptFm),
      body: portalConceptBody,
      body_format: 'json',
      source_hash: canonicalSourceHash(portalConceptFm, portalConceptBody),
    });

    freshConcepts = concepts;
    okfcContentSha256 = await computeCanonicalOkfcContentSha256(
      freshConcepts.map((c) => ({ id: c.id, type: c.type, source_hash: c.source_hash })),
    );
  }

  let okfcPackRef = portalConfig.okfc_pack_ref;
  if (okfcContentSha256) {
    okfcPackRef = {
      content_sha256: okfcContentSha256,
      ...(options.okfcUrl && inputOkfcFileSha256
        ? { url: options.okfcUrl, sha256: inputOkfcFileSha256 }
        : {}),
      ...(bundleId ? { bundle_id: bundleId } : {}),
    };
  }

  const portalDef = {
    portal_id: portalIdSlug,
    version: portalConfig.version ?? '1.0.0',
    title: portalConfig.title,
    organizer_name: portalConfig.organizer_name,
    welcome_message: portalConfig.welcome_message,
    quick_prompts: portalConfig.quick_prompts,
    fallback_guidance: portalConfig.fallback_guidance,
    faqs: portalFaqs,
    ...(faqPackRef ? { faq_pack_ref: faqPackRef } : {}),
    ...(okfcPackRef ? { okfc_pack_ref: okfcPackRef } : {}),
    triage_questions: portalConfig.triage_questions ?? [],
    procedures: portalProcedures,
    issued_at: nowSec,
    expires_at: expiresAt,
  };

  const { portal, signedPortalToken, portalId } = await createSignedProcedurePortal(portalDef, keySet.signing);
  const organizerCode = await spotOrganizerCode(organizerDid);
  const pointerSeq = options.seq ?? 1;
  const portalPointer = await createSignedPortalPointer(
    {
      seq: pointerSeq,
      portal_id: portalId,
      ...(okfcPackRef?.url && okfcPackRef?.sha256
        ? { okfc_url: okfcPackRef.url, okfc_sha256: okfcPackRef.sha256 }
        : {}),
      updated_at: nowSec,
    },
    keySet.signing,
  );

  if (options.outPointerPath) {
    const absPointer = resolve(options.outPointerPath);
    mkdirSync(dirname(absPointer), { recursive: true });
    writeFileSync(absPointer, `${JSON.stringify(portalPointer, null, 2)}\n`, 'utf8');
  }

  if (options.outOkfcPath) {
    const sendMeta = [
      [OKFC_CONTENT_SHA256_META_KEY, okfcContentSha256],
      [OKFC_SEND_META_KEYS.organizerDid, organizerDid],
      [OKFC_SEND_META_KEYS.portalId, portalId],
      [OKFC_SEND_META_KEYS.portalToken, signedPortalToken],
    ];
    if (inputOkfc) {
      attachSendMetaToExistingOkfc(inputOkfc.absPath, options.outOkfcPath, sendMeta);
    } else {
      writeFreshOkfc({
        outOkfcPath: options.outOkfcPath,
        bundleId,
        title: portal.title,
        description: portal.welcome_message,
        concepts: freshConcepts,
        metaEntries: sendMeta,
        packedAt: new Date(nowSec * 1000).toISOString(),
      });
    }
  }

  const bundle = {
    schema: 'sorane.procedure.portal.bundle.v1',
    portal,
    signed_portal_token: signedPortalToken,
    portal_id: portalId,
    guide_hash: `#${portalId}`,
    portal_pointer: portalPointer,
    organizer_did: organizerDid,
    organizer_code: organizerCode,
    manifest,
    forms: compiledForms,
    ...(okfcContentSha256 ? { okfc_content_sha256: okfcContentSha256 } : {}),
    ...(faqPackSha256 ? { faq_pack_sha256: faqPackSha256 } : {}),
  };

  if (options.outDir) {
    const absOutDir = resolve(options.outDir);
    mkdirSync(absOutDir, { recursive: true });
    writeFileSync(resolve(absOutDir, 'portal-bundle.json'), `${JSON.stringify(bundle, null, 2)}\n`, 'utf8');
  }

  return {
    bundle,
    portal,
    portalPointer,
    signedPortalToken,
    portalId,
    organizerDid,
    organizerCode,
    manifest,
    forms: compiledForms,
    okfcContentSha256,
    faqPackSha256,
    outOkfcPath: options.outOkfcPath ? resolve(options.outOkfcPath) : undefined,
    outPointerPath: options.outPointerPath ? resolve(options.outPointerPath) : undefined,
    outDir: options.outDir ? resolve(options.outDir) : undefined,
  };
}

/**
 * Verifies a Signed OKFC (Schema 1) file fail-closed:
 *   1. Checks `schema_version === '1'` and presence of `sorane.content_sha256` + `sorane.send.*`
 *   2. Recomputes canonical content SHA-256 over `concepts(id, type, source_hash)`
 *   3. Verifies `COSE_Sign1` signature of `sorane.send.portal_token`
 *   4. Verifies `portal_id` digest matches `portal_token` and `organizer_did`
 *   5. Verifies `portal.okfc_pack_ref.content_sha256` binds the recomputed content digest
 */
export async function verifySignedOkfcPortal(okfcPath, options = {}) {
  const absPath = resolve(okfcPath);
  const db = new DatabaseSync(absPath, { readOnly: true });
  try {
    const meta = readMetaMap(db);
    if (meta.schema_version !== '1') {
      throw new Error(`Unsupported OKFC schema_version: ${meta.schema_version ?? '(missing)'}`);
    }
    const contentSha256 = meta[OKFC_CONTENT_SHA256_META_KEY];
    const organizerDid = meta[OKFC_SEND_META_KEYS.organizerDid];
    const portalId = meta[OKFC_SEND_META_KEYS.portalId];
    const portalToken = meta[OKFC_SEND_META_KEYS.portalToken];
    if (!contentSha256 || !organizerDid || !portalId || !portalToken) {
      throw new Error('Signed OKFC is missing required sorane.content_sha256 or sorane.send.* metadata');
    }
    if (options.expectedOrganizerDid && organizerDid !== options.expectedOrganizerDid) {
      throw new Error(`Organizer DID mismatch: expected ${options.expectedOrganizerDid}, got ${organizerDid}`);
    }
    const concepts = db.prepare('SELECT id, type, source_hash FROM concepts ORDER BY id ASC').all();
    const recomputed = await computeCanonicalOkfcContentSha256(
      concepts.map((c) => ({
        id: String(c.id),
        type: String(c.type),
        source_hash: String(c.source_hash),
      })),
    );
    if (recomputed !== contentSha256) {
      throw new Error(`OKFC content hash mismatch: meta=${contentSha256} recomputed=${recomputed}`);
    }
    const portal = await openSignedProcedurePortal(portalToken, organizerDid, options.nowSec);
    const expectedPortalId = await makeOnlineFormId(await keyHashFromDid(organizerDid), portalToken);
    if (expectedPortalId !== portalId) {
      throw new Error(`OKFC portal_id mismatch: meta=${portalId} expected=${expectedPortalId}`);
    }
    if (portal.okfc_pack_ref?.content_sha256 !== recomputed) {
      throw new Error(
        `Signed portal okfc_pack_ref.content_sha256 does not bind OKFC contents (expected ${recomputed})`,
      );
    }
    const organizerCode = await spotOrganizerCode(organizerDid);
    return {
      portal,
      portalId,
      organizerDid,
      organizerCode,
      contentSha256: recomputed,
      conceptCount: concepts.length,
    };
  } finally {
    db.close();
  }
}

function parseArgs(argv) {
  const opts = {
    procedurePaths: [],
    ephemeralKey: false,
    strictFaqProcedures: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      return argv[++i];
    };
    switch (arg) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--verify':
        opts.verify = next();
        break;
      case '--portal':
        opts.portalPath = next();
        break;
      case '--procedures':
        for (const p of next().split(',').map((s) => s.trim()).filter(Boolean)) {
          opts.procedurePaths.push(p);
        }
        break;
      case '--faq-json':
        opts.faqJsonPath = next();
        break;
      case '--faq-url':
        opts.faqUrl = next();
        break;
      case '--okfc':
        opts.okfcPath = next();
        break;
      case '--okfc-url':
        opts.okfcUrl = next();
        break;
      case '--key':
        opts.keyPath = next();
        break;
      case '--ephemeral-key':
        opts.ephemeralKey = true;
        break;
      case '--relay-url':
        opts.relayUrl = next();
        break;
      case '--form-mode':
        opts.formMode = next();
        break;
      case '--ttl-days':
        opts.ttlDays = Number.parseInt(next(), 10);
        break;
      case '--out-dir':
        opts.outDir = next();
        break;
      case '--out-okfc':
        opts.outOkfcPath = next();
        break;
      case '--out-pointer':
        opts.outPointerPath = next();
        break;
      case '--seq':
        opts.seq = Number.parseInt(next(), 10);
        break;
      case '--strict-faq-procedures':
        opts.strictFaqProcedures = true;
        break;
      default:
        throw new Error(`Unknown option: ${arg}`);
    }
  }
  return opts;
}

function printUsage() {
  console.log(`Usage:
  pack-procedure-portal.mjs --portal <portal.json> [options]
  pack-procedure-portal.mjs --verify <signed.okfc>

Options:
  --portal <path>          Portal definition JSON (optional if --okfc includes type=portal)
  --procedures <p1,p2>     Standalone .procedure.md template path(s) (repeatable)
  --faq-json <path>        sites data/faq.json export path
  --faq-url <url>          External HTTPS URL for faq_pack_ref (keeps signed portal compact)
  --okfc <path>            Unsigned Schema 1 .okfc produced by sites
  --okfc-url <url>         External HTTPS URL for okfc_pack_ref (pins unsigned .okfc SHA-256)
  --key <path>             Organizer signing key JSON ({ signing: { privateJwk, publicJwk }, ... })
  --ephemeral-key          Generate ephemeral signing/encryption keys (evaluation/dev only)
  --relay-url <url>        Delivery relay base URL (default: ${DEFAULT_RELAY_URL})
  --form-mode <mode>       inline | online_form_id (default: inline)
  --ttl-days <days>        Portal/form validity in days (default: ${DEFAULT_TTL_DAYS})
  --out-dir <dir>          Write portal-bundle.json (never writes private keys)
  --out-okfc <path>        Write Signed OKFC (Schema 1) with sorane.send.* metadata
  --out-pointer <path>     Write signed .well-known/sorane-portal.json pointer
  --seq <n>                Monotonic pointer sequence number (default: 1)
  --verify <path>          Verify a Signed OKFC file and print JSON summary
  --strict-faq-procedures  Fail on unknown related_procedure_ids in faq.json
`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help) {
    printUsage();
    return;
  }
  if (opts.verify) {
    const res = await verifySignedOkfcPortal(opts.verify);
    console.log(JSON.stringify({
      ok: true,
      portal_id: res.portalId,
      organizer_did: res.organizerDid,
      organizer_code: res.organizerCode,
      content_sha256: res.contentSha256,
      concept_count: res.conceptCount,
      portal_schema: res.portal.schema,
      faq_count: res.portal.faqs.length,
      has_faq_pack_ref: Boolean(res.portal.faq_pack_ref),
      procedure_count: res.portal.procedures.length,
    }, null, 2));
    return;
  }
  const res = await packProcedurePortal(opts);
  console.log(JSON.stringify({
    ok: true,
    portal_id: res.portalId,
    guide_hash: `#${res.portalId}`,
    organizer_did: res.organizerDid,
    organizer_code: res.organizerCode,
    token_bytes: TE.encode(res.signedPortalToken).byteLength,
    faq_count: res.portal.faqs.length,
    has_faq_pack_ref: Boolean(res.portal.faq_pack_ref),
    okfc_content_sha256: res.okfcContentSha256 ?? null,
    faq_pack_sha256: res.faqPackSha256 ?? null,
    pointer_seq: res.portalPointer.seq,
    out_dir: res.outDir ?? null,
    out_okfc: res.outOkfcPath ?? null,
    out_pointer: res.outPointerPath ?? null,
  }, null, 2));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch((err) => {
    console.error(`Error: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  });
}
